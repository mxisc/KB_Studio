package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"path"
	"strings"
	"time"

	"kbgo/internal/memory"
	"kbgo/internal/memory/journal"
	"kbgo/internal/memory/policy"
	"kbgo/internal/memory/source"
	"kbgo/internal/vault"
)

var ErrIdentityConflict = errors.New("record identity conflict")

type KnowledgePlan struct {
	Path            string                    `json:"path"`
	IfMatch         string                    `json:"if_match"`
	ContentSHA256   string                    `json:"content_sha256"`
	Registration    memory.SourceRegistration `json:"registration"`
	Content         string                    `json:"content"`
	DuplicateTitles int                       `json:"duplicate_titles"`
	SkippedNotes    int                       `json:"skipped_notes"`
}

type KnowledgeResult struct {
	SourceID    string    `json:"source_id"`
	OperationID memory.ID `json:"operation_id"`
	Stage       string    `json:"stage"`
	Version     string    `json:"version"`
}

// registrationAccess uses original controlled scopes, including quarantined
// paths. It is intentionally distinct from ordinary raw reads.
func (s *Store) registrationAccess(ctx context.Context, notePath string, scopeID memory.ID) (*DataAccess, error) {
	a, err := s.DataAccess(ctx, "source.register")
	if err != nil {
		return nil, err
	}
	canonical, err := policy.CanonicalPath(notePath)
	if err != nil || canonical != notePath || !source.EligiblePath(notePath) || isHistoryPath(notePath) || isCurationPath(notePath) ||
		!strings.EqualFold(path.Ext(notePath), ".md") {
		return nil, policy.ErrForbidden
	}
	if _, ok := a.snapshot.Scopes[scopeID]; !ok {
		return nil, policy.ErrForbidden
	}
	originals := a.resources[notePath]
	controlled := len(originals) > 0
	if len(originals) == 0 {
		r := a.local
		r.Path = notePath
		originals = []policy.Resource{r}
	}
	for _, r := range originals {
		actions := []string{"source.register", "write_note"}
		if controlled {
			actions = append(actions, "source.manage")
		}
		for _, action := range actions {
			if policy.Authorize(a.snapshot, policy.Request{Action: action, Resources: []policy.Resource{r}}) != nil {
				return nil, policy.ErrForbidden
			}
		}
	}
	target := policy.Resource{ProviderID: a.local.ProviderID, ScopeID: scopeID, Path: notePath}
	for _, action := range []string{"source.register", "write_note"} {
		if policy.Authorize(a.snapshot, policy.Request{Action: action, Resources: []policy.Resource{target}}) != nil {
			return nil, policy.ErrForbidden
		}
	}
	return a, nil
}

func (s *Store) PlanKnowledge(ctx context.Context, notePath string, scopeID memory.ID, kind memory.KnowledgeKind) (KnowledgePlan, error) {
	if s.memoryLifecycle == nil || kind.Validate() != nil {
		return KnowledgePlan{}, policy.ErrInvalid
	}
	a, err := s.registrationAccess(ctx, notePath, scopeID)
	if err != nil {
		return KnowledgePlan{}, err
	}
	raw, err := s.memoryLifecycle.root.ReadBounded(notePath, source.MaxSourceBytes)
	if err != nil {
		return KnowledgePlan{}, source.ErrMissing
	}
	meta, err := vault.Parse(raw)
	if err != nil {
		return KnowledgePlan{}, policy.ErrInvalid
	}
	recordID, topicID := memory.ID(""), memory.ID("")
	if value, ok := meta.Extra["record_id"].(string); ok {
		recordID = memory.ID(value)
	}
	if value, ok := meta.Extra["topic_id"].(string); ok {
		topicID = memory.ID(value)
	}
	for _, id := range []*memory.ID{&recordID, &topicID} {
		if *id == "" {
			*id, err = memory.NewID()
		}
		if err != nil || id.Validate() != nil {
			return KnowledgePlan{}, policy.ErrInvalid
		}
	}
	r := memory.SourceRegistration{RecordID: recordID, TopicID: topicID, ScopeID: scopeID, Scope: a.snapshot.Scopes[scopeID].Key, Kind: kind}
	record, content, err := s.registrationContent(raw, notePath, r)
	if err != nil {
		return KnowledgePlan{}, err
	}
	if err := s.validateRegistrationTarget(ctx, record); err != nil {
		return KnowledgePlan{}, err
	}
	plan := KnowledgePlan{Path: notePath, IfMatch: vault.Checksum(raw), ContentSHA256: fullChecksum(raw),
		Registration: r, Content: string(content)}
	// Read only authorized eligible notes; duplicate titles are advisory.
	paths, err := s.memoryLifecycle.root.NotePaths()
	if err != nil {
		return KnowledgePlan{}, source.ErrUnknown
	}
	readAccess, readErr := s.DataAccess(ctx, "read_note")
	for _, other := range paths {
		if other == notePath || !source.EligiblePath(other) || isHistoryPath(other) ||
			readErr != nil || readAccess.Check(other) != nil {
			continue
		}
		note, err := s.memoryLifecycle.root.ReadNote(other)
		if err != nil {
			plan.SkippedNotes++
			continue
		}
		if note.Metadata.Title == record.Title {
			plan.DuplicateTitles++
		}
	}
	if err := a.Validate(ctx); err != nil {
		return KnowledgePlan{}, err
	}
	if readErr == nil {
		if err := readAccess.Validate(ctx); err != nil {
			return KnowledgePlan{}, err
		}
	}
	return plan, nil
}

func (s *Store) registrationContent(raw []byte, notePath string, registration memory.SourceRegistration) (memory.Record, []byte, error) {
	meta, err := vault.Parse(raw)
	if err != nil {
		return memory.Record{}, nil, policy.ErrInvalid
	}
	title := meta.Title
	if title == "" {
		title = strings.TrimSuffix(path.Base(notePath), path.Ext(notePath))
	}
	today := memory.Date(time.Now().UTC().Format("2006-01-02"))
	defaults := memory.Record{Title: title, Date: today, Updated: today, Status: memory.NeedsVerification,
		Scope: registration.Scope, ScopeID: registration.ScopeID, RecordID: registration.RecordID,
		TopicID: registration.TopicID, Layer: "L5", Kind: registration.Kind}
	record, content, err := memory.PrepareRegistration(raw, defaults)
	if err != nil || record.RevisionOf != nil || record.Curation != nil {
		return memory.Record{}, nil, policy.ErrInvalid
	}
	return record, content, nil
}

// RegisterKnowledge rechecks the plan against the actual old bytes and controlled
// scopes before its durable acceptance. No badge in the file grants authority.
func (s *Store) RegisterKnowledge(ctx context.Context, plan KnowledgePlan) (KnowledgeResult, error) {
	if s.memoryLifecycle == nil || plan.Registration.Validate() != nil || plan.Registration.RevisionOf != nil {
		return KnowledgeResult{}, policy.ErrInvalid
	}
	lease, err := s.acquire(ctx, plan.Path)
	if err != nil {
		return KnowledgeResult{}, err
	}
	defer lease.Release()
	ctx = lease.Context()
	a, err := s.registrationAccess(ctx, plan.Path, plan.Registration.ScopeID)
	if err != nil || a.snapshot.Scopes[plan.Registration.ScopeID].Key != plan.Registration.Scope {
		if err != nil {
			return KnowledgeResult{}, err
		}
		return KnowledgeResult{}, policy.ErrInvalid
	}
	before, err := s.memoryLifecycle.root.ReadBounded(plan.Path, source.MaxSourceBytes)
	if err != nil {
		return KnowledgeResult{}, source.ErrMissing
	}
	if plan.IfMatch != vault.Checksum(before) || plan.ContentSHA256 != fullChecksum(before) {
		return KnowledgeResult{}, source.ErrStale
	}
	_, content, err := s.registrationContent(before, plan.Path, plan.Registration)
	if err != nil || !bytes.Equal(content, []byte(plan.Content)) {
		return KnowledgeResult{}, policy.ErrInvalid
	}
	record, err := memory.ParseRecord(content)
	if err != nil {
		return KnowledgeResult{}, policy.ErrInvalid
	}
	if err := s.validateRegistrationTarget(ctx, record); err != nil {
		return KnowledgeResult{}, err
	}
	id, _ := memory.SourceID(a.local.ProviderID, string(plan.Registration.RecordID))
	var occupying int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM memory_sources WHERE provider_id=? AND path=? AND source_id<>?",
		a.local.ProviderID, plan.Path, id).Scan(&occupying); err != nil {
		return KnowledgeResult{}, err
	}
	if occupying > 0 {
		return KnowledgeResult{}, ErrIdentityConflict
	}
	// Existing controlled identity cannot be redirected by a new plan.
	var registeredPath string
	var registeredScope memory.ID
	err = s.db.QueryRowContext(ctx, "SELECT path,scope_id FROM memory_sources WHERE source_id=?", id).Scan(&registeredPath, &registeredScope)
	if err == nil && (registeredPath != plan.Path || registeredScope != plan.Registration.ScopeID) {
		return KnowledgeResult{}, ErrIdentityConflict
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return KnowledgeResult{}, err
	}
	if err := a.Validate(ctx); err != nil {
		return KnowledgeResult{}, err
	}
	op, err := s.beginRegistration(ctx, plan.Path, before, content, plan.Registration)
	if err != nil {
		return KnowledgeResult{}, err
	}
	result := KnowledgeResult{SourceID: id, OperationID: op.Request.OperationID, Stage: "accepted"}
	again, err := s.memoryLifecycle.root.ReadBounded(plan.Path, source.MaxSourceBytes)
	if err != nil || fullChecksum(again) != plan.ContentSHA256 {
		_, _ = s.SourceCheckpoint(ctx, op, "cancelled", "SOURCE_CHANGED")
		return result, source.ErrStale
	}
	if err := s.memoryLifecycle.root.AtomicWrite(plan.Path, content); err != nil {
		return result, err
	}
	result.Stage = "file-written"
	op, err = s.SourceCheckpoint(ctx, op, "file-written", "")
	if err != nil {
		return result, err
	}
	if err := s.CompleteSourceOperation(ctx, op); err != nil {
		return result, err
	}
	result.Stage, result.Version = "indexed", vault.Checksum(content)
	var lifecycle string
	if err := s.db.QueryRowContext(ctx, "SELECT lifecycle FROM memory_sources WHERE source_id=?", id).Scan(&lifecycle); err != nil {
		return result, err
	}
	if lifecycle == "identity-conflict" {
		result.Stage = "identity-conflict"
		return result, ErrIdentityConflict
	}
	return result, nil
}

func (s *Store) beginRegistration(ctx context.Context, notePath string, before, after []byte, registration memory.SourceRegistration) (journal.Operation, error) {
	if err := s.CheckMemoryFence(ctx); err != nil {
		return journal.Operation{}, err
	}
	if before != nil {
		if err := s.archiveCurrent(ctx, notePath); err != nil {
			return journal.Operation{}, err
		}
		if err := s.archiveObserved(ctx, notePath, before); err != nil {
			return journal.Operation{}, err
		}
	}
	raw, err := canonicalPolicyJSON(registration)
	if err != nil {
		return journal.Operation{}, err
	}
	principal := "source-observer"
	if p, ok := ctx.Value(authorizationKey{}).(AuthorizationPrincipal); ok {
		principal = p.ID()
	}
	identity, err := s.memoryLifecycle.journal.Identity(ctx)
	if err != nil {
		return journal.Operation{}, err
	}
	r := journal.Request{JobType: "source-register", Path: notePath, PrincipalID: principal,
		ScopeID: registration.ScopeID, PlannedSHA256: fullChecksum(after), RegistrationJSON: raw,
		RuntimeFingerprint: fullChecksum([]byte("memory-source-v1:" + string(identity.VaultID)))}
	if before != nil {
		r.ExpectedVersion, r.ExpectedSHA256 = vault.Checksum(before), fullChecksum(before)
	}
	return s.memoryLifecycle.journal.Begin(ctx, r)
}

func (s *Store) validateRegistrationTarget(ctx context.Context, record memory.Record) error {
	content, err := memory.MarshalRecord(record)
	if err != nil || len(record.Title) > 256 || int64(len(content)) > source.MaxSourceBytes {
		return policy.ErrInvalid
	}
	var scope memory.ID
	err = s.db.QueryRowContext(ctx, "SELECT scope_id FROM memory_topics WHERE topic_id=?", record.TopicID).Scan(&scope)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if scope != record.ScopeID {
		return policy.ErrForbidden
	}
	return nil
}

func (s *Store) registrationCopies(ctx context.Context, tx *sql.Tx, notePath, recordID string) ([]string, error) {
	// The maintained index supplies identity diagnostics for inaccessible paths
	// without reading or disclosing their bodies to the registering principal.
	rows, err := tx.QueryContext(ctx, "SELECT path,content FROM notes WHERE path<>?", notePath)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []string{}
	for rows.Next() {
		var other, content string
		if err := rows.Scan(&other, &content); err != nil {
			return nil, err
		}
		if !source.EligiblePath(other) || isHistoryPath(other) {
			continue
		}
		meta, err := vault.Parse([]byte(content))
		if err == nil && meta.Extra["record_id"] == recordID {
			result = append(result, other)
		}
	}
	return result, rows.Err()
}

func isHistoryPath(notePath string) bool {
	return strings.HasPrefix(strings.ToLower(notePath), vault.HistoryDirectory+"/")
}

// archiveObserved saves only bytes actually seen, before a managed overwrite
// or as an external observation. The wrapper is independent and immutable.
func (s *Store) archiveObserved(ctx context.Context, notePath string, raw []byte) error {
	if s.memoryLifecycle == nil || isHistoryPath(notePath) {
		return nil
	}
	var sourceID, provider, recordID, scopeKey string
	var scopeID, topicID memory.ID
	var kind memory.KnowledgeKind
	err := s.db.QueryRowContext(ctx, `SELECT s.source_id,s.provider_id,s.record_id,s.scope_id,sc.scope_key,t.topic_id,s.kind
		FROM memory_sources s JOIN memory_scopes sc ON sc.scope_id=s.scope_id
		JOIN memory_source_topics t ON t.source_id=s.source_id
		WHERE s.path=? AND s.provider_id=(SELECT value FROM memory_state WHERE `+"`key`"+`='authorization_local_provider') LIMIT 1`,
		notePath).Scan(&sourceID, &provider, &recordID, &scopeID, &scopeKey, &topicID, &kind)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	original, err := memory.ParseRecord(raw)
	if err != nil || string(original.RecordID) != recordID {
		return nil // Malformed/foreign bytes are never a revision of this ID.
	}
	sha := fullChecksum(raw)
	archive := vault.HistoryDirectory + "/" + recordID + "/" + sha + ".md"
	existing, err := s.memoryLifecycle.root.ReadBounded(archive, source.MaxSourceBytes+1<<20)
	var wrapper memory.Record
	if err == nil {
		wrapper, err = memory.ParseRecord(existing)
		if err != nil || wrapper.RevisionOf == nil || wrapper.RevisionOf.RecordLink != (memory.RecordLink{ProviderID: provider, RecordID: recordID}) ||
			wrapper.RevisionOf.ContentSHA256 != sha || wrapper.RevisionOf.Version != vault.Checksum(raw) ||
			!bytes.Equal(wrapper.Body, raw) || wrapper.ScopeID != scopeID || wrapper.TopicID != topicID {
			return source.ErrIdentity
		}
	} else if errors.Is(err, os.ErrNotExist) {
		id, err := memory.NewID()
		if err != nil {
			return err
		}
		wrapper = memory.Record{Title: original.Title, Date: original.Date, Updated: original.Updated, Status: memory.NeedsVerification,
			Scope: memory.ScopeKey(scopeKey), ScopeID: scopeID, TopicID: topicID, RecordID: id, Kind: memory.Reference, Layer: "L5",
			RevisionOf: &memory.VersionRef{RecordLink: memory.RecordLink{ProviderID: provider, RecordID: recordID},
				Version: vault.Checksum(raw), ContentSHA256: sha}, Body: bytes.Clone(raw)}
		existing, err = memory.MarshalRecord(wrapper)
		if err != nil {
			return err
		}
		reg := memory.SourceRegistration{RecordID: id, TopicID: topicID, ScopeID: scopeID, Scope: wrapper.Scope, Kind: memory.Reference, RevisionOf: wrapper.RevisionOf}
		op, err := s.beginRegistration(ctx, archive, nil, existing, reg)
		if err != nil {
			return err
		}
		if err := s.memoryLifecycle.root.AtomicWrite(archive, existing); err != nil {
			return err
		}
		op, err = s.SourceCheckpoint(ctx, op, "file-written", "")
		if err != nil {
			return err
		}
		return s.CompleteSourceOperation(ctx, op)
	} else {
		return source.ErrUnknown
	}
	// Repair a projection lost independently of the immutable wrapper.
	var indexed int
	historyID, _ := memory.SourceID(provider, string(wrapper.RecordID))
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM memory_sources WHERE source_id=?", historyID).Scan(&indexed); err != nil {
		return err
	}
	if indexed == 0 {
		reg := memory.SourceRegistration{RecordID: wrapper.RecordID, TopicID: topicID, ScopeID: scopeID, Scope: wrapper.Scope,
			Kind: memory.Reference, RevisionOf: wrapper.RevisionOf}
		op, err := s.beginRegistration(ctx, archive, nil, existing, reg)
		if err != nil {
			return err
		}
		return s.CompleteSourceOperation(ctx, op)
	}
	return nil
}

type HistoryRevision struct {
	Version       string `json:"version"`
	ContentSHA256 string `json:"content_sha256"`
	RecordID      string `json:"record_id"`
	ObservedAt    int64  `json:"observed_at"`
}

type HistoryResult struct {
	Revisions []HistoryRevision `json:"revisions"`
	Coverage  string            `json:"coverage"`
}

// History returns observed snapshots. Gaps between external edits cannot be
// reconstructed; callers must expose this as history-incomplete.
func (s *Store) History(ctx context.Context, link memory.RecordLink) (HistoryResult, error) {
	a, err := s.DataAccess(ctx, "history.read")
	if err != nil {
		return HistoryResult{}, err
	}
	id, err := memory.SourceID(link.ProviderID, link.RecordID)
	if err != nil {
		return HistoryResult{}, policy.ErrInvalid
	}
	var r policy.Resource
	if err := s.db.QueryRowContext(ctx, "SELECT provider_id,scope_id,path FROM memory_sources WHERE source_id=?", id).
		Scan(&r.ProviderID, &r.ScopeID, &r.Path); err != nil {
		return HistoryResult{}, source.ErrUnknown
	}
	r.History = true
	if a.Check(r.Path) != nil || policy.Authorize(a.snapshot, policy.Request{Action: "history.read", Resources: []policy.Resource{r}}) != nil {
		return HistoryResult{}, policy.ErrForbidden
	}
	rows, err := s.db.QueryContext(ctx, `SELECT r.version,r.content_sha256,r.archive_path,r.observed_at,s.record_id
		FROM memory_revisions r JOIN memory_sources s ON s.path=r.archive_path AND s.provider_id=?
		WHERE r.source_id=? ORDER BY r.observed_at,r.version`, link.ProviderID, id)
	if err != nil {
		return HistoryResult{}, err
	}
	result := []HistoryRevision{}
	for rows.Next() {
		var revision HistoryRevision
		var archive string
		if err := rows.Scan(&revision.Version, &revision.ContentSHA256, &archive, &revision.ObservedAt, &revision.RecordID); err != nil {
			rows.Close()
			return HistoryResult{}, err
		}
		if a.Check(archive) != nil {
			rows.Close()
			return HistoryResult{}, policy.ErrForbidden
		}
		result = append(result, revision)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return HistoryResult{}, err
	}
	if err := a.Validate(ctx); err != nil {
		return HistoryResult{}, err
	}
	return HistoryResult{Revisions: result, Coverage: "history-incomplete"}, nil
}

func (s *Store) projectKnowledgeRegistration(ctx context.Context, tx *sql.Tx, provider string, change SourceChange) ([]string, error) {
	if change.Operation == nil || change.Operation.JobType != "source-register" || change.Outcome == "cancelled" ||
		change.Note == nil {
		return nil, nil
	}
	var registration memory.SourceRegistration
	if err := decodePolicyJSON(change.Operation.RegistrationJSON, &registration); err != nil {
		return nil, err
	}
	if fullChecksum(change.Note.Content) != change.Operation.PlannedSHA256 {
		recovering, _ := ctx.Value(recoveryContextKey{}).(bool)
		if !recovering || registration.ControlSHA256 != "" || registration.RevisionOf != nil {
			return nil, nil
		}
		var count int
		id, _ := memory.SourceID(provider, string(registration.RecordID))
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM memory_sources WHERE source_id=?", id).Scan(&count); err != nil {
			return nil, err
		}
		if count != 0 {
			return nil, nil
		}
		// Restore identity/scope only from the accepted descriptor. Current
		// frontmatter never restores a verification or authorization grant.
	}
	record, err := memory.ParseRecord(change.Note.Content)
	if err != nil || record.RecordID != registration.RecordID || record.TopicID != registration.TopicID ||
		record.ScopeID != registration.ScopeID || record.Scope != registration.Scope || record.Kind != registration.Kind {
		return nil, source.ErrIdentity
	}
	regJSON, _ := canonicalPolicyJSON(registration.RevisionOf)
	actualJSON, _ := canonicalPolicyJSON(record.RevisionOf)
	if regJSON != actualJSON || (record.RevisionOf != nil) != isHistoryPath(change.Path) {
		return nil, source.ErrIdentity
	}
	if (record.Curation != nil) != (registration.ControlSHA256 != "") ||
		(record.Curation != nil && !isCurationPath(change.Path)) {
		return nil, policy.ErrInvalid
	}
	var scopeKey string
	if err := tx.QueryRowContext(ctx, "SELECT scope_key FROM memory_scopes WHERE scope_id=?", registration.ScopeID).Scan(&scopeKey); err != nil || scopeKey != string(registration.Scope) {
		return nil, policy.ErrForbidden
	}
	id, _ := memory.SourceID(provider, string(record.RecordID))
	var occupying int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM memory_sources WHERE provider_id=? AND path=? AND source_id<>?",
		provider, change.Path, id).Scan(&occupying); err != nil {
		return nil, err
	}
	if occupying > 0 {
		return nil, ErrIdentityConflict
	}
	var oldPath string
	var oldScope memory.ID
	var oldLifecycle string
	err = tx.QueryRowContext(ctx, "SELECT path,scope_id,lifecycle FROM memory_sources WHERE source_id=?", id).Scan(&oldPath, &oldScope, &oldLifecycle)
	if err == nil && (oldPath != change.Path || oldScope != record.ScopeID) {
		return nil, ErrIdentityConflict
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if err == nil {
		if recovering, _ := ctx.Value(recoveryContextKey{}).(bool); recovering &&
			oldLifecycle != "current" && oldLifecycle != "moved" {
			return nil, nil
		}
	}
	metadata, err := canonicalPolicyJSON(record)
	if err != nil {
		return nil, err
	}
	var count int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM memory_topics WHERE topic_id=?", record.TopicID).Scan(&count); err != nil {
		return nil, err
	}
	if count == 0 {
		tags, _ := canonicalPolicyJSON(record.Tags)
		reg, _ := canonicalPolicyJSON(registrationFor(change.Operation.PrincipalID, 1))
		if _, err := tx.ExecContext(ctx, "INSERT INTO memory_topics(topic_id,scope_id,title,tags_json,registration_json) VALUES(?,?,?,?,?)",
			record.TopicID, record.ScopeID, truncateUTF8Bytes(record.Title, 256), tags, reg); err != nil {
			return nil, err
		}
	} else {
		var topicScope memory.ID
		if err := tx.QueryRowContext(ctx, "SELECT scope_id FROM memory_topics WHERE topic_id=?", record.TopicID).Scan(&topicScope); err != nil || topicScope != record.ScopeID {
			return nil, policy.ErrForbidden
		}
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM memory_sources WHERE source_id=?", id); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO memory_sources(source_id,provider_id,record_id,scope_id,kind,path,path_key,version,content_sha256,
		status,fresh_state,lifecycle,valid_from,valid_until,verified_at,observed_at,metadata_json)
		VALUES(?,?,?,?,?,?,?,?,?,'needs-verification','fresh','current',?,?,NULL,?,?)`,
		id, provider, record.RecordID, record.ScopeID, record.Kind, change.Path, pathHash(change.Path), change.Note.Checksum,
		fullChecksum(change.Note.Content), memoryTime(record.From), memoryTime(record.Until), time.Now().UnixMilli(), metadata); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM memory_claims WHERE source_id=?", id); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM memory_source_topics WHERE source_id=?", id); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO memory_source_topics(source_id,topic_id) VALUES(?,?)", id, record.TopicID); err != nil {
		return nil, err
	}
	if err := s.setSourcePath(ctx, tx, provider, change.Path, id, record.ScopeID, "current"); err != nil {
		return nil, err
	}
	if record.RevisionOf == nil {
		copies, err := s.registrationCopies(ctx, tx, change.Path, string(record.RecordID))
		if err != nil {
			return nil, err
		}
		if len(copies) > 0 {
			if _, err := tx.ExecContext(ctx, "UPDATE memory_sources SET lifecycle='identity-conflict',fresh_state='stale' WHERE source_id=?", id); err != nil {
				return nil, err
			}
			for _, copyPath := range append(copies, change.Path) {
				if err := s.setSourcePath(ctx, tx, provider, copyPath, id, record.ScopeID, "identity-conflict"); err != nil {
					return nil, err
				}
			}
		}
	}
	if record.RevisionOf != nil {
		originalID, _ := memory.SourceID(record.RevisionOf.ProviderID, record.RevisionOf.RecordID)
		if fullChecksum(record.Body) != record.RevisionOf.ContentSHA256 || vault.Checksum(record.Body) != record.RevisionOf.Version {
			return nil, source.ErrIdentity
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM memory_revisions WHERE source_id=? AND version=? AND content_sha256=?",
			originalID, record.RevisionOf.Version, record.RevisionOf.ContentSHA256); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO memory_revisions(source_id,version,content_sha256,archive_path,observed_at) VALUES(?,?,?,?,?)`,
			originalID, record.RevisionOf.Version, record.RevisionOf.ContentSHA256, change.Path, time.Now().UnixMilli()); err != nil {
			return nil, err
		}
	}
	return []string{id}, nil
}

func memoryTime(value memory.UTCTime) any {
	if value == "" {
		return nil
	}
	t, _ := time.Parse(time.RFC3339Nano, string(value))
	return t.UnixMilli()
}

func (s *Store) setSourcePath(ctx context.Context, tx *sql.Tx, provider, notePath, id string, scope memory.ID, state string) error {
	var otherID, actual string
	err := tx.QueryRowContext(ctx, "SELECT source_id,path FROM memory_source_paths WHERE provider_id=? AND path_key=? AND source_id=?", provider, pathHash(notePath), id).
		Scan(&otherID, &actual)
	if err == nil && (actual != notePath || otherID != id) {
		return ErrIdentityConflict
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM memory_source_paths WHERE provider_id=? AND path_key=? AND source_id=?", provider, pathHash(notePath), id); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO memory_source_paths(provider_id,path_key,path,source_id,scope_id,state) VALUES(?,?,?,?,?,?)",
		provider, pathHash(notePath), notePath, id, scope, state)
	return err
}

func (s *Store) projectIdentityCopy(ctx context.Context, tx *sql.Tx, provider string, change SourceChange) ([]string, error) {
	if change.Note == nil || !source.EligiblePath(change.Path) || isHistoryPath(change.Path) {
		return nil, nil
	}
	meta, err := vault.Parse(change.Note.Content)
	recordID, _ := meta.Extra["record_id"].(string)
	if err != nil || memory.ID(recordID).Validate() != nil {
		return nil, nil
	}
	id, _ := memory.SourceID(provider, recordID)
	var original string
	var scope memory.ID
	err = tx.QueryRowContext(ctx, "SELECT path,scope_id FROM memory_sources WHERE source_id=?", id).Scan(&original, &scope)
	if errors.Is(err, sql.ErrNoRows) || original == change.Path {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if change.OldPath == original {
		return nil, nil
	}
	if _, err := tx.ExecContext(ctx, "UPDATE memory_sources SET lifecycle='identity-conflict',fresh_state='stale',status='needs-verification',verified_at=NULL WHERE source_id=?", id); err != nil {
		return nil, err
	}
	for _, conflictPath := range []string{original, change.Path} {
		if err := s.setSourcePath(ctx, tx, provider, conflictPath, id, scope, "identity-conflict"); err != nil {
			return nil, err
		}
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM memory_claims WHERE source_id=?", id); err != nil {
		return nil, err
	}
	return []string{id}, nil
}

func (a *DataAccess) MovedPath(value string) (string, error) {
	if err := a.Check(value); err != nil {
		return "", err
	}
	var target string
	err := a.store.db.QueryRow(`SELECT s.path FROM memory_source_paths p JOIN memory_sources s ON s.source_id=p.source_id
		WHERE p.provider_id=? AND p.path_key=? AND p.path=? AND p.state='moved'`, a.local.ProviderID, pathHash(value), value).Scan(&target)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if target == value || a.Check(target) != nil {
		return "", policy.ErrForbidden
	}
	return target, nil
}

func (s *Store) archiveCurrent(ctx context.Context, notePath string) error {
	var content string
	err := s.db.QueryRowContext(ctx, "SELECT content FROM notes WHERE path=?", notePath).Scan(&content)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return s.archiveObserved(ctx, notePath, []byte(content))
}

// KnowledgeSnapshot supplies a fresh versioned raw fallback; registration and actual
// bytes are checked by the same Provider used for derived leaf validation.
func (s *Store) KnowledgeSnapshot(ctx context.Context, link memory.RecordLink) (source.SourceSnapshot, error) {
	if s.memoryLifecycle == nil {
		return source.SourceSnapshot{}, source.ErrUnknown
	}
	access, err := s.SourceAccess(ctx)
	if err != nil {
		return source.SourceSnapshot{}, err
	}
	identity, err := s.memoryLifecycle.journal.Identity(ctx)
	if err != nil {
		return source.SourceSnapshot{}, err
	}
	provider, err := source.NewLocal(s.memoryLifecycle.root, identity.VaultID, access)
	if err != nil {
		return source.SourceSnapshot{}, err
	}
	return provider.ReadVersion(ctx, memory.SourceRef{VersionRef: memory.VersionRef{RecordLink: link}})
}
