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
	"kbgo/internal/memory/policy"
	"kbgo/internal/memory/source"
	"kbgo/internal/vault"
)

// CurationInput deliberately has no authority, actor or approval fields.
type CurationInput struct {
	RecordID  memory.ID                `json:"record_id,omitempty"`
	IfMatch   string                   `json:"if_match,omitempty"`
	Target    memory.VersionRef        `json:"target"`
	Kind      string                   `json:"kind"`
	Rationale string                   `json:"rationale"`
	ClaimKey  string                   `json:"claim_key,omitempty"`
	Wording   string                   `json:"wording,omitempty"`
	Rule      *memory.AgentRule        `json:"rule,omitempty"`
	State     memory.RegistrationState `json:"state"`
}

type CurationResult struct {
	KnowledgeResult
	RecordID memory.ID `json:"record_id"`
}

func curationAction(c memory.Curation) string {
	if c.Kind == "agent-rule" && c.Rule != nil {
		if c.Rule.Kind == memory.Preference {
			return "preference.manage"
		}
		return "rule.manage"
	}
	return "source.manage"
}

func curationKey(c memory.Curation) string {
	if c.Rule != nil {
		return c.Rule.Key
	}
	return c.ClaimKey
}

func isCurationPath(value string) bool {
	return strings.HasPrefix(strings.ToLower(value), vault.ControlDirectory+"/")
}

func (s *Store) localAssembly(ctx context.Context, refs []memory.SourceRef) (*source.Assembly, source.Provider, error) {
	access, err := s.SourceAccess(ctx)
	if err != nil || s.memoryLifecycle == nil {
		if err == nil {
			err = source.ErrUnknown
		}
		return nil, nil, err
	}
	identity, err := s.memoryLifecycle.journal.Identity(ctx)
	if err != nil {
		return nil, nil, err
	}
	provider, err := source.NewLocal(s.memoryLifecycle.root, identity.VaultID, access)
	if err != nil {
		return nil, nil, err
	}
	assembly, err := source.ReadSet(ctx, map[string]source.Provider{provider.Capabilities().ProviderID: provider}, refs)
	return assembly, provider, err
}

// Curate fixes the final target bytes before writing the protected approval.
// Partial writes retain their journal stages and never publish verification.
func (s *Store) Curate(ctx context.Context, input CurationInput) (CurationResult, error) {
	if err := memory.CheckMaterial(input); err != nil {
		return CurationResult{}, err
	}
	if s.memoryLifecycle == nil {
		return CurationResult{}, policy.ErrInvalid
	}
	lease, err := s.acquire(ctx, "__curation__")
	if err != nil {
		return CurationResult{}, err
	}
	defer lease.Release()
	ctx = lease.Context()
	p, ok := ctx.Value(authorizationKey{}).(AuthorizationPrincipal)
	if !ok {
		return CurationResult{}, policy.ErrForbidden
	}
	id := input.RecordID
	if id == "" {
		id, err = memory.NewID()
	}
	if err != nil || id.Validate() != nil {
		return CurationResult{}, policy.ErrInvalid
	}
	controlPath, err := s.controlPath(ctx, id)
	if err != nil {
		return CurationResult{}, err
	}
	snapshot, err := s.KnowledgeSnapshot(ctx, input.Target.RecordLink)
	if err != nil {
		return CurationResult{}, err
	}
	if snapshot.VersionRef != input.Target || isHistoryPath(snapshot.Path) || isCurationPath(snapshot.Path) {
		return CurationResult{}, source.ErrStale
	}
	target, err := memory.ParseRecord(snapshot.Content)
	if err != nil || target.Curation != nil || target.RevisionOf != nil {
		return CurationResult{}, policy.ErrInvalid
	}
	if err := memory.CheckMaterial(target); err != nil {
		return CurationResult{}, err
	}
	c := memory.Curation{Kind: input.Kind, Target: snapshot.VersionRef, Method: "user-confirmation",
		Rationale: input.Rationale, ClaimKey: input.ClaimKey, Wording: input.Wording,
		Rule: input.Rule, State: input.State, Authority: "authorized-user",
		Registration: registrationFor(p.ID(), 1)}
	if p.kind == "admin" || p.kind == "local" {
		c.Authority = "administrator"
	}
	if c.Kind == "verification" {
		c.Evidence = append([]memory.SourceRef{}, target.SourceRefs...)
	}
	if c.Validate() != nil {
		return CurationResult{}, policy.ErrInvalid
	}
	if c.Kind == "agent-rule" && c.Rule.Kind != memory.Preference && p.kind != "admin" && p.kind != "local" {
		return CurationResult{}, policy.ErrForbidden
	}
	a, err := s.DataAccess(ctx, curationAction(c))
	if err != nil || a.Check(snapshot.Path) != nil {
		return CurationResult{}, policy.ErrForbidden
	}
	resource := policy.Resource{ProviderID: snapshot.ProviderID, ScopeID: snapshot.ScopeID, Path: controlPath}
	if policy.Authorize(a.snapshot, policy.Request{Action: curationAction(c), Resources: []policy.Resource{resource}}) != nil {
		return CurationResult{}, policy.ErrForbidden
	}
	before, readErr := s.memoryLifecycle.root.ReadBounded(controlPath, source.MaxSourceBytes)
	if readErr == nil {
		if input.IfMatch == "" || input.IfMatch != vault.Checksum(before) {
			return CurationResult{}, source.ErrStale
		}
		// Repair uses the accepted control definition and original permissions,
		// even when the external bytes have been quarantined. File declarations
		// cannot redirect the target or choose the approval revision.
		originals := a.resources[controlPath]
		if len(originals) == 0 {
			return CurationResult{}, policy.ErrForbidden
		}
		for _, original := range originals {
			if policy.Authorize(a.snapshot, policy.Request{Action: curationAction(c), Resources: []policy.Resource{original}}) != nil {
				return CurationResult{}, policy.ErrForbidden
			}
		}
		var accepted string
		var previous memory.Curation
		if err := s.db.QueryRowContext(ctx, "SELECT control_json FROM memory_curations WHERE record_id=?", id).Scan(&accepted); err != nil ||
			decodePolicyJSON(accepted, &previous) != nil || previous.Kind != c.Kind || previous.Target.RecordLink != c.Target.RecordLink ||
			curationKey(previous) != curationKey(c) || previous.Registration.Revision >= 1<<63-1 {
			return CurationResult{}, policy.ErrInvalid
		}
		c.Registration.Revision = previous.Registration.Revision + 1
	} else if !errors.Is(readErr, os.ErrNotExist) || input.IfMatch != "" {
		return CurationResult{}, source.ErrStale
	}
	targetID, _ := memory.SourceID(c.Target.ProviderID, c.Target.RecordID)
	var duplicate int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM memory_curations
		WHERE target_source_id=? AND kind=? AND COALESCE(claim_key,'')=? AND record_id<>?`,
		targetID, c.Kind, curationKey(c), id).Scan(&duplicate); err != nil {
		return CurationResult{}, err
	}
	if duplicate > 0 {
		return CurationResult{}, ErrIdentityConflict
	}
	if c.Kind == "wording" {
		keys := map[string]bool{}
		for _, claim := range target.Claims {
			keys[claim.Key] = true
		}
		if c.Kind == "wording" && !keys[c.ClaimKey] {
			return CurationResult{}, policy.ErrInvalid
		}
	}
	refs := []memory.SourceRef{{VersionRef: snapshot.VersionRef}}
	for _, ref := range c.Evidence {
		if ref.RecordLink == snapshot.RecordLink {
			return CurationResult{}, policy.ErrInvalid
		}
		refs = append(refs, ref)
	}
	assembly, provider, err := s.localAssembly(ctx, refs)
	if err != nil {
		return CurationResult{}, err
	}
	graph, err := s.sourceGraph(ctx)
	if err != nil {
		return CurationResult{}, err
	}
	for _, ref := range refs {
		if _, _, err := graph.walk(ctx, ref, map[string]bool{}); err != nil {
			return CurationResult{}, err
		}
	}
	for _, ref := range c.Evidence {
		if _, err := provider.ReadSlice(ctx, ref, ref.Locator); err != nil {
			return CurationResult{}, err
		}
	}
	after := snapshot.Content
	if c.Kind == "verification" && c.State == memory.Active {
		keys := make([]string, 0, len(c.Evidence))
		for _, ref := range c.Evidence {
			keys = append(keys, ref.Key)
		}
		target.CurationRef, target.Status = id, memory.Verified
		target.Verification = &memory.Verification{Method: c.Method, VerifiedAt: c.Registration.ApprovedAt,
			ActorID: p.ID(), EvidenceKeys: keys}
		after, err = memory.MarshalRecord(target)
		if err != nil || len(after) > source.MaxSourceBytes {
			return CurationResult{}, policy.ErrInvalid
		}
		c.Target.Version, c.Target.ContentSHA256 = vault.Checksum(after), fullChecksum(after)
	}
	today := memory.Date(time.Now().UTC().Format("2006-01-02"))
	control := memory.Record{RecordID: id, TopicID: target.TopicID, ScopeID: target.ScopeID, Scope: target.Scope,
		Title: "Curation " + c.Kind, Date: today, Updated: today, Layer: "L5", Kind: memory.Reference,
		Status: memory.NeedsVerification, Curation: &c}
	if readErr == nil {
		old, err := memory.ParseRecord(before)
		if err == nil && old.Date <= today {
			control.Date = old.Date
		}
	}
	content, err := memory.MarshalRecord(control)
	if err != nil || len(content) > source.MaxSourceBytes {
		return CurationResult{}, policy.ErrInvalid
	}
	if err := assembly.Validate(ctx); err != nil {
		return CurationResult{}, err
	}
	if err := a.Validate(ctx); err != nil {
		return CurationResult{}, err
	}
	result := CurationResult{RecordID: id}
	if !bytes.Equal(after, snapshot.Content) {
		op, err := s.BeginSourceOperation(ctx, "source-write", snapshot.Path, "", "", snapshot.Content, after)
		if err != nil {
			return result, err
		}
		result.OperationID, result.Stage = op.Request.OperationID, "accepted"
		latest, err := s.memoryLifecycle.root.ReadBounded(snapshot.Path, source.MaxSourceBytes)
		if err != nil || !bytes.Equal(latest, snapshot.Content) {
			_, _ = s.SourceCheckpoint(ctx, op, "cancelled", "SOURCE_CHANGED")
			return result, source.ErrStale
		}
		if err := s.memoryLifecycle.root.AtomicWrite(snapshot.Path, after); err != nil {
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
	}
	reg := memory.SourceRegistration{RecordID: id, TopicID: target.TopicID, ScopeID: target.ScopeID,
		Scope: target.Scope, Kind: memory.Reference, ControlSHA256: fullChecksum([]byte(mustCurationJSON(c)))}
	// Archiving the target can advance authorization. Pin a new assembly after
	// that controlled write, before accepting the control-file operation.
	finalRefs := append([]memory.SourceRef{{VersionRef: c.Target}}, c.Evidence...)
	finalAssembly, _, err := s.localAssembly(ctx, finalRefs)
	if err != nil {
		return result, err
	}
	if err := finalAssembly.Validate(ctx); err != nil {
		return result, err
	}
	op, err := s.beginRegistration(ctx, controlPath, before, content, reg)
	if err != nil {
		return result, err
	}
	result.OperationID, result.Stage = op.Request.OperationID, "accepted"
	latest, err := s.memoryLifecycle.root.ReadBounded(snapshot.Path, source.MaxSourceBytes)
	if err != nil || !bytes.Equal(latest, after) {
		_, _ = s.SourceCheckpoint(ctx, op, "cancelled", "SOURCE_CHANGED")
		return result, source.ErrStale
	}
	for _, ref := range c.Evidence {
		// beginRegistration may itself archive an older control version.
		_, refreshed, err := s.localAssembly(ctx, finalRefs)
		if err != nil {
			return result, err
		}
		if _, err := refreshed.ReadSlice(ctx, ref, ref.Locator); err != nil {
			_, _ = s.SourceCheckpoint(ctx, op, "cancelled", "SOURCE_CHANGED")
			return result, err
		}
	}
	if err := s.memoryLifecycle.root.AtomicWrite(controlPath, content); err != nil {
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
	result.SourceID, _ = memory.SourceID(snapshot.ProviderID, string(id))
	result.Version, result.Stage = vault.Checksum(content), "indexed"
	// A fresh access snapshot is required after registration changes authority.
	if _, err := s.ActiveCurations(ctx, snapshot.RecordLink); err != nil {
		return result, err
	}
	return result, nil
}

// Existing controls keep their registered paths; new controls live outside
// NOTES. This preserves durable intents and versioned references in old Vaults.
func (s *Store) controlPath(ctx context.Context, id memory.ID) (string, error) {
	var stored string
	err := s.db.QueryRowContext(ctx, `SELECT path FROM memory_sources WHERE record_id=? AND
		provider_id=(SELECT value FROM memory_state WHERE `+"`key`"+`='authorization_local_provider')`, id).Scan(&stored)
	if errors.Is(err, sql.ErrNoRows) {
		return path.Join(vault.ControlDirectory, string(id)+".md"), nil
	}
	if err != nil || !isCurationPath(stored) {
		return "", policy.ErrInvalid
	}
	return stored, nil
}

func mustCurationJSON(c memory.Curation) string {
	raw, _ := canonicalPolicyJSON(c) // The typed value was validated above.
	return raw
}

type CurationSnapshot struct {
	RecordID memory.ID         `json:"record_id"`
	Source   memory.VersionRef `json:"source"`
	Control  memory.Curation   `json:"control"`
}

// ActiveCurations rechecks actual control, target and evidence bytes. SQL
// verified alone is never sufficient for admission or derived publication.
func (s *Store) ActiveCurations(ctx context.Context, link memory.RecordLink) ([]CurationSnapshot, error) {
	id, err := memory.SourceID(link.ProviderID, link.RecordID)
	if err != nil {
		return nil, policy.ErrInvalid
	}
	target, err := s.KnowledgeSnapshot(ctx, link)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT c.record_id,c.control_json,s.provider_id,s.record_id,
		c.source_version,c.source_sha256 FROM memory_curations c JOIN memory_sources s ON s.source_id=c.source_id
		WHERE c.target_source_id=? AND c.state='active' ORDER BY c.record_id`, id)
	if err != nil {
		return nil, err
	}
	result := []CurationSnapshot{}
	for rows.Next() {
		var item CurationSnapshot
		var raw string
		if err := rows.Scan(&item.RecordID, &raw, &item.Source.ProviderID, &item.Source.RecordID,
			&item.Source.Version, &item.Source.ContentSHA256); err != nil {
			rows.Close()
			return nil, err
		}
		if decodePolicyJSON(raw, &item.Control) != nil || item.Control.Validate() != nil {
			rows.Close()
			return nil, policy.ErrInvalid
		}
		result = append(result, item)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	refs := []memory.SourceRef{{VersionRef: target.VersionRef}}
	for _, item := range result {
		refs = append(refs, memory.SourceRef{VersionRef: item.Source})
		refs = append(refs, curationRefs(item.Control)...)
	}
	assembly, provider, err := s.localAssembly(ctx, refs)
	if err != nil {
		return nil, err
	}
	for _, item := range result {
		for _, ref := range item.Control.Evidence {
			if _, err := provider.ReadSlice(ctx, ref, ref.Locator); err != nil {
				return nil, err
			}
		}
	}
	// Approval also depends on the evidence's own evidence and explicitly
	// versioned historical wrappers. Do not preserve a badge after a deep leaf
	// changes merely because the immediate evidence file is unchanged.
	if len(result) > 0 {
		graph, err := s.sourceGraph(ctx)
		if err != nil {
			return nil, err
		}
		for _, ref := range refs {
			if _, _, err := graph.walk(ctx, ref, map[string]bool{}); err != nil {
				return nil, err
			}
		}
		for _, snapshot := range graph.snapshots {
			if _, err := graph.provider.ReadVersion(ctx, memory.SourceRef{VersionRef: snapshot.VersionRef, Path: snapshot.Path}); err != nil {
				return nil, err
			}
		}
	}
	if err := assembly.Validate(ctx); err != nil {
		return nil, err
	}
	return result, nil
}

func (s *Store) EffectiveVerification(ctx context.Context, link memory.RecordLink) (memory.VerificationState, error) {
	curations, err := s.ActiveCurations(ctx, link)
	if err != nil {
		return memory.NeedsVerification, err
	}
	for _, item := range curations {
		if item.Control.Kind == "verification" {
			snapshot, err := s.KnowledgeSnapshot(ctx, link)
			if err != nil {
				return memory.NeedsVerification, err
			}
			if snapshot.VersionRef != item.Control.Target {
				return memory.NeedsVerification, source.ErrStale
			}
			record, err := memory.ParseRecord(snapshot.Content)
			if err == nil && record.CurationRef == item.RecordID && record.Status == memory.Verified {
				return memory.Verified, nil
			}
		}
	}
	return memory.NeedsVerification, nil
}

func (s *Store) projectCuration(ctx context.Context, tx *sql.Tx, provider string, change SourceChange) ([]string, error) {
	if change.Operation == nil || change.Operation.JobType != "source-register" || change.Outcome != "" ||
		change.Note == nil || fullChecksum(change.Note.Content) != change.Operation.PlannedSHA256 {
		return nil, nil
	}
	var reg memory.SourceRegistration
	if decodePolicyJSON(change.Operation.RegistrationJSON, &reg) != nil {
		return nil, policy.ErrInvalid
	}
	if reg.ControlSHA256 == "" {
		return nil, nil
	}
	record, err := memory.ParseRecord(change.Note.Content)
	if err != nil || record.Curation == nil || !isCurationPath(change.Path) ||
		reg.ControlSHA256 != fullChecksum([]byte(mustCurationJSON(*record.Curation))) {
		return nil, policy.ErrInvalid
	}
	c := *record.Curation
	targetID, _ := memory.SourceID(c.Target.ProviderID, c.Target.RecordID)
	controlID, _ := memory.SourceID(provider, string(record.RecordID))
	refs := curationRefs(c)
	refs, err = curationDependencyRefs(ctx, tx, refs)
	if err != nil {
		return nil, err
	}
	state := string(c.State)
	for _, ref := range refs {
		id, _ := memory.SourceID(ref.ProviderID, ref.RecordID)
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM memory_sources WHERE source_id=? AND version=?
			AND content_sha256=? AND scope_id IS NOT NULL AND lifecycle='current' AND fresh_state='fresh'`,
			id, ref.Version, ref.ContentSHA256).Scan(&count); err != nil {
			return nil, err
		}
		if count != 1 {
			state = "stale"
		}
	}
	var scope memory.ID
	if err := tx.QueryRowContext(ctx, "SELECT scope_id FROM memory_sources WHERE source_id=?", targetID).Scan(&scope); err != nil || scope != record.ScopeID {
		return nil, policy.ErrForbidden
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM memory_curations WHERE record_id=?", record.RecordID); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO memory_curations(record_id,source_id,target_source_id,kind,claim_key,
		source_version,source_sha256,state,control_json) VALUES(?,?,?,?,?,?,?,?,?)`, record.RecordID, controlID,
		targetID, c.Kind, optionalText(curationKey(c)), change.Note.Checksum, fullChecksum(change.Note.Content),
		state, mustCurationJSON(c)); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM memory_curation_dependencies WHERE record_id=?", record.RecordID); err != nil {
		return nil, err
	}
	refs = append(refs, memory.SourceRef{VersionRef: memory.VersionRef{RecordLink: memory.RecordLink{ProviderID: provider,
		RecordID: string(record.RecordID)}, Version: change.Note.Checksum, ContentSHA256: fullChecksum(change.Note.Content)}})
	seen := map[string]bool{}
	for _, ref := range refs {
		id, _ := memory.SourceID(ref.ProviderID, ref.RecordID)
		if seen[id] {
			continue
		}
		seen[id] = true
		if _, err := tx.ExecContext(ctx, `INSERT INTO memory_curation_dependencies(record_id,source_id,source_version,source_sha256)
			VALUES(?,?,?,?)`, record.RecordID, id, ref.Version, ref.ContentSHA256); err != nil {
			return nil, err
		}
	}
	if c.Kind == "verification" {
		status := "needs-verification"
		if state == "active" {
			var raw string
			var target memory.Record
			if err := tx.QueryRowContext(ctx, "SELECT metadata_json FROM memory_sources WHERE source_id=?", targetID).Scan(&raw); err != nil {
				return nil, err
			}
			if decodePolicyJSON(raw, &target) == nil && target.CurationRef == record.RecordID && target.Status == memory.Verified {
				status = "verified"
			}
		}
		var verifiedAt any
		if status == "verified" {
			verifiedAt = memoryTime(c.Registration.ApprovedAt)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE memory_sources SET status=?,verified_at=? WHERE source_id=?`,
			status, verifiedAt, targetID); err != nil {
			return nil, err
		}
	}
	if c.Rule != nil {
		approval, _ := canonicalPolicyJSON(CurationSnapshot{RecordID: record.RecordID,
			Source: memory.VersionRef{RecordLink: memory.RecordLink{ProviderID: provider, RecordID: string(record.RecordID)},
				Version: change.Note.Checksum, ContentSHA256: fullChecksum(change.Note.Content)}, Control: c})
		if _, err := tx.ExecContext(ctx, "DELETE FROM memory_agent_rules WHERE rule_id=?", record.RecordID); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO memory_agent_rules(rule_id,source_id,source_version,kind,scope_id,
			authority,required,valid_from,valid_until,approval_ref) VALUES(?,?,?,?,?,?,?,?,?,?)`, record.RecordID,
			targetID, c.Target.Version, c.Rule.Kind, record.ScopeID, c.Authority, c.Rule.Required,
			memoryTime(c.Rule.From), memoryTime(c.Rule.Until), approval); err != nil {
			return nil, err
		}
	}
	return []string{targetID}, nil
}

func (s *Store) restoreCurationProjection(ctx context.Context, tx *sql.Tx, provider string, change SourceChange) ([]string, error) {
	if change.Operation == nil || change.Operation.JobType != "source-register" || change.Outcome != "" ||
		change.Note == nil || fullChecksum(change.Note.Content) != change.Operation.PlannedSHA256 {
		return nil, nil
	}
	var reg memory.SourceRegistration
	if decodePolicyJSON(change.Operation.RegistrationJSON, &reg) != nil || reg.ControlSHA256 == "" {
		return nil, nil
	}
	record, err := memory.ParseRecord(change.Note.Content)
	if err != nil || record.Curation == nil {
		return nil, policy.ErrInvalid
	}
	var count int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM memory_curations WHERE record_id=?", reg.RecordID).Scan(&count); err != nil {
		return nil, err
	}
	if count > 0 {
		refs, err := curationDependencyRefs(ctx, tx, curationRefs(*record.Curation))
		if err != nil {
			return nil, err
		}
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM memory_curation_dependencies WHERE record_id=?", reg.RecordID).Scan(&count); err != nil {
			return nil, err
		}
		// The protected control itself is the additional dependency.
		if count != len(refs)+1 {
			return s.projectCuration(ctx, tx, provider, change)
		}
		if record.Curation.Rule == nil {
			return nil, nil
		}
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM memory_agent_rules WHERE rule_id=?", reg.RecordID).Scan(&count); err != nil {
			return nil, err
		}
		if count > 0 {
			return nil, nil
		}
	}
	return s.projectCuration(ctx, tx, provider, change)
}

func (s *Store) invalidateCurations(ctx context.Context, tx *sql.Tx, ids []string) ([]string, error) {
	result, seen := []string{}, map[string]bool{}
	for _, id := range ids {
		rows, err := tx.QueryContext(ctx, `SELECT DISTINCT c.record_id,c.target_source_id,c.kind
			FROM memory_curations c JOIN memory_curation_dependencies d ON d.record_id=c.record_id
			LEFT JOIN memory_sources s ON s.source_id=d.source_id
			WHERE d.source_id=? AND c.state='active' AND (s.source_id IS NULL OR s.version<>d.source_version
			OR s.content_sha256<>d.source_sha256 OR s.lifecycle NOT IN ('current','moved') OR s.fresh_state<>'fresh')`, id)
		if err != nil {
			return nil, err
		}
		type invalid struct{ record, target, kind string }
		items := []invalid{}
		for rows.Next() {
			var item invalid
			if err := rows.Scan(&item.record, &item.target, &item.kind); err != nil {
				rows.Close()
				return nil, err
			}
			items = append(items, item)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
		for _, item := range items {
			if _, err := tx.ExecContext(ctx, "UPDATE memory_curations SET state='stale' WHERE record_id=?", item.record); err != nil {
				return nil, err
			}
			if item.kind == "verification" {
				if _, err := tx.ExecContext(ctx, "UPDATE memory_sources SET status='needs-verification',verified_at=NULL WHERE source_id=?", item.target); err != nil {
					return nil, err
				}
				if _, err := tx.ExecContext(ctx, "DELETE FROM memory_claims WHERE source_id=?", item.target); err != nil {
					return nil, err
				}
			}
			if !seen[item.target] {
				result, seen[item.target] = append(result, item.target), true
			}
		}
	}
	return result, nil
}
