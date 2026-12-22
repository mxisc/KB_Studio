package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"kbgo/internal/memory"
	"kbgo/internal/memory/journal"
	"kbgo/internal/memory/policy"
	"kbgo/internal/memory/source"
	"kbgo/internal/vault"
)

// SourceChange is a complete index mutation, not a transport request. Note is
// nil for a missing/deleted file. OldPath is set only for a verified move.
type SourceChange struct {
	EventID       string
	VaultID       memory.ID
	RecoveryEpoch int64
	Path          string
	OldPath       string
	Note          *vault.Note
	Operation     *journal.Request
	Outcome       string
}

// ApplySourceChange atomically projects source observations, removes stale
// claims, invalidates controls and bumps the corpus revision.
// No filesystem, model, embedding or network work occurs within this Tx.
func (s *Store) ApplySourceChange(ctx context.Context, change SourceChange) error {
	lease, err := s.acquire(ctx, change.Path)
	if err != nil {
		return err
	}
	defer lease.Release()
	ctx = lease.Context()
	path, err := policy.CanonicalPath(change.Path)
	if err != nil || path == "" || path != change.Path {
		return policy.ErrInvalid
	}
	if change.OldPath != "" {
		old, err := policy.CanonicalPath(change.OldPath)
		if err != nil || old != change.OldPath || old == path || change.Note == nil {
			return policy.ErrInvalid
		}
	}
	if change.Note != nil && (change.Note.Path != path || change.Note.Checksum != vault.Checksum(change.Note.Content)) {
		return policy.ErrInvalid
	}
	if change.Operation != nil {
		if s.memoryLifecycle == nil {
			return journal.ErrInvalid
		}
		persisted, err := s.memoryLifecycle.journal.Load(ctx, change.Operation.OperationID)
		if err != nil || persisted.Request != *change.Operation {
			return journal.ErrInvalid
		}
		if recovering, _ := ctx.Value(recoveryContextKey{}).(bool); !recovering &&
			change.RecoveryEpoch != change.Operation.RecoveryEpoch {
			return policy.ErrStale
		}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := s.lockAuthorization(ctx, tx); err != nil {
		return err
	}
	corpus, err := s.memoryNumber(ctx, tx, "corpus_revision")
	if err != nil {
		return err
	}
	epoch, err := s.memoryNumber(ctx, tx, "recovery_epoch")
	if err != nil {
		return err
	}
	var provider string
	if err := tx.QueryRowContext(ctx, "SELECT `value` FROM memory_state WHERE `key`='authorization_local_provider'").Scan(&provider); err != nil {
		return err
	}
	if change.Operation != nil {
		if memory.ID(change.EventID).Validate() != nil || change.VaultID != memory.ID(strings.TrimPrefix(provider, "local:")) ||
			change.RecoveryEpoch != epoch || change.Operation.OperationID != memory.ID(change.EventID) {
			return policy.ErrStale
		}
		var digest, rawIDs, outcome string
		err := tx.QueryRowContext(ctx, "SELECT input_digest,source_ids_json,outcome FROM memory_source_events WHERE event_id=?", change.EventID).
			Scan(&digest, &rawIDs, &outcome)
		if err == nil {
			if digest != change.Operation.InputDigest {
				return policy.ErrInvalid
			}
			if outcome == "done" {
				outcome = ""
			}
			repaired := []string{}
			if change.Operation.JobType == "source-register" && change.Note != nil {
				var registration memory.SourceRegistration
				if decodePolicyJSON(change.Operation.RegistrationJSON, &registration) != nil {
					return policy.ErrInvalid
				}
				id, _ := memory.SourceID(provider, string(registration.RecordID))
				var count int
				if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM memory_sources WHERE source_id=?", id).Scan(&count); err != nil {
					return err
				}
				if count == 0 {
					restored, err := s.projectKnowledgeRegistration(ctx, tx, provider, change)
					if err != nil {
						return err
					}
					repaired = append(repaired, restored...)
				}
			}
			curations, err := s.restoreCurationProjection(ctx, tx, provider, change)
			if err != nil {
				return err
			}
			repaired = append(repaired, curations...)
			if len(repaired) > 0 {
				if corpus == math.MaxInt64 {
					return policy.ErrInvalid
				}
				if _, err := tx.ExecContext(ctx, "UPDATE memory_state SET `value`=? WHERE `key`='corpus_revision'",
					strconv.FormatInt(corpus+1, 10)); err != nil {
					return err
				}
				if _, err := s.bumpAuthorization(ctx, tx); err != nil {
					return err
				}
			}
			return tx.Commit()
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	changed := false
	var previous string
	err = tx.QueryRowContext(ctx, "SELECT checksum FROM notes WHERE path=?", path).Scan(&previous)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	changed = err == nil && change.Note == nil || change.Note != nil && (err != nil || previous != change.Note.Checksum) || change.OldPath != ""
	if change.OldPath != "" {
		if err := s.deleteIndexNote(ctx, tx, change.OldPath); err != nil {
			return err
		}
	}
	if change.Note == nil {
		if err := s.deleteIndexNote(ctx, tx, path); err != nil {
			return err
		}
	} else {
		if err := s.indexSourceNote(ctx, tx, *change.Note); err != nil {
			return err
		}
	}
	registered, err := s.projectKnowledgeRegistration(ctx, tx, provider, change)
	if err != nil {
		return err
	}
	affected, registrationChanged, err := s.projectRegisteredSources(ctx, tx, provider, change)
	if err != nil {
		return err
	}
	copies, err := s.projectIdentityCopy(ctx, tx, provider, change)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	combined := append(append(registered, affected...), copies...)
	affected = []string{}
	for _, id := range combined {
		if !seen[id] {
			seen[id] = true
			affected = append(affected, id)
		}
	}
	registrationChanged = registrationChanged || len(registered) > 0 || len(copies) > 0
	invalidated, err := s.invalidateCurations(ctx, tx, affected)
	if err != nil {
		return err
	}
	controlled, err := s.projectCuration(ctx, tx, provider, change)
	if err != nil {
		return err
	}
	for _, id := range append(invalidated, controlled...) {
		if !seen[id] {
			seen[id], affected = true, append(affected, id)
		}
	}
	changed = changed || len(affected) > 0
	if changed {
		if corpus == math.MaxInt64 {
			return policy.ErrInvalid
		}
		corpus++
		if _, err := tx.ExecContext(ctx, "UPDATE memory_state SET `value`=? WHERE `key`='corpus_revision'", strconv.FormatInt(corpus, 10)); err != nil {
			return err
		}
	}
	if registrationChanged {
		if _, err := s.bumpAuthorization(ctx, tx); err != nil {
			return err
		}
	}
	if change.Operation != nil {
		rawIDs, err := canonicalPolicyJSON(affected)
		if err != nil {
			return err
		}
		outcome := change.Outcome
		if outcome == "" {
			outcome = "done"
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO memory_source_events(event_id,operation_id,input_digest,vault_id,recovery_epoch,corpus_revision,observed_at,source_ids_json,outcome)
			VALUES(?,?,?,?,?,?,?,?,?)`, change.EventID, change.Operation.OperationID, change.Operation.InputDigest,
			change.VaultID, epoch, corpus, time.Now().UnixMilli(), rawIDs, outcome); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return nil
}

func (s *Store) memoryNumber(ctx context.Context, tx memorySQL, key string) (int64, error) {
	value, exists, err := memoryStateValue(ctx, tx, key)
	n, parseErr := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return 0, err
	}
	if !exists || parseErr != nil || n < 0 || strconv.FormatInt(n, 10) != value {
		return 0, policy.ErrInvalid
	}
	return n, nil
}

func (s *Store) indexSourceNote(ctx context.Context, tx *sql.Tx, note vault.Note) error {
	tags, err := canonicalPolicyJSON(note.Metadata.Tags)
	if err != nil {
		return err
	}
	title := note.Metadata.Title
	if title == "" {
		title = strings.TrimSuffix(filepath.Base(note.Path), filepath.Ext(note.Path))
	}
	if _, err := tx.ExecContext(ctx, s.dialect.upsertNoteSQL(), note.Path, title, note.Checksum, note.MTime.UnixNano(),
		note.Metadata.Status, note.Metadata.Scope, tags, string(note.Content)); err != nil {
		return err
	}
	if err := s.dialect.unindexSearch(tx, note.Path); err != nil {
		return err
	}
	return s.dialect.indexSearch(tx, note.Path, title, string(note.Content))
}

func (s *Store) deleteIndexNote(ctx context.Context, tx *sql.Tx, path string) error {
	if err := s.dialect.unindexSearch(tx, path); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM notes WHERE path=?", path); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, "DELETE FROM note_vectors WHERE path=?", path)
	return err
}

func (s *Store) projectRegisteredSources(ctx context.Context, tx *sql.Tx, provider string, change SourceChange) ([]string, bool, error) {
	lookup := change.Path
	if change.OldPath != "" {
		lookup = change.OldPath
	}
	rows, err := tx.QueryContext(ctx, `SELECT source_id,record_id,version,content_sha256,lifecycle,fresh_state,status
		FROM memory_sources WHERE provider_id=? AND path=?`, provider, lookup)
	if err != nil {
		return nil, false, err
	}
	type projection struct{ id, record, version, sha, lifecycle, fresh, status string }
	sources := []projection{}
	for rows.Next() {
		var p projection
		if err := rows.Scan(&p.id, &p.record, &p.version, &p.sha, &p.lifecycle, &p.fresh, &p.status); err != nil {
			rows.Close()
			return nil, false, err
		}
		sources = append(sources, p)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, false, err
	}
	affected, authorization := []string{}, false
	for _, p := range sources {
		lifecycle, fresh := p.lifecycle, p.fresh
		version, sha := p.version, p.sha
		altered := change.OldPath != ""
		if change.Note == nil {
			lifecycle, fresh = "deleted", "deleted"
			altered = altered || p.lifecycle != lifecycle || p.fresh != fresh
		} else {
			version, sha = change.Note.Checksum, fullChecksum(change.Note.Content)
			parsed, parseErr := memory.ParseRecord(change.Note.Content)
			identityOK := parseErr == nil && string(parsed.RecordID) == p.record
			if identityOK {
				var key string
				err := tx.QueryRowContext(ctx, "SELECT scope_key FROM memory_scopes WHERE scope_id=?", parsed.ScopeID).Scan(&key)
				identityOK = err == nil && string(parsed.Scope) == key
				if err != nil && !errors.Is(err, sql.ErrNoRows) {
					return nil, false, err
				}
			}
			if !source.EligiblePath(change.Path) || !identityOK {
				lifecycle, fresh = "quarantined", "stale"
			} else if (isHistoryPath(change.Path) || isCurationPath(change.Path)) && (p.version != version || p.sha != sha) {
				lifecycle, fresh = "quarantined", "stale"
			} else if p.lifecycle == "deleted" || p.lifecycle == "identity-conflict" || p.lifecycle == "quarantined" {
				// Reappearance is not an implicit registration/approval.
				lifecycle, fresh = "quarantined", "stale"
				if p.lifecycle == "identity-conflict" {
					lifecycle = "identity-conflict"
				}
			} else if p.version != version || p.sha != sha {
				fresh = "fresh"
			}
			altered = altered || p.version != version || p.sha != sha || p.lifecycle != lifecycle || p.fresh != fresh
		}
		if !altered {
			continue
		}
		status := p.status
		contentChanged := p.version != version || p.sha != sha || p.lifecycle != lifecycle || p.fresh != fresh
		if contentChanged {
			status = "needs-verification"
		}
		if _, err := tx.ExecContext(ctx, `UPDATE memory_sources SET path=?,path_key=?,version=?,content_sha256=?,
			lifecycle=?,fresh_state=?,status=?,verified_at=CASE WHEN ? THEN NULL ELSE verified_at END,observed_at=? WHERE source_id=?`,
			change.Path, pathHash(change.Path), version, sha, lifecycle, fresh, status, contentChanged, time.Now().UnixMilli(), p.id); err != nil {
			return nil, false, err
		}
		var scope memory.ID
		if err := tx.QueryRowContext(ctx, "SELECT scope_id FROM memory_sources WHERE source_id=?", p.id).Scan(&scope); err != nil {
			return nil, false, err
		}
		if change.OldPath != "" {
			if err := s.setSourcePath(ctx, tx, provider, change.OldPath, p.id, scope, "moved"); err != nil {
				return nil, false, err
			}
		}
		if err := s.setSourcePath(ctx, tx, provider, change.Path, p.id, scope, lifecycle); err != nil {
			return nil, false, err
		}
		if change.Note != nil && lifecycle != "quarantined" && lifecycle != "identity-conflict" {
			record, err := memory.ParseRecord(change.Note.Content)
			if err != nil {
				return nil, false, err
			}
			var oldScope memory.ID
			if err := tx.QueryRowContext(ctx, "SELECT scope_id FROM memory_sources WHERE source_id=?", p.id).Scan(&oldScope); err != nil {
				return nil, false, err
			}
			if record.ScopeID != oldScope {
				tags, _ := canonicalPolicyJSON(record.Tags)
				reg, _ := canonicalPolicyJSON(registrationFor("note-classification", 1))
				title := truncateUTF8Bytes(record.Title, 256)
				var topicCount int
				if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM memory_topics WHERE topic_id=?", record.TopicID).Scan(&topicCount); err != nil {
					return nil, false, err
				}
				if topicCount == 0 {
					if _, err := tx.ExecContext(ctx, `INSERT INTO memory_topics(topic_id,scope_id,title,tags_json,registration_json)
						VALUES(?,?,?,?,?)`, record.TopicID, record.ScopeID, title, tags, reg); err != nil {
						return nil, false, err
					}
				} else {
					if _, err := tx.ExecContext(ctx, `UPDATE memory_topics SET scope_id=?,title=?,tags_json=? WHERE topic_id=?`,
						record.ScopeID, title, tags, record.TopicID); err != nil {
						return nil, false, err
					}
				}
				if _, err := tx.ExecContext(ctx, "DELETE FROM memory_source_topics WHERE source_id=?", p.id); err != nil {
					return nil, false, err
				}
				if _, err := tx.ExecContext(ctx, "INSERT INTO memory_source_topics(source_id,topic_id) VALUES(?,?)", p.id, record.TopicID); err != nil {
					return nil, false, err
				}
				if _, err := tx.ExecContext(ctx, "UPDATE memory_sources SET scope_id=? WHERE source_id=?", record.ScopeID, p.id); err != nil {
					return nil, false, err
				}
				if _, err := tx.ExecContext(ctx, "UPDATE memory_source_paths SET scope_id=? WHERE source_id=?", record.ScopeID, p.id); err != nil {
					return nil, false, err
				}
				authorization = true
			}
			metadata, err := canonicalPolicyJSON(record)
			if err != nil {
				return nil, false, err
			}
			if _, err := tx.ExecContext(ctx, "UPDATE memory_sources SET metadata_json=?,valid_from=?,valid_until=? WHERE source_id=?",
				metadata, memoryTime(record.From), memoryTime(record.Until), p.id); err != nil {
				return nil, false, err
			}
		}
		if contentChanged {
			if _, err := tx.ExecContext(ctx, "DELETE FROM memory_claims WHERE source_id=?", p.id); err != nil {
				return nil, false, err
			}
		}
		affected = append(affected, p.id)
		authorization = authorization || change.OldPath != "" || p.lifecycle != lifecycle
	}
	return affected, authorization, nil
}

func truncateUTF8Bytes(value string, maxBytes int) string {
	if maxBytes <= 0 || len(value) <= maxBytes {
		return value
	}
	end := 0
	for idx := range value {
		if idx > maxBytes {
			break
		}
		end = idx
	}
	return value[:end]
}

// CorpusRevision exposes a harmless monotonic counter, never source contents.
func (s *Store) CorpusRevision(ctx context.Context) (int64, error) {
	var value string
	if err := s.db.QueryRowContext(ctx, "SELECT `value` FROM memory_state WHERE `key`='corpus_revision'").Scan(&value); err != nil {
		return 0, err
	}
	revision, err := strconv.ParseInt(value, 10, 64)
	if err != nil || revision < 0 {
		return 0, fmt.Errorf("invalid corpus revision")
	}
	return revision, nil
}
