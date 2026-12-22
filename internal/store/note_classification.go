package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"strings"

	"gopkg.in/yaml.v3"

	"kbgo/internal/memory"
	"kbgo/internal/memory/policy"
	"kbgo/internal/vault"
)

// PrepareNoteClassification resolves note labels, never permissions. It may
// create an unused classification if the subsequent file commit fails.
func (a *DataAccess) PrepareNoteClassification(ctx context.Context, path string, raw []byte) ([]byte, error) {
	if err := a.Check(path); err != nil {
		return nil, err
	}
	meta, err := vault.Parse(raw)
	if err != nil {
		return nil, policy.ErrInvalid
	}
	if meta.Scope == "" {
		return raw, nil
	}
	key := memory.ScopeKey(meta.Scope)
	if key.Validate() != nil {
		return nil, policy.ErrInvalid
	}
	tx, err := a.store.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	revision, err := a.store.lockAuthorization(ctx, tx)
	if err != nil {
		return nil, err
	}
	if revision != a.revision {
		return nil, policy.ErrStale
	}
	id, err := ensureNoteScope(ctx, tx, key)
	if err != nil {
		return nil, err
	}
	var oldScope memory.ID
	err = tx.QueryRowContext(ctx, "SELECT scope_id FROM memory_sources WHERE provider_id=? AND path=?",
		a.local.ProviderID, path).Scan(&oldScope)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	result := raw
	if err == nil && oldScope != id {
		// Scope edits retain record identity. A fresh topic prevents changing
		// the classification of other records sharing the previous topic.
		topic, err := memory.NewID()
		if err != nil {
			return nil, err
		}
		meta.Extra["scope_id"], meta.Extra["topic_id"] = string(id), string(topic)
		lines := bytes.Split(raw, []byte("\n"))
		end := 1
		for end < len(lines) && strings.TrimSpace(string(lines[end])) != "---" {
			end++
		}
		header, err := yaml.Marshal(meta.Extra)
		if err != nil || end == len(lines) {
			return nil, policy.ErrInvalid
		}
		result = append([]byte("---\n"), header...)
		result = append(result, []byte("---\n")...)
		result = append(result, bytes.Join(lines[end+1:], []byte("\n"))...)
		record, err := memory.ParseRecord(result)
		if err != nil || record.Curation != nil || record.RevisionOf != nil {
			return nil, policy.ErrInvalid
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return result, nil
}

func ensureNoteScope(ctx context.Context, tx *sql.Tx, key memory.ScopeKey) (memory.ID, error) {
	var id memory.ID
	err := tx.QueryRowContext(ctx, "SELECT scope_id FROM memory_scopes WHERE scope_key=?", key).Scan(&id)
	if err == nil {
		return id, nil
	}
	if !errors.Is(err, sql.ErrNoRows) || key.Validate() != nil {
		return "", policy.ErrInvalid
	}
	id, err = memory.NewID()
	if err != nil {
		return "", err
	}
	reg, err := canonicalPolicyJSON(registrationFor("note-classification", 1))
	if err != nil {
		return "", err
	}
	kind, name, _ := strings.Cut(string(key), ":")
	if name == "" {
		name = kind
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO memory_scopes(scope_id,scope_key,name,parent_id,kind,authority_ref,registration_json)
		VALUES(?,?,?,NULL,?,NULL,?)`, id, key, name, kind, reg)
	return id, err
}
