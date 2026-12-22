package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"kbgo/internal/memory"
	"kbgo/internal/memory/policy"
	"kbgo/internal/memory/source"
)

// SourceAccess pins one authorized source assembly. It exposes registered
// metadata only; no filesystem/network work occurs while its SQL Tx is open.
type SourceAccess struct{ access *DataAccess }

func (s *Store) SourceAccess(ctx context.Context) (*SourceAccess, error) {
	access, err := s.DataAccess(ctx, "memory.read")
	if err != nil {
		return nil, sourceAuthorizationError(err)
	}
	return &SourceAccess{access: access}, nil
}

func sourceAuthorizationError(err error) error {
	switch {
	case errors.Is(err, policy.ErrForbidden):
		return source.ErrForbidden
	case errors.Is(err, policy.ErrStale):
		return source.ErrStale
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return err
	default:
		return source.ErrUnknown
	}
}

func (a *SourceAccess) Validate(ctx context.Context) error {
	if a == nil || a.access == nil {
		return source.ErrForbidden
	}
	return sourceAuthorizationErrorOrNil(a.access.Validate(ctx))
}

func sourceAuthorizationErrorOrNil(err error) error {
	if err == nil {
		return nil
	}
	return sourceAuthorizationError(err)
}

func (a *SourceAccess) Resolve(ctx context.Context, ref memory.RecordLink) (result source.Binding, resultErr error) {
	if a == nil || a.access == nil {
		return source.Binding{}, source.ErrForbidden
	}
	defer func() {
		// A canceled SQL transaction may report ErrTxDone instead of the
		// cancellation itself. It must not become an unavailable source.
		if resultErr != nil && ctx.Err() != nil {
			resultErr = ctx.Err()
		}
	}()
	id, err := memory.SourceID(ref.ProviderID, ref.RecordID)
	if err != nil {
		return source.Binding{}, source.ErrInvalid
	}
	tx, err := a.access.store.db.BeginTx(ctx, nil)
	if err != nil {
		return source.Binding{}, sourceAuthorizationError(err)
	}
	defer tx.Rollback()
	revision, err := a.access.store.lockAuthorization(ctx, tx)
	if err != nil {
		return source.Binding{}, sourceAuthorizationError(err)
	}
	if _, err := a.access.store.principalRole(ctx, tx, a.access.principal); err != nil {
		return source.Binding{}, sourceAuthorizationError(err)
	}
	if revision != a.access.revision {
		return source.Binding{}, source.ErrStale
	}
	provider, exists := a.access.snapshot.Providers[ref.ProviderID]
	if !exists || !provider.Enabled {
		return source.Binding{}, source.ErrForbidden
	}
	var binding source.Binding
	var path, pathKey sql.NullString
	var rule bool
	var state memory.FreshnessState
	err = tx.QueryRowContext(ctx, `SELECT s.provider_id,s.record_id,s.scope_id,s.path,s.path_key,
		s.version,s.content_sha256,s.lifecycle,s.fresh_state,
		EXISTS(SELECT 1 FROM memory_agent_rules r WHERE r.source_id=s.source_id)
		FROM memory_sources s WHERE s.source_id=?`, id).Scan(
		&binding.ProviderID, &binding.RecordID, &binding.ScopeID, &path, &pathKey,
		&binding.Version, &binding.ContentSHA256, &binding.Lifecycle, &state, &rule)
	if errors.Is(err, sql.ErrNoRows) {
		// An unregistered ID cannot be used to probe paths or expand authority.
		return source.Binding{}, source.ErrUnknown
	}
	if err != nil {
		return source.Binding{}, sourceAuthorizationError(err)
	}
	binding.Path = path.String
	if binding.RecordLink != ref || binding.ScopeID.Validate() != nil ||
		state.Validate() != nil || binding.Lifecycle.Validate() != nil ||
		path.Valid != pathKey.Valid || path.Valid && fmt.Sprintf("%x", sha256.Sum256([]byte(path.String))) != pathKey.String {
		return source.Binding{}, source.ErrIdentity
	}
	resource := policy.Resource{ProviderID: ref.ProviderID, ScopeID: binding.ScopeID, Path: binding.Path, Rule: rule}
	resource.History = isHistoryPath(binding.Path)
	if policy.Authorize(a.access.snapshot, policy.Request{Action: "memory.read", Resources: []policy.Resource{resource}}) != nil {
		return source.Binding{}, source.ErrForbidden
	}
	if ref.ProviderID == a.access.local.ProviderID && a.access.Check(binding.Path) != nil {
		return source.Binding{}, source.ErrForbidden
	}
	switch binding.Lifecycle {
	case memory.Deleted:
		return source.Binding{}, source.ErrDeleted
	case memory.IdentityConflict, memory.Quarantined:
		return source.Binding{}, source.ErrIdentity
	}
	if state == memory.SourceDeleted {
		return source.Binding{}, source.ErrDeleted
	}
	if state == memory.Forbidden {
		return source.Binding{}, source.ErrForbidden
	}
	if strings.HasPrefix(ref.ProviderID, "local:") {
		if !source.EligiblePath(binding.Path) {
			return source.Binding{}, source.ErrForbidden
		}
		// Hashes narrow lookup; actual paths are compared before accepting the
		// one-to-one identity/path relationship.
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM memory_sources
			WHERE provider_id=? AND path_key=? AND path=? AND lifecycle<>'deleted'`,
			ref.ProviderID, pathKey.String, binding.Path).Scan(&count); err != nil {
			return source.Binding{}, sourceAuthorizationError(err)
		}
		if count != 1 {
			return source.Binding{}, source.ErrIdentity
		}
	}
	if err := tx.Commit(); err != nil {
		return source.Binding{}, sourceAuthorizationError(err)
	}
	return binding, nil
}
