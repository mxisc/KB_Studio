package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"strconv"
	"strings"
	"time"

	"kbgo/internal/memory"
	"kbgo/internal/memory/policy"
)

// AuthorizationPrincipal is an opaque, store-bound identity. Transport code
// constructs it from an authenticated Client/AdminAccount, never request JSON.
// A decision rechecks the database, expiry, token hash and session version.
type AuthorizationPrincipal struct {
	store   *Store
	kind    string
	id      string
	hash    string
	version int64
}

func (p AuthorizationPrincipal) ID() string {
	if p.kind == "client" {
		return p.id
	}
	if p.kind == "admin" {
		return "admin-account"
	}
	if p.kind == "local" {
		return "local"
	}
	if p.kind == "maintenance" {
		return "source-observer"
	}
	return ""
}

func (s *Store) PrincipalForClient(client Client) AuthorizationPrincipal {
	return AuthorizationPrincipal{store: s, kind: "client", id: client.ID, hash: client.TokenHash}
}

func (s *Store) PrincipalForAdmin(account AdminAccount) AuthorizationPrincipal {
	return AuthorizationPrincipal{store: s, kind: "admin", id: account.Username, hash: account.PasswordHash, version: account.SessionVersion}
}

// LocalPrincipal is for the existing server's authentication-disabled mode.
// Only transport configuration may supply these arguments, not a request.
func (s *Store) LocalPrincipal(listen string, authEnabled bool) (AuthorizationPrincipal, error) {
	host, _, err := net.SplitHostPort(listen)
	ip := net.ParseIP(host)
	if err != nil || authEnabled || ip == nil || !ip.IsLoopback() {
		return AuthorizationPrincipal{}, policy.ErrForbidden
	}
	return AuthorizationPrincipal{store: s, kind: "local"}, nil
}

type AuthorizationDecision struct {
	PrincipalID  string
	AuthRevision int64
}

// lockAuthorization establishes the common lock order: auth state, then
// credential/registry rows. All authorization writers use this same gate.
func (s *Store) lockAuthorization(ctx context.Context, tx *sql.Tx) (int64, error) {
	query := "SELECT `value` FROM memory_state WHERE `key`='auth_revision'"
	if s.Backend() == "mysql" {
		query += " FOR UPDATE"
	}
	var raw string
	if err := tx.QueryRowContext(ctx, query).Scan(&raw); err != nil {
		return 0, err
	}
	revision, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || revision <= 0 || strconv.FormatInt(revision, 10) != raw {
		return 0, policy.ErrInvalid
	}
	return revision, nil
}

func (s *Store) bumpAuthorization(ctx context.Context, tx *sql.Tx) (int64, error) {
	revision, err := s.lockAuthorization(ctx, tx)
	if err != nil {
		return 0, err
	}
	if revision == math.MaxInt64 {
		return 0, policy.ErrInvalid
	}
	if _, err := tx.ExecContext(ctx, "UPDATE memory_state SET `value`=? WHERE `key`='auth_revision'", strconv.FormatInt(revision+1, 10)); err != nil {
		return 0, err
	}
	return revision + 1, nil
}

func sameSecret(a, b string) bool {
	return a != "" && b != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func (s *Store) principalRole(ctx context.Context, tx *sql.Tx, p AuthorizationPrincipal) (Client, error) {
	if p.store != s {
		return Client{}, policy.ErrForbidden
	}
	switch p.kind {
	case "local", "maintenance":
		return Client{ID: p.ID(), Role: RoleAdmin, Enabled: true}, nil
	case "admin":
		var name, hash string
		var version int64
		if err := tx.QueryRowContext(ctx, "SELECT username,password_hash,session_version FROM admin_account WHERE id=1").
			Scan(&name, &hash, &version); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return Client{}, policy.ErrForbidden
			}
			return Client{}, err
		}
		if name != p.id || version != p.version || !sameSecret(hash, p.hash) {
			return Client{}, policy.ErrForbidden
		}
		return Client{ID: p.ID(), Role: RoleAdmin, Enabled: true}, nil
	case "client":
		query := strings.TrimSuffix(selectClientsSQL, " ORDER BY created_at,id") + " WHERE id=?"
		client, err := scanClient(tx.QueryRowContext(ctx, query, p.id))
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return Client{}, policy.ErrForbidden
			}
			return Client{}, err
		}
		if !client.Enabled || client.RevokedAt != nil || client.ExpiresAt != nil && !client.ExpiresAt.After(time.Now()) ||
			!sameSecret(client.TokenHash, p.hash) {
			return Client{}, policy.ErrForbidden
		}
		return client, nil
	}
	return Client{}, policy.ErrForbidden
}

func canonicalPolicyJSON(value any) (string, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	raw, err = memory.CanonicalJSON(raw)
	return string(raw), err
}

func decodePolicyJSON(raw string, target any) error {
	canonical, err := memory.CanonicalJSON([]byte(raw))
	if err != nil || string(canonical) != raw {
		return policy.ErrInvalid
	}
	decoder := json.NewDecoder(bytes.NewReader(canonical))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return policy.ErrInvalid
	}
	return nil
}

func loadAuthorizationScopes(ctx context.Context, tx memorySQL) (map[memory.ID]memory.Scope, error) {
	rows, err := tx.QueryContext(ctx, "SELECT scope_id,scope_key,name,parent_id,registration_json FROM memory_scopes")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	scopes := make(map[memory.ID]memory.Scope)
	for rows.Next() {
		var scope memory.Scope
		var parent sql.NullString
		var raw string
		var registration memory.Registration
		if err := rows.Scan(&scope.ID, &scope.Key, &scope.Name, &parent, &raw); err != nil {
			return nil, err
		}
		scope.ParentID = memory.ID(parent.String)
		if scope.Validate() != nil || decodePolicyJSON(raw, &registration) != nil || registration.Validate() != nil {
			return nil, policy.ErrInvalid
		}
		scopes[scope.ID] = scope
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for id := range scopes {
		if !policy.WithinScope(scopes, id, id, false) {
			return nil, policy.ErrInvalid
		}
	}
	return scopes, nil
}

func loadAuthorizationProviders(ctx context.Context, tx *sql.Tx) (map[string]policy.Provider, error) {
	rows, err := tx.QueryContext(ctx, `SELECT p.provider_id,p.vault_id,p.external_project,p.credential_ref,p.registration_json,
		a.enabled,a.limits_json FROM memory_providers p JOIN memory_provider_policy a ON a.provider_id=p.provider_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make(map[string]policy.Provider)
	for rows.Next() {
		var p policy.Provider
		var vault, project, credential sql.NullString
		var registration, limits string
		if err := rows.Scan(&p.Registration.ProviderID, &vault, &project, &credential, &registration, &p.Enabled, &limits); err != nil {
			return nil, err
		}
		p.Registration.VaultID = memory.ID(vault.String)
		p.Registration.ExternalProject = project.String
		if credential.Valid {
			p.Registration.CredentialRef = &memory.CredentialRef{}
			if err := decodePolicyJSON(credential.String, p.Registration.CredentialRef); err != nil {
				return nil, err
			}
		}
		if decodePolicyJSON(registration, &p.Registration.Registration) != nil || decodePolicyJSON(limits, &p.Limits) != nil ||
			p.Validate() != nil {
			return nil, policy.ErrInvalid
		}
		result[p.Registration.ProviderID] = p
	}
	return result, rows.Err()
}

func (s *Store) authorizationSnapshot(ctx context.Context, tx *sql.Tx, client Client, token bool) (policy.Snapshot, error) {
	var snapshot policy.Snapshot
	var err error
	if !ValidRole(client.Role) {
		if !customRoleID(client.Role) {
			return snapshot, policy.ErrForbidden
		}
		var exists int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM roles WHERE id=?", client.Role).Scan(&exists); err != nil {
			return snapshot, err
		}
		if exists != 1 {
			return snapshot, policy.ErrForbidden
		}
	}
	snapshot.Scopes, err = loadAuthorizationScopes(ctx, tx)
	if err != nil {
		return snapshot, err
	}
	snapshot.Providers, err = loadAuthorizationProviders(ctx, tx)
	if err != nil {
		return snapshot, err
	}
	var raw string
	err = tx.QueryRowContext(ctx, "SELECT providers_json FROM memory_role_policy WHERE role_id=?", client.Role).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return snapshot, policy.ErrForbidden
	}
	if err != nil {
		return snapshot, err
	}
	if decodePolicyJSON(raw, &snapshot.Allowed) != nil || snapshot.Allowed == nil {
		return snapshot, policy.ErrInvalid
	}
	rows, err := tx.QueryContext(ctx, `SELECT path_prefix,action,effect
		FROM role_path_grants WHERE role_id=? ORDER BY grant_id`, client.Role)
	if err != nil {
		return snapshot, err
	}
	for rows.Next() {
		var g policy.Grant
		var prefix sql.NullString
		if err := rows.Scan(&prefix, &g.Action, &g.Effect); err != nil {
			rows.Close()
			return snapshot, err
		}
		g.PathPrefix = prefix.String
		if g.Validate() != nil {
			rows.Close()
			return snapshot, policy.ErrInvalid
		}
		snapshot.Grants = append(snapshot.Grants, g)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return snapshot, err
	}
	rows.Close()
	if token {
		err := tx.QueryRowContext(ctx, "SELECT bindings_json FROM memory_client_policy WHERE client_id=?", client.ID).Scan(&raw)
		if errors.Is(err, sql.ErrNoRows) {
			return snapshot, policy.ErrForbidden
		}
		if err != nil {
			return snapshot, err
		}
		if decodePolicyJSON(raw, &snapshot.Bindings) != nil || snapshot.Bindings == nil {
			return snapshot, policy.ErrInvalid
		}
	} else {
		snapshot.Bindings = snapshotBindings(snapshot)
	}
	return snapshot, nil
}

func snapshotBindings(snapshot policy.Snapshot) []policy.Binding {
	bindings := []policy.Binding{}
	for _, provider := range snapshot.Allowed {
		for _, grant := range snapshot.Grants {
			if grant.Effect == "allow" {
				bindings = append(bindings, policy.Binding{ProviderID: provider, Grant: grant})
			}
		}
	}
	return bindings
}

func capabilityTool(action string) string {
	switch action {
	case "memory.read", "history.read", "rule.read", "recent_activity":
		return "read_note"
	case "source.register":
		return "write_note"
	case "source.manage", "rule.manage", "preference.manage":
		return "edit_note"
	default:
		return action
	}
}

func (s *Store) authorizationTool(ctx context.Context, tx *sql.Tx, client Client, action string) (bool, error) {
	tool := capabilityTool(action)
	if !client.Allows(tool) {
		return false, nil
	}
	if ValidRole(client.Role) {
		return (Client{Role: client.Role}).Allows(tool), nil
	}
	role, err := scanRole(tx.QueryRowContext(ctx, "SELECT id,name,tools_allow,created_at FROM roles WHERE id=?", client.Role))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	return (Client{Role: role.ID, ToolsAllow: role.ToolsAllow}).Allows(tool), nil
}

// Authorize returns the revision that subsequent assembly/commit must recheck.
// Request resources include the entire authoritative leaf closure. It is not
// safe for a transport to accept that closure from user-supplied JSON.
func (s *Store) Authorize(ctx context.Context, p AuthorizationPrincipal, request policy.Request) (decision AuthorizationDecision, resultErr error) {
	started := time.Now()
	defer func() { s.memoryMetrics.observe("permission", started, resultErr) }()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return AuthorizationDecision{}, err
	}
	defer tx.Rollback()
	revision, err := s.lockAuthorization(ctx, tx)
	if err != nil {
		return AuthorizationDecision{}, err
	}
	client, err := s.principalRole(ctx, tx, p)
	if err != nil {
		return AuthorizationDecision{}, err
	}
	allowed, err := s.authorizationTool(ctx, tx, client, request.Action)
	if err != nil {
		return AuthorizationDecision{}, err
	}
	if !allowed {
		return AuthorizationDecision{}, policy.ErrForbidden
	}
	snapshot, err := s.authorizationSnapshot(ctx, tx, client, p.kind == "client")
	if err != nil {
		return AuthorizationDecision{}, err
	}
	if err := policy.Authorize(snapshot, request); err != nil {
		return AuthorizationDecision{}, err
	}
	if err := tx.Commit(); err != nil {
		return AuthorizationDecision{}, err
	}
	return AuthorizationDecision{PrincipalID: p.ID(), AuthRevision: revision}, nil
}

func (s *Store) ValidateAuthorization(ctx context.Context, p AuthorizationPrincipal, revision int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	current, err := s.lockAuthorization(ctx, tx)
	if err != nil {
		return err
	}
	if _, err := s.principalRole(ctx, tx, p); err != nil {
		return err
	}
	if current != revision {
		return policy.ErrStale
	}
	return tx.Commit()
}

// InvalidateAuthorization is the explicit cache/context invalidation entry
// used by future runtime and rule publication. It shares the mutation CAS.
func (s *Store) InvalidateAuthorization(ctx context.Context, p AuthorizationPrincipal, expected int64) (int64, error) {
	return s.changeAuthorization(ctx, p, expected, func(*sql.Tx) error { return nil })
}

func (s *Store) changeAuthorization(ctx context.Context, p AuthorizationPrincipal, expected int64, change func(*sql.Tx) error) (int64, error) {
	lease, err := s.acquire(ctx, "__authorization__")
	if err != nil {
		return 0, err
	}
	defer lease.Release()
	ctx = lease.Context()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	revision, err := s.lockAuthorization(ctx, tx)
	if err != nil {
		return 0, err
	}
	if _, err := s.principalRole(ctx, tx, p); err != nil {
		return 0, err
	}
	// Registry/grant control is reserved for verified administrator sessions
	// or explicitly configured local mode. An admin MCP token is data access.
	if p.kind != "admin" && p.kind != "local" {
		return 0, policy.ErrForbidden
	}
	if revision != expected {
		return 0, policy.ErrStale
	}
	if err := change(tx); err != nil {
		return 0, err
	}
	revision, err = s.bumpAuthorization(ctx, tx)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return revision, nil
}

func registrationFor(actor string, revision int64) memory.Registration {
	return memory.Registration{
		Revision: revision, ApprovedBy: actor,
		ApprovedAt: memory.UTCTime(time.Now().UTC().Format("2006-01-02T15:04:05.000Z")),
	}
}

func optionalText(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func pathHash(value string) any {
	if value == "" {
		return nil
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(value)))
}
