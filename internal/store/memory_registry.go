package store

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"strings"

	"kbgo/internal/memory"
	"kbgo/internal/memory/policy"
)

type AuthorizationRegistry struct {
	AuthRevision    int64
	LocalScopeID    memory.ID
	LocalProviderID string
	Scopes          map[memory.ID]memory.Scope
	Providers       map[string]policy.Provider
}

func (s *Store) ReadAuthorizationRegistry(ctx context.Context, p AuthorizationPrincipal) (AuthorizationRegistry, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return AuthorizationRegistry{}, err
	}
	defer tx.Rollback()
	revision, err := s.lockAuthorization(ctx, tx)
	if err != nil {
		return AuthorizationRegistry{}, err
	}
	if _, err := s.principalRole(ctx, tx, p); err != nil {
		return AuthorizationRegistry{}, err
	}
	if p.kind != "admin" && p.kind != "local" {
		return AuthorizationRegistry{}, policy.ErrForbidden
	}
	registry := AuthorizationRegistry{AuthRevision: revision}
	var scopeID string
	if err := tx.QueryRowContext(ctx, "SELECT `value` FROM memory_state WHERE `key`='authorization_local_scope'").Scan(&scopeID); err != nil {
		return registry, err
	}
	registry.LocalScopeID = memory.ID(scopeID)
	if err := tx.QueryRowContext(ctx, "SELECT `value` FROM memory_state WHERE `key`='authorization_local_provider'").Scan(&registry.LocalProviderID); err != nil {
		return registry, err
	}
	registry.Scopes, err = loadAuthorizationScopes(ctx, tx)
	if err != nil {
		return registry, err
	}
	registry.Providers, err = loadAuthorizationProviders(ctx, tx)
	if err != nil {
		return registry, err
	}
	if err := tx.Commit(); err != nil {
		return AuthorizationRegistry{}, err
	}
	return registry, nil
}

func (s *Store) RegisterScope(ctx context.Context, p AuthorizationPrincipal, expected int64, scope memory.Scope) (int64, error) {
	if scope.Validate() != nil {
		return 0, policy.ErrInvalid
	}
	return s.changeAuthorization(ctx, p, expected, func(tx *sql.Tx) error {
		scopes, err := loadAuthorizationScopes(ctx, tx)
		if err != nil {
			return err
		}
		for id, existing := range scopes {
			if existing.Key == scope.Key && id != scope.ID {
				return policy.ErrInvalid
			}
		}
		var local string
		if err := tx.QueryRowContext(ctx, "SELECT `value` FROM memory_state WHERE `key`='authorization_local_scope'").Scan(&local); err != nil {
			return err
		}
		if string(scope.ID) == local && (scope.ParentID != "" || scope.Key != "project:kb-go") {
			return policy.ErrInvalid
		}
		old := scopes[scope.ID]
		scopes[scope.ID] = scope
		for id := range scopes {
			if !policy.WithinScope(scopes, id, id, false) {
				return policy.ErrInvalid
			}
		}
		var raw string
		err = tx.QueryRowContext(ctx, "SELECT registration_json FROM memory_scopes WHERE scope_id=?", scope.ID).Scan(&raw)
		revision := int64(1)
		if err == nil {
			var registration memory.Registration
			if decodePolicyJSON(raw, &registration) != nil || registration.Revision == math.MaxInt64 {
				return policy.ErrInvalid
			}
			revision = registration.Revision + 1
			// Scope-key mappings must be explicitly re-registered after a key
			// change; existing mappings cannot silently change their meaning.
			if old.Key != scope.Key {
				var bindings int
				if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM memory_scope_bindings WHERE scope_id=?", scope.ID).Scan(&bindings); err != nil {
					return err
				}
				if bindings > 0 {
					return policy.ErrInvalid
				}
			}
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		raw, err = canonicalPolicyJSON(registrationFor(p.ID(), revision))
		if err != nil {
			return err
		}
		kind := strings.SplitN(string(scope.Key), ":", 2)[0]
		var count int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM memory_scopes WHERE scope_id=?", scope.ID).Scan(&count); err != nil {
			return err
		}
		if count == 0 {
			_, err = tx.ExecContext(ctx, `INSERT INTO memory_scopes(scope_id,scope_key,name,parent_id,kind,authority_ref,registration_json)
				VALUES(?,?,?,?,?,NULL,?)`, scope.ID, scope.Key, scope.Name, optionalText(string(scope.ParentID)), kind, raw)
		} else {
			_, err = tx.ExecContext(ctx, `UPDATE memory_scopes SET scope_key=?,name=?,parent_id=?,kind=?,registration_json=? WHERE scope_id=?`,
				scope.Key, scope.Name, optionalText(string(scope.ParentID)), kind, raw, scope.ID)
		}
		return err
	})
}

func storeAuthorizationProvider(ctx context.Context, tx *sql.Tx, provider policy.Provider) error {
	p := provider.Registration
	registration, err := canonicalPolicyJSON(p.Registration)
	if err != nil {
		return err
	}
	limits, err := canonicalPolicyJSON(provider.Limits)
	if err != nil {
		return err
	}
	var credential any
	if p.CredentialRef != nil {
		credential, err = canonicalPolicyJSON(p.CredentialRef)
		if err != nil {
			return err
		}
	}
	kind := strings.SplitN(p.ProviderID, ":", 2)[0]
	var count int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM memory_providers WHERE provider_id=?", p.ProviderID).Scan(&count); err != nil {
		return err
	}
	if count == 0 {
		_, err = tx.ExecContext(ctx, `INSERT INTO memory_providers(provider_id,kind,vault_id,external_project,credential_ref,registration_json)
			VALUES(?,?,?,?,?,?)`, p.ProviderID, kind, optionalText(string(p.VaultID)), optionalText(p.ExternalProject), credential, registration)
	} else {
		_, err = tx.ExecContext(ctx, `UPDATE memory_providers SET kind=?,vault_id=?,external_project=?,credential_ref=?,registration_json=? WHERE provider_id=?`,
			kind, optionalText(string(p.VaultID)), optionalText(p.ExternalProject), credential, registration, p.ProviderID)
	}
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM memory_provider_policy WHERE provider_id=?", p.ProviderID); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO memory_provider_policy(provider_id,enabled,limits_json) VALUES(?,?,?)", p.ProviderID, provider.Enabled, limits)
	return err
}

// RegisterProvider registers control data only. No source adapter, credentials,
// network calls or file reads are enabled by this operation.
func (s *Store) RegisterProvider(ctx context.Context, p AuthorizationPrincipal, expected int64, provider policy.Provider) (int64, error) {
	return s.changeAuthorization(ctx, p, expected, func(tx *sql.Tx) error {
		providers, err := loadAuthorizationProviders(ctx, tx)
		if err != nil {
			return err
		}
		revision := int64(1)
		if existing, ok := providers[provider.Registration.ProviderID]; ok {
			if existing.Registration.Registration.Revision == math.MaxInt64 {
				return policy.ErrInvalid
			}
			revision = existing.Registration.Registration.Revision + 1
		}
		provider.Registration.Registration = registrationFor(p.ID(), revision)
		if provider.Validate() != nil {
			return policy.ErrInvalid
		}
		var local string
		if err := tx.QueryRowContext(ctx, "SELECT `value` FROM memory_state WHERE `key`='authorization_local_provider'").Scan(&local); err != nil {
			return err
		}
		if strings.HasPrefix(provider.Registration.ProviderID, "local:") && provider.Registration.ProviderID != local {
			return policy.ErrInvalid
		}
		return storeAuthorizationProvider(ctx, tx, provider)
	})
}

func (s *Store) RegisterScopeBinding(ctx context.Context, p AuthorizationPrincipal, expected int64, binding memory.ScopeBinding) (int64, error) {
	return s.changeAuthorization(ctx, p, expected, func(tx *sql.Tx) error {
		scopes, err := loadAuthorizationScopes(ctx, tx)
		if err != nil {
			return err
		}
		providers, err := loadAuthorizationProviders(ctx, tx)
		if err != nil {
			return err
		}
		if _, exists := providers[binding.ProviderID]; !exists {
			return policy.ErrInvalid
		}
		var raw string
		err = tx.QueryRowContext(ctx, "SELECT registration_json FROM memory_scope_bindings WHERE provider_id=? AND external_scope=?",
			binding.ProviderID, binding.ExternalScope).Scan(&raw)
		revision := int64(1)
		if err == nil {
			var registration memory.Registration
			if decodePolicyJSON(raw, &registration) != nil || registration.Revision == math.MaxInt64 {
				return policy.ErrInvalid
			}
			revision = registration.Revision + 1
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		binding.Registration = registrationFor(p.ID(), revision)
		if binding.Validate(scopes[binding.ScopeID]) != nil {
			return policy.ErrInvalid
		}
		raw, err = canonicalPolicyJSON(binding.Registration)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM memory_scope_bindings WHERE provider_id=? AND external_scope=?", binding.ProviderID, binding.ExternalScope); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "INSERT INTO memory_scope_bindings(provider_id,external_scope,scope_id,registration_json) VALUES(?,?,?,?)",
			binding.ProviderID, binding.ExternalScope, binding.ScopeID, raw)
		return err
	})
}

func storeRoleGrants(ctx context.Context, tx *sql.Tx, roleID string, grants []policy.Grant, providers []string) error {
	if grants == nil || providers == nil || len(grants) > 4096 || len(providers) > 128 {
		return policy.ErrInvalid
	}
	for _, grant := range grants {
		if grant.Validate() != nil {
			return policy.ErrInvalid
		}
	}
	raw, err := canonicalPolicyJSON(providers)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM role_path_grants WHERE role_id=?", roleID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM memory_role_policy WHERE role_id=?", roleID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO memory_role_policy(role_id,providers_json) VALUES(?,?)", roleID, raw); err != nil {
		return err
	}
	for _, grant := range grants {
		id, err := memory.NewID()
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO role_path_grants(grant_id,role_id,path_prefix,path_prefix_key,action,effect)
			VALUES(?,?,?,?,?,?)`, id, roleID, optionalText(grant.PathPrefix), pathHash(grant.PathPrefix),
			grant.Action, grant.Effect); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) UpdateRoleGrants(ctx context.Context, p AuthorizationPrincipal, expected int64, roleID string, grants []policy.Grant, providers []string) (int64, error) {
	if grants == nil || providers == nil || len(grants) > 4096 || len(providers) > 128 {
		return 0, policy.ErrInvalid
	}
	return s.changeAuthorization(ctx, p, expected, func(tx *sql.Tx) error {
		if !ValidRole(roleID) {
			if !customRoleID(roleID) {
				return policy.ErrInvalid
			}
			if _, err := s.roleForUpdate(tx, roleID); err != nil {
				return err
			}
		}
		for _, grant := range grants {
			if grant.Validate() != nil {
				return policy.ErrInvalid
			}
		}
		registered, err := loadAuthorizationProviders(ctx, tx)
		if err != nil {
			return err
		}
		seen := make(map[string]bool)
		for _, id := range providers {
			if _, ok := registered[id]; !ok || seen[id] {
				return policy.ErrInvalid
			}
			seen[id] = true
		}
		return storeRoleGrants(ctx, tx, roleID, grants, providers)
	})
}

func storeClientBindings(ctx context.Context, tx *sql.Tx, clientID string, bindings []policy.Binding) error {
	if bindings == nil || len(bindings) > 4096 {
		return policy.ErrInvalid
	}
	for _, binding := range bindings {
		if binding.Validate() != nil {
			return policy.ErrInvalid
		}
	}
	raw, err := canonicalPolicyJSON(bindings)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM memory_client_policy WHERE client_id=?", clientID); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO memory_client_policy(client_id,bindings_json) VALUES(?,?)", clientID, raw)
	return err
}

func (s *Store) UpdateClientBindings(ctx context.Context, p AuthorizationPrincipal, expected int64, clientID string, bindings []policy.Binding) (int64, error) {
	if bindings == nil || len(bindings) > 4096 {
		return 0, policy.ErrInvalid
	}
	return s.changeAuthorization(ctx, p, expected, func(tx *sql.Tx) error {
		var client Client
		if err := tx.QueryRowContext(ctx, "SELECT id,role FROM clients WHERE id=?", clientID).Scan(&client.ID, &client.Role); err != nil {
			return err
		}
		snapshot, err := s.authorizationSnapshot(ctx, tx, client, false)
		if err != nil {
			return err
		}
		for _, binding := range bindings {
			if binding.Validate() != nil {
				return policy.ErrInvalid
			}
			resource := policy.Resource{ProviderID: binding.ProviderID, Path: binding.PathPrefix}
			if policy.Authorize(snapshot, policy.Request{Action: binding.Action, Resources: []policy.Resource{resource}}) != nil {
				return policy.ErrForbidden
			}
		}
		// A binding never bypasses the live role or Provider limits, even if
		// its descendants/path later include a role deny.
		return storeClientBindings(ctx, tx, clientID, bindings)
	})
}

func (s *Store) initializeClientBindings(ctx context.Context, tx *sql.Tx, client Client) error {
	snapshot, err := s.authorizationSnapshot(ctx, tx, client, false)
	if err != nil {
		return err
	}
	return storeClientBindings(ctx, tx, client.ID, snapshot.Bindings)
}

func localTemplate(role Role) []policy.Grant {
	grants := []policy.Grant{}
	for _, tool := range role.ToolsAllow {
		grants = append(grants, policy.Grant{Action: tool, Effect: "allow"})
	}
	client := Client{Role: role.ID, ToolsAllow: role.ToolsAllow}
	if client.Allows("read_note") {
		for _, action := range []string{"memory.read", "recent_activity"} {
			grants = append(grants, policy.Grant{Action: action, Effect: "allow"})
		}
	}
	if role.ID == RoleAdmin {
		for _, action := range []string{"source.register", "source.manage",
			"history.read", "rule.read", "rule.manage", "preference.manage"} {
			grants = append(grants, policy.Grant{Action: action, Effect: "allow"})
		}
	}
	return grants
}

func (s *Store) initializeRoleGrants(ctx context.Context, tx *sql.Tx, role Role) error {
	var provider string
	if err := tx.QueryRowContext(ctx, "SELECT `value` FROM memory_state WHERE `key`='authorization_local_provider'").Scan(&provider); err != nil {
		return err
	}
	return storeRoleGrants(ctx, tx, role.ID, localTemplate(role), []string{provider})
}

func samePolicyEntries[T comparable](a, b []T) bool {
	left, right := make(map[T]bool, len(a)), make(map[T]bool, len(b))
	for _, entry := range a {
		left[entry] = true
	}
	for _, entry := range b {
		right[entry] = true
	}
	if len(left) != len(right) {
		return false
	}
	for entry := range left {
		if !right[entry] {
			return false
		}
	}
	return true
}

// Only policies still matching the automatically created role template inherit
// checkbox edits. Independently restricted roles and tokens keep their bounds.
func (s *Store) syncRolePermissions(ctx context.Context, tx *sql.Tx, previous, next Role) error {
	var provider string
	if err := tx.QueryRowContext(ctx, "SELECT `value` FROM memory_state WHERE `key`='authorization_local_provider'").Scan(&provider); err != nil {
		return err
	}
	oldGrants := localTemplate(previous)
	newGrants := localTemplate(next)
	if samePolicyEntries(oldGrants, newGrants) {
		return nil
	}
	snapshot, err := s.authorizationSnapshot(ctx, tx, Client{Role: previous.ID}, false)
	if err != nil {
		return err
	}
	if len(snapshot.Allowed) != 1 || snapshot.Allowed[0] != provider || !samePolicyEntries(snapshot.Grants, oldGrants) {
		return nil
	}
	previousBindings := snapshot.Bindings
	snapshot.Grants = newGrants
	nextBindings := snapshotBindings(snapshot)
	rows, err := tx.QueryContext(ctx, `SELECT c.id,p.bindings_json FROM clients c
		JOIN memory_client_policy p ON p.client_id=c.id WHERE c.role=?`, previous.ID)
	if err != nil {
		return err
	}
	var inherited []string
	for rows.Next() {
		var id, raw string
		var bindings []policy.Binding
		if err := rows.Scan(&id, &raw); err != nil {
			rows.Close()
			return err
		}
		if err := decodePolicyJSON(raw, &bindings); err != nil {
			rows.Close()
			return err
		}
		if bindings != nil && samePolicyEntries(bindings, previousBindings) {
			inherited = append(inherited, id)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := storeRoleGrants(ctx, tx, next.ID, newGrants, snapshot.Allowed); err != nil {
		return err
	}
	for _, id := range inherited {
		if err := storeClientBindings(ctx, tx, id, nextBindings); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) initAuthorization() error {
	ctx := context.Background()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := s.lockAuthorization(ctx, tx); err != nil {
		return err
	}
	value, exists, err := memoryStateValue(ctx, tx, "authorization_bootstrap")
	if err != nil {
		return err
	}
	if exists {
		if value != "1" {
			return policy.ErrInvalid
		}
		return tx.Commit()
	}
	for _, table := range []string{"roles", "clients", "role_path_grants", "memory_role_policy", "memory_client_policy", "memory_provider_policy"} {
		var count int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table).Scan(&count); err != nil {
			return err
		}
		if count != 0 {
			return policy.ErrInvalid
		}
	}
	// A new knowledge base has one local scope. Note contents grant no authority.
	scopeID, err := memory.NewID()
	if err != nil {
		return err
	}
	vaultID, err := memory.NewID()
	if err != nil {
		return err
	}
	providerID := "local:" + string(vaultID)
	raw, err := canonicalPolicyJSON(registrationFor("authorization-initialization-v1", 1))
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO memory_scopes(scope_id,scope_key,name,parent_id,kind,authority_ref,registration_json)
		VALUES(?,'project:kb-go','KB Studio',NULL,'project',NULL,?)`, scopeID, raw); err != nil {
		return err
	}
	for _, state := range [][2]string{
		{"authorization_local_scope", string(scopeID)}, {"authorization_local_provider", providerID},
	} {
		if _, err := tx.ExecContext(ctx, "INSERT INTO memory_state(`key`,`value`) VALUES(?,?)", state[0], state[1]); err != nil {
			return err
		}
	}
	provider := policy.Provider{
		Registration: memory.ProviderRegistration{ProviderID: providerID, VaultID: vaultID, Registration: registrationFor("authorization-initialization-v1", 1)},
		Enabled:      true, Limits: []policy.Binding{},
	}
	for _, action := range policy.Actions() {
		provider.Limits = append(provider.Limits, policy.Binding{ProviderID: providerID,
			Grant: policy.Grant{Action: action, Effect: "allow"}})
	}
	if err := storeAuthorizationProvider(ctx, tx, provider); err != nil {
		return err
	}
	for _, role := range builtinRoles() {
		if err := s.initializeRoleGrants(ctx, tx, role); err != nil {
			return err
		}
	}
	if _, err := s.bumpAuthorization(ctx, tx); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO memory_state(`key`,`value`) VALUES('authorization_bootstrap','1')"); err != nil {
		return err
	}
	return tx.Commit()
}
