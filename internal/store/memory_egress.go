package store

import (
	"context"
	"database/sql"
	"errors"
	"math"

	"kbgo/internal/memory"
	"kbgo/internal/memory/policy"
)

func readEndpoint(ctx context.Context, q memorySQL, id memory.ID) (memory.Endpoint, error) {
	var e memory.Endpoint
	var registration string
	var credential sql.NullString
	err := q.QueryRowContext(ctx, "SELECT endpoint_id,url,credential_ref,state,registration_json FROM memory_endpoints WHERE endpoint_id=?", id).
		Scan(&e.EndpointID, &e.URL, &credential, &e.State, &registration)
	if err != nil {
		return e, err
	}
	if credential.Valid {
		e.CredentialRef = &memory.CredentialRef{}
		if decodePolicyJSON(credential.String, e.CredentialRef) != nil {
			return e, policy.ErrInvalid
		}
	}
	if decodePolicyJSON(registration, &e.Registration) != nil || e.Validate() != nil {
		return e, policy.ErrInvalid
	}
	return e, nil
}

// RegisteredEndpoint loads fixed transport configuration for runtime prepare;
// callers still authorize every scope/purpose before sending any material.
func (s *Store) RegisteredEndpoint(ctx context.Context, ref memory.EndpointRef) (memory.Endpoint, error) {
	e, err := readEndpoint(ctx, s.db, ref.EndpointID)
	if err != nil || ref.Validate() != nil || e.State != memory.Active || e.Registration.Revision != ref.Revision {
		return memory.Endpoint{}, policy.ErrForbidden
	}
	return e, nil
}

func (s *Store) RegisterEgressPolicy(ctx context.Context, actor AuthorizationPrincipal, expected int64, p memory.EgressPolicy) (int64, error) {
	return s.changeAuthorization(ctx, actor, expected, func(tx *sql.Tx) error {
		return registerEgressPolicy(ctx, tx, actor.ID(), p)
	})
}

func registerEndpoint(ctx context.Context, tx *sql.Tx, actor string, e memory.Endpoint) (memory.Endpoint, error) {
	e.Registration = registrationFor(actor, 1)
	old, err := readEndpoint(ctx, tx, e.EndpointID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return memory.Endpoint{}, err
	}
	if err == nil {
		if old.Registration.Revision == math.MaxInt64 {
			return memory.Endpoint{}, policy.ErrInvalid
		}
		e.Registration.Revision = old.Registration.Revision + 1
	}
	if e.Validate() != nil {
		return memory.Endpoint{}, policy.ErrInvalid
	}
	var credential any
	if e.CredentialRef != nil {
		credential, err = canonicalPolicyJSON(e.CredentialRef)
		if err != nil {
			return memory.Endpoint{}, err
		}
	}
	registration, _ := canonicalPolicyJSON(e.Registration)
	if _, err := tx.ExecContext(ctx, "DELETE FROM memory_endpoints WHERE endpoint_id=?", e.EndpointID); err != nil {
		return memory.Endpoint{}, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO memory_endpoints(endpoint_id,url,credential_ref,state,registration_json)
		VALUES(?,?,?,?,?)`, e.EndpointID, e.URL, credential, e.State, registration)
	return e, err
}

func registerEgressPolicy(ctx context.Context, tx *sql.Tx, actor string, p memory.EgressPolicy) error {
	p.Registration = registrationFor(actor, 1)
	var raw string
	err := tx.QueryRowContext(ctx, "SELECT registration_json FROM memory_egress_policies WHERE policy_id=?", p.PolicyID).Scan(&raw)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err == nil {
		var old memory.Registration
		if decodePolicyJSON(raw, &old) != nil || old.Revision == math.MaxInt64 {
			return policy.ErrInvalid
		}
		p.Registration.Revision = old.Revision + 1
	}
	if p.Mode == "" {
		p.Mode = "deny"
	}
	if p.Validate() != nil {
		return policy.ErrInvalid
	}
	scopes, err := loadAuthorizationScopes(ctx, tx)
	if err != nil || !policy.WithinScope(scopes, p.ScopeID, p.ScopeID, false) {
		return policy.ErrInvalid
	}
	for _, ref := range p.EndpointRefs {
		e, err := readEndpoint(ctx, tx, ref.EndpointID)
		if err != nil || e.Registration.Revision != ref.Revision || e.State != memory.Active {
			return policy.ErrInvalid
		}
	}
	endpoints, _ := canonicalPolicyJSON(p.EndpointRefs)
	purposes, _ := canonicalPolicyJSON(p.Purposes)
	registration, _ := canonicalPolicyJSON(p.Registration)
	if _, err := tx.ExecContext(ctx, "DELETE FROM memory_egress_policies WHERE policy_id=?", p.PolicyID); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO memory_egress_policies(policy_id,scope_id,include_descendants,mode,
		endpoint_refs_json,purposes_json,local_tokenizer_required,registration_json) VALUES(?,?,?,?,?,?,?,?)`,
		p.PolicyID, p.ScopeID, p.IncludeDescendants, p.Mode, endpoints, purposes, p.LocalTokenizerRequired, registration)
	return err
}

func (s *Store) egressEndpoint(ctx context.Context, q memorySQL, scope memory.ID, purpose string, ref memory.EndpointRef) (memory.Endpoint, error) {
	e, err := readEndpoint(ctx, q, ref.EndpointID)
	if err != nil || ref.Validate() != nil || e.State != memory.Active || e.Registration.Revision != ref.Revision {
		return memory.Endpoint{}, policy.ErrForbidden
	}
	scopes, err := loadAuthorizationScopes(ctx, q)
	if err != nil {
		return memory.Endpoint{}, err
	}
	rows, err := q.QueryContext(ctx, `SELECT scope_id,include_descendants,mode,endpoint_refs_json,purposes_json,
		local_tokenizer_required FROM memory_egress_policies ORDER BY policy_id`)
	if err != nil {
		return memory.Endpoint{}, err
	}
	defer rows.Close()
	allowed := false
	for rows.Next() {
		var id memory.ID
		var descendants, local bool
		var mode, endpoints, purposes string
		if err := rows.Scan(&id, &descendants, &mode, &endpoints, &purposes, &local); err != nil {
			return memory.Endpoint{}, err
		}
		if !policy.WithinScope(scopes, scope, id, descendants) {
			continue
		}
		if mode == "deny" || local && purpose == "tokenizer" {
			return memory.Endpoint{}, policy.ErrForbidden
		}
		var refs []memory.EndpointRef
		var uses []string
		if decodePolicyJSON(endpoints, &refs) != nil || decodePolicyJSON(purposes, &uses) != nil {
			return memory.Endpoint{}, policy.ErrInvalid
		}
		for _, endpoint := range refs {
			for _, use := range uses {
				allowed = allowed || endpoint == ref && use == purpose
			}
		}
	}
	if err := rows.Err(); err != nil {
		return memory.Endpoint{}, err
	}
	if !allowed {
		return memory.Endpoint{}, policy.ErrForbidden
	}
	return e, nil
}

// EgressEndpoint checks both the caller's scope access and the controlled
// purpose/endpoint revision. A registered URL alone never authorizes egress.
func (s *Store) EgressEndpoint(ctx context.Context, scope memory.ID, purpose string, ref memory.EndpointRef) (memory.Endpoint, error) {
	a, err := s.DataAccess(ctx, "memory.read")
	if err != nil {
		return memory.Endpoint{}, err
	}
	allowed := false
	for _, provider := range a.snapshot.Allowed {
		allowed = allowed || policy.Authorize(a.snapshot, policy.Request{Action: "memory.read",
			Resources: []policy.Resource{{ProviderID: provider, ScopeID: scope}}}) == nil
	}
	if !allowed {
		return memory.Endpoint{}, policy.ErrForbidden
	}
	e, err := s.egressEndpoint(ctx, s.db, scope, purpose, ref)
	if err != nil {
		return memory.Endpoint{}, err
	}
	if err := a.Validate(ctx); err != nil {
		return memory.Endpoint{}, err
	}
	return e, nil
}
