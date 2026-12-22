package store

import (
	"context"
	"database/sql"
	"errors"

	"kbgo/internal/memory"
	"kbgo/internal/memory/policy"
	"kbgo/internal/modelprovider"
)

// Built-in transports authorize only the local scope and their fixed purpose.
// Existing explicit policy (including deny) is never rewritten on startup.
func (s *Store) ensureModelProviders(ctx context.Context, tx *sql.Tx) error {
	var scope memory.ID
	if err := tx.QueryRowContext(ctx, "SELECT `value` FROM memory_state WHERE `key`='authorization_local_scope'").Scan(&scope); err != nil {
		return err
	}
	changed := false
	for _, p := range modelprovider.Catalog() {
		for _, purpose := range []string{"embedding"} {
			if len(p.Models(purpose)) == 0 {
				continue
			}
			id := memory.ID(modelprovider.EndpointID(p.ID, purpose))
			credential := memory.CredentialRef{Kind: "secret", Name: purpose + "_api_key"}
			endpoint, err := readEndpoint(ctx, tx, id)
			if errors.Is(err, sql.ErrNoRows) {
				endpoint, err = registerEndpoint(ctx, tx, "builtin-model-provider", memory.Endpoint{
					EndpointID: id, URL: p.BaseURL, State: memory.Active, CredentialRef: &credential})
				changed = true
			}
			if err != nil {
				return err
			}
			if endpoint.URL != p.BaseURL || endpoint.CredentialRef == nil || *endpoint.CredentialRef != credential ||
				endpoint.Registration.Revision != 1 || endpoint.State != memory.Active {
				return policy.ErrInvalid
			}
			var existing string
			err = tx.QueryRowContext(ctx, "SELECT policy_id FROM memory_egress_policies WHERE policy_id=?", id).Scan(&existing)
			if errors.Is(err, sql.ErrNoRows) {
				err = registerEgressPolicy(ctx, tx, "builtin-model-provider", memory.EgressPolicy{
					PolicyID: id, ScopeID: scope, Mode: "allow", LocalTokenizerRequired: true,
					EndpointRefs: []memory.EndpointRef{{EndpointID: id, Revision: 1}}, Purposes: []string{purpose}})
				changed = true
			}
			if err != nil {
				return err
			}
		}
	}
	if changed {
		_, err := s.bumpAuthorization(ctx, tx)
		return err
	}
	return nil
}
