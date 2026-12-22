package store

import (
	"context"
	"database/sql"
	"errors"
	"math"

	"kbgo/internal/memory"
	"kbgo/internal/memory/model"
	"kbgo/internal/memory/policy"
)

func readHost(ctx context.Context, q memorySQL, id memory.ID) (memory.HostRegistration, error) {
	var h memory.HostRegistration
	var profiles, capabilities, placements, registration string
	err := q.QueryRowContext(ctx, `SELECT host_id,client_id,profile_bindings_json,capabilities_json,
		rule_placements_json,state,registration_json FROM memory_host_registrations WHERE host_id=?`, id).
		Scan(&h.HostID, &h.ClientID, &profiles, &capabilities, &placements, &h.State, &registration)
	if err != nil {
		return h, err
	}
	if decodePolicyJSON(profiles, &h.Profiles) != nil || decodePolicyJSON(capabilities, &h.Capabilities) != nil ||
		decodePolicyJSON(placements, &h.RulePlacements) != nil || decodePolicyJSON(registration, &h.Registration) != nil ||
		h.Validate() != nil {
		return memory.HostRegistration{}, policy.ErrInvalid
	}
	return h, nil
}

func (s *Store) RegisterHost(ctx context.Context, actor AuthorizationPrincipal, expected int64, h memory.HostRegistration) (int64, error) {
	return s.changeAuthorization(ctx, actor, expected, func(tx *sql.Tx) error {
		h.Registration = registrationFor(actor.ID(), 1)
		old, err := readHost(ctx, tx, h.HostID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err == nil {
			if old.Registration.Revision == math.MaxInt64 {
				return policy.ErrInvalid
			}
			h.Registration.Revision = old.Registration.Revision + 1
		}
		if h.Validate() != nil {
			return policy.ErrInvalid
		}
		var enabled int
		if err := tx.QueryRowContext(ctx, "SELECT enabled FROM clients WHERE id=? AND revoked_at IS NULL", h.ClientID).Scan(&enabled); err != nil || enabled != 1 {
			return policy.ErrInvalid
		}
		for _, binding := range h.Profiles {
			p, err := readModelProfile(ctx, tx, binding.ProfileID)
			if err != nil {
				return model.ErrMismatch
			}
			fingerprint, err := p.Fingerprint()
			if err != nil || fingerprint != binding.Fingerprint {
				return model.ErrMismatch
			}
		}
		profiles, _ := canonicalPolicyJSON(h.Profiles)
		capabilities, _ := canonicalPolicyJSON(h.Capabilities)
		placements, _ := canonicalPolicyJSON(h.RulePlacements)
		registration, _ := canonicalPolicyJSON(h.Registration)
		if _, err := tx.ExecContext(ctx, "DELETE FROM memory_host_registrations WHERE host_id=?", h.HostID); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO memory_host_registrations(host_id,client_id,profile_bindings_json,
			capabilities_json,rule_placements_json,state,registration_json) VALUES(?,?,?,?,?,?,?)`,
			h.HostID, h.ClientID, profiles, capabilities, placements, h.State, registration)
		return err
	})
}

func (s *Store) Hosts(ctx context.Context, actor AuthorizationPrincipal) ([]memory.HostRegistration, error) {
	registry, err := s.ReadAuthorizationRegistry(ctx, actor)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, "SELECT host_id FROM memory_host_registrations ORDER BY host_id")
	if err != nil {
		return nil, err
	}
	ids := []memory.ID{}
	for rows.Next() {
		var id memory.ID
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	hosts := []memory.HostRegistration{}
	for _, id := range ids {
		h, err := readHost(ctx, s.db, id)
		if err != nil {
			return nil, err
		}
		hosts = append(hosts, h)
	}
	if err := s.ValidateAuthorization(ctx, actor, registry.AuthRevision); err != nil {
		return nil, err
	}
	return hosts, nil
}
