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

const defaultBuiltinProfile memory.ID = "b1320000-0000-4000-8000-000000000001"

func builtinModelProfiles() []memory.ModelProfile {
	names := []string{"gpt-4-0314", "gpt-4-0613", "gpt-3.5-turbo-0125", "gpt-4-turbo-2024-04-09"}
	ids := []memory.ID{defaultBuiltinProfile, "b1320000-0000-4000-8000-000000000002", "b1320000-0000-4000-8000-000000000003", "b1320000-0000-4000-8000-000000000004"}
	windows := []int64{8192, 8192, 16385, 128000}
	profiles := make([]memory.ModelProfile, 0, len(names))
	for i, name := range names {
		ref := model.ValidationReference()
		profiles = append(profiles, memory.ModelProfile{
			ProfileID: ids[i], Name: name, ModelID: name, ModelRevision: name, ContextWindow: windows[i], State: memory.Active,
			Tokenizer: memory.TokenizerSpec{Kind: "pure-go", Implementation: model.Implementation, Version: model.Version,
				Encoding: model.Encoding, ResourcesSHA256: model.ResourcesSHA256, SpecialPolicy: "literal"},
			Rendering:     memory.RenderingSpec{TemplateVersion: model.TemplateVersion, TemplateSHA256: model.TemplateSHA256(), CountScope: "service-block", AppendSeparator: "\n\n"},
			ValidationRef: &ref, Registration: memory.Registration{Revision: 1, ApprovedBy: "builtin", ApprovedAt: memory.UTCTime("2026-11-16T00:00:00Z")},
		})
	}
	return profiles
}

func readModelProfile(ctx context.Context, q memorySQL, id memory.ID) (memory.ModelProfile, error) {
	for _, p := range builtinModelProfiles() {
		if p.ProfileID == id {
			return p, nil
		}
	}
	var p memory.ModelProfile
	var tokenizer, rendering, fingerprint, registration string
	var validation sql.NullString
	err := q.QueryRowContext(ctx, `SELECT profile_id,name,model_id,model_revision,context_window,tokenizer_json,
		rendering_json,fingerprint,state,validation_ref,registration_json FROM memory_model_profiles WHERE profile_id=?`, id).
		Scan(&p.ProfileID, &p.Name, &p.ModelID, &p.ModelRevision, &p.ContextWindow, &tokenizer, &rendering,
			&fingerprint, &p.State, &validation, &registration)
	if err != nil {
		return p, err
	}
	if decodePolicyJSON(tokenizer, &p.Tokenizer) != nil || decodePolicyJSON(rendering, &p.Rendering) != nil ||
		decodePolicyJSON(registration, &p.Registration) != nil {
		return memory.ModelProfile{}, model.ErrMismatch
	}
	if validation.Valid {
		p.ValidationRef = &memory.VersionRef{}
		if decodePolicyJSON(validation.String, p.ValidationRef) != nil {
			return memory.ModelProfile{}, model.ErrMismatch
		}
	}
	computed, err := p.Fingerprint()
	if err != nil || computed != fingerprint {
		return memory.ModelProfile{}, model.ErrMismatch
	}
	return p, nil
}

// RegisterModelProfile verifies local resources before entering the common
// mutation gate. The authenticated administrator supplies configuration, never
// a freely trusted "exact" flag or compatibility approval.
func (s *Store) RegisterModelProfile(ctx context.Context, actor AuthorizationPrincipal, expected int64, p memory.ModelProfile) (int64, error) {
	for _, builtin := range builtinModelProfiles() {
		if p.ProfileID == builtin.ProfileID {
			return 0, policy.ErrInvalid
		}
	}
	p.Registration = registrationFor(actor.ID(), 1)
	if p.State == memory.Active {
		ref := model.ValidationReference()
		p.ValidationRef = &ref
		if _, err := model.Open(p); err != nil {
			return 0, err
		}
	}
	if p.Validate() != nil {
		return 0, policy.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	return s.changeAuthorization(ctx, actor, expected, func(tx *sql.Tx) error {
		old, err := readModelProfile(ctx, tx, p.ProfileID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		revision := int64(1)
		if err == nil {
			if old.Registration.Revision == math.MaxInt64 {
				return policy.ErrInvalid
			}
			revision = old.Registration.Revision + 1
		}
		p.Registration = registrationFor(actor.ID(), revision)
		tokenizer, err := canonicalPolicyJSON(p.Tokenizer)
		if err != nil {
			return err
		}
		rendering, err := canonicalPolicyJSON(p.Rendering)
		if err != nil {
			return err
		}
		registration, err := canonicalPolicyJSON(p.Registration)
		if err != nil {
			return err
		}
		var validation any
		if p.ValidationRef != nil {
			validation, err = canonicalPolicyJSON(p.ValidationRef)
			if err != nil {
				return err
			}
		}
		fingerprint, err := p.Fingerprint()
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM memory_model_profiles WHERE profile_id=?", p.ProfileID); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO memory_model_profiles(profile_id,name,model_id,model_revision,
			context_window,tokenizer_json,rendering_json,fingerprint,state,validation_ref,registration_json)
			VALUES(?,?,?,?,?,?,?,?,?,?,?)`, p.ProfileID, p.Name, p.ModelID, p.ModelRevision, p.ContextWindow,
			tokenizer, rendering, fingerprint, p.State, validation, registration)
		return err
	})
}

// ModelProfile resolves controlled configuration for a data request. Activation
// and runtime compatibility are checked again by the actual counting caller.
func (s *Store) ModelProfile(ctx context.Context, id memory.ID) (memory.ModelProfile, error) {
	if id.Validate() != nil {
		return memory.ModelProfile{}, model.ErrMismatch
	}
	a, err := s.DataAccess(ctx, "memory.read")
	if err != nil {
		return memory.ModelProfile{}, err
	}
	p, err := readModelProfile(ctx, s.db, id)
	if errors.Is(err, sql.ErrNoRows) {
		return memory.ModelProfile{}, model.ErrMismatch
	}
	if err != nil {
		return memory.ModelProfile{}, err
	}
	if err := a.Validate(ctx); err != nil {
		return memory.ModelProfile{}, err
	}
	return p, nil
}

func (s *Store) ModelProfiles(ctx context.Context, actor AuthorizationPrincipal) ([]memory.ModelProfile, error) {
	registry, err := s.ReadAuthorizationRegistry(ctx, actor)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, "SELECT profile_id FROM memory_model_profiles ORDER BY profile_id")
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
	profiles := builtinModelProfiles()
	for _, id := range ids {
		p, err := readModelProfile(ctx, s.db, id)
		if err != nil {
			return nil, err
		}
		profiles = append(profiles, p)
	}
	if err := s.ValidateAuthorization(ctx, actor, registry.AuthRevision); err != nil {
		return nil, err
	}
	return profiles, nil
}
