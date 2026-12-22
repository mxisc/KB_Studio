package store

import (
	"context"
	"database/sql"
	"time"

	"kbgo/internal/memory/policy"
)

func memoryAdministrator(ctx context.Context) (AuthorizationPrincipal, error) {
	p, ok := ctx.Value(authorizationKey{}).(AuthorizationPrincipal)
	if !ok || p.kind != "admin" && p.kind != "local" {
		return AuthorizationPrincipal{}, policy.ErrForbidden
	}
	return p, nil
}

type MemoryAdminPage struct {
	Items        []map[string]any `json:"items"`
	Next         string           `json:"next,omitempty"`
	AuthRevision int64            `json:"auth_revision"`
}

// MemoryAdminPage exposes a bounded control-plane projection. It never trusts
// request-supplied table/column names, and validates the current admin identity
// again before delivery. Knowledge bodies are fetched through versioned reads.
func (s *Store) MemoryAdministration(ctx context.Context, section, after string) (MemoryAdminPage, error) {
	p, err := memoryAdministrator(ctx)
	if err != nil {
		return MemoryAdminPage{}, err
	}
	reg, err := s.ReadAuthorizationRegistry(ctx, p)
	if err != nil {
		return MemoryAdminPage{}, err
	}
	type listing struct{ query, key string }
	lists := map[string]listing{
		"sources": {`SELECT s.source_id AS id,s.provider_id,s.record_id,s.scope_id,s.path,s.kind,s.status,s.fresh_state,s.lifecycle,s.version,s.content_sha256,s.valid_from,s.valid_until,
			(SELECT c.control_json FROM memory_curations c WHERE c.target_source_id=s.source_id AND c.kind='verification' AND c.state='active' LIMIT 1) AS verification_control
			FROM memory_sources s WHERE s.source_id>? ORDER BY s.source_id LIMIT 101`, "id"},
		"topics": {`SELECT topic_id AS id,title,scope_id FROM memory_topics
			WHERE topic_id>? ORDER BY topic_id LIMIT 101`, "id"},

		"rules": {`SELECT r.rule_id AS id,r.kind,r.scope_id,r.required,r.valid_from,r.valid_until,c.control_json,s.path,s.version
			FROM memory_agent_rules r JOIN memory_curations c ON c.record_id=r.rule_id JOIN memory_sources s ON s.source_id=c.source_id
			WHERE r.rule_id>? ORDER BY r.rule_id LIMIT 101`, "id"},
		"profiles": {`SELECT profile_id AS id,name,model_id,model_revision,context_window,state,fingerprint,tokenizer_json,rendering_json,registration_json
			FROM memory_model_profiles WHERE profile_id>? ORDER BY profile_id LIMIT 101`, "id"},
		"hosts": {`SELECT host_id AS id,client_id,state,profile_bindings_json,capabilities_json,rule_placements_json,registration_json
			FROM memory_host_registrations WHERE host_id>? ORDER BY host_id LIMIT 101`, "id"},
		"endpoints": {`SELECT endpoint_id AS id,url,state,credential_ref,registration_json
			FROM memory_endpoints WHERE endpoint_id>? ORDER BY endpoint_id LIMIT 101`, "id"},
		"egress": {`SELECT policy_id AS id,scope_id,include_descendants,mode,endpoint_refs_json,purposes_json,local_tokenizer_required,registration_json
			FROM memory_egress_policies WHERE policy_id>? ORDER BY policy_id LIMIT 101`, "id"},
		"grants": {`SELECT grant_id AS id,role_id,path_prefix,action,effect
			FROM role_path_grants WHERE grant_id>? ORDER BY grant_id LIMIT 101`, "id"},
		"roleproviders": {`SELECT role_id AS id,providers_json FROM memory_role_policy WHERE role_id>? ORDER BY role_id LIMIT 101`, "id"},
		"bindings": {`SELECT p.client_id AS id,c.name,c.role,p.bindings_json FROM memory_client_policy p
			JOIN clients c ON c.id=p.client_id WHERE p.client_id>? ORDER BY p.client_id LIMIT 101`, "id"},
	}
	spec, ok := lists[section]
	if !ok || len(after) > 128 {
		return MemoryAdminPage{}, policy.ErrInvalid
	}
	rows, err := s.db.QueryContext(ctx, spec.query, after)
	if err != nil {
		return MemoryAdminPage{}, err
	}
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil {
		return MemoryAdminPage{}, err
	}
	result := MemoryAdminPage{Items: []map[string]any{}, AuthRevision: reg.AuthRevision}
	for rows.Next() {
		values, refs := make([]any, len(columns)), make([]any, len(columns))
		for i := range refs {
			refs[i] = &values[i]
		}
		if err := rows.Scan(refs...); err != nil {
			return MemoryAdminPage{}, err
		}
		item := map[string]any{}
		for i, key := range columns {
			if raw, ok := values[i].([]byte); ok {
				values[i] = string(raw)
			}
			item[key] = values[i]
		}
		if len(result.Items) == 100 {
			result.Next, _ = result.Items[99][spec.key].(string)
			break
		}
		result.Items = append(result.Items, item)
	}
	err = rows.Err()
	rows.Close() // single-connection SQLite must release this before validation
	if err != nil {
		return MemoryAdminPage{}, err
	}
	if err := s.ValidateAuthorization(ctx, p, reg.AuthRevision); err != nil {
		return MemoryAdminPage{}, err
	}
	return result, nil
}

// MemoryDiagnostics deliberately contains counts and enumerations only.
// Paths, bodies, endpoints, principals and topic labels are absent.
func (s *Store) MemoryDiagnostics(ctx context.Context) (map[string]any, error) {
	p, err := memoryAdministrator(ctx)
	if err != nil {
		return nil, err
	}
	reg, err := s.ReadAuthorizationRegistry(ctx, p)
	if err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	result := map[string]any{"backend": s.Backend(), "auth_revision": reg.AuthRevision, "observed_at": time.Now().UTC()}
	for _, group := range []struct{ name, query string }{
		{"sources", "SELECT fresh_state,COUNT(*) FROM memory_sources GROUP BY fresh_state"},
	} {
		rows, err := tx.QueryContext(ctx, group.query)
		if err != nil {
			return nil, err
		}
		counts := map[string]int64{}
		for rows.Next() {
			var state string
			var count int64
			if err := rows.Scan(&state, &count); err != nil {
				rows.Close()
				return nil, err
			}
			counts[state] = count
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
		result[group.name] = counts
	}
	for _, stat := range []struct{ name, query string }{
		{"source_events", "SELECT COUNT(*) FROM memory_source_events"},
	} {
		var value sql.NullInt64
		if err := tx.QueryRowContext(ctx, stat.query).Scan(&value); err != nil {
			return nil, err
		}
		n := value.Int64
		result[stat.name] = n
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	if err := s.ValidateAuthorization(ctx, p, reg.AuthRevision); err != nil {
		return nil, err
	}
	result["requests"] = s.memoryMetrics.snapshot()
	return result, nil
}
