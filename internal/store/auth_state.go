package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"kbgo/internal/memory/policy"
)

// AuthState is a complete snapshot of the credential tables. The admin panel
// uses it to carry authentication data across a SQLite/MySQL backend switch:
// ExportAuthState reads the current database and ImportAuthState replaces the
// target database's rows in a single transaction.
//
// Token hashes are carried verbatim — no plaintext token exists in the store in
// the first place, and the hashes are exactly what Authenticate needs after the
// switch. Admin.PasswordHash is likewise copied as-is.
type AuthState struct {
	// Admin is nil when the source database has no admin account yet.
	Admin   *AdminAccount `json:"admin,omitempty"`
	Roles   []Role        `json:"roles"`
	Clients []Client      `json:"clients"`
	Audit   []AuditEntry  `json:"audit"`
	Memory  *MemoryState  `json:"memory,omitempty"`
}

type authStateClient struct {
	Client
	TokenHash string `json:"token_hash"`
}

type authStateJSON struct {
	Admin   *AdminAccount     `json:"admin,omitempty"`
	Roles   []Role            `json:"roles"`
	Clients []authStateClient `json:"clients"`
	Audit   []AuditEntry      `json:"audit"`
	Memory  *MemoryState      `json:"memory,omitempty"`
}

// Client's ordinary API serialization intentionally hides its token hash.
// Privileged offline backups need that hash to retain existing credentials.
func (s AuthState) MarshalJSON() ([]byte, error) {
	wire := authStateJSON{Admin: s.Admin, Roles: s.Roles, Audit: s.Audit, Memory: s.Memory, Clients: []authStateClient{}}
	for _, client := range s.Clients {
		wire.Clients = append(wire.Clients, authStateClient{client, client.TokenHash})
	}
	return json.Marshal(wire)
}

func (s *AuthState) UnmarshalJSON(raw []byte) error {
	var required struct {
		Clients []struct {
			QueryAuth *bool `json:"query_auth"`
		} `json:"clients"`
	}
	if err := json.Unmarshal(raw, &required); err != nil {
		return err
	}
	for _, client := range required.Clients {
		if client.QueryAuth == nil {
			return errors.New("backup client query_auth is missing")
		}
	}
	var wire authStateJSON
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&wire); err != nil {
		return err
	}
	if wire.Memory == nil {
		return errors.New("backup memory state is missing")
	}
	*s = AuthState{Admin: wire.Admin, Roles: wire.Roles, Audit: wire.Audit, Memory: wire.Memory, Clients: []Client{}}
	for _, client := range wire.Clients {
		if client.TokenHash == "" {
			return errors.New("backup client credential is missing")
		}
		client.Client.TokenHash = client.TokenHash
		s.Clients = append(s.Clients, client.Client)
	}
	return nil
}

const clientColumnsSQL = `SELECT id,name,token_prefix,token_hash,role,tools_allow,enabled,created_at,last_used_at,revoked_at,expires_at,COALESCE((SELECT enabled FROM client_query_auth WHERE client_id=clients.id),0) FROM clients`
const selectClientsSQL = clientColumnsSQL + ` ORDER BY created_at,id`

const insertClientSQL = `INSERT INTO clients(id,name,token_prefix,token_hash,role,tools_allow,enabled,created_at,last_used_at,revoked_at,expires_at)
	VALUES(?,?,?,?,?,?,?,?,?,?,?)`

const selectAuditSQL = `SELECT id,client_id,token_prefix,tool,args_summary,ok,error_code,duration_ms,waited_ms,created_at FROM audit ORDER BY id`

const insertAuditSQL = `INSERT INTO audit(id,client_id,token_prefix,tool,args_summary,ok,error_code,duration_ms,waited_ms,created_at)
	VALUES(?,?,?,?,?,?,?,?,?,?)`

// ExportAuthState reads custom roles, the admin account, all clients (including token hashes
// and timestamps) and the whole audit log. The read runs in one transaction so
// the returned state is internally consistent. A missing admin account is not
// an error: Admin is left nil so ImportAuthState can leave a target admin alone.
func (s *Store) ExportAuthState() (AuthState, error) {
	return s.ExportAuthStateContext(context.Background())
}

func (s *Store) ExportAuthStateContext(ctx context.Context) (AuthState, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return AuthState{}, fmt.Errorf("export auth state: %w", err)
	}
	defer tx.Rollback()

	state := AuthState{Roles: []Role{}, Clients: []Client{}, Audit: []AuditEntry{}}

	var account AdminAccount
	var passwordUpdatedAt int64
	err = tx.QueryRow(`SELECT username,password_hash,password_updated_at,session_version FROM admin_account WHERE id=1`).
		Scan(&account.Username, &account.PasswordHash, &passwordUpdatedAt, &account.SessionVersion)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		state.Admin = nil
	case err != nil:
		return AuthState{}, fmt.Errorf("export admin account: %w", err)
	default:
		account.PasswordUpdatedAt = time.Unix(0, passwordUpdatedAt).UTC()
		state.Admin = &account
	}

	roleRows, err := tx.Query("SELECT id,name,tools_allow,created_at FROM roles ORDER BY created_at,id")
	if err != nil {
		return AuthState{}, fmt.Errorf("export roles: %w", err)
	}
	for roleRows.Next() {
		role, err := scanRole(roleRows)
		if err != nil {
			roleRows.Close()
			return AuthState{}, fmt.Errorf("export role: %w", err)
		}
		state.Roles = append(state.Roles, role)
	}
	if err := roleRows.Err(); err != nil {
		roleRows.Close()
		return AuthState{}, fmt.Errorf("export roles: %w", err)
	}
	if err := roleRows.Close(); err != nil {
		return AuthState{}, fmt.Errorf("export roles: %w", err)
	}

	clientRows, err := tx.Query(selectClientsSQL)
	if err != nil {
		return AuthState{}, fmt.Errorf("export clients: %w", err)
	}
	for clientRows.Next() {
		client, err := scanClient(clientRows)
		if err != nil {
			clientRows.Close()
			return AuthState{}, fmt.Errorf("export client: %w", err)
		}
		state.Clients = append(state.Clients, client)
	}
	if err := clientRows.Err(); err != nil {
		clientRows.Close()
		return AuthState{}, fmt.Errorf("export clients: %w", err)
	}
	if err := clientRows.Close(); err != nil {
		return AuthState{}, fmt.Errorf("export clients: %w", err)
	}

	auditRows, err := tx.Query(selectAuditSQL)
	if err != nil {
		return AuthState{}, fmt.Errorf("export audit: %w", err)
	}
	for auditRows.Next() {
		entry, err := scanAuditEntry(auditRows)
		if err != nil {
			auditRows.Close()
			return AuthState{}, fmt.Errorf("export audit: %w", err)
		}
		state.Audit = append(state.Audit, entry)
	}
	if err := auditRows.Err(); err != nil {
		auditRows.Close()
		return AuthState{}, fmt.Errorf("export audit: %w", err)
	}
	if err := auditRows.Close(); err != nil {
		return AuthState{}, fmt.Errorf("export audit: %w", err)
	}

	state.Memory, err = exportMemoryState(ctx, tx)
	if err != nil {
		return AuthState{}, err
	}
	if err := tx.Commit(); err != nil {
		return AuthState{}, fmt.Errorf("export auth state: %w", err)
	}
	return state, nil
}

// ImportAuthState replaces the target database's custom roles, clients and audit rows with
// the supplied state and, when state.Admin is not nil, upserts the admin
// account with the imported session_version. Everything runs in one
// transaction: either the whole state is applied or nothing is.
//
// The admin upsert deliberately diverges from InitAdmin: it must not bump
// session_version, otherwise moving credentials between backends would log out
// the admin whose session was just migrated.
func (s *Store) ImportAuthState(state AuthState) error {
	return s.ImportAuthStateContext(context.Background(), state)
}

func (s *Store) ImportAuthStateContext(ctx context.Context, state AuthState) error {
	if state.Memory == nil {
		return errors.New("backup memory state is missing")
	}
	lease, err := s.acquire(ctx, "__authorization__")
	if err != nil {
		return err
	}
	defer lease.Release()
	ctx = lease.Context()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("import auth state: %w", err)
	}
	defer tx.Rollback()
	if _, err := s.lockAuthorization(context.Background(), tx); err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM memory_client_policy"); err != nil {
		return err
	}
	for _, table := range []string{"role_path_grants", "memory_role_policy"} {
		if _, err := tx.Exec("DELETE FROM "+table+" WHERE role_id NOT IN (?,?,?)", RoleAdmin, RoleEditor, RoleReadOnly); err != nil {
			return err
		}
	}

	if _, err := tx.Exec("DELETE FROM client_query_auth"); err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM clients"); err != nil {
		return fmt.Errorf("import auth state: clear clients: %w", err)
	}
	if _, err := tx.Exec("DELETE FROM roles"); err != nil {
		return fmt.Errorf("import auth state: clear roles: %w", err)
	}
	for _, role := range state.Roles {
		allow, err := json.Marshal(role.ToolsAllow)
		if err != nil {
			return fmt.Errorf("import auth state: encode role: %w", err)
		}
		if _, err := tx.Exec("INSERT INTO roles(id,name,tools_allow,created_at) VALUES(?,?,?,?)",
			role.ID, role.Name, string(allow), role.CreatedAt.UTC().UnixNano()); err != nil {
			return fmt.Errorf("import auth state: insert role: %w", err)
		}
		if err := storeRoleGrants(context.Background(), tx, role.ID, []policy.Grant{}, []string{}); err != nil {
			return err
		}
	}
	for _, client := range state.Clients {
		allow, err := json.Marshal(client.ToolsAllow)
		if err != nil {
			return fmt.Errorf("import auth state: encode client %q tools: %w", client.ID, err)
		}
		enabled := 0
		if client.Enabled {
			enabled = 1
		}
		if _, err := tx.Exec(insertClientSQL,
			client.ID, client.Name, client.TokenPrefix, client.TokenHash, client.Role, string(allow), enabled,
			client.CreatedAt.UTC().UnixNano(), nullableNano(client.LastUsedAt), nullableNano(client.RevokedAt), nullableNano(client.ExpiresAt),
		); err != nil {
			return fmt.Errorf("import auth state: insert client %q: %w", client.ID, err)
		}
		if err := storeClientBindings(context.Background(), tx, client.ID, []policy.Binding{}); err != nil {
			return err
		}
		if _, err := tx.Exec("INSERT INTO client_query_auth(client_id,enabled) VALUES(?,?)", client.ID, client.QueryAuth); err != nil {
			return err
		}
	}

	if _, err := tx.Exec("DELETE FROM audit"); err != nil {
		return fmt.Errorf("import auth state: clear audit: %w", err)
	}
	for _, entry := range state.Audit {
		if _, err := tx.Exec(insertAuditSQL,
			entry.ID, entry.ClientID, entry.TokenPrefix, entry.Tool, entry.ArgsSummary, entry.OK,
			entry.ErrorCode, entry.DurationMS, entry.WaitedMS, entry.CreatedAt.UTC().UnixNano(),
		); err != nil {
			return fmt.Errorf("import auth state: insert audit %q: %w", entry.Tool, err)
		}
	}

	if state.Admin != nil {
		if _, err := tx.Exec(s.dialect.upsertAdminStateSQL(),
			state.Admin.Username, state.Admin.PasswordHash,
			state.Admin.PasswordUpdatedAt.UTC().UnixNano(), state.Admin.SessionVersion,
		); err != nil {
			return fmt.Errorf("import auth state: upsert admin account: %w", err)
		}
	}
	if err := importMemoryState(context.Background(), tx, state.Memory); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("import auth state: %w", err)
	}
	return nil
}

// nullableNano converts an optional timestamp to the nullable int64 nanosecond
// representation shared by both schemas.
func nullableNano(value *time.Time) any {
	if value == nil {
		return nil
	}
	return value.UTC().UnixNano()
}
