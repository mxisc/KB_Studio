package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

const (
	RoleAdmin    = "admin"
	RoleEditor   = "editor"
	RoleReadOnly = "read-only"
)

var roleTools = map[string][]string{
	RoleReadOnly: {"read_note", "read_content", "list_directory", "search_notes", "build_context", "recent_activity"},
	RoleEditor:   {"read_note", "read_content", "list_directory", "search_notes", "build_context", "recent_activity", "write_note", "edit_note"},
}

type Client struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	TokenPrefix string     `json:"token_prefix"`
	Role        string     `json:"role"`
	ToolsAllow  []string   `json:"tools_allow,omitempty"`
	Enabled     bool       `json:"enabled"`
	QueryAuth   bool       `json:"query_auth"`
	CreatedAt   time.Time  `json:"created_at"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
	RevokedAt   *time.Time `json:"revoked_at,omitempty"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	TokenHash   string     `json:"-"`
}

type AuditEntry struct {
	ID          int64     `json:"id"`
	ClientID    string    `json:"client_id"`
	TokenPrefix string    `json:"token_prefix"`
	Tool        string    `json:"tool"`
	ArgsSummary string    `json:"args_summary"`
	OK          bool      `json:"ok"`
	ErrorCode   string    `json:"error_code,omitempty"`
	DurationMS  int64     `json:"duration_ms"`
	WaitedMS    int64     `json:"waited_ms"`
	CreatedAt   time.Time `json:"created_at"`
}

type AdminAccount struct {
	Username          string
	PasswordHash      string
	PasswordUpdatedAt time.Time
	SessionVersion    int64
}

const MinAdminPasswordLength = 10
const adminSHA256Prefix = "sha256$"

func adminPasswordDigest(password string) string {
	digest := sha256.Sum256([]byte(password))
	return hex.EncodeToString(digest[:])
}

func validAdminDigest(digest string) bool {
	decoded, err := hex.DecodeString(digest)
	return err == nil && len(decoded) == sha256.Size && digest == strings.ToLower(digest)
}

func hashAdminDigest(digest string) (string, error) {
	hash, err := hashSecret(digest)
	return adminSHA256Prefix + hash, err
}

var (
	ErrInvalidArgument = errors.New("invalid argument")
	ErrConflict        = errors.New("conflict")
)

func ValidRole(role string) bool {
	return role == RoleAdmin || role == RoleEditor || role == RoleReadOnly
}

func (c Client) Allows(tool string) bool {
	if !knownTool(tool) || (!ValidRole(c.Role) && !customRoleID(c.Role)) {
		return false
	}
	if (tool == "move_note" || tool == "delete_note") && (c.Role == RoleReadOnly || c.Role == RoleEditor) {
		return false
	}
	if len(c.ToolsAllow) > 0 {
		for _, candidate := range c.ToolsAllow {
			if candidate == tool {
				return true
			}
		}
		return false
	}
	if c.Role == RoleAdmin {
		return true
	}
	allowed := roleTools[c.Role]
	for _, candidate := range allowed {
		if candidate == tool {
			return true
		}
	}
	return false
}

func (s *Store) CreateClient(name, role string, toolsAllow []string, expiresAt *time.Time, queryAuth bool) (Client, string, error) {
	name = strings.TrimSpace(name)
	if name == "" || (!ValidRole(role) && !customRoleID(role)) {
		return Client{}, "", fmt.Errorf("%w: name and valid role are required", ErrInvalidArgument)
	}
	for _, tool := range toolsAllow {
		if !knownTool(tool) {
			return Client{}, "", fmt.Errorf("%w: unknown tool %q", ErrInvalidArgument, tool)
		}
		if role != RoleAdmin {
			baseOK := false
			for _, base := range roleTools[role] {
				if tool == base {
					baseOK = true
				}
			}
			if !baseOK {
				return Client{}, "", fmt.Errorf("%w: tool %q is outside role %q", ErrInvalidArgument, tool, role)
			}
		}
	}
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return Client{}, "", err
	}
	token := "kb_" + base64.RawURLEncoding.EncodeToString(tokenBytes)
	prefix := token[:8]
	hash, err := hashToken(token)
	if err != nil {
		return Client{}, "", err
	}
	idBytes := make([]byte, 16)
	if _, err := rand.Read(idBytes); err != nil {
		return Client{}, "", err
	}
	id := hex.EncodeToString(idBytes)
	lease, err := s.acquire(context.Background(), "__authorization__")
	if err != nil {
		return Client{}, "", err
	}
	defer lease.Release()
	tx, err := s.db.Begin()
	if err != nil {
		return Client{}, "", err
	}
	defer tx.Rollback()
	if _, err := s.lockAuthorization(context.Background(), tx); err != nil {
		return Client{}, "", err
	}
	if customRoleID(role) {
		if toolsAllow != nil {
			return Client{}, "", fmt.Errorf("%w: custom role permissions must be edited through role management", ErrInvalidArgument)
		}
		definition, err := s.roleForUpdate(tx, role)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return Client{}, "", fmt.Errorf("%w: role not found", ErrInvalidArgument)
			}
			return Client{}, "", err
		}
		toolsAllow = definition.ToolsAllow
	}
	var existingID string
	if err := tx.QueryRow("SELECT id FROM clients WHERE name=? LIMIT 1", name).Scan(&existingID); err == nil {
		return Client{}, "", fmt.Errorf("%w: client name already exists", ErrConflict)
	} else if !errors.Is(err, sql.ErrNoRows) {
		return Client{}, "", err
	}
	allowJSON, err := json.Marshal(toolsAllow)
	if err != nil {
		return Client{}, "", err
	}
	now := time.Now().UTC()
	var expires any
	if expiresAt != nil {
		expires = expiresAt.UTC().UnixNano()
	}
	_, err = tx.Exec(`INSERT INTO clients(id,name,token_prefix,token_hash,role,tools_allow,enabled,created_at,expires_at)
		VALUES(?,?,?,?,?,?,1,?,?)`, id, name, prefix, hash, role, string(allowJSON), now.UnixNano(), expires)
	if err != nil {
		return Client{}, "", err
	}
	if err := s.initializeClientBindings(context.Background(), tx, Client{ID: id, Role: role, ToolsAllow: toolsAllow}); err != nil {
		return Client{}, "", err
	}
	if _, err := tx.Exec("INSERT INTO client_query_auth(client_id,enabled) VALUES(?,?)", id, queryAuth); err != nil {
		return Client{}, "", err
	}
	if _, err := s.bumpAuthorization(context.Background(), tx); err != nil {
		return Client{}, "", err
	}
	if err := tx.Commit(); err != nil {
		return Client{}, "", err
	}
	return Client{ID: id, Name: name, TokenPrefix: prefix, Role: role, ToolsAllow: toolsAllow, Enabled: true, QueryAuth: queryAuth, CreatedAt: now, ExpiresAt: expiresAt}, token, nil
}

func (s *Store) Authenticate(token string) (Client, error) {
	return s.authenticate(token, false)
}

func (s *Store) FindClient(idOrName string) (Client, error) {
	return scanClient(s.db.QueryRow(clientColumnsSQL+" WHERE id=? OR name=? LIMIT 1", idOrName, idOrName))
}

// CheckClientToken validates a saved credential without recording MCP activity.
func (s *Store) CheckClientToken(id, token string) error {
	client, err := scanClient(s.db.QueryRow(clientColumnsSQL+" WHERE id=?", id))
	if err != nil {
		return err
	}
	if !client.Enabled || client.RevokedAt != nil || client.ExpiresAt != nil && !client.ExpiresAt.After(time.Now()) || !verifyToken(token, client.TokenHash) {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) AuthenticateQuery(token string) (Client, error) {
	return s.authenticate(token, true)
}

func (s *Store) authenticate(token string, query bool) (Client, error) {
	const prefixLength = 8
	if !strings.HasPrefix(token, "kb_") || len(token) < prefixLength {
		return Client{}, sql.ErrNoRows
	}
	rows, err := s.db.Query(clientColumnsSQL+` WHERE token_prefix=?`, token[:prefixLength])
	if err != nil {
		return Client{}, err
	}
	defer rows.Close()
	var authenticated *Client
	for rows.Next() {
		client, err := scanClient(rows)
		if err != nil {
			return Client{}, err
		}
		if !verifyToken(token, client.TokenHash) {
			continue
		}
		authenticated = &client
		break
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return Client{}, err
	}
	if err := rows.Close(); err != nil {
		return Client{}, err
	}
	if authenticated == nil || query && !authenticated.QueryAuth || !authenticated.Enabled || authenticated.RevokedAt != nil || authenticated.ExpiresAt != nil && !authenticated.ExpiresAt.After(time.Now()) {
		return Client{}, sql.ErrNoRows
	}
	now := time.Now().UTC()
	_, _ = s.db.Exec("UPDATE clients SET last_used_at=? WHERE id=?", now.UnixNano(), authenticated.ID)
	authenticated.LastUsedAt = &now
	return *authenticated, nil
}

func (s *Store) ListClients() ([]Client, error) {
	rows, err := s.db.Query(clientColumnsSQL + ` ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []Client{}
	for rows.Next() {
		client, err := scanClient(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, client)
	}
	return result, rows.Err()
}

func (s *Store) ClientCount() (int, error) {
	var count int
	err := s.db.QueryRow("SELECT COUNT(*) FROM clients WHERE enabled=1").Scan(&count)
	return count, err
}

func (s *Store) RevokeClient(idOrName string) error {
	lease, err := s.acquire(context.Background(), "__authorization__")
	if err != nil {
		return err
	}
	defer lease.Release()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := s.lockAuthorization(context.Background(), tx); err != nil {
		return err
	}
	result, err := tx.Exec("UPDATE clients SET enabled=0, revoked_at=? WHERE id=? OR name=?", time.Now().UTC().UnixNano(), idOrName, idOrName)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return sql.ErrNoRows
	}
	if _, err := s.bumpAuthorization(context.Background(), tx); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) WriteAudit(entry AuditEntry) error {
	_, err := s.db.Exec(`INSERT INTO audit(client_id,token_prefix,tool,args_summary,ok,error_code,duration_ms,waited_ms,created_at) VALUES(?,?,?,?,?,?,?,?,?)`, entry.ClientID, entry.TokenPrefix, entry.Tool, entry.ArgsSummary, entry.OK, entry.ErrorCode, entry.DurationMS, entry.WaitedMS, time.Now().UTC().UnixNano())
	return err
}

func (s *Store) ListAudit(limit int, clientID string) ([]AuditEntry, error) {
	return s.FilterAudit(limit, clientID, "", nil)
}

func (s *Store) FilterAudit(limit int, clientID, tool string, okFilter *bool) ([]AuditEntry, error) {
	return s.FilterAuditCategory(limit, clientID, tool, okFilter, "")
}

func (s *Store) FilterAuditCategory(limit int, clientID, tool string, okFilter *bool, category string) ([]AuditEntry, error) {
	if limit < 1 || limit > 200 {
		limit = 50
	}
	query := `SELECT id,client_id,token_prefix,tool,args_summary,ok,error_code,duration_ms,waited_ms,created_at FROM audit`
	args := []any{}
	conditions := make([]string, 0, 3)
	switch category {
	case "":
	case "login":
		conditions = append(conditions, "tool='admin_login'")
	case "calls":
		conditions = append(conditions, "SUBSTR(tool,1,6) <> 'admin_' AND tool <> 'settings_secret_revealed'")
	case "account":
		conditions = append(conditions, "(SUBSTR(tool,1,6) = 'admin_' AND tool <> 'admin_login' OR tool = 'settings_secret_revealed')")
	default:
		return nil, errors.New("invalid audit category")
	}
	if clientID != "" {
		conditions = append(conditions, "client_id=?")
		args = append(args, clientID)
	}
	if tool != "" {
		conditions = append(conditions, "tool=?")
		args = append(args, tool)
	}
	if okFilter != nil {
		conditions = append(conditions, "ok=?")
		args = append(args, *okFilter)
	}
	if len(conditions) > 0 {
		query += " WHERE " + strings.Join(conditions, " AND ")
	}
	query += " ORDER BY id DESC LIMIT ?"
	args = append(args, limit)
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []AuditEntry{}
	for rows.Next() {
		entry, err := scanAuditEntry(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, entry)
	}
	return result, rows.Err()
}

func scanAuditEntry(row rowScanner) (AuditEntry, error) {
	var entry AuditEntry
	var ok int
	var created int64
	if err := row.Scan(&entry.ID, &entry.ClientID, &entry.TokenPrefix, &entry.Tool, &entry.ArgsSummary, &ok, &entry.ErrorCode, &entry.DurationMS, &entry.WaitedMS, &created); err != nil {
		return AuditEntry{}, err
	}
	entry.OK = ok != 0
	entry.CreatedAt = time.Unix(0, created).UTC()
	return entry, nil
}

func (s *Store) ActiveAdminByID(id string) (Client, error) {
	row := s.db.QueryRow(clientColumnsSQL+` WHERE id=?`, id)
	client, err := scanClient(row)
	if err != nil {
		return Client{}, err
	}
	if client.Role != RoleAdmin || !client.Enabled || client.RevokedAt != nil || client.ExpiresAt != nil && !client.ExpiresAt.After(time.Now()) {
		return Client{}, sql.ErrNoRows
	}
	return client, nil
}

func (s *Store) AdminAccount() (AdminAccount, error) {
	var account AdminAccount
	var updatedAt int64
	err := s.db.QueryRow(`SELECT username,password_hash,password_updated_at,session_version FROM admin_account WHERE id=1`).Scan(
		&account.Username, &account.PasswordHash, &updatedAt, &account.SessionVersion,
	)
	if err != nil {
		return AdminAccount{}, err
	}
	account.PasswordUpdatedAt = time.Unix(0, updatedAt).UTC()
	return account, nil
}

func (s *Store) AuthenticateAdmin(username, password string) (AdminAccount, error) {
	return s.AuthenticateAdminDigest(username, adminPasswordDigest(password))
}

// HTTP accepts only the browser's SHA-256 digest.
func (s *Store) AuthenticateAdminDigest(username, digest string) (AdminAccount, error) {
	if !validAdminDigest(digest) {
		return AdminAccount{}, sql.ErrNoRows
	}
	account, err := s.AdminAccount()
	if err != nil || account.Username != username || !strings.HasPrefix(account.PasswordHash, adminSHA256Prefix) ||
		!verifySecret(digest, strings.TrimPrefix(account.PasswordHash, adminSHA256Prefix)) {
		return AdminAccount{}, sql.ErrNoRows
	}
	return account, nil
}

func (s *Store) InitAdmin(username, password string) (AdminAccount, error) {
	username = strings.TrimSpace(username)
	if username == "" {
		return AdminAccount{}, errors.New("username is required")
	}
	if utf8.RuneCountInString(password) < MinAdminPasswordLength {
		return AdminAccount{}, fmt.Errorf("password must be at least %d characters", MinAdminPasswordLength)
	}
	hash, err := hashAdminDigest(adminPasswordDigest(password))
	if err != nil {
		return AdminAccount{}, err
	}
	now := time.Now().UTC()
	lease, err := s.acquire(context.Background(), "__authorization__")
	if err != nil {
		return AdminAccount{}, err
	}
	defer lease.Release()
	tx, err := s.db.Begin()
	if err != nil {
		return AdminAccount{}, err
	}
	defer tx.Rollback()
	if _, err := s.lockAuthorization(context.Background(), tx); err != nil {
		return AdminAccount{}, err
	}
	_, err = tx.Exec(s.dialect.upsertAdminSQL(),
		username, hash, now.UnixNano())
	if err != nil {
		return AdminAccount{}, err
	}
	if _, err := s.bumpAuthorization(context.Background(), tx); err != nil {
		return AdminAccount{}, err
	}
	if err := tx.Commit(); err != nil {
		return AdminAccount{}, err
	}
	return s.AdminAccount()
}

func (s *Store) CreateAdminIfMissing(username, password string) (AdminAccount, bool, error) {
	if account, err := s.AdminAccount(); err == nil {
		return account, false, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return AdminAccount{}, false, err
	}
	account, err := s.InitAdmin(username, password)
	return account, err == nil, err
}

func (s *Store) ChangeAdminPassword(username, currentPassword, newPassword string) (AdminAccount, error) {
	if utf8.RuneCountInString(newPassword) < MinAdminPasswordLength {
		return AdminAccount{}, fmt.Errorf("%w: password must be at least %d characters", ErrInvalidArgument, MinAdminPasswordLength)
	}
	account, err := s.AuthenticateAdmin(username, currentPassword)
	if err != nil {
		return AdminAccount{}, sql.ErrNoRows
	}
	hash, err := hashAdminDigest(adminPasswordDigest(newPassword))
	if err != nil {
		return AdminAccount{}, err
	}
	return s.changeAdminVerifier(account, hash)
}

func (s *Store) ChangeAdminPasswordDigest(username, currentDigest, newDigest string) (AdminAccount, error) {
	if !validAdminDigest(newDigest) {
		return AdminAccount{}, fmt.Errorf("%w: new password must be a SHA-256 digest", ErrInvalidArgument)
	}
	account, err := s.AuthenticateAdminDigest(username, currentDigest)
	if err != nil {
		return AdminAccount{}, sql.ErrNoRows
	}
	hash, err := hashAdminDigest(newDigest)
	if err != nil {
		return AdminAccount{}, err
	}
	return s.changeAdminVerifier(account, hash)
}

func (s *Store) changeAdminVerifier(account AdminAccount, hash string) (AdminAccount, error) {
	now := time.Now().UTC()
	lease, err := s.acquire(context.Background(), "__authorization__")
	if err != nil {
		return AdminAccount{}, err
	}
	defer lease.Release()
	tx, err := s.db.Begin()
	if err != nil {
		return AdminAccount{}, err
	}
	defer tx.Rollback()
	if _, err := s.lockAuthorization(context.Background(), tx); err != nil {
		return AdminAccount{}, err
	}
	result, err := tx.Exec(`UPDATE admin_account SET password_hash=?,password_updated_at=?,session_version=session_version+1
		WHERE id=1 AND username=? AND session_version=?`, hash, now.UnixNano(), account.Username, account.SessionVersion)
	if err != nil {
		return AdminAccount{}, err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return AdminAccount{}, err
	}
	if changed != 1 {
		return AdminAccount{}, sql.ErrNoRows
	}
	if _, err := tx.Exec(`INSERT INTO audit(client_id,token_prefix,tool,args_summary,ok,error_code,duration_ms,waited_ms,created_at)
		VALUES(?,?,?,?,?,?,?,?,?)`, "admin-account", "", "admin_password_changed", "{}", true, "", 0, 0, now.UnixNano()); err != nil {
		return AdminAccount{}, err
	}
	if _, err := s.bumpAuthorization(context.Background(), tx); err != nil {
		return AdminAccount{}, err
	}
	if err := tx.Commit(); err != nil {
		return AdminAccount{}, err
	}
	account.PasswordHash = hash
	account.PasswordUpdatedAt = now
	account.SessionVersion++
	return account, nil
}

type rowScanner interface{ Scan(...any) error }

func scanClient(row rowScanner) (Client, error) {
	var client Client
	var allowJSON string
	var enabled int
	var created int64
	var lastUsed, revoked, expires sql.NullInt64
	err := row.Scan(&client.ID, &client.Name, &client.TokenPrefix, &client.TokenHash, &client.Role, &allowJSON, &enabled, &created, &lastUsed, &revoked, &expires, &client.QueryAuth)
	if err != nil {
		return Client{}, err
	}
	if err := json.Unmarshal([]byte(allowJSON), &client.ToolsAllow); err != nil {
		return Client{}, err
	}
	client.Enabled = enabled != 0
	client.CreatedAt = time.Unix(0, created).UTC()
	client.LastUsedAt = nullTime(lastUsed)
	client.RevokedAt = nullTime(revoked)
	client.ExpiresAt = nullTime(expires)
	return client, nil
}
func nullTime(value sql.NullInt64) *time.Time {
	if !value.Valid {
		return nil
	}
	result := time.Unix(0, value.Int64).UTC()
	return &result
}

func hashToken(token string) (string, error) {
	return hashSecret(token)
}

func hashSecret(secret string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	hash := argon2.IDKey([]byte(secret), salt, 1, 64*1024, 4, 32)
	return base64.RawStdEncoding.EncodeToString(salt) + "." + base64.RawStdEncoding.EncodeToString(hash), nil
}
func verifyToken(token, encoded string) bool {
	return verifySecret(token, encoded)
}

func verifySecret(secret, encoded string) bool {
	parts := strings.Split(encoded, ".")
	if len(parts) != 2 {
		return false
	}
	salt, e1 := base64.RawStdEncoding.DecodeString(parts[0])
	want, e2 := base64.RawStdEncoding.DecodeString(parts[1])
	if e1 != nil || e2 != nil || len(want) != 32 {
		return false
	}
	got := argon2.IDKey([]byte(secret), salt, 1, 64*1024, 4, 32)
	return subtle.ConstantTimeCompare(got, want) == 1
}
