package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

var (
	ErrBuiltinRole      = errors.New("内置角色不能修改或删除")
	ErrRoleInUse        = errors.New("角色正在使用，请先删除使用该角色的客户端")
	ErrRoleNameConflict = errors.New("角色名称已存在")
	ErrInvalidRole      = errors.New("无效的角色")
)

var availableTools = []string{
	"read_note", "read_content", "list_directory", "search_notes", "build_context", "recent_activity",
	"write_note", "edit_note", "move_note", "delete_note",
}

type Role struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Builtin     bool      `json:"builtin"`
	ToolsAllow  []string  `json:"tools_allow"`
	ClientCount int       `json:"client_count"`
	CreatedAt   time.Time `json:"created_at,omitempty"`
}

func AvailableTools() []string { return append([]string{}, availableTools...) }

func builtinRoles() []Role {
	return []Role{
		{ID: RoleReadOnly, Name: "只读", Builtin: true, ToolsAllow: append([]string{}, roleTools[RoleReadOnly]...)},
		{ID: RoleEditor, Name: "编辑者", Builtin: true, ToolsAllow: append([]string{}, roleTools[RoleEditor]...)},
		{ID: RoleAdmin, Name: "管理员", Builtin: true, ToolsAllow: AvailableTools()},
	}
}

func knownTool(tool string) bool {
	for _, candidate := range availableTools {
		if tool == candidate {
			return true
		}
	}
	return false
}

func customRoleID(id string) bool {
	if !strings.HasPrefix(id, "custom_") || len(id) != 23 {
		return false
	}
	_, err := hex.DecodeString(id[7:])
	return err == nil
}

func normalizeRole(name string, tools []string) (string, []string, error) {
	name = strings.TrimSpace(name)
	if name == "" || utf8.RuneCountInString(name) > 80 {
		return "", nil, fmt.Errorf("%w: 角色名称应为 1–80 个字符", ErrInvalidRole)
	}
	for _, role := range builtinRoles() {
		if strings.EqualFold(name, role.Name) || strings.EqualFold(name, role.ID) {
			return "", nil, ErrRoleNameConflict
		}
	}
	selected := make(map[string]bool, len(tools))
	for _, tool := range tools {
		if !knownTool(tool) {
			return "", nil, fmt.Errorf("%w: 未知工具 %q", ErrInvalidRole, tool)
		}
		selected[tool] = true
	}
	normalized := []string{}
	for _, tool := range availableTools {
		if selected[tool] {
			normalized = append(normalized, tool)
		}
	}
	return name, normalized, nil
}

func scanRole(row rowScanner) (Role, error) {
	var role Role
	var tools string
	var created int64
	if err := row.Scan(&role.ID, &role.Name, &tools, &created); err != nil {
		return Role{}, err
	}
	if err := json.Unmarshal([]byte(tools), &role.ToolsAllow); err != nil {
		return Role{}, err
	}
	role.CreatedAt = time.Unix(0, created).UTC()
	return role, nil
}

// Lock the definition during client creation, updates and deletion so a client
// cannot retain permissions from a deleted or concurrently changed role.
func (s *Store) roleForUpdate(tx *sql.Tx, id string) (Role, error) {
	query := "SELECT id,name,tools_allow,created_at FROM roles WHERE id=?"
	if s.Backend() == "mysql" {
		query += " FOR UPDATE"
	}
	return scanRole(tx.QueryRow(query, id))
}

func (s *Store) ListRoles() ([]Role, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	roles := builtinRoles()
	rows, err := tx.Query("SELECT id,name,tools_allow,created_at FROM roles ORDER BY created_at,id")
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		role, err := scanRole(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		roles = append(roles, role)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	for i := range roles {
		if err := tx.QueryRow("SELECT COUNT(*) FROM clients WHERE role=? AND enabled=1", roles[i].ID).Scan(&roles[i].ClientCount); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return roles, nil
}

func roleWriteError(err error) error {
	if err != nil && (isMySQLCode(err, 1062) || strings.Contains(strings.ToLower(err.Error()), "unique constraint")) {
		return ErrRoleNameConflict
	}
	return err
}

func (s *Store) CreateRole(name string, tools []string) (Role, error) {
	name, tools, err := normalizeRole(name, tools)
	if err != nil {
		return Role{}, err
	}
	id := make([]byte, 8)
	if _, err := rand.Read(id); err != nil {
		return Role{}, err
	}
	role := Role{ID: "custom_" + hex.EncodeToString(id), Name: name, ToolsAllow: tools, CreatedAt: time.Now().UTC()}
	encoded, _ := json.Marshal(tools)
	lease, err := s.acquire(context.Background(), "__authorization__")
	if err != nil {
		return Role{}, err
	}
	defer lease.Release()
	tx, err := s.db.Begin()
	if err != nil {
		return Role{}, err
	}
	defer tx.Rollback()
	if _, err := s.lockAuthorization(context.Background(), tx); err != nil {
		return Role{}, err
	}
	if _, err := tx.Exec("INSERT INTO roles(id,name,tools_allow,created_at) VALUES(?,?,?,?)", role.ID, name, string(encoded), role.CreatedAt.UnixNano()); err != nil {
		return Role{}, roleWriteError(err)
	}
	if err := s.initializeRoleGrants(context.Background(), tx, role); err != nil {
		return Role{}, err
	}
	if _, err := s.bumpAuthorization(context.Background(), tx); err != nil {
		return Role{}, err
	}
	if err := tx.Commit(); err != nil {
		return Role{}, err
	}
	return role, nil
}

func (s *Store) UpdateRole(id, name string, tools []string) (Role, error) {
	if ValidRole(id) {
		return Role{}, ErrBuiltinRole
	}
	name, tools, err := normalizeRole(name, tools)
	if err != nil {
		return Role{}, err
	}
	lease, err := s.acquire(context.Background(), "__authorization__")
	if err != nil {
		return Role{}, err
	}
	defer lease.Release()
	tx, err := s.db.Begin()
	if err != nil {
		return Role{}, err
	}
	defer tx.Rollback()
	if _, err := s.lockAuthorization(context.Background(), tx); err != nil {
		return Role{}, err
	}
	role, err := s.roleForUpdate(tx, id)
	if err != nil {
		return Role{}, err
	}
	next := role
	next.Name, next.ToolsAllow = name, tools
	if err := s.syncRolePermissions(context.Background(), tx, role, next); err != nil {
		return Role{}, err
	}
	encoded, _ := json.Marshal(tools)
	if _, err := tx.Exec("UPDATE roles SET name=?,tools_allow=? WHERE id=?", name, string(encoded), id); err != nil {
		return Role{}, roleWriteError(err)
	}
	if _, err := tx.Exec("UPDATE clients SET tools_allow=? WHERE role=?", string(encoded), id); err != nil {
		return Role{}, err
	}
	if _, err := s.bumpAuthorization(context.Background(), tx); err != nil {
		return Role{}, err
	}
	if err := tx.Commit(); err != nil {
		return Role{}, err
	}
	return next, nil
}

func (s *Store) DeleteRole(id string) error {
	if ValidRole(id) {
		return ErrBuiltinRole
	}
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
	if _, err := s.roleForUpdate(tx, id); err != nil {
		return err
	}
	var count int
	if err := tx.QueryRow("SELECT COUNT(*) FROM clients WHERE role=? AND enabled=1", id).Scan(&count); err != nil {
		return err
	}
	if count > 0 {
		return ErrRoleInUse
	}
	if _, err := tx.Exec("DELETE FROM roles WHERE id=?", id); err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM role_path_grants WHERE role_id=?", id); err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM memory_role_policy WHERE role_id=?", id); err != nil {
		return err
	}
	if _, err := s.bumpAuthorization(context.Background(), tx); err != nil {
		return err
	}
	return tx.Commit()
}
