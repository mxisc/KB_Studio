package httpapi

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"

	"kbgo/internal/store"
)

type roleRequest struct {
	Name       string   `json:"name"`
	ToolsAllow []string `json:"tools_allow"`
}

func decodeRole(w http.ResponseWriter, r *http.Request) (roleRequest, bool) {
	defer r.Body.Close()
	var input roleRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "invalid JSON body")
		return input, false
	}
	return input, true
}

func roleError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, sql.ErrNoRows):
		writeError(w, http.StatusNotFound, "NOT_FOUND", "角色不存在")
	case errors.Is(err, store.ErrBuiltinRole):
		writeError(w, http.StatusForbidden, "BUILTIN_ROLE", err.Error())
	case errors.Is(err, store.ErrRoleInUse):
		writeError(w, http.StatusConflict, "ROLE_IN_USE", err.Error())
	case errors.Is(err, store.ErrRoleNameConflict):
		writeError(w, http.StatusConflict, "CONFLICT", err.Error())
	case errors.Is(err, store.ErrInvalidRole):
		writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", err.Error())
	default:
		writeError(w, http.StatusInternalServerError, "INTERNAL", "角色操作失败")
	}
}

func (a *API) listRoles(w http.ResponseWriter, _ *http.Request, _ store.Client) {
	roles, err := a.db().ListRoles()
	if err != nil {
		roleError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"roles": roles, "tools": store.AvailableTools()})
}

func (a *API) createRole(w http.ResponseWriter, r *http.Request, _ store.Client) {
	input, ok := decodeRole(w, r)
	if !ok {
		return
	}
	role, err := a.db().CreateRole(input.Name, input.ToolsAllow)
	managementTarget(r, "role", role.ID, input.Name)
	if err != nil {
		roleError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, role)
}

func (a *API) updateRole(w http.ResponseWriter, r *http.Request, _ store.Client) {
	input, ok := decodeRole(w, r)
	if !ok {
		return
	}
	role, err := a.db().UpdateRole(r.PathValue("id"), input.Name, input.ToolsAllow)
	managementTarget(r, "role", r.PathValue("id"), input.Name)
	if err != nil {
		roleError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, role)
}

func (a *API) deleteRole(w http.ResponseWriter, r *http.Request, _ store.Client) {
	if err := a.db().DeleteRole(r.PathValue("id")); err != nil {
		roleError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
