package httpapi

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"
	"time"

	"kbgo/internal/memory"
	"kbgo/internal/store"
	"kbgo/internal/vault"
)

// Only explicit, non-content metadata is admitted into management audit rows.
type managementMetadata struct {
	ActorName  string   `json:"actor_name,omitempty"`
	ActorKind  string   `json:"actor_kind,omitempty"`
	TargetType string   `json:"target_type,omitempty"`
	TargetID   string   `json:"target_id,omitempty"`
	TargetName string   `json:"target_name,omitempty"`
	Sections   []string `json:"sections,omitempty"`
	Revision   uint64   `json:"revision,omitempty"`
}

type managementEvent struct {
	metadata managementMetadata
	clientID string
	action   string
	started  time.Time
	deferred bool
	released bool
}

type managementKey struct{}

func managementFrom(r *http.Request) *managementEvent {
	event, _ := r.Context().Value(managementKey{}).(*managementEvent)
	return event
}

func managementActor(r *http.Request, actor principal) {
	if event := managementFrom(r); event != nil {
		event.clientID = actor.Client.ID
		event.metadata.ActorName = actor.Client.Name
		event.metadata.ActorKind = actor.Kind
		if actor.Kind == "session" {
			event.metadata.ActorName = actor.Username
		}
	}
}

func managementTarget(r *http.Request, kind, id, name string) {
	if event := managementFrom(r); event != nil {
		event.metadata.TargetType, event.metadata.TargetID, event.metadata.TargetName = kind, id, name
	}
}

type managementResponse struct {
	header http.Header
	body   bytes.Buffer
	status int
	code   string
}

func (w *managementResponse) Header() http.Header { return w.header }
func (w *managementResponse) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}
func (w *managementResponse) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.body.Write(body)
}

func (w *managementResponse) auditResult(value any) {
	if envelope, ok := value.(map[string]any); ok {
		if failure, ok := envelope["error"].(map[string]string); ok {
			w.code = failure["code"]
		} else if code, ok := envelope["code"].(string); ok {
			w.code = code
		}
	}
}

var errManagementAudit = errors.New("management audit could not be saved")

func (a *API) writeManagement(event managementEvent, ok bool, code string) error {
	metadata, _ := json.Marshal(safeManagementMetadata(event.metadata))
	entry := store.AuditEntry{ClientID: event.clientID, Tool: event.action, ArgsSummary: string(metadata),
		OK: ok, ErrorCode: code, DurationMS: time.Since(event.started).Milliseconds()}
	db := a.db()
	if event.released && a.runtime != nil {
		_, state, release := a.runtime.Acquire(context.Background())
		defer release()
		db = state.Store
	}
	if db.WriteAudit(entry) != nil {
		return errManagementAudit
	}
	return nil
}

func (a *API) management(action, target string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		event := &managementEvent{action: action, started: time.Now(), metadata: managementMetadata{TargetType: target}}
		r = r.WithContext(context.WithValue(r.Context(), managementKey{}, event))
		managementTarget(r, target, r.PathValue("id"), "")
		if target == "rule" {
			if file, ok := vault.RuleFileByType(r.PathValue("type")); ok {
				event.metadata.TargetID = file.Type
			}
		}
		if target == "registry" {
			switch section := r.PathValue("section"); section {
			case "scopes", "profiles", "hosts", "egress", "grants", "bindings":
				event.action = "admin_registry_" + section + "_updated"
			}
		}
		if action == "admin_backup_action" {
			switch r.PathValue("action") {
			case "validate":
				event.action = "admin_backup_validated"
			case "restore":
				event.action = "admin_backup_restored"
			}
		}
		// These endpoints manage the session directly rather than withPrincipal.
		if target == "account" {
			if actor, err := a.authenticateSession(r); err == nil {
				managementActor(r, actor)
			} else if !a.authEnabled {
				managementActor(r, principal{Kind: "client", Client: store.Client{ID: "local", Name: "local"}})
			}
		}
		response := &managementResponse{header: make(http.Header)}
		next(response, r)
		if response.status == 0 {
			response.status = http.StatusOK
		}
		if !event.deferred && !(response.status == http.StatusUnauthorized && event.clientID == "") {
			code := response.code
			if response.status >= 400 && code == "" {
				code = "INTERNAL"
			}
			if err := a.writeManagement(*event, response.status < 400, code); err != nil {
				// Logout still clears the local browser cookie when auditing fails.
				for _, cookie := range response.header.Values("Set-Cookie") {
					w.Header().Add("Set-Cookie", cookie)
				}
				w.Header().Set("Cache-Control", "no-store")
				writeError(w, http.StatusServiceUnavailable, "AUDIT_FAILED", "管理操作审计保存失败")
				return
			}
		}
		for key, values := range response.header {
			w.Header()[key] = values
		}
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(response.status)
		_, _ = w.Write(response.body.Bytes())
	}
}

func safeManagementMetadata(value managementMetadata) managementMetadata {
	bounded := func(text string) string {
		text = strings.Map(func(r rune) rune {
			if r < 32 || r == 127 {
				return -1
			}
			return r
		}, text)
		runes := []rune(text)
		return string(runes[:min(len(runes), 128)])
	}
	value.ActorName, value.TargetName = bounded(value.ActorName), bounded(value.TargetName)
	switch value.ActorKind {
	case "session", "client":
	default:
		value.ActorKind = ""
	}
	switch value.TargetType {
	case "account", "client", "role", "config", "storage", "snapshot", "rule", "registry", "source", "note", "curation", "backup", "secret":
	default:
		value.TargetType, value.TargetID, value.TargetName = "", "", ""
	}
	validClient := func(id string) bool {
		b, err := hex.DecodeString(id)
		return err == nil && len(b) == 16 && id == strings.ToLower(id)
	}
	validRole := func(id string) bool {
		return id == store.RoleAdmin || id == store.RoleEditor || id == store.RoleReadOnly ||
			strings.HasPrefix(id, "custom_") && len(id) == 23 && func() bool {
				_, err := hex.DecodeString(id[7:])
				return err == nil
			}()
	}
	switch value.TargetType {
	case "client":
		if !validClient(value.TargetID) {
			value.TargetID = ""
		}
	case "role":
		if !validRole(value.TargetID) {
			value.TargetID = ""
		}
	case "registry":
		if memory.ID(value.TargetID).Validate() != nil && !validClient(value.TargetID) && !validRole(value.TargetID) {
			value.TargetID = ""
		}
	case "source":
		valid := strings.HasPrefix(value.TargetID, "source:") && len(value.TargetID) == 71
		if valid {
			_, err := hex.DecodeString(value.TargetID[7:])
			valid = err == nil && value.TargetID == strings.ToLower(value.TargetID)
		}
		if !valid {
			value.TargetID = ""
		}
	case "note", "curation", "backup":
		if memory.ID(value.TargetID).Validate() != nil {
			value.TargetID = ""
		}
	case "secret":
		if _, ok := secretNames[value.TargetID]; !ok {
			value.TargetID = ""
		}
	case "rule":
		_, valid := vault.RuleFileByType(value.TargetID)
		if !valid {
			value.TargetID = ""
		}
	default:
		value.TargetID = ""
	}
	sections := make(map[string]bool)
	for _, section := range value.Sections {
		switch section {
		case "server", "auth", "vault", "search", "watch", "embedding", "memory", "log", "storage", "snapshot":
			sections[section] = true
		}
	}
	value.Sections = nil
	for section := range sections {
		value.Sections = append(value.Sections, section)
	}
	sort.Strings(value.Sections)
	return value
}

func (a *API) managementExistingTarget(r *http.Request) {
	event := managementFrom(r)
	if event == nil || r.PathValue("id") == "" {
		return
	}
	switch event.metadata.TargetType {
	case "client":
		if clients, err := a.db().ListClients(); err == nil {
			for _, client := range clients {
				if client.ID == r.PathValue("id") || client.Name == r.PathValue("id") {
					managementTarget(r, "client", client.ID, client.Name)
					return
				}
			}
		}
	case "role":
		if roles, err := a.db().ListRoles(); err == nil {
			for _, role := range roles {
				if role.ID == r.PathValue("id") {
					managementTarget(r, "role", role.ID, role.Name)
					return
				}
			}
		}
	}
}
