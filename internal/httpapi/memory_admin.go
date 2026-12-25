package httpapi

import (
	"errors"
	"net/http"

	"kbgo/internal/knowledge"
	"kbgo/internal/memory"
	"kbgo/internal/memory/model"
	"kbgo/internal/memory/policy"
	"kbgo/internal/memory/source"
	live "kbgo/internal/runtime"
	"kbgo/internal/store"
)

func (a *API) memoryAdministrator(next func(http.ResponseWriter, *http.Request, principal)) http.HandlerFunc {
	return a.withPrincipal(func(w http.ResponseWriter, r *http.Request, actor principal) {
		w.Header().Set("Cache-Control", "no-store")
		if actor.Client.Role != store.RoleAdmin || r.Method != http.MethodGet && !hasCSRF(r) {
			writeError(w, http.StatusForbidden, "FORBIDDEN", "administrator and csrf required")
			return
		}
		next(w, r, actor)
	})
}

func (a *API) memoryActor(actor principal) (store.AuthorizationPrincipal, error) {
	if !a.authEnabled {
		return a.db().LocalPrincipal(a.baseConfig.Server.Addr, false)
	}
	if actor.Kind == "session" {
		return a.db().PrincipalForAdmin(actor.Account), nil
	}
	return a.db().PrincipalForClient(actor.Client), nil
}

func (a *API) memoryRegistry(w http.ResponseWriter, r *http.Request, actor principal) {
	p, err := a.memoryActor(actor)
	if err != nil {
		writeMemoryError(w, err)
		return
	}
	reg, err := a.db().ReadAuthorizationRegistry(r.Context(), p)
	if err != nil {
		writeMemoryError(w, err)
		return
	}
	scopes := []memory.Scope{}
	for _, scope := range reg.Scopes {
		scopes = append(scopes, scope)
	}
	profiles, err := a.db().ModelProfiles(r.Context(), p)
	if err != nil {
		writeMemoryError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"auth_revision": reg.AuthRevision, "scopes": scopes,
		"profiles": profiles, "local_scope": reg.LocalScopeID, "local_provider": reg.LocalProviderID,
		"providers": reg.Providers, "actions": policy.Actions(),
		"models": []string{"gpt-4-0314", "gpt-4-0613", "gpt-3.5-turbo-0125", "gpt-4-turbo-2024-04-09"}})
}

func (a *API) memoryFixedRules(w http.ResponseWriter, r *http.Request, _ principal) {
	result, err := a.db().RuleDocuments(r.Context())
	if err != nil {
		writeMemoryError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (a *API) memorySaveRule(w http.ResponseWriter, r *http.Request, actor principal) {
	var input struct {
		Content string `json:"content"`
		IfMatch string `json:"if_match"`
	}
	if !decodeMemoryBody(w, r, actor, &input, 512<<10) {
		return
	}
	result, err := a.db().SaveRule(r.Context(), r.PathValue("type"), input.Content, input.IfMatch)
	if err != nil {
		writeMemoryError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}
func (a *API) memoryResetRule(w http.ResponseWriter, r *http.Request, actor principal) {
	var input struct {
		IfMatch string `json:"if_match"`
	}
	if !decodeMemoryBody(w, r, actor, &input, 512<<10) {
		return
	}
	result, err := a.db().ResetRule(r.Context(), r.PathValue("type"), input.IfMatch)
	if err != nil {
		writeMemoryError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (a *API) memoryAdministration(w http.ResponseWriter, r *http.Request, _ principal) {
	result, err := a.db().MemoryAdministration(r.Context(), r.PathValue("section"), r.URL.Query().Get("after"))
	if err != nil {
		writeMemoryError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (a *API) memoryDiagnostics(w http.ResponseWriter, r *http.Request, _ principal) {
	result, err := a.db().MemoryDiagnostics(r.Context())
	if err != nil {
		writeMemoryError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (a *API) memoryRegistration(w http.ResponseWriter, r *http.Request, actor principal) {
	var input struct {
		IfMatch *int64 `json:"if_match"`
		Value   struct {
			ID        memory.ID                `json:"id,omitempty"`
			Name      string                   `json:"name,omitempty"`
			Model     string                   `json:"model,omitempty"`
			State     memory.RegistrationState `json:"state,omitempty"`
			Scope     *memory.Scope            `json:"scope,omitempty"`
			Host      *memory.HostRegistration `json:"host,omitempty"`
			Egress    *memory.EgressPolicy     `json:"egress,omitempty"`
			Grants    []policy.Grant           `json:"grants,omitempty"`
			Providers []string                 `json:"providers,omitempty"`
			Role      string                   `json:"role,omitempty"`
			Client    string                   `json:"client,omitempty"`
			Bindings  []policy.Binding         `json:"bindings,omitempty"`
		} `json:"value"`
	}
	if !decodeMemoryRequest(w, r, actor, &input) {
		return
	}
	if input.IfMatch == nil {
		writeMemoryError(w, source.ErrStale)
		return
	}
	p, err := a.memoryActor(actor)
	if err != nil {
		writeMemoryError(w, err)
		return
	}
	id := input.Value.ID
	if id == "" {
		id, err = memory.NewID()
	}
	revision := int64(0)
	resultID := string(id)
	v := input.Value
	if err == nil {
		switch r.PathValue("section") {
		case "scopes":
			if v.Scope == nil {
				err = memory.ErrArgument
				break
			}
			if v.Scope.ID == "" {
				v.Scope.ID = id
			}
			resultID = string(v.Scope.ID)
			managementTarget(r, "registry", resultID, v.Scope.Name)
			revision, err = a.db().RegisterScope(r.Context(), p, *input.IfMatch, *v.Scope)
		case "profiles":
			managementTarget(r, "registry", resultID, v.Name)
			window := int64(0)
			switch v.Model {
			case "gpt-4-0314", "gpt-4-0613":
				window = 8192
			case "gpt-3.5-turbo-0125":
				window = 16385
			case "gpt-4-turbo-2024-04-09":
				window = 128000
			default:
				err = memory.ErrArgument
			}
			if err == nil {
				profile := memory.ModelProfile{ProfileID: id, Name: v.Name, ModelID: v.Model, ModelRevision: v.Model,
					ContextWindow: window, State: v.State, Tokenizer: memory.TokenizerSpec{
						Kind: "pure-go", Implementation: model.Implementation, Version: model.Version, Encoding: model.Encoding,
						ResourcesSHA256: model.ResourcesSHA256, SpecialPolicy: "literal"},
					Rendering: memory.RenderingSpec{TemplateVersion: model.TemplateVersion, TemplateSHA256: model.TemplateSHA256(),
						CountScope: "service-block", AppendSeparator: "\n\n"}}
				revision, err = a.db().RegisterModelProfile(r.Context(), p, *input.IfMatch, profile)
			}
		case "hosts":
			if v.Host == nil {
				err = memory.ErrArgument
				break
			}
			if v.Host.HostID == "" {
				v.Host.HostID = id
			}
			resultID = string(v.Host.HostID)
			managementTarget(r, "registry", resultID, "")
			revision, err = a.db().RegisterHost(r.Context(), p, *input.IfMatch, *v.Host)
		case "egress":
			if v.Egress == nil {
				err = memory.ErrArgument
				break
			}
			if v.Egress.PolicyID == "" {
				v.Egress.PolicyID = id
			}
			resultID = string(v.Egress.PolicyID)
			managementTarget(r, "registry", resultID, "")
			revision, err = a.db().RegisterEgressPolicy(r.Context(), p, *input.IfMatch, *v.Egress)
		case "grants":
			resultID = v.Role
			managementTarget(r, "registry", resultID, "")
			revision, err = a.db().UpdateRoleGrants(r.Context(), p, *input.IfMatch, v.Role, v.Grants, v.Providers)
		case "bindings":
			resultID = v.Client
			managementTarget(r, "registry", resultID, "")
			revision, err = a.db().UpdateClientBindings(r.Context(), p, *input.IfMatch, v.Client, v.Bindings)
		default:
			err = memory.ErrArgument
		}
	}
	if err != nil {
		if errors.Is(err, policy.ErrStale) {
			err = source.ErrStale
		}
		writeMemoryError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": resultID, "auth_revision": revision})
}

func (a *API) memoryPlan(w http.ResponseWriter, r *http.Request, actor principal) {
	var input struct {
		Path    string               `json:"path"`
		ScopeID memory.ID            `json:"scope_id"`
		Kind    memory.KnowledgeKind `json:"kind"`
	}
	if !decodeMemoryRequest(w, r, actor, &input) {
		return
	}
	result, err := a.db().PlanKnowledge(r.Context(), input.Path, input.ScopeID, input.Kind)
	if err != nil {
		writeMemoryError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (a *API) memoryRegisterKnowledge(w http.ResponseWriter, r *http.Request, actor principal) {
	var plan store.KnowledgePlan
	if !decodeMemoryBody(w, r, actor, &plan, 9<<20) {
		return
	}
	result, err := a.db().RegisterKnowledge(r.Context(), plan)
	managementTarget(r, "source", result.SourceID, "")
	if err != nil {
		if result.OperationID != "" {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"code": "INDEX_RECOVERY_PENDING", "result": result})
			return
		}
		writeMemoryError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (a *API) memorySourceDetail(w http.ResponseWriter, r *http.Request, actor principal) {
	var input memory.RecordLink
	if !decodeMemoryRequest(w, r, actor, &input) {
		return
	}
	if r.PathValue("action") == "history" {
		result, err := a.db().History(r.Context(), input)
		if err != nil {
			writeMemoryError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, result)
		return
	}
	if r.PathValue("action") != "read" {
		writeMemoryError(w, memory.ErrArgument)
		return
	}
	result, err := a.db().KnowledgeSnapshot(r.Context(), input)
	if err != nil {
		writeMemoryError(w, err)
		return
	}
	record, err := memory.ParseRecord(result.Content)
	if err != nil {
		writeMemoryError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ref": result.VersionRef, "path": result.Path, "content": string(result.Content), "record": record})
}

func (a *API) memoryWriteKnowledge(w http.ResponseWriter, r *http.Request, actor principal) {
	var input struct {
		Path    string `json:"path"`
		Content string `json:"content"`
		IfMatch string `json:"if_match"`
	}
	if !decodeMemoryBody(w, r, actor, &input, 9<<20) {
		return
	}
	state := live.FromContext(r.Context())
	if state == nil {
		writeMemoryError(w, memory.ErrArgument)
		return
	}
	actorLabel := "web-admin"
	if actor.Account.Username != "" {
		actorLabel = "web-admin (" + actor.Account.Username + ")"
	}
	note, err := state.Service.WriteContext(knowledge.WithUpdatedBy(r.Context(), actorLabel), input.Path, input.Content, &input.IfMatch, false, 2000)
	if err != nil {
		if failure, ok := err.(*knowledge.Error); ok {
			writeError(w, failure.Status, failure.Code, failure.Code)
		} else {
			writeMemoryError(w, err)
		}
		return
	}
	if record, err := memory.ParseRecord(note.Content); err == nil {
		managementTarget(r, "note", string(record.RecordID), "")
	}
	writeJSON(w, http.StatusOK, map[string]any{"version": note.Checksum})
}

func (a *API) memoryBackups(w http.ResponseWriter, r *http.Request, actor principal) {
	if a.runtime == nil {
		writeError(w, http.StatusServiceUnavailable, "BACKUP_UNAVAILABLE", "runtime required")
		return
	}
	if r.Method == http.MethodGet {
		items, err := a.runtime.Backups(r.Context())
		if err != nil {
			writeError(w, 503, "BACKUP_FAILED", "backup listing failed")
			return
		}
		writeJSON(w, 200, map[string]any{"items": items})
		return
	}
	var input struct{}
	if !decodeMemoryRequest(w, r, actor, &input) {
		return
	}
	result, err := a.runtime.CreateBackup(r.Context())
	if err != nil {
		writeError(w, 503, "BACKUP_FAILED", "backup could not be completed")
		return
	}
	managementTarget(r, "backup", string(result.ID), "")
	writeJSON(w, 201, result)
}

func (a *API) memoryBackupAction(w http.ResponseWriter, r *http.Request, actor principal) {
	if a.runtime == nil {
		writeError(w, 503, "BACKUP_UNAVAILABLE", "runtime required")
		return
	}
	var input struct{}
	if !decodeMemoryRequest(w, r, actor, &input) {
		return
	}
	id := memory.ID(r.PathValue("id"))
	if id.Validate() != nil {
		writeMemoryError(w, memory.ErrArgument)
		return
	}
	switch r.PathValue("action") {
	case "validate":
		result, err := a.runtime.ValidateBackup(r.Context(), id)
		if err != nil {
			writeError(w, 409, "BACKUP_INVALID", "backup validation failed")
			return
		}
		writeJSON(w, 200, result)
	case "restore":
		path, err := a.runtime.RestoreBackup(r.Context(), id)
		if err != nil {
			writeError(w, 409, "RESTORE_FAILED", "isolated restore failed")
			return
		}
		writeJSON(w, 201, map[string]any{"data_dir": path, "state": "offline", "backend": "sqlite"})
	default:
		writeMemoryError(w, memory.ErrArgument)
	}
}
