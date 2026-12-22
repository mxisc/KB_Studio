package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync/atomic"

	"kbgo/internal/config"
	live "kbgo/internal/runtime"
	"kbgo/internal/settings"
	"kbgo/internal/store"
)

type publicConfig struct {
	Server    config.Server    `json:"server"`
	Auth      publicAuth       `json:"auth"`
	Storage   publicStorage    `json:"storage"`
	Vault     config.Vault     `json:"vault"`
	Search    config.Search    `json:"search"`
	Watch     config.Watch     `json:"watch"`
	Snapshot  config.Snapshot  `json:"snapshot"`
	Embedding config.Embedding `json:"embedding"`
	Memory    config.Memory    `json:"memory"`
	Log       config.Log       `json:"log"`
}

type publicAuth struct {
	Enabled bool `json:"enabled"`
}

type publicStorage struct {
	Backend string       `json:"backend"`
	DBPath  string       `json:"db_path"`
	MySQL   config.MySQL `json:"mysql"`
}

type configSettingsResponse struct {
	Config        publicConfig                   `json:"config"`
	Secrets       map[string]settings.SecretView `json:"secrets"`
	SettingsPath  string                         `json:"settings_path"`
	Runtime       *live.Status                   `json:"runtime,omitempty"`
	SearchOptions []string                       `json:"search_options,omitempty"`
}

func (a *API) getConfigSettings(w http.ResponseWriter, _ *http.Request, _ store.Client) {
	w.Header().Set("Cache-Control", "no-store")
	payload, err := a.configSettingsPayload()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "读取配置失败")
		return
	}
	writeJSON(w, http.StatusOK, payload)
}

func (a *API) configSettingsPayload() (configSettingsResponse, error) {
	effective := a.runtime.Current().Config
	views, err := settings.LoadSecretViewsWithConfig(a.settingsPath, effective)
	if err != nil {
		return configSettingsResponse{}, err
	}
	live := effective
	if a.snapshot != nil {
		live.Snapshot = a.snapshot.Config()
	}
	payload := configSettingsResponse{
		Config: publicConfig{
			Server: live.Server, Auth: publicAuth{Enabled: live.Auth.Enabled},
			Storage: publicStorage{Backend: live.Storage.Backend, DBPath: live.Storage.DBPath, MySQL: live.Storage.MySQL},
			Vault:   live.Vault, Search: live.Search, Watch: live.Watch, Snapshot: live.Snapshot,
			Embedding: live.Embedding, Memory: live.Memory, Log: live.Log,
		},
		Secrets:      views,
		SettingsPath: a.settingsPath,
	}
	status := a.runtime.Status()
	payload.Runtime = &status
	payload.SearchOptions = a.runtime.Current().Store.Tokenizers()
	return payload, nil
}

type configUpdateRequest struct {
	Config  configUpdate      `json:"config"`
	Secrets map[string]string `json:"secrets,omitempty"`
	IfMatch *uint64           `json:"if_match,omitempty"`
}

type configUpdate struct {
	Server    *config.Server    `json:"server,omitempty"`
	Auth      *publicAuth       `json:"auth,omitempty"`
	Vault     *config.Vault     `json:"vault,omitempty"`
	Search    *config.Search    `json:"search,omitempty"`
	Watch     *config.Watch     `json:"watch,omitempty"`
	Embedding *config.Embedding `json:"embedding,omitempty"`
	Memory    *config.Memory    `json:"memory,omitempty"`
	Log       *config.Log       `json:"log,omitempty"`
	Storage   json.RawMessage   `json:"storage,omitempty"`
	Snapshot  json.RawMessage   `json:"snapshot,omitempty"`
}

func (a *API) updateConfigSettings(w http.ResponseWriter, r *http.Request, _ store.Client) {
	w.Header().Set("Cache-Control", "no-store")
	defer r.Body.Close()
	var input configUpdateRequest
	if err := decodeStrict(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "请求 JSON 无效")
		return
	}
	if input.Config.Storage != nil || input.Config.Snapshot != nil {
		writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "storage 和 snapshot 请分别使用 PUT /api/settings/storage 或 PUT /api/settings/snapshot")
		return
	}
	if !validateSecretChanges(w, input.Secrets, settings.EmbeddingAPIKeySecret) {
		return
	}
	if _, present := input.Secrets[settings.EmbeddingAPIKeySecret]; present && input.Config.Embedding == nil {
		writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "密钥须与 Embedding 配置一起保存")
		return
	}
	sections := make(map[string]any)
	if input.Config.Server != nil {
		sections["server"] = *input.Config.Server
	}
	if input.Config.Auth != nil {
		sections["auth"] = config.Auth{Enabled: input.Config.Auth.Enabled}
	}
	if input.Config.Vault != nil {
		sections["vault"] = *input.Config.Vault
	}
	if input.Config.Search != nil {
		sections["search"] = *input.Config.Search
	}
	if input.Config.Watch != nil {
		sections["watch"] = *input.Config.Watch
	}
	if input.Config.Embedding != nil {
		sections["embedding"] = *input.Config.Embedding
	}
	if input.Config.Memory != nil {
		sections["memory"] = *input.Config.Memory
	}
	if input.Config.Log != nil {
		sections["log"] = *input.Config.Log
	}
	a.submitRuntime(w, r, live.Change{Sections: sections, Secrets: input.Secrets, IfMatch: input.IfMatch})
}

func (a *API) submitRuntime(w http.ResponseWriter, r *http.Request, change live.Change) {
	var completed atomic.Bool
	event := managementFrom(r)
	if event != nil {
		event.metadata.Sections = nil
		for section := range change.Sections {
			event.metadata.Sections = append(event.metadata.Sections, section)
		}
		event.deferred, event.released = true, true
		captured := *event
		captured.metadata = safeManagementMetadata(event.metadata)
		change.OnComplete = func(status live.Status, applyErr error) error {
			completed.Store(true)
			captured.metadata.Revision = status.TargetVersion
			code := ""
			if applyErr != nil {
				code = "CONFIG_APPLY_FAILED"
			}
			return a.writeManagement(captured, applyErr == nil, code)
		}
	}
	// Authentication has completed against the pinned state. No subsequent
	// operation in this endpoint uses the old database.
	live.Release(r.Context())
	submitted, err := a.runtime.Submit(change)
	if err != nil {
		if event != nil && !completed.Load() {
			event.deferred = false
		}
		status, code, message := http.StatusBadRequest, "INVALID_ARGUMENT", "配置应用失败"
		switch {
		case errors.Is(err, errManagementAudit):
			status, code, message = http.StatusServiceUnavailable, "AUDIT_FAILED", "管理操作审计保存失败"
		case errors.Is(err, settings.ErrStaleVersion):
			status, code, message = http.StatusConflict, "STALE_VERSION", "配置已更新，请重新加载"
		case errors.Is(err, live.ErrBusy):
			status, code, message = http.StatusLocked, "LOCK_TIMEOUT", "配置应用中，请稍后保存"
		default:
			// Driver and URL errors may carry private connection details.
			if a.runtime.Status().State != "failed" {
				message = err.Error()
			}
		}
		writeError(w, status, code, message)
		return
	}
	if submitted.State == "failed" {
		writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "配置应用失败")
		return
	}
	payload, err := a.configSettingsPayload()
	if err != nil {
		writeError(w, 500, "INTERNAL", "读取配置失败")
		return
	}
	status := http.StatusOK
	if submitted.State == "applying" {
		status = http.StatusAccepted
	}
	writeJSON(w, status, payload)
}

func decodeStrict(w http.ResponseWriter, r *http.Request, target any) error {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("multiple JSON values")
	}
	return nil
}
