package httpapi

import (
	"net/http"

	"kbgo/internal/config"
	live "kbgo/internal/runtime"
	"kbgo/internal/settings"
	"kbgo/internal/snapshot"
	"kbgo/internal/store"
)

// snapshotSettings is the payload returned by both GET and PUT on
// /api/settings/snapshot. It intentionally exposes only configuration (which
// never contains secrets: private keys and tokens are referenced by env
// variable or path) plus the live runtime status.
type snapshotSettings struct {
	Config       config.Snapshot `json:"config"`
	Status       snapshot.Status `json:"status"`
	SettingsPath string          `json:"settings_path"`
}

func (a *API) getSnapshotSettings(w http.ResponseWriter, _ *http.Request, _ store.Client) {
	if a.snapshot == nil {
		writeError(w, http.StatusConflict, "SNAPSHOT_DISABLED", "snapshot manager is not configured")
		return
	}
	writeJSON(w, http.StatusOK, a.snapshotSettingsPayload())
}

func (a *API) updateSnapshotSettings(w http.ResponseWriter, r *http.Request, _ store.Client) {
	if a.snapshot == nil {
		writeError(w, http.StatusConflict, "SNAPSHOT_DISABLED", "snapshot manager is not configured")
		return
	}
	defer r.Body.Close()
	var input struct {
		Config  config.Snapshot   `json:"config"`
		Secrets map[string]string `json:"secrets,omitempty"`
		IfMatch *uint64           `json:"if_match,omitempty"`
	}
	if err := decodeStrict(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "invalid JSON body")
		return
	}
	if !validateSecretChanges(w, input.Secrets, settings.SnapshotTokenSecret) {
		return
	}
	if err := input.Config.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", err.Error())
		return
	}
	a.submitRuntime(w, r, live.Change{Sections: map[string]any{"snapshot": input.Config}, Secrets: input.Secrets, IfMatch: input.IfMatch})
}

func (a *API) snapshotSettingsPayload() snapshotSettings {
	return snapshotSettings{
		Config:       a.snapshot.Config(),
		Status:       a.snapshot.Snapshot(),
		SettingsPath: a.settingsPath,
	}
}
