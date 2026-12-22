package httpapi

import (
	"net/http"

	"kbgo/internal/config"
	live "kbgo/internal/runtime"
	"kbgo/internal/settings"
	"kbgo/internal/store"
)

// storageSettings is the payload returned by GET /api/settings/storage. The
// configuration never contains a password: MySQL credentials are referenced by
// environment variable name only. Status reports the live backend, which can
// differ from the file while a switch is in flight.
type storageSettings struct {
	Config       config.Storage `json:"config"`
	Status       storageStatus  `json:"status"`
	SettingsPath string         `json:"settings_path"`
}

type storageStatus struct {
	Backend  string `json:"backend"`
	Location string `json:"location"`
	Notes    int    `json:"notes"`
	Clients  int    `json:"clients"`
}

func (a *API) getStorageSettings(w http.ResponseWriter, _ *http.Request, _ store.Client) {
	status, err := a.currentStorageStatus()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to read storage status")
		return
	}
	cfg := a.baseConfig.Storage
	writeJSON(w, http.StatusOK, storageSettings{
		Config:       cfg,
		Status:       status,
		SettingsPath: a.settingsPath,
	})
}

func (a *API) updateStorageSettings(w http.ResponseWriter, r *http.Request, _ store.Client) {
	defer r.Body.Close()
	var input struct {
		Config  config.Storage    `json:"config"`
		Secrets map[string]string `json:"secrets,omitempty"`
		IfMatch *uint64           `json:"if_match,omitempty"`
	}
	if err := decodeStrict(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "invalid JSON body")
		return
	}
	if !validateSecretChanges(w, input.Secrets, settings.MySQLPasswordSecret) {
		return
	}
	sections := map[string]any{"storage": input.Config}
	if input.Config.Backend != a.baseConfig.Storage.Backend {
		sections["search"] = config.Search{FTSTokenizer: "auto"}
	}
	a.submitRuntime(w, r, live.Change{Sections: sections, Secrets: input.Secrets, IfMatch: input.IfMatch})
}

// currentStorageStatus summarizes the active store for the panel overview.
func (a *API) currentStorageStatus() (storageStatus, error) {
	database := a.db()
	notes, err := database.Count()
	if err != nil {
		return storageStatus{}, err
	}
	clients, err := database.ClientCount()
	if err != nil {
		return storageStatus{}, err
	}
	return storageStatus{
		Backend:  database.Backend(),
		Location: database.Path(),
		Notes:    notes,
		Clients:  clients,
	}, nil
}
