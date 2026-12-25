package httpapi

import (
	"net/http"

	"kbgo/internal/mcpserver"
	"kbgo/internal/store"
)

type connectionDetails struct {
	Name           string `json:"name"`
	ServerID       string `json:"server_id"`
	Version        string `json:"version"`
	DefaultHTTPURL string `json:"default_http_url"`
	AuthEnabled    bool   `json:"auth_enabled"`
}

func (a *API) connectionInfo(w http.ResponseWriter, r *http.Request, _ store.Client) {
	w.Header().Set("Cache-Control", "no-store")
	scheme := "http"
	if a.isHTTPS(r) {
		scheme = "https"
	}
	writeJSON(w, http.StatusOK, connectionDetails{
		Name:           mcpserver.Name,
		ServerID:       mcpserver.ServerID,
		Version:        mcpserver.Version,
		DefaultHTTPURL: scheme + "://" + r.Host + "/mcp",
		AuthEnabled:    a.authEnabled,
	})
}
