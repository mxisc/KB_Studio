package httpapi

import (
	"database/sql"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"kbgo/internal/store"
)

func (a *API) clientTokenPath(id string) (string, error) {
	raw, err := hex.DecodeString(id)
	if err != nil || len(raw) != 16 || strings.ToLower(id) != id || a.settingsPath == "" {
		return "", errors.New("invalid client token path")
	}
	dir := filepath.Join(filepath.Dir(a.settingsPath), "client-tokens")
	if info, err := os.Lstat(dir); err == nil {
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return "", errors.New("invalid client token directory")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	path := filepath.Join(dir, id)
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() {
			return "", errors.New("invalid client token file")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	return path, nil
}

func (a *API) saveClientToken(id, token string) error {
	path, err := a.clientTokenPath(id)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-token-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.WriteString(token); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func (a *API) getClientToken(w http.ResponseWriter, r *http.Request, actor principal) {
	w.Header().Set("Cache-Control", "no-store")
	if a.authEnabled && actor.Kind != "session" {
		writeError(w, http.StatusForbidden, "FORBIDDEN", "仅主管理会话可以获取客户端 Token")
		return
	}
	a.managementExistingTarget(r)
	id := r.PathValue("id")
	path, err := a.clientTokenPath(id)
	if err != nil {
		writeError(w, 400, "INVALID_ARGUMENT", "invalid client ID")
		return
	}
	client, err := a.db().FindClient(id)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && (client.ID != id || !client.Enabled)) {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "client not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "unable to verify client")
		return
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		writeError(w, 409, "TOKEN_NOT_SAVED", "save the original client token first")
		return
	}
	if err != nil {
		writeError(w, 500, "INTERNAL", "unable to read saved token")
		return
	}
	token := string(data)
	if err := a.db().CheckClientToken(id, token); err != nil {
		writeError(w, 409, "TOKEN_INVALID", "saved token is no longer valid")
		return
	}
	writeJSON(w, 200, map[string]string{"token": token})
}

func (a *API) putClientToken(w http.ResponseWriter, r *http.Request, _ store.Client) {
	w.Header().Set("Cache-Control", "no-store")
	defer r.Body.Close()
	var input struct {
		Token string `json:"token"`
	}
	if decodeStrict(w, r, &input) != nil {
		writeError(w, 400, "INVALID_ARGUMENT", "invalid JSON body")
		return
	}
	id := r.PathValue("id")
	if err := a.db().CheckClientToken(id, input.Token); err != nil {
		writeError(w, 400, "TOKEN_INVALID", "token does not match this client")
		return
	}
	if err := a.saveClientToken(id, input.Token); err != nil {
		writeError(w, 500, "INTERNAL", "unable to save client token")
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}
