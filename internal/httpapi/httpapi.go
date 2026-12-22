package httpapi

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"kbgo/internal/config"
	"kbgo/internal/memory/policy"
	live "kbgo/internal/runtime"
	"kbgo/internal/snapshot"
	"kbgo/internal/store"
	"kbgo/internal/tokenauth"
	appversion "kbgo/internal/version"
	watcher "kbgo/internal/watch"
)

var Version = appversion.Version

const (
	sessionCookie = "kb_admin_session"
	sessionTTL    = 30 * time.Minute
)

//go:embed static/index.html static/admin.html static/select.js static/select.css static/i18n.js static/graph.js static/navigation.js static/memory-admin.js static/markdown.js static/locales/*.json
var assets embed.FS

type API struct {
	store        *store.Store
	authEnabled  bool
	sessionKey   []byte
	watch        *watcher.Manager
	snapshot     *snapshot.Manager
	settingsPath string
	baseConfig   config.Config
	runtime      *live.Manager
	sharedReveal *revealState
}

type revealState struct {
	mu         sync.Mutex
	limits     map[string][]time.Time
	loginFails map[string][]time.Time
}

type principal struct {
	Kind           string
	Client         store.Client
	Username       string
	SessionVersion int64
	Account        store.AdminAccount
}

type sessionPayload struct {
	Username       string `json:"u"`
	SessionVersion int64  `json:"v"`
	Expires        int64  `json:"e"`
}

// db returns the store pinned for this request.
func (a *API) db() *store.Store {
	return a.store
}

func newHandler(state *live.State, manager *live.Manager, key []byte, reveals *revealState) http.Handler {
	api := &API{store: state.Store, authEnabled: state.Config.Auth.Enabled, sessionKey: key,
		watch: state.Watch, snapshot: state.Snapshot, settingsPath: state.Config.Settings.Path,
		baseConfig: state.Config, runtime: manager, sharedReveal: reveals}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", api.health)
	mux.HandleFunc("GET /api/locales", api.listLocales)
	mux.HandleFunc("GET /api/locales/{locale}", api.getLocale)
	mux.HandleFunc("GET /api/notes", api.read(api.list))
	mux.HandleFunc("GET /api/graph", api.read(api.graph))
	mux.HandleFunc("GET /api/search", api.read(api.search))
	mux.HandleFunc("GET /api/notes/", api.read(api.get))
	mux.HandleFunc("GET /api/memory/admin/registry", api.memoryAdministrator(api.memoryRegistry))
	mux.HandleFunc("GET /api/memory/admin/rules", api.memoryAdministrator(api.memoryFixedRules))
	mux.HandleFunc("PUT /api/memory/admin/rules/{type}", api.management("admin_rule_updated", "rule", api.memoryAdministrator(api.memorySaveRule)))
	mux.HandleFunc("POST /api/memory/admin/rules/{type}/reset", api.management("admin_rule_reset", "rule", api.memoryAdministrator(api.memoryResetRule)))
	mux.HandleFunc("GET /api/memory/admin/diagnostics", api.memoryAdministrator(api.memoryDiagnostics))
	mux.HandleFunc("GET /api/memory/admin/list/{section}", api.memoryAdministrator(api.memoryAdministration))
	mux.HandleFunc("PUT /api/memory/admin/register/{section}", api.management("admin_registry_updated", "registry", api.memoryAdministrator(api.memoryRegistration)))
	mux.HandleFunc("POST /api/memory/admin/sources/plan", api.memoryAdministrator(api.memoryPlan))
	mux.HandleFunc("POST /api/memory/admin/sources/register", api.management("admin_source_registered", "source", api.memoryAdministrator(api.memoryRegisterKnowledge)))
	mux.HandleFunc("POST /api/memory/admin/sources/write", api.management("admin_note_updated", "note", api.memoryAdministrator(api.memoryWriteKnowledge)))
	mux.HandleFunc("POST /api/memory/admin/sources/{action}", api.memoryAdministrator(api.memorySourceDetail))
	mux.HandleFunc("GET /api/memory/admin/backups", api.memoryAdministrator(api.memoryBackups))
	mux.HandleFunc("POST /api/memory/admin/backups", api.management("admin_backup_created", "backup", api.memoryAdministrator(api.memoryBackups)))
	mux.HandleFunc("POST /api/memory/admin/backups/{id}/{action}", api.management("admin_backup_action", "backup", api.memoryAdministrator(api.memoryBackupAction)))
	mux.HandleFunc("POST /api/session", api.createSession)
	mux.HandleFunc("POST /api/session/renew", api.principal(api.renewSession))
	mux.HandleFunc("DELETE /api/session", api.management("admin_logout", "account", api.csrf(api.deleteSession)))
	mux.HandleFunc("POST /api/admin/password", api.management("admin_password_changed", "account", api.changePassword))
	mux.HandleFunc("POST /api/clients", api.management("admin_client_created", "client", api.admin(api.createClient)))
	mux.HandleFunc("GET /api/clients", api.admin(api.listClients))
	mux.HandleFunc("GET /api/clients/{id}/token", api.management("admin_client_token_viewed", "client", api.principal(api.getClientToken)))
	mux.HandleFunc("PUT /api/clients/{id}/token", api.management("admin_client_token_saved", "client", api.admin(api.putClientToken)))
	mux.HandleFunc("GET /api/connection-info", api.admin(api.connectionInfo))
	mux.HandleFunc("POST /api/clients/{id}/revoke", api.management("admin_client_deleted", "client", api.admin(api.revokeClient)))
	mux.HandleFunc("PUT /api/clients/{id}/query-auth", api.management("admin_client_query_auth_updated", "client", api.admin(api.setClientQueryAuth)))
	mux.HandleFunc("GET /api/roles", api.admin(api.listRoles))
	mux.HandleFunc("POST /api/roles", api.management("admin_role_created", "role", api.admin(api.createRole)))
	mux.HandleFunc("PUT /api/roles/{id}", api.management("admin_role_updated", "role", api.admin(api.updateRole)))
	mux.HandleFunc("DELETE /api/roles/{id}", api.management("admin_role_deleted", "role", api.admin(api.deleteRole)))
	mux.HandleFunc("GET /api/audit", api.admin(api.audit))
	mux.HandleFunc("GET /api/stats", api.principal(api.stats))
	mux.HandleFunc("GET /api/me", api.principal(api.me))
	mux.HandleFunc("GET /api/snapshot/status", api.admin(api.snapshotStatus))
	mux.HandleFunc("POST /api/snapshot/run", api.management("admin_snapshot_run", "snapshot", api.admin(api.snapshotRun)))
	mux.HandleFunc("GET /api/settings/snapshot", api.admin(api.getSnapshotSettings))
	mux.HandleFunc("PUT /api/settings/snapshot", api.management("admin_snapshot_settings_updated", "snapshot", api.admin(api.updateSnapshotSettings)))
	mux.HandleFunc("GET /api/settings/storage", api.admin(api.getStorageSettings))
	mux.HandleFunc("PUT /api/settings/storage", api.management("admin_storage_updated", "storage", api.admin(api.updateStorageSettings)))
	mux.HandleFunc("GET /api/settings/config", api.admin(api.getConfigSettings))
	mux.HandleFunc("GET /api/settings/logs", api.admin(api.getLogs))
	mux.HandleFunc("GET /api/settings/model-providers", api.admin(api.modelProviders))
	mux.HandleFunc("POST /api/settings/models", api.admin(api.modelList))
	mux.HandleFunc("PUT /api/settings/config", api.management("admin_config_updated", "config", api.admin(api.updateConfigSettings)))
	mux.HandleFunc("POST /api/settings/reveal", api.management("settings_secret_revealed", "secret", api.principal(api.revealSecret)))
	static, _ := fs.Sub(assets, "static")
	versionedAsset := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("v") == Version {
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			} else {
				w.Header().Set("Cache-Control", "no-cache")
			}
			next.ServeHTTP(w, r)
		})
	}
	// The login shell needs its controls before a session has been created.
	mux.Handle("GET /select.js", versionedAsset(http.FileServer(http.FS(static))))
	mux.Handle("GET /select.css", versionedAsset(http.FileServer(http.FS(static))))
	mux.Handle("GET /i18n.js", versionedAsset(http.FileServer(http.FS(static))))
	mux.Handle("GET /markdown.js", versionedAsset(http.FileServer(http.FS(static))))
	mux.Handle("GET /navigation.js", versionedAsset(http.FileServer(http.FS(static))))
	mux.Handle("GET /memory-admin.js", versionedAsset(http.FileServer(http.FS(static))))
	mux.Handle("GET /graph.js", api.readPage(versionedAsset(http.FileServer(http.FS(static)))))
	mux.HandleFunc("GET /admin", func(w http.ResponseWriter, _ *http.Request) {
		content, err := assets.ReadFile("static/admin.html")
		if err != nil {
			http.Error(w, "admin panel unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(strings.ReplaceAll(string(content), "__KB_ASSET_VERSION__", url.QueryEscape(Version))))
	})
	mux.Handle("GET /", api.readPage(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" && r.URL.Path != "/index.html" {
			http.FileServer(http.FS(static)).ServeHTTP(w, r)
			return
		}
		content, err := assets.ReadFile("static/index.html")
		if err != nil {
			http.Error(w, "homepage unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(strings.ReplaceAll(string(content), "__KB_ASSET_VERSION__", url.QueryEscape(Version))))
	})))
	return mux
}

// NewRuntime pins one API handler and resource snapshot for the whole request.
// The mux is rebuilt once per published version, never during an individual call.
func NewRuntime(manager *live.Manager) (http.Handler, error) {
	state := manager.Current()
	key, err := loadOrCreateSecret(state.Config.Auth.AdminSecretPath)
	if err != nil {
		return nil, err
	}
	var mu sync.Mutex
	var cached *live.State
	var handler http.Handler
	reveals := &revealState{limits: make(map[string][]time.Time), loginFails: make(map[string][]time.Time)}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, current, release := manager.Acquire(r.Context())
		defer release()
		mu.Lock()
		if cached != current {
			cached = current
			handler = newHandler(current, manager, key, reveals)
		}
		pinned := handler
		mu.Unlock()
		pinned.ServeHTTP(w, r.WithContext(ctx))
	}), nil
}

func (a *API) snapshotStatus(w http.ResponseWriter, _ *http.Request, _ store.Client) {
	if a.snapshot == nil {
		writeJSON(w, http.StatusOK, snapshot.Status{Enabled: false})
		return
	}
	writeJSON(w, http.StatusOK, a.snapshot.Snapshot())
}

func (a *API) snapshotRun(w http.ResponseWriter, r *http.Request, _ store.Client) {
	if a.snapshot == nil {
		writeError(w, http.StatusConflict, "SNAPSHOT_DISABLED", "snapshot manager is not configured")
		return
	}
	result, err := a.snapshot.Run(r.Context())
	if err != nil {
		code := "SNAPSHOT_FAILED"
		status := http.StatusInternalServerError
		if errors.Is(err, snapshot.ErrNonFastForward) {
			code = "NON_FAST_FORWARD"
			status = http.StatusConflict
		}
		writeError(w, status, code, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func loadOrCreateSecret(path string) ([]byte, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("create admin secret directory: %w", err)
	}
	data, err := os.ReadFile(path)
	if err == nil {
		if len(data) < 32 {
			return nil, errors.New("admin secret must contain at least 32 bytes")
		}
		if err := os.Chmod(path, 0o600); err != nil {
			return nil, fmt.Errorf("secure admin secret: %w", err)
		}
		return data, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read admin secret: %w", err)
	}
	data = make([]byte, 32)
	if _, err := rand.Read(data); err != nil {
		return nil, fmt.Errorf("generate admin secret: %w", err)
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return loadOrCreateSecret(path)
	}
	if err != nil {
		return nil, fmt.Errorf("create admin secret: %w", err)
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		return nil, fmt.Errorf("write admin secret: %w", err)
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return nil, fmt.Errorf("sync admin secret: %w", err)
	}
	if err := file.Close(); err != nil {
		return nil, err
	}
	return data, nil
}

type clientRequest struct {
	QueryAuth bool       `json:"query_auth"`
	Name      string     `json:"name"`
	Role      string     `json:"role"`
	ExpiresAt *time.Time `json:"expires_at"`
}

func (a *API) admin(next func(http.ResponseWriter, *http.Request, store.Client)) http.HandlerFunc {
	return a.withPrincipal(func(w http.ResponseWriter, r *http.Request, actor principal) {
		if actor.Client.Role != store.RoleAdmin {
			writeError(w, http.StatusForbidden, "FORBIDDEN", "admin role required")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && !hasCSRF(r) {
			writeError(w, http.StatusForbidden, "CSRF_REQUIRED", "X-KB-CSRF header required")
			return
		}
		a.managementExistingTarget(r)
		next(w, r, actor.Client)
	})
}

func (a *API) principal(next func(http.ResponseWriter, *http.Request, principal)) http.HandlerFunc {
	return a.withPrincipal(next)
}

func (a *API) withPrincipal(next func(http.ResponseWriter, *http.Request, principal)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actor := principal{Kind: "client", Client: store.Client{ID: "local", Name: "local", Role: store.RoleAdmin, Enabled: true}}
		if a.authEnabled {
			var err error
			actor, err = a.authenticateRequest(r)
			if err != nil {
				writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "invalid credentials")
				return
			}
		}
		managementActor(r, actor)
		identity := a.db().PrincipalForClient(actor.Client)
		if !a.authEnabled {
			var err error
			identity, err = a.db().LocalPrincipal(a.baseConfig.Server.Addr, false)
			if err != nil {
				writeError(w, http.StatusForbidden, "FORBIDDEN", "invalid local transport")
				return
			}
		} else if actor.Kind == "session" {
			identity = a.db().PrincipalForAdmin(actor.Account)
		}
		ctx := store.WithAuthorization(r.Context(), identity)
		next(w, r.WithContext(ctx), actor)
	}
}

func (a *API) read(next http.HandlerFunc) http.HandlerFunc {
	return a.withPrincipal(func(w http.ResponseWriter, r *http.Request, _ principal) {
		next(w, r)
	})
}

func (a *API) readPage(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a.authEnabled {
			if _, err := a.authenticateRequest(r); err != nil {
				loginPath := "/admin"
				if r.URL.Path == "/" || r.URL.Path == "/index.html" {
					loginPath += "?next=/"
				}
				http.Redirect(w, r, loginPath, http.StatusFound)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func hasCSRF(r *http.Request) bool {
	return r.Header.Get("X-KB-CSRF") == "1"
}

func (a *API) csrf(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !hasCSRF(r) {
			writeError(w, http.StatusForbidden, "CSRF_REQUIRED", "X-KB-CSRF header required")
			return
		}
		next(w, r)
	}
}

func (a *API) authenticateRequest(r *http.Request) (principal, error) {
	token, query, err := tokenauth.Extract(r)
	if err != nil {
		return principal{}, sql.ErrNoRows
	}
	if token != "" {
		var client store.Client
		if query {
			client, err = a.db().AuthenticateQuery(token)
		} else {
			client, err = a.db().Authenticate(token)
		}
		return principal{Kind: "client", Client: client}, err
	}
	return a.authenticateSession(r)
}

func (a *API) setClientQueryAuth(w http.ResponseWriter, r *http.Request, _ store.Client) {
	defer r.Body.Close()
	var input struct {
		Enabled *bool `json:"enabled"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil || input.Enabled == nil {
		writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "enabled is required")
		return
	}
	if err := a.db().SetClientQueryAuth(r.PathValue("id"), *input.Enabled); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "NOT_FOUND", "client not found")
		} else {
			writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to update client")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *API) authenticateSession(r *http.Request) (principal, error) {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		return principal{}, sql.ErrNoRows
	}
	payload, err := a.verifySession(cookie.Value)
	if err != nil {
		return principal{}, err
	}
	account, err := a.db().AdminAccount()
	if err != nil || account.Username != payload.Username || account.SessionVersion != payload.SessionVersion {
		return principal{}, sql.ErrNoRows
	}
	client := store.Client{ID: "admin-account", Name: account.Username, Role: store.RoleAdmin, Enabled: true}
	return principal{Kind: "session", Client: client, Username: account.Username, SessionVersion: account.SessionVersion, Account: account}, nil
}

func (a *API) createSession(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	if !hasCSRF(r) {
		writeError(w, http.StatusForbidden, "CSRF_REQUIRED", "X-KB-CSRF header required")
		return
	}
	peer, clientIP := a.clientPeerAndIP(r)
	if a.loginLimited(clientIP) {
		if !a.auditLoginWithIP(w, "", false, "RATE_LIMITED", started, peer, clientIP) {
			return
		}
		writeError(w, http.StatusTooManyRequests, "RATE_LIMITED", "too many failed login attempts")
		return
	}
	defer r.Body.Close()
	var input struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		a.recordLoginFailure(clientIP)
		if !sleepWithContext(r.Context(), time.Second) {
			return
		}
		if !a.auditLoginWithIP(w, "", false, "INVALID_ARGUMENT", started, peer, clientIP) {
			return
		}
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "invalid username or password")
		return
	}
	account, err := a.db().AuthenticateAdminDigest(input.Username, input.Password)
	if err != nil {
		a.recordLoginFailure(clientIP)
		if !sleepWithContext(r.Context(), time.Second) {
			return
		}
		if !a.auditLoginWithIP(w, input.Username, false, "UNAUTHORIZED", started, peer, clientIP) {
			return
		}
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "invalid username or password")
		return
	}
	a.clearLoginFailures(clientIP)
	if !a.auditLoginWithIP(w, account.Username, true, "", started, peer, clientIP) {
		return
	}
	a.setSessionCookie(w, r, account)
	w.WriteHeader(http.StatusNoContent)
}

func sleepWithContext(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

func (a *API) clientPeerAndIP(r *http.Request) (peer, clientIP string) {
	peer, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		peer = r.RemoteAddr
	}
	if ip := net.ParseIP(peer); ip != nil {
		peer = ip.String()
	} else {
		peer = ""
	}
	clientIP = peer
	if a.baseConfig.Server.TrustsProxy(net.ParseIP(peer)) {
		values := r.Header.Values("X-Real-IP")
		if len(values) == 1 {
			if ip := net.ParseIP(strings.TrimSpace(values[0])); ip != nil {
				clientIP = ip.String()
			}
		}
	}
	return peer, clientIP
}

func (a *API) isHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	peer, _ := a.clientPeerAndIP(r)
	if peer == "" || !a.baseConfig.Server.TrustsProxy(net.ParseIP(peer)) {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
}

func (a *API) loginLimited(clientIP string) bool {
	if clientIP == "" || a.sharedReveal == nil {
		return false
	}
	now := time.Now()
	cutoff := now.Add(-time.Minute)
	a.sharedReveal.mu.Lock()
	defer a.sharedReveal.mu.Unlock()
	kept := pruneTimes(a.sharedReveal.loginFails[clientIP], cutoff)
	if len(kept) == 0 {
		delete(a.sharedReveal.loginFails, clientIP)
		return false
	}
	a.sharedReveal.loginFails[clientIP] = kept
	return len(kept) >= 10
}

func (a *API) recordLoginFailure(clientIP string) {
	if clientIP == "" || a.sharedReveal == nil {
		return
	}
	now := time.Now()
	cutoff := now.Add(-time.Minute)
	a.sharedReveal.mu.Lock()
	defer a.sharedReveal.mu.Unlock()
	if len(a.sharedReveal.loginFails) > 1024 {
		for k, times := range a.sharedReveal.loginFails {
			if pruned := pruneTimes(times, cutoff); len(pruned) == 0 {
				delete(a.sharedReveal.loginFails, k)
			} else {
				a.sharedReveal.loginFails[k] = pruned
			}
		}
	}
	kept := pruneTimes(a.sharedReveal.loginFails[clientIP], cutoff)
	a.sharedReveal.loginFails[clientIP] = append(kept, now)
}

func (a *API) clearLoginFailures(clientIP string) {
	if clientIP == "" || a.sharedReveal == nil {
		return
	}
	a.sharedReveal.mu.Lock()
	delete(a.sharedReveal.loginFails, clientIP)
	a.sharedReveal.mu.Unlock()
}

func pruneTimes(items []time.Time, cutoff time.Time) []time.Time {
	kept := items[:0]
	for _, item := range items {
		if item.After(cutoff) {
			kept = append(kept, item)
		}
	}
	return kept
}

func (a *API) auditLoginWithIP(w http.ResponseWriter, username string, ok bool, code string, started time.Time, peer, clientIP string) bool {
	// Only bounded, explicit metadata is retained. Never serialize the request,
	// password digest, cookies, authorization headers or arbitrary error text.
	name := []rune(username)
	if len(name) > 128 {
		name = name[:128]
	}
	summary, _ := json.Marshal(struct {
		Username string `json:"username"`
		PeerIP   string `json:"peer_ip"`
		ClientIP string `json:"client_ip"`
	}{string(name), peer, clientIP})
	if err := a.db().WriteAudit(store.AuditEntry{ClientID: "admin-account", Tool: "admin_login",
		ArgsSummary: string(summary), OK: ok, ErrorCode: code, DurationMS: time.Since(started).Milliseconds()}); err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to record login audit")
		return false
	}
	return true
}

func (a *API) deleteSession(w http.ResponseWriter, r *http.Request) {
	if a.authEnabled {
		actor, err := a.authenticateSession(r)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "administrator session required")
			return
		}
		managementActor(r, actor)
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", HttpOnly: true, Secure: a.isHTTPS(r), SameSite: http.SameSiteStrictMode, MaxAge: -1, Expires: time.Unix(1, 0)})
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) renewSession(w http.ResponseWriter, r *http.Request, actor principal) {
	if actor.Kind != "session" || !hasCSRF(r) {
		writeError(w, http.StatusForbidden, "FORBIDDEN", "management session and X-KB-CSRF required")
		return
	}
	a.setSessionCookie(w, r, actor.Account)
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) setSessionCookie(w http.ResponseWriter, r *http.Request, account store.AdminAccount) {
	expires := time.Now().Add(sessionTTL)
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: a.signSession(account, expires), Path: "/", HttpOnly: true, Secure: a.isHTTPS(r), SameSite: http.SameSiteStrictMode, Expires: expires, MaxAge: int(sessionTTL.Seconds())})
}

func (a *API) signSession(account store.AdminAccount, expires time.Time) string {
	raw, _ := json.Marshal(sessionPayload{Username: account.Username, SessionVersion: account.SessionVersion, Expires: expires.Unix()})
	payload := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, a.sessionKey)
	_, _ = mac.Write([]byte(payload))
	return payload + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (a *API) verifySession(value string) (sessionPayload, error) {
	parts := strings.Split(value, ".")
	if len(parts) != 2 {
		return sessionPayload{}, errors.New("invalid session")
	}
	want, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return sessionPayload{}, err
	}
	mac := hmac.New(sha256.New, a.sessionKey)
	_, _ = mac.Write([]byte(parts[0]))
	if !hmac.Equal(want, mac.Sum(nil)) {
		return sessionPayload{}, errors.New("invalid session")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return sessionPayload{}, err
	}
	var payload sessionPayload
	if err := json.Unmarshal(raw, &payload); err != nil || payload.Username == "" || payload.SessionVersion < 1 {
		return sessionPayload{}, errors.New("invalid session")
	}
	if time.Now().Unix() >= payload.Expires {
		return sessionPayload{}, errors.New("expired session")
	}
	return payload, nil
}

func (a *API) changePassword(w http.ResponseWriter, r *http.Request) {
	if !hasCSRF(r) {
		writeError(w, http.StatusForbidden, "CSRF_REQUIRED", "X-KB-CSRF header required")
		return
	}
	actor, err := a.authenticateSession(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "administrator session required")
		return
	}
	defer r.Body.Close()
	var input struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "invalid JSON body")
		return
	}
	account, err := a.db().ChangeAdminPasswordDigest(actor.Username, input.CurrentPassword, input.NewPassword)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "current password is incorrect")
		return
	}
	if errors.Is(err, store.ErrInvalidArgument) {
		writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "new password must be a SHA-256 digest")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to update password")
		return
	}
	// The password transaction already writes the success audit atomically.
	if event := managementFrom(r); event != nil {
		event.deferred = true
	}
	a.setSessionCookie(w, r, account)
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) createClient(w http.ResponseWriter, r *http.Request, _ store.Client) {
	defer r.Body.Close()
	var input clientRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "invalid JSON body")
		return
	}
	client, token, err := a.db().CreateClient(input.Name, input.Role, nil, input.ExpiresAt, input.QueryAuth)
	managementTarget(r, "client", client.ID, input.Name)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrInvalidArgument):
			writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", err.Error())
		case errors.Is(err, store.ErrConflict):
			writeError(w, http.StatusConflict, "CONFLICT", "client name already exists")
		default:
			writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to create client")
		}
		return
	}
	if err := a.saveClientToken(client.ID, token); err != nil {
		_ = a.db().RevokeClient(client.ID)
		writeError(w, http.StatusInternalServerError, "INTERNAL", "unable to save client token; client creation aborted")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, map[string]any{"client": client, "token": token})
}

func (a *API) listClients(w http.ResponseWriter, _ *http.Request, _ store.Client) {
	clients, err := a.db().ListClients()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to list clients")
		return
	}
	// Soft-deleted (revoked) clients are never returned to clients of the admin
	// API. The store still keeps them for audit retention and backend migration.
	active := clients[:0]
	for _, client := range clients {
		if client.Enabled {
			active = append(active, client)
		}
	}
	writeJSON(w, http.StatusOK, active)
}

func (a *API) revokeClient(w http.ResponseWriter, r *http.Request, _ store.Client) {
	idOrName := r.PathValue("id")
	existing, err := a.db().FindClient(idOrName)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "client not found")
		return
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to revoke client")
		return
	}
	if err := a.db().RevokeClient(existing.ID); errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "client not found")
		return
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to revoke client")
		return
	}
	if path, err := a.clientTokenPath(existing.ID); err == nil {
		_ = os.Remove(path)
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *API) audit(w http.ResponseWriter, r *http.Request, _ store.Client) {
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 200 {
			writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "limit must be between 1 and 200")
			return
		}
		limit = parsed
	}
	var okFilter *bool
	if raw := r.URL.Query().Get("ok"); raw != "" {
		parsed, err := strconv.ParseBool(raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "ok must be true or false")
			return
		}
		okFilter = &parsed
	}
	category := r.URL.Query().Get("category")
	switch category {
	case "", "login", "calls", "account":
	default:
		writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "invalid audit category")
		return
	}
	entries, err := a.db().FilterAuditCategory(limit, r.URL.Query().Get("client_id"), r.URL.Query().Get("tool"), okFilter, category)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to list audit")
		return
	}
	clients, err := a.db().ListClients()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "failed to resolve audit clients")
		return
	}
	names := make(map[string]string, len(clients))
	for _, client := range clients {
		names[client.ID] = client.Name
	}
	type auditView struct {
		store.AuditEntry
		ClientName string              `json:"client_name"`
		Management *managementMetadata `json:"management,omitempty"`
	}
	result := make([]auditView, 0, len(entries))
	for i := range entries {
		// Historical summaries can contain names from before scope ACL existed.
		raw := entries[i].ArgsSummary
		entries[i].ArgsSummary = "{}"
		var management *managementMetadata
		if entries[i].Tool == "admin_login" {
			var metadata struct {
				Username string `json:"username"`
				PeerIP   string `json:"peer_ip"`
				ClientIP string `json:"client_ip,omitempty"`
			}
			if json.Unmarshal([]byte(raw), &metadata) == nil {
				name := []rune(metadata.Username)
				metadata.Username = string(name[:min(len(name), 128)])
				if net.ParseIP(metadata.PeerIP) == nil {
					metadata.PeerIP = ""
				}
				if net.ParseIP(metadata.ClientIP) == nil {
					metadata.ClientIP = ""
				}
				safe, _ := json.Marshal(metadata)
				entries[i].ArgsSummary = string(safe)
			}
		} else if strings.HasPrefix(entries[i].Tool, "admin_") || entries[i].Tool == "settings_secret_revealed" {
			var metadata managementMetadata
			if json.Unmarshal([]byte(raw), &metadata) == nil {
				safe := safeManagementMetadata(metadata)
				management = &safe
			}
		} else {
			entries[i].ArgsSummary = ""
		}
		result = append(result, auditView{AuditEntry: entries[i], ClientName: names[entries[i].ClientID], Management: management})
	}
	writeJSON(w, http.StatusOK, result)
}

func (a *API) stats(w http.ResponseWriter, r *http.Request, actor principal) {
	if a.authEnabled && actor.Client.Role != store.RoleAdmin {
		writeError(w, http.StatusForbidden, "FORBIDDEN", "admin role required")
		return
	}
	database := a.db()
	notes, err := database.AuthorizedNotes(r.Context(), "read_note")
	if err != nil {
		writeDataError(w, err)
		return
	}
	count := len(notes)
	sort.Slice(notes, func(i, j int) bool {
		if notes[i].MTime.Equal(notes[j].MTime) {
			return notes[i].Path < notes[j].Path
		}
		return notes[i].MTime.After(notes[j].MTime)
	})
	recent := notes
	if len(recent) > 5 {
		recent = recent[:5]
	}
	for i := range recent {
		recent[i].Content, recent[i].Checksum = "", ""
	}
	var size int64
	var dbPath, lockPath string
	// Physical DB size and host paths are restricted to the control-plane session
	// (never exposed to data tokens via Bearer header or query string).
	if !a.authEnabled || actor.Kind == "session" {
		dbPath = database.Path()
		lockPath = database.LockPath()
		if info, err := os.Stat(dbPath); err == nil {
			size = info.Size()
		}
	}
	var updatedAt *time.Time
	if len(recent) > 0 {
		updatedAt = &recent[0].MTime
	}
	watchStatus := "disabled"
	var lastReconcileAt *time.Time
	if a.watch != nil {
		snapshot := a.watch.Snapshot()
		watchStatus = snapshot.WatchStatus
		lastReconcileAt = snapshot.LastReconcileAt
	}
	writeJSON(w, http.StatusOK, map[string]any{"version": Version, "notes": count, "db_path": dbPath, "db_size": size, "updated_at": updatedAt, "index_status": "ready", "storage_backend": database.Backend(), "tokenizer": database.Tokenizer(), "recent": recent, "watch_status": watchStatus, "last_reconcile_at": lastReconcileAt, "embedding_status": database.EmbeddingStatus(), "lock_status": database.LockStatus(), "lock_path": lockPath})
}

func (a *API) me(w http.ResponseWriter, _ *http.Request, actor principal) {
	if actor.Kind == "session" {
		writeJSON(w, http.StatusOK, map[string]string{"kind": "session", "username": actor.Username, "role": store.RoleAdmin})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"kind": "client", "name": actor.Client.Name, "role": actor.Client.Role, "token_prefix": actor.Client.TokenPrefix})
}

func (a *API) health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "version": Version})
}

func (a *API) list(w http.ResponseWriter, r *http.Request) {
	notes, err := a.db().AuthorizedNotes(r.Context(), "read_note")
	if err != nil {
		writeDataError(w, err)
		return
	}
	for i := range notes {
		notes[i].Content, notes[i].Checksum = "", ""
	}
	writeJSON(w, http.StatusOK, notes)
}

func (a *API) graph(w http.ResponseWriter, r *http.Request) {
	graph, err := a.db().KnowledgeGraph(r.Context())
	if err != nil {
		writeDataError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, graph)
}

func (a *API) search(w http.ResponseWriter, r *http.Request) {
	limit := 20
	if raw := r.URL.Query().Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 100 {
			writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "limit must be between 1 and 100")
			return
		}
		limit = parsed
	}
	mode := r.URL.Query().Get("mode")
	if mode == "" {
		mode = "keyword"
	}
	if mode != "keyword" && mode != "fuzzy" && mode != "vector" && mode != "hybrid" {
		writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "mode must be keyword, fuzzy, vector, or hybrid")
		return
	}
	results, err := a.db().AuthorizedSearch(r.Context(), r.URL.Query().Get("q"), limit, mode)
	if err != nil {
		writeDataError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, results)
}

func (a *API) get(w http.ResponseWriter, r *http.Request) {
	raw := strings.TrimPrefix(r.URL.EscapedPath(), "/api/notes/")
	path, err := url.PathUnescape(raw)
	if err != nil || path == "" {
		writeError(w, http.StatusBadRequest, "INVALID_PATH", "invalid note path")
		return
	}
	note, err := a.db().AuthorizedGet(r.Context(), path)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "note not found")
		return
	}
	if err != nil {
		writeDataError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, note)
}

func writeDataError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, policy.ErrForbidden), errors.Is(err, policy.ErrInvalid):
		writeError(w, http.StatusForbidden, "FORBIDDEN", "data access denied")
	case errors.Is(err, policy.ErrStale):
		writeError(w, http.StatusConflict, "STALE_VERSION", "authorization changed; retry")
	default:
		writeError(w, http.StatusInternalServerError, "INTERNAL", "data operation failed")
	}
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{"error": map[string]string{"code": code, "message": message}})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	if observer, ok := w.(interface{ auditResult(any) }); ok {
		observer.auditResult(value)
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
