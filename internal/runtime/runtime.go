// Package runtime owns the configuration and resources shared by Web and MCP.
package runtime

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"text/template"
	"time"

	"kbgo/internal/config"
	"kbgo/internal/embedding"
	"kbgo/internal/knowledge"
	"kbgo/internal/locking"
	"kbgo/internal/logging"
	"kbgo/internal/settings"
	"kbgo/internal/snapshot"
	"kbgo/internal/store"
	"kbgo/internal/vault"
	watcher "kbgo/internal/watch"
)

type State struct {
	Config   config.Config
	Secrets  settings.Secrets
	Version  uint64
	Store    *store.Store
	Root     vault.Root
	Service  *knowledge.Service
	Watch    *watcher.Manager
	Snapshot *snapshot.Manager
}

type Status struct {
	State            string `json:"state"`
	Version          uint64 `json:"version"`
	TargetVersion    uint64 `json:"target_version"`
	Progress         int    `json:"progress"`
	Error            string `json:"error,omitempty"`
	EmbeddingState   string `json:"embedding_state"`
	EmbeddingChecked int    `json:"embedding_checked"`
	EmbeddingUpdated int    `json:"embedding_updated"`
	EmbeddingError   string `json:"embedding_error,omitempty"`
}

type Change struct {
	Sections map[string]any
	Secrets  map[string]string
	IfMatch  *uint64
	// OnComplete runs after publication or failure, before another change may
	// start. It may acquire the current state; the publication gate is released.
	OnComplete func(Status, error) error
}

type Options struct {
	// DataDir constrains panel-managed Vault and SQLite paths.
	DataDir string
	// PrepareListener binds first; Activate publishes the prepared server.
	PrepareListener func(string) (activate func(), abort func(), err error)
}

var ErrBusy = errors.New("423 LOCK_TIMEOUT: configuration is applying")
var ErrClosed = errors.New("runtime is closed")

type Manager struct {
	applyMu     sync.Mutex
	gate        sync.RWMutex
	mu          sync.RWMutex
	current     *State
	status      Status
	opts        Options
	lock        *locking.Manager
	ctx         context.Context
	cancel      context.CancelFunc
	embedCancel context.CancelFunc
	embedDone   chan struct{}
	level       *slog.LevelVar
	logWriter   *logWriter
	wg          sync.WaitGroup
	closed      bool
}

type leaseKey struct{}
type lease struct {
	state   *State
	once    sync.Once
	release func()
}

func FromContext(ctx context.Context) *State {
	if held, ok := ctx.Value(leaseKey{}).(*lease); ok {
		return held.state
	}
	return nil
}

// Acquire pins all dependencies until release. Nested calls reuse the lease.
func (m *Manager) Acquire(ctx context.Context) (context.Context, *State, func()) {
	if held, ok := ctx.Value(leaseKey{}).(*lease); ok {
		return ctx, held.state, func() {}
	}
	m.gate.RLock()
	m.mu.RLock()
	state := m.current
	m.mu.RUnlock()
	held := &lease{state: state, release: m.gate.RUnlock}
	return context.WithValue(ctx, leaseKey{}, held), state, func() { held.once.Do(held.release) }
}

// Release lets a configuration endpoint stop using its pinned resources before
// waiting for publication. The outer HTTP middleware's deferred release is safe.
func Release(ctx context.Context) {
	if held, ok := ctx.Value(leaseKey{}).(*lease); ok {
		held.once.Do(held.release)
	}
}

func (m *Manager) Current() State {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return *m.current
}

func (m *Manager) Status() Status {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.status
}

func New(cfg config.Config, secrets settings.Secrets, database *store.Store, lock *locking.Manager, opts Options) (*Manager, error) {
	if opts.DataDir == "" {
		opts.DataDir = filepath.Dir(cfg.Storage.LockPath)
	}
	if err := validatePaths(cfg, opts.DataDir); err != nil {
		return nil, err
	}
	if err := validateAuth(cfg); err != nil {
		return nil, err
	}
	root, err := vault.New(cfg.Vault.Path)
	if err != nil {
		return nil, err
	}
	version, err := settings.Revision(cfg.Settings.Path)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	m := &Manager{ctx: ctx, cancel: cancel, opts: opts, lock: lock, level: &slog.LevelVar{}}
	m.setLevel(cfg.Log.Level)
	m.logWriter = &logWriter{path: filepath.Join(opts.DataDir, "service.log")}
	if err := m.logWriter.configure(cfg.Log.MaxSpaceMB); err != nil {
		cancel()
		return nil, err
	}
	logging.Configure(io.MultiWriter(os.Stderr, m.logWriter), m.level)
	database.ConfigureLock(lock)
	if err := database.EnsureMemory(ctx, root, opts.DataDir); err != nil {
		cancel()
		return nil, err
	}
	if err := database.PublishMemoryOptions(ctx, cfg.Memory); err != nil {
		cancel()
		return nil, err
	}
	// Startup respects the chosen tokenizer, including existing databases.
	if cfg.Storage.Backend == "mysql" && cfg.Search.FTSTokenizer == "trigram" {
		cfg.Search.FTSTokenizer = "auto"
	}
	pending, err := database.PrepareIndex(ctx, root, cfg.Search.FTSTokenizer)
	if err != nil {
		cancel()
		return nil, err
	}
	err = pending.Activate(ctx, func() error { return nil }, func() error { return nil })
	pending.Close()
	if err != nil {
		cancel()
		return nil, err
	}
	cfg.Search.FTSTokenizer = database.Tokenizer()
	watch := m.newWatch(root, database, cfg.Watch)
	if err = watch.Prepare(); err != nil {
		cancel()
		return nil, err
	}
	snap := snapshot.New(cfg.Snapshot, root.Path(), snapshotPath(opts.DataDir, root.Path(), cfg.Snapshot))
	if err := snap.SetStatusPath(filepath.Join(opts.DataDir, "snapshot-status.json")); err != nil {
		cancel()
		return nil, err
	}
	snap.SetGate(func(ctx context.Context) func() { _, _, release := m.Acquire(ctx); return release })
	snap.SetTokenResolver(func() (string, error) { return m.Current().Secrets.SnapshotToken, nil })
	m.current = &State{Config: cfg, Secrets: secrets, Version: version, Store: database, Root: root, Watch: watch, Snapshot: snap,
		Service: knowledge.New(root, database, lock, opts.DataDir)}
	m.status = Status{State: "applied", Version: version, TargetVersion: version, Progress: 100, EmbeddingState: "disabled"}
	if err = configureEmbedding(database, cfg.Embedding, secrets); err != nil {
		watch.Close()
		cancel()
		return nil, err
	}
	watch.StartPrepared()
	snap.Start(ctx, func(error) { slog.Warn("snapshot failed") })
	m.startEmbedding()
	return m, nil
}

func (m *Manager) newWatch(root vault.Root, db *store.Store, cfg config.Watch) *watcher.Manager {
	interval, _ := time.ParseDuration(cfg.ReconcileInterval)
	w := watcher.New(root, db, cfg.Enabled, time.Duration(cfg.DebounceMS)*time.Millisecond, interval)
	w.SetGate(func() func() { _, _, release := m.Acquire(context.Background()); return release })
	return w
}

// Submit merges under a single writer lock. Expensive changes run in a worker;
// ordinary changes return only after they have been published.
func (m *Manager) Submit(change Change) (Status, error) {
	if !m.applyMu.TryLock() {
		if m.Status().State == "applying" {
			return m.Status(), ErrBusy
		}
		// Publication is complete; briefly wait for private candidate cleanup.
		m.applyMu.Lock()
	}
	if m.closed {
		m.applyMu.Unlock()
		return m.Status(), ErrClosed
	}
	old := m.Current()
	update, err := settings.Prepare(old.Config.Settings.Path, old.Config, change.Sections, change.Secrets, change.IfMatch)
	if err != nil {
		m.applyMu.Unlock()
		return m.Status(), err
	}
	if sameStorage(old.Config.Storage, update.Config.Storage) && update.Config.Search.FTSTokenizer == "auto" {
		update.Config.Search = old.Config.Search
	}
	if update.Config.Storage.Backend == "mysql" && update.Config.Search.FTSTokenizer == "trigram" && change.Sections["search"] == nil {
		update.Config.Search = old.Config.Search
	}
	if err = validatePaths(update.Config, m.opts.DataDir); err == nil {
		err = validateAuth(update.Config)
	}
	if err != nil {
		update.Close()
		m.applyMu.Unlock()
		return m.Status(), err
	}
	heavy := !reflect.DeepEqual(old.Config.Storage, update.Config.Storage) ||
		old.Secrets.MySQLPassword != update.Secrets.MySQLPassword && update.Config.Storage.Backend == "mysql" ||
		old.Config.Vault != update.Config.Vault || old.Config.Search != update.Config.Search ||
		!old.Config.Watch.Enabled && update.Config.Watch.Enabled
	m.setStatus("applying", update.Revision, 0, "")
	work := func() error {
		defer m.applyMu.Unlock()
		defer update.Close()
		err := m.apply(update)
		if err != nil {
			m.setStatus("failed", update.Revision, 0, "配置应用失败，继续使用原配置")
			slog.Warn("runtime configuration preparation failed")
		}
		if change.OnComplete != nil {
			if completionErr := change.OnComplete(m.Status(), err); completionErr != nil {
				slog.Error("runtime configuration completion could not be recorded")
				return completionErr
			}
		}
		return err
	}
	if heavy {
		m.wg.Add(1)
		go func() { defer m.wg.Done(); _ = work() }()
		return m.Status(), nil
	}
	err = work()
	return m.Status(), err
}

func (m *Manager) setStatus(state string, target uint64, progress int, message string) {
	m.mu.Lock()
	m.status.State, m.status.TargetVersion, m.status.Progress, m.status.Error = state, target, progress, message
	m.mu.Unlock()
}

func (m *Manager) apply(update *settings.Update) error {
	old := m.Current()
	cfg, secrets := update.Config, update.Secrets
	root, err := vault.New(cfg.Vault.Path)
	if err != nil {
		return err
	}
	changedStore := !sameStorage(old.Config.Storage, cfg.Storage) ||
		cfg.Storage.Backend == "mysql" && old.Secrets.MySQLPassword != secrets.MySQLPassword
	db := old.Store
	changedVault := old.Root.Path() != root.Path()
	if changedStore {
		db, err = OpenStore(cfg, secrets)
		if err != nil {
			return err
		}
		defer func() {
			if db != m.Current().Store {
				_ = db.Close()
			}
		}()
		db.ConfigureLock(m.lock)
	}
	needIndex := changedStore || old.Config.Vault != cfg.Vault || old.Config.Search != cfg.Search ||
		!old.Config.Watch.Enabled && cfg.Watch.Enabled
	var pending *store.PendingIndex
	if needIndex {
		pending, err = db.PrepareIndex(m.ctx, root, cfg.Search.FTSTokenizer)
		if err != nil {
			return err
		}
		defer pending.Close()
		m.setStatus("applying", update.Revision, 60, "")
	}
	// Validate the provider before saving or altering a live store.
	embedder, err := prepareRegisteredEmbedding(old.Store, cfg.Embedding, secrets)
	if err != nil {
		return err
	}
	if cfg.Snapshot.Enabled {
		if _, err = exec.LookPath(cfg.Snapshot.GitBin); err != nil {
			return errors.New("Git 程序不可用")
		}
		if _, err = template.New("commit").Parse(cfg.Snapshot.CommitTemplate); err != nil {
			return errors.New("快照提交模板无效")
		}
		if cfg.Snapshot.Auth == "ssh_key" {
			info, statErr := os.Stat(cfg.Snapshot.SSHKey)
			if statErr != nil || !info.Mode().IsRegular() {
				return errors.New("SSH 私钥不可用")
			}
		}
	}
	var activate, abort func()
	if cfg.Server.Addr != old.Config.Server.Addr && m.opts.PrepareListener != nil {
		activate, abort, err = m.opts.PrepareListener(cfg.Server.Addr)
		if err != nil {
			return err
		}
		defer func() {
			if abort != nil {
				abort()
			}
		}()
	}
	newWatch := old.Watch
	replaceWatch := needIndex || cfg.Watch != old.Config.Watch
	if replaceWatch {
		newWatch = m.newWatch(root, db, cfg.Watch)
		if err = newWatch.Prepare(); err != nil {
			return err
		}
		defer func() {
			if newWatch != m.Current().Watch {
				_ = newWatch.Close()
			}
		}()
	}
	m.stopEmbedding()
	// Stop and join the old watcher before taking the exclusive gate: it may
	// itself be waiting on a lease. Requests can still run during preparation.
	if replaceWatch {
		_ = old.Watch.Close()
	}
	m.gate.Lock()
	defer m.gate.Unlock()
	published := false
	defer func() {
		if !published && replaceWatch {
			replacement := m.newWatch(old.Root, old.Store, old.Config.Watch)
			if replacement.Prepare() == nil {
				m.mu.Lock()
				restored := *m.current
				restored.Watch = replacement
				m.current = &restored
				m.mu.Unlock()
				replacement.StartPrepared()
			}
		}
		if !published {
			m.startEmbedding()
		}
	}()
	vaultLease, _, err := m.lock.Acquire(m.ctx, "__runtime_publication__", locking.MaxWait)
	if err != nil {
		return err
	}
	defer vaultLease.Release()
	publicationCtx := vaultLease.Context()
	// Refresh includes writes that finished while the candidate was prepared.
	if pending != nil {
		if err = pending.Refresh(publicationCtx, root); err != nil {
			return err
		}
	}
	var targetAuth store.AuthState
	if changedStore || changedVault {
		source, exportErr := old.Store.ExportAuthState()
		if exportErr != nil {
			return exportErr
		}
		targetAuth, err = db.ExportAuthState()
		if err != nil {
			return err
		}
		defer func() {
			if !published {
				_ = db.ImportAuthStateContext(publicationCtx, targetAuth)
				if db == old.Store {
					_ = db.RebindMemory(publicationCtx, old.Root, m.opts.DataDir)
				}
			}
		}()
		if err = db.ImportAuthStateContext(publicationCtx, source); err != nil {
			return err
		}
		if changedVault {
			if err = db.ResetMemoryVault(publicationCtx, root, m.opts.DataDir); err != nil {
				return err
			}
		} else {
			if err = db.RebindMemory(publicationCtx, root, m.opts.DataDir); err != nil {
				return err
			}
		}
	}
	// Disk epoch is shared by independent CLIs. If persistence fails, retain
	// the advanced epoch on the restored old backend rather than lowering it.
	if !changedVault {
		epoch, fenceErr := old.Store.AdvanceMemoryEpoch(publicationCtx)
		if fenceErr != nil {
			return fenceErr
		}
		if changedStore {
			defer func() {
				if !published {
					_ = old.Store.FenceMemory(publicationCtx, epoch)
				}
			}()
			if err := db.FenceMemory(publicationCtx, epoch); err != nil {
				return err
			}
		}
	}
	if changedStore {
		if err := old.Store.RetireMemory(publicationCtx); err != nil {
			return err
		}
		defer func() {
			if !published {
				_ = old.Store.ActivateMemory(publicationCtx)
			}
		}()
	}
	if err := db.PublishMemoryOptions(publicationCtx, cfg.Memory); err != nil {
		return err
	}
	defer func() {
		if !published && !changedStore && !changedVault {
			_ = db.PublishMemoryOptions(publicationCtx, old.Config.Memory)
		}
	}()
	m.setStatus("applying", update.Revision, 90, "")
	if pending != nil {
		err = pending.Activate(publicationCtx, update.Commit, update.Restore)
	} else {
		err = update.Commit()
	}
	if err != nil {
		return err
	}
	db.ConfigureMemoryOptions(cfg.Memory)
	cfg.Search.FTSTokenizer = db.Tokenizer()
	// These operations only exchange already-prepared state.
	if needIndex || cfg.Embedding != old.Config.Embedding || secrets.EmbeddingAPIKey != old.Secrets.EmbeddingAPIKey {
		db.ConfigureEmbeddingIdentity(embedder, cfg.Embedding.Model, cfg.Embedding.Dims, cfg.Embedding.BatchSize, embeddingIdentity(cfg.Embedding))
		db.ConfigureEmbeddingEndpoint(cfg.Embedding.Endpoint, cfg.Embedding.BaseURL)
	}
	old.Snapshot.SetSource(root.Path(), snapshotPath(m.opts.DataDir, root.Path(), cfg.Snapshot))
	old.Snapshot.Reconfigure(cfg.Snapshot)
	m.setLevel(cfg.Log.Level)
	if err := m.logWriter.configure(cfg.Log.MaxSpaceMB); err != nil {
		slog.Error("log retention update failed")
	}
	next := &State{Config: cfg, Secrets: secrets, Version: update.Revision, Store: db, Root: root, Watch: newWatch, Snapshot: old.Snapshot,
		Service: knowledge.New(root, db, m.lock, m.opts.DataDir)}
	m.mu.Lock()
	m.current = next
	m.status.Version = update.Revision
	m.mu.Unlock()
	published = true
	if replaceWatch {
		newWatch.StartPrepared()
	}
	if activate != nil {
		activate()
		abort = nil
	}
	// Every old request and background operation has released its lease.
	if changedStore {
		_ = old.Store.Close()
	}
	m.startEmbedding()
	m.setStatus("applied", update.Revision, 100, "")
	return nil
}

func (m *Manager) stopEmbedding() {
	if m.embedCancel != nil {
		m.embedCancel()
		if m.embedDone != nil {
			<-m.embedDone
		}
		m.embedCancel = nil
		m.embedDone = nil
	}
}

func (m *Manager) startEmbedding() {
	m.stopEmbedding()
	state := m.Current()
	if state.Config.Embedding.Provider == "none" {
		m.mu.Lock()
		m.status.EmbeddingState = "disabled"
		m.status.EmbeddingError = ""
		m.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(m.ctx)
	done := make(chan struct{})
	m.embedCancel = cancel
	m.embedDone = done
	m.mu.Lock()
	m.status.EmbeddingState = "applying"
	m.status.EmbeddingChecked = 0
	m.status.EmbeddingUpdated = 0
	m.status.EmbeddingError = ""
	m.mu.Unlock()
	m.wg.Add(1)
	go func() {
		defer func() {
			cancel()
			close(done)
			m.wg.Done()
		}()
		m.mu.Lock()
		m.status.EmbeddingState = "applying"
		m.status.EmbeddingChecked = 0
		m.status.EmbeddingUpdated = 0
		m.status.EmbeddingError = ""
		m.mu.Unlock()
		var err error
		cursor := ""
		for ctx.Err() == nil {
			held, current, release := m.Acquire(ctx)
			if ctx.Err() != nil || current.Version != state.Version {
				release()
				return
			}
			work, captureErr := current.Store.CaptureEmbeddingAfter(held, current.Config.Embedding.Endpoint, current.Config.Embedding.BaseURL, cursor)
			release()
			if captureErr != nil || work == nil {
				err = captureErr
				break
			}
			cursor = work.Cursor()
			if work.Size() == 0 {
				continue
			}
			vectors, computeErr := work.Compute(ctx)
			if computeErr != nil {
				err = computeErr
				break
			}
			held, current, release = m.Acquire(ctx)
			if ctx.Err() != nil || current.Version != state.Version {
				release()
				return
			}
			err = current.Store.CommitEmbedding(held, work, vectors)
			release()
			if err != nil {
				break
			}
			m.mu.Lock()
			m.status.EmbeddingChecked += work.Size()
			m.status.EmbeddingUpdated += work.Size()
			m.mu.Unlock()
		}
		m.mu.Lock()
		if ctx.Err() == nil {
			m.status.EmbeddingState = "ready"
			if err != nil {
				m.status.EmbeddingState = "failed"
				m.status.EmbeddingError = err.Error()
			}
		}
		m.mu.Unlock()
	}()
}

func (m *Manager) Close() error {
	m.cancel()
	m.applyMu.Lock()
	if m.closed {
		m.applyMu.Unlock()
		return nil
	}
	m.closed = true
	old := m.Current()
	_ = old.Watch.Close()
	m.applyMu.Unlock()
	m.wg.Wait()
	m.gate.Lock()
	defer m.gate.Unlock()
	return old.Store.Close()
}

func (m *Manager) setLevel(value string) {
	level := slog.LevelInfo
	switch value {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	}
	m.level.Set(level)
}

func validateAuth(cfg config.Config) error {
	if cfg.Auth.Enabled {
		return nil
	}
	host, _, err := net.SplitHostPort(cfg.Server.Addr)
	ip := net.ParseIP(host)
	if err != nil || ip == nil || !ip.IsLoopback() {
		return errors.New("关闭认证时监听地址必须为 loopback")
	}
	return nil
}

func Validate(cfg config.Config, dataDir string) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	if err := validatePaths(cfg, dataDir); err != nil {
		return err
	}
	return validateAuth(cfg)
}

func validatePaths(cfg config.Config, dataDir string) error {
	paths := []string{cfg.Vault.Path, cfg.Storage.LockPath, cfg.Settings.Path, cfg.Auth.AdminSecretPath}
	if cfg.Storage.Backend == "sqlite" {
		paths = append(paths, cfg.Storage.DBPath)
	}
	base, err := filepath.Abs(dataDir)
	if err != nil {
		return err
	}
	if real, err := filepath.EvalSymlinks(base); err == nil {
		base = real
	}
	for _, path := range paths {
		abs, err := filepath.Abs(path)
		if err != nil {
			return err
		}
		// Evaluate the nearest existing ancestor, so a symlink cannot bypass
		// the data boundary even when the final file does not exist yet.
		probe := abs
		for {
			real, evalErr := filepath.EvalSymlinks(probe)
			if evalErr == nil {
				suffix, _ := filepath.Rel(probe, abs)
				abs = filepath.Join(real, suffix)
				break
			}
			if !errors.Is(evalErr, os.ErrNotExist) {
				return evalErr
			}
			parent := filepath.Dir(probe)
			if parent == probe {
				return evalErr
			}
			probe = parent
		}
		rel, err := filepath.Rel(base, abs)
		if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return errors.New("路径必须位于 data 目录内")
		}
		for _, part := range strings.Split(rel, string(filepath.Separator)) {
			if strings.EqualFold(part, ".git") || strings.EqualFold(part, ".obsidian") {
				return errors.New("禁止使用保留目录")
			}
		}
	}
	return nil
}

func sameStorage(a, b config.Storage) bool {
	if a.Backend != b.Backend {
		return false
	}
	if a.Backend == "mysql" {
		return a.MySQL == b.MySQL
	}
	return filepath.Clean(a.DBPath) == filepath.Clean(b.DBPath)
}

func OpenStore(cfg config.Config, secrets settings.Secrets) (*store.Store, error) {
	if cfg.Storage.Backend == "mysql" && secrets.MySQLPassword == "" {
		return nil, errors.New("MySQL 密码未配置")
	}
	my := cfg.Storage.MySQL
	return store.OpenOptions(store.Options{Driver: cfg.Storage.Backend, Path: cfg.Storage.DBPath,
		MySQL: store.MySQLOptions{Host: my.Host, Port: my.Port, User: my.User, Password: secrets.MySQLPassword, Database: my.Database, Charset: my.Charset, Params: my.Params}})
}

func prepareEmbedding(cfg config.Embedding, key string) (embedding.Embedder, error) {
	if cfg.Provider == "none" {
		return nil, nil
	}
	return embedding.NewOpenAI(cfg.BaseURL, key, cfg.Model, cfg.Dims, cfg.OmitDimensions)
}

func embeddingIdentity(cfg config.Embedding) string {
	return cfg.Provider + ":" + strings.TrimRight(cfg.BaseURL, "/") + ":" + embedding.CacheVersion
}

func snapshotPath(dataDir, root string, cfg config.Snapshot) string {
	sum := sha256.Sum256([]byte(root + "\x00" + cfg.Repo + "\x00" + cfg.Branch))
	return filepath.Join(dataDir, fmt.Sprintf("snapshot-%x", sum[:8]))
}

func configureEmbedding(db *store.Store, cfg config.Embedding, secrets settings.Secrets) error {
	e, err := prepareRegisteredEmbedding(db, cfg, secrets)
	if err != nil {
		return fmt.Errorf("prepare embedding provider")
	}
	db.ConfigureEmbeddingIdentity(e, cfg.Model, cfg.Dims, cfg.BatchSize, embeddingIdentity(cfg))
	db.ConfigureEmbeddingEndpoint(cfg.Endpoint, cfg.BaseURL)
	return nil
}

func prepareRegisteredEmbedding(db *store.Store, cfg config.Embedding, secrets settings.Secrets) (embedding.Embedder, error) {
	if cfg.Provider == "none" {
		return nil, nil
	}
	endpoint, err := db.RegisteredEndpoint(context.Background(), cfg.Endpoint)
	if err != nil || strings.TrimRight(endpoint.URL, "/") != strings.TrimRight(cfg.BaseURL, "/") {
		return nil, errors.New("embedding endpoint is not registered")
	}
	key, err := ResolveCredential(endpoint.CredentialRef, secrets)
	if err != nil {
		return nil, err
	}
	return prepareEmbedding(cfg, key)
}
