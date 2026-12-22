package snapshot

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"text/template"
	"time"

	"kbgo/internal/config"
)

var ErrNonFastForward = errors.New("NON_FAST_FORWARD")

type Result struct {
	Status string    `json:"status"`
	Commit string    `json:"commit,omitempty"`
	Time   time.Time `json:"time"`
}

type Status struct {
	Enabled    bool       `json:"enabled"`
	Repo       string     `json:"repo"`
	Branch     string     `json:"branch"`
	Interval   string     `json:"interval"`
	Configured bool       `json:"configured"`
	LastRun    *time.Time `json:"last_run"`
	LastResult string     `json:"last_result"`
	Pending    bool       `json:"pending"`
}

type Manager struct {
	cfg        config.Snapshot
	vaultPath  string
	workPath   string
	mu         sync.Mutex
	runMu      sync.Mutex
	status     Status
	now        func() time.Time
	started    bool
	warn       func(error)
	wake       chan struct{}
	token      func() (string, error)
	gate       func(context.Context) func()
	statusPath string
}

// SetStatusPath restores the durable last-run fields; pending is runtime-only.
func (m *Manager) SetStatusPath(path string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.statusPath = path
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var saved struct {
		LastRun    *time.Time `json:"last_run"`
		LastResult string     `json:"last_result"`
	}
	if err := json.Unmarshal(data, &saved); err != nil {
		return fmt.Errorf("invalid snapshot status: %w", err)
	}
	m.status.LastRun, m.status.LastResult = saved.LastRun, saved.LastResult
	return nil
}

func (m *Manager) saveStatus() error {
	if m.statusPath == "" {
		return nil
	}
	data, err := json.Marshal(struct {
		LastRun    *time.Time `json:"last_run"`
		LastResult string     `json:"last_result"`
	}{m.status.LastRun, m.status.LastResult})
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(m.statusPath), ".tmp-snapshot-status-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(data); err != nil {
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
	if err := os.Rename(f.Name(), m.statusPath); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(m.statusPath))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// SetGate coordinates both scheduled and manual snapshots with runtime swaps.
func (m *Manager) SetGate(gate func(context.Context) func()) { m.gate = gate }

// SetSource is called after runtime has drained requests and scheduled runs.
func (m *Manager) SetSource(vaultPath, workPath string) {
	m.runMu.Lock()
	defer m.runMu.Unlock()
	m.vaultPath, m.workPath = vaultPath, workPath
}

func New(cfg config.Snapshot, vaultPath, workPath string) *Manager {
	return &Manager{cfg: cfg, vaultPath: vaultPath, workPath: workPath, status: newStatus(cfg), now: time.Now}
}

// SetTokenResolver injects a per-run token resolver. Nil falls back to TokenEnv.
func (m *Manager) SetTokenResolver(resolver func() (string, error)) {
	m.mu.Lock()
	m.token = resolver
	m.mu.Unlock()
}

func (m *Manager) resolveToken(cfg config.Snapshot) (string, error) {
	m.mu.Lock()
	resolver := m.token
	m.mu.Unlock()
	if resolver != nil {
		token, err := resolver()
		if err != nil || token != "" {
			return token, err
		}
	}
	if !config.ValidSnapshotTokenEnv(cfg.TokenEnv) {
		return "", nil
	}
	return os.Getenv(cfg.TokenEnv), nil
}

func newStatus(cfg config.Snapshot) Status {
	return Status{Enabled: cfg.Enabled, Repo: cfg.Repo, Branch: cfg.Branch, Interval: cfg.Interval, Configured: cfg.Repo != ""}
}

// Snapshot returns a copy of the current runtime status.
func (m *Manager) Snapshot() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.status
}

// Config returns the configuration currently used by the manager.
func (m *Manager) Config() config.Snapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cfg
}

// Reconfigure applies cfg to the manager. The scheduler, if running, is woken
// up so it can start, restart, or stop its timer without blocking the caller.
// Reconfigure is safe to call while a snapshot Run is in progress.
func (m *Manager) Reconfigure(cfg config.Snapshot) {
	m.mu.Lock()
	m.cfg = cfg
	m.status.Enabled = cfg.Enabled
	m.status.Repo = cfg.Repo
	m.status.Branch = cfg.Branch
	m.status.Interval = cfg.Interval
	m.status.Configured = cfg.Repo != ""
	wake := m.wake
	started := m.started
	m.mu.Unlock()
	if !started {
		return
	}
	select {
	case wake <- struct{}{}:
	default:
	}
}

func (m *Manager) Run(ctx context.Context) (result Result, err error) {
	m.runMu.Lock()
	defer m.runMu.Unlock()
	runCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	cfg := m.Config()
	m.mu.Lock()
	m.status.Pending = true
	m.mu.Unlock()
	defer func() {
		now := m.now()
		m.mu.Lock()
		m.status.Pending = false
		m.status.LastRun = &now
		if err != nil {
			m.status.LastResult = err.Error()
		} else {
			m.status.LastResult = result.Status
		}
		saveErr := m.saveStatus()
		warn := m.warn
		m.mu.Unlock()
		if saveErr != nil && warn != nil {
			warn(errors.New("snapshot status persistence failed"))
		}
	}()
	if err := cfg.Validate(); err != nil {
		return Result{}, fmt.Errorf("INVALID_SNAPSHOT_CONFIG: %w", err)
	}
	if cfg.Repo == "" {
		return Result{}, errors.New("SNAPSHOT_REPO_REQUIRED: snapshot.repo is empty")
	}
	if cfg.Auth == "token_env" {
		token, tokenErr := m.resolveToken(cfg)
		if tokenErr != nil {
			return Result{}, fmt.Errorf("CREDENTIAL_MISSING: resolve token: %w", tokenErr)
		}
		if token == "" {
			return Result{}, fmt.Errorf("CREDENTIAL_MISSING: token is not configured (save it in Settings or set %s)", cfg.TokenEnv)
		}
		if strings.ContainsAny(token, "\r\n") {
			return Result{}, errors.New("CREDENTIAL_INVALID: token must not contain newlines")
		}
	}
	if cfg.Auth == "ssh_key" {
		if info, statErr := os.Stat(cfg.SSHKey); statErr != nil || info.IsDir() {
			return Result{}, errors.New("CREDENTIAL_MISSING: configured SSH key is unavailable")
		}
	}
	if err := m.ensureClone(runCtx, cfg); err != nil {
		return Result{}, err
	}
	copyWithGate := func() error {
		if m.gate != nil {
			release := m.gate(runCtx)
			defer release()
		}
		return m.copyVault()
	}
	if err := copyWithGate(); err != nil {
		return Result{}, fmt.Errorf("COPY_FAILED: %w", err)
	}
	if _, err := m.git(runCtx, cfg, "add", "-A"); err != nil {
		return Result{}, err
	}
	changed, err := m.hasChanges(runCtx, cfg)
	if err != nil {
		return Result{}, err
	}
	now := m.now().UTC()
	if !changed && !m.hasUnpushedCommits(runCtx, cfg) {
		return Result{Status: "skipped", Time: now}, nil
	}
	if changed {
		message, err := renderCommit(cfg.CommitTemplate, now)
		if err != nil {
			return Result{}, fmt.Errorf("INVALID_COMMIT_TEMPLATE: %w", err)
		}
		if _, err := m.git(runCtx, cfg, "-c", "user.name="+cfg.AuthorName, "-c", "user.email="+cfg.AuthorEmail, "commit", "-m", message); err != nil {
			return Result{}, err
		}
	}
	if _, err := m.git(runCtx, cfg, "-c", "protocol.ext.allow=never", "fetch", "origin", "--", cfg.Branch); err != nil {
		return Result{}, err
	}
	if cfg.FFOnly {
		cmd := exec.CommandContext(runCtx, cfg.GitBin, "-c", "protocol.ext.allow=never", "merge-base", "--is-ancestor", "refs/remotes/origin/"+cfg.Branch, "HEAD")
		cmd.Dir = m.workPath
		cmd.Env = m.gitEnv(cfg, nil)
		if output, checkErr := cmd.CombinedOutput(); checkErr != nil {
			return Result{}, fmt.Errorf("%w: remote branch advanced or diverged; snapshot kept at %s (%s)", ErrNonFastForward, m.workPath, cleanOutput(output))
		}
	}
	if _, err := m.git(runCtx, cfg, "-c", "protocol.ext.allow=never", "push", "origin", "--", "HEAD:"+cfg.Branch); err != nil {
		return Result{}, err
	}
	commit, err := m.git(runCtx, cfg, "rev-parse", "HEAD")
	if err != nil {
		return Result{}, err
	}
	return Result{Status: "pushed", Commit: strings.TrimSpace(commit), Time: now}, nil
}

func (m *Manager) Start(ctx context.Context, warn func(error)) {
	m.mu.Lock()
	if m.started {
		m.mu.Unlock()
		return
	}
	m.started = true
	m.warn = warn
	m.wake = make(chan struct{}, 1)
	wake := m.wake
	m.mu.Unlock()
	go m.schedule(ctx, wake)
}

// schedule runs the snapshot timer. Every change of configuration (interval,
// enabled) wakes it through the wake channel so the timer is rebuilt from the
// latest config. The timer is created per interval rather than as a ticker so
// Reconfigure can replace the interval without leaking goroutines.
func (m *Manager) schedule(ctx context.Context, wake <-chan struct{}) {
	var timer *time.Timer
	var ticks <-chan time.Time
	stopTimer := func() {
		if timer == nil {
			return
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer = nil
		ticks = nil
	}
	defer stopTimer()
	reset := func() {
		stopTimer()
		m.mu.Lock()
		cfg := m.cfg
		m.mu.Unlock()
		if !cfg.Enabled {
			return
		}
		interval, err := time.ParseDuration(cfg.Interval)
		if err != nil || interval <= 0 {
			return
		}
		timer = time.NewTimer(interval)
		ticks = timer.C
	}
	reset()
	for {
		select {
		case <-ctx.Done():
			return
		case <-wake:
			reset()
		case <-ticks:
			timer = nil
			ticks = nil
			if _, err := m.Run(ctx); err != nil {
				m.mu.Lock()
				warn := m.warn
				m.mu.Unlock()
				if warn != nil {
					warn(err)
				}
			}
			reset()
		}
	}
}

func (m *Manager) ensureClone(ctx context.Context, cfg config.Snapshot) error {
	if info, err := os.Stat(filepath.Join(m.workPath, ".git")); err == nil && info.IsDir() {
		return nil
	}
	if _, err := os.Stat(m.workPath); err == nil {
		entries, readErr := os.ReadDir(m.workPath)
		if readErr != nil || len(entries) != 0 {
			return errors.New("SNAPSHOT_WORKTREE_INVALID: data/snapshot exists but is not a git worktree")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("SNAPSHOT_WORKTREE_INVALID: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(m.workPath), 0o755); err != nil {
		return fmt.Errorf("CLONE_FAILED: %w", err)
	}
	cmd := exec.CommandContext(ctx, cfg.GitBin, "-c", "protocol.ext.allow=never", "clone", "--branch", cfg.Branch, "--single-branch", "--", cfg.Repo, m.workPath)
	cmd.Env = m.gitEnv(cfg, nil)
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("CLONE_FAILED: repository unavailable: %s", cleanOutput(output))
	}
	return nil
}

func (m *Manager) copyVault() error {
	entries, err := os.ReadDir(m.workPath)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Name() == ".git" {
			continue
		}
		if err := os.RemoveAll(filepath.Join(m.workPath, entry.Name())); err != nil {
			return err
		}
	}
	return filepath.WalkDir(m.vaultPath, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == m.vaultPath {
			return nil
		}
		if ignored(entry.Name()) {
			if entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink is not allowed: %s", path)
		}
		rel, err := filepath.Rel(m.vaultPath, path)
		if err != nil {
			return err
		}
		destination := filepath.Join(m.workPath, rel)
		if entry.IsDir() {
			return os.MkdirAll(destination, info.Mode().Perm())
		}
		return copyFile(path, destination, info.Mode().Perm())
	})
}

func ignored(name string) bool {
	return strings.EqualFold(name, ".git") || strings.EqualFold(name, ".obsidian") || name == "data" || strings.HasPrefix(name, ".tmp-")
}

func copyFile(source, destination string, mode fs.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(destination), 0o755); err != nil {
		return err
	}
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(destination, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err = io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func (m *Manager) hasChanges(ctx context.Context, cfg config.Snapshot) (bool, error) {
	output, err := m.git(ctx, cfg, "status", "--porcelain")
	return strings.TrimSpace(output) != "", err
}

func (m *Manager) hasUnpushedCommits(ctx context.Context, cfg config.Snapshot) bool {
	output, err := m.git(ctx, cfg, "rev-list", "--max-count=1", "refs/remotes/origin/"+cfg.Branch+"..HEAD")
	return err == nil && strings.TrimSpace(output) != ""
}

func (m *Manager) git(ctx context.Context, cfg config.Snapshot, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, cfg.GitBin, args...)
	cmd.Dir = m.workPath
	cmd.Env = m.gitEnv(cfg, nil)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("GIT_FAILED: git %s: %s", args[0], cleanOutput(output))
	}
	return string(output), nil
}

func (m *Manager) gitEnv(cfg config.Snapshot, extra []string) []string {
	env := append([]string{}, os.Environ()...)
	env = append(env, "GIT_TERMINAL_PROMPT=0")
	if cfg.Auth == "ssh_key" {
		env = append(env, "GIT_SSH_COMMAND=ssh -i "+shellQuote(cfg.SSHKey)+" -o IdentitiesOnly=yes")
	}
	if cfg.Auth == "token_env" {
		if token, _ := m.resolveToken(cfg); token != "" && !strings.ContainsAny(token, "\r\n") {
			env = append(env, "GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=http.extraHeader", "GIT_CONFIG_VALUE_0=Authorization: Bearer "+token)
		}
	}
	return append(env, extra...)
}

func renderCommit(pattern string, now time.Time) (string, error) {
	tmpl, err := template.New("commit").Parse(pattern)
	if err != nil {
		return "", err
	}
	var output bytes.Buffer
	if err := tmpl.Execute(&output, struct{ Time string }{Time: now.Format(time.RFC3339)}); err != nil {
		return "", err
	}
	if strings.TrimSpace(output.String()) == "" {
		return "", errors.New("rendered message is empty")
	}
	return output.String(), nil
}

func cleanOutput(output []byte) string {
	value := strings.TrimSpace(string(output))
	if value == "" {
		return "git command failed"
	}
	return value
}

func shellQuote(value string) string { return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'" }
