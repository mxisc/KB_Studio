package watch

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fsnotify/fsnotify"

	"kbgo/internal/store"
	"kbgo/internal/vault"
)

// errNoStore is returned when no index database has been attached.
var errNoStore = errors.New("watch: index store is not configured")

type Snapshot struct {
	WatchStatus     string     `json:"watch_status"`
	LastReconcileAt *time.Time `json:"last_reconcile_at"`
}

type ReconcileResult struct {
	Checked int
	Fixed   int
}

type Manager struct {
	root vault.Root
	// database is swapped atomically so the admin panel can move the watcher to
	// a newly opened backend while events keep flowing. Every operation loads
	// the pointer once and finishes against that store.
	database   *store.Store
	debounce   time.Duration
	interval   time.Duration
	enabled    bool
	watcher    *fsnotify.Watcher
	done       chan struct{}
	closeOnce  sync.Once
	exited     chan struct{}
	started    bool
	gate       func() func()
	stateMu    sync.RWMutex
	status     string
	last       *time.Time
	updates    atomic.Uint64
	suppressed atomic.Uint64
}

func New(root vault.Root, database *store.Store, enabled bool, debounce, interval time.Duration) *Manager {
	status := "disabled"
	if enabled {
		status = "error"
	}
	manager := &Manager{root: root, enabled: enabled, debounce: debounce, interval: interval, done: make(chan struct{}), status: status}
	manager.database = database
	return manager
}

// currentStore returns the database pinned for this watcher instance.
func (m *Manager) currentStore() *store.Store {
	return m.database
}

// Start enables recursive watching. Setup failures are reflected in Status and
// returned to the caller for logging, but do not make the hosting service fail.
func (m *Manager) Start() error {
	if err := m.Prepare(); err != nil {
		return err
	}
	m.StartPrepared()
	return nil
}

// Prepare validates the recursive subscription without starting index writes.
func (m *Manager) Prepare() error {
	if !m.enabled {
		return nil
	}
	w, err := fsnotify.NewWatcher()
	if err != nil {
		return m.fail(err)
	}
	m.watcher = w
	if err := m.addTree(m.root.Path()); err != nil {
		_ = w.Close()
		return m.fail(err)
	}
	return nil
}

func (m *Manager) SetGate(gate func() func()) { m.gate = gate }

func (m *Manager) StartPrepared() {
	if !m.enabled || m.started {
		return
	}
	m.started = true
	m.exited = make(chan struct{})
	m.setStatus("running")
	go func() { defer close(m.exited); m.run() }()
}

func (m *Manager) Close() error {
	var err error
	m.closeOnce.Do(func() {
		close(m.done)
		if m.watcher != nil {
			err = m.watcher.Close()
		}
		if m.exited != nil {
			<-m.exited
		}
	})
	return err
}

func (m *Manager) Snapshot() Snapshot {
	m.stateMu.RLock()
	defer m.stateMu.RUnlock()
	return Snapshot{WatchStatus: m.status, LastReconcileAt: m.last}
}

func (m *Manager) UpdateCount() uint64     { return m.updates.Load() }
func (m *Manager) SuppressedCount() uint64 { return m.suppressed.Load() }

func (m *Manager) run() {
	defer log.Printf("vault watcher stopped")
	log.Printf("vault watcher started")
	pending := make(map[string]struct{})
	var timer *time.Timer
	var timerC <-chan time.Time
	reconcileTicker := time.NewTicker(m.interval)
	defer reconcileTicker.Stop()
	errorsCh := m.watcher.Errors
	for {
		select {
		case <-m.done:
			if timer != nil {
				timer.Stop()
			}
			return
		case event, ok := <-m.watcher.Events:
			if !ok {
				m.setStatus("error")
				return
			}
			if m.ignored(event.Name) {
				continue
			}
			if event.Op&fsnotify.Create != 0 {
				if info, err := os.Lstat(event.Name); err == nil && info.IsDir() {
					if err := m.addTree(event.Name); err != nil {
						log.Printf("watch add directory failed")
					}
				}
			}
			pending[event.Name] = struct{}{}
			if timer == nil {
				timer = time.NewTimer(m.debounce)
			} else {
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(m.debounce)
			}
			timerC = timer.C
		case <-timerC:
			batch := pending
			pending = make(map[string]struct{})
			timerC = nil
			needReconcile := false
			for path := range batch {
				reconcile, err := m.apply(path)
				if err != nil {
					log.Printf("watch update source:%x failed", sha256.Sum256([]byte(path)))
				}
				if reconcile {
					needReconcile = true
				}
			}
			if needReconcile {
				if _, err := m.Reconcile(); err != nil {
					log.Printf("vault reconcile failed")
				}
			}
		case _, ok := <-errorsCh:
			if !ok {
				errorsCh = nil
				continue
			}
			log.Printf("vault watcher error")
			m.setStatus("error")
		case <-reconcileTicker.C:
			result, err := m.Reconcile()
			if err != nil {
				slog.Warn("vault reconcile failed")
				continue
			}
			if result.Fixed > 0 {
				log.Printf("vault reconcile complete: checked=%d fixed=%d", result.Checked, result.Fixed)
			} else if slog.Default().Enabled(context.Background(), slog.LevelDebug) {
				slog.Debug(fmt.Sprintf("vault reconcile complete: checked=%d fixed=%d", result.Checked, result.Fixed))
			}
		}
	}
}

func (m *Manager) apply(path string) (bool, error) {
	if m.gate != nil {
		release := m.gate()
		defer release()
	}
	return m.applyLocked(path)
}

func (m *Manager) applyLocked(path string) (bool, error) {
	database := m.currentStore()
	if database == nil {
		return false, errNoStore
	}
	rel, err := filepath.Rel(m.root.Path(), path)
	if err != nil || rel == "." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false, nil
	}
	rel = filepath.ToSlash(rel)
	if !strings.EqualFold(filepath.Ext(rel), ".md") {
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			return true, nil
		}
		return false, nil
	}
	changed, err := database.ObserveSource(context.Background(), m.root, rel)
	if err != nil {
		return false, err
	}
	if changed {
		m.updates.Add(1)
	} else {
		m.suppressed.Add(1)
	}
	return false, nil
}

func (m *Manager) Reconcile() (ReconcileResult, error) {
	if m.gate != nil {
		release := m.gate()
		defer release()
	}
	return m.reconcileLocked()
}

func (m *Manager) reconcileLocked() (ReconcileResult, error) {
	database := m.currentStore()
	if database == nil {
		return ReconcileResult{}, errNoStore
	}
	if err := database.RecoverMemory(context.Background()); err != nil {
		return ReconcileResult{}, err
	}
	paths, err := m.root.NotePaths()
	if err != nil {
		return ReconcileResult{}, err
	}
	entries, err := database.IndexEntries()
	if err != nil {
		return ReconcileResult{}, err
	}
	db := make(map[string]string, len(entries))
	for _, entry := range entries {
		db[entry.Path] = entry.Checksum
	}
	result := ReconcileResult{}
	for _, notePath := range paths {
		result.Checked++
		changed, err := database.ObserveSource(context.Background(), m.root, notePath)
		if err != nil {
			return result, err
		}
		if changed {
			result.Fixed++
		}
		delete(db, notePath)
	}
	for path := range db {
		result.Checked++
		changed, err := database.ObserveSource(context.Background(), m.root, path)
		if err != nil {
			return result, err
		}
		if changed {
			result.Fixed++
		}
	}
	now := time.Now().UTC()
	m.stateMu.Lock()
	m.last = &now
	m.stateMu.Unlock()
	return result, nil
}

func (m *Manager) addTree(root string) error {
	return filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !entry.IsDir() {
			return nil
		}
		if path != root && m.ignored(path) {
			return filepath.SkipDir
		}
		if err := m.watcher.Add(path); err != nil {
			return errors.New("watch subscription failed")
		}
		return nil
	})
}

func (m *Manager) ignored(path string) bool {
	rel, err := filepath.Rel(m.root.Path(), path)
	if err != nil || rel == "." {
		return false
	}
	for _, part := range strings.Split(filepath.ToSlash(rel), "/") {
		if part == ".git" || part == ".obsidian" || part == "_memory" || part == "data" || strings.HasPrefix(part, ".tmp-") {
			return true
		}
	}
	return false
}

func (m *Manager) fail(err error) error {
	m.setStatus("error")
	return err
}

func (m *Manager) setStatus(status string) {
	m.stateMu.Lock()
	m.status = status
	m.stateMu.Unlock()
}
