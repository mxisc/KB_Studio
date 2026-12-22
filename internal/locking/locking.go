package locking

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gofrs/flock"
)

const (
	MaxWait       = 2 * time.Second
	retryInterval = 25 * time.Millisecond
)

var ErrTimeout = errors.New("write lock wait timed out")

type heldKey struct{}

type Manager struct {
	path   string
	shards [64]chan struct{}
	gate   chan struct{}
	status atomic.Int32
}

type Lease struct {
	manager *Manager
	shard   chan struct{}
	file    *flock.Flock
	ctx     context.Context
	once    sync.Once
}

func New(path string) (*Manager, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve lock path: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		return nil, fmt.Errorf("create lock directory: %w", err)
	}
	m := &Manager{path: abs, gate: sharedGate(abs)}
	for i := range m.shards {
		m.shards[i] = make(chan struct{}, 1)
		m.shards[i] <- struct{}{}
	}
	return m, nil
}

func (m *Manager) Path() string { return m.path }

func (m *Manager) Status() string {
	switch m.status.Load() {
	case 1:
		return "contended"
	case 2:
		return "stale"
	default:
		return "ok"
	}
}

func (m *Manager) Acquire(parent context.Context, key string, wait time.Duration) (*Lease, time.Duration, error) {
	if parent.Value(heldKey{}) == m {
		return &Lease{ctx: parent}, 0, nil
	}
	if wait < 0 || wait > MaxWait {
		return nil, 0, fmt.Errorf("wait must be between 0 and %s", MaxWait)
	}
	started := time.Now()
	ctx, cancel := context.WithTimeout(parent, wait)
	if wait == 0 {
		ctx, cancel = context.WithCancel(parent)
	}
	defer cancel()
	shard := m.shards[shardIndex(key)]
	if wait == 0 {
		select {
		case <-shard:
		default:
			m.status.Store(1)
			return nil, time.Since(started), ErrTimeout
		}
	} else {
		select {
		case <-shard:
		case <-ctx.Done():
			m.status.Store(1)
			return nil, time.Since(started), ErrTimeout
		}
	}
	if wait == 0 {
		select {
		case <-m.gate:
		default:
			shard <- struct{}{}
			m.status.Store(1)
			return nil, time.Since(started), ErrTimeout
		}
	} else {
		select {
		case <-m.gate:
		case <-ctx.Done():
			shard <- struct{}{}
			m.status.Store(1)
			return nil, time.Since(started), ErrTimeout
		}
	}

	file := flock.New(m.path)
	locked := false
	var err error
	if wait == 0 {
		locked, err = file.TryLock()
	} else {
		locked, err = file.TryLockContext(ctx, retryInterval)
	}
	if err != nil {
		_ = file.Close()
		m.gate <- struct{}{}
		shard <- struct{}{}
		if errors.Is(err, context.DeadlineExceeded) || (errors.Is(err, context.Canceled) && parent.Err() == nil) {
			m.status.Store(1)
			return nil, time.Since(started), ErrTimeout
		}
		m.status.Store(2)
		return nil, time.Since(started), fmt.Errorf("acquire file lock: %w", err)
	}
	if !locked {
		_ = file.Close()
		m.gate <- struct{}{}
		shard <- struct{}{}
		m.status.Store(1)
		return nil, time.Since(started), ErrTimeout
	}
	m.status.Store(0)
	held := context.WithValue(parent, heldKey{}, m)
	return &Lease{manager: m, shard: shard, file: file, ctx: held}, time.Since(started), nil
}

func (l *Lease) Context() context.Context { return l.ctx }

func (l *Lease) Release() error {
	if l.manager == nil {
		return nil
	}
	var err error
	l.once.Do(func() {
		err = l.file.Unlock()
		if closeErr := l.file.Close(); err == nil {
			err = closeErr
		}
		l.manager.gate <- struct{}{}
		l.shard <- struct{}{}
		if err != nil {
			l.manager.status.Store(2)
		}
	})
	return err
}

var processGates = struct {
	sync.Mutex
	byPath map[string]chan struct{}
}{byPath: make(map[string]chan struct{})}

func sharedGate(path string) chan struct{} {
	processGates.Lock()
	defer processGates.Unlock()
	if gate := processGates.byPath[path]; gate != nil {
		return gate
	}
	gate := make(chan struct{}, 1)
	gate <- struct{}{}
	processGates.byPath[path] = gate
	return gate
}

func shardIndex(key string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(key))
	return h.Sum64() % 64
}
