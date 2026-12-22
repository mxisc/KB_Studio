package store

import (
	"context"

	"kbgo/internal/config"
)

func (s *Store) MemoryOptions() config.Memory {
	s.memoryMu.RLock()
	defer s.memoryMu.RUnlock()
	if s.memoryOptions == nil {
		return config.DefaultMemory()
	}
	return *s.memoryOptions
}

// ConfigureMemoryOptions exchanges a fully validated value while runtime holds
// its publication gate.
func (s *Store) ConfigureMemoryOptions(options config.Memory) {
	s.memoryMu.Lock()
	s.memoryOptions = &options
	s.memoryMu.Unlock()
}

func (s *Store) PublishMemoryOptions(ctx context.Context, options config.Memory) error {
	raw, err := canonicalPolicyJSON(options)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "DELETE FROM memory_state WHERE `key`='memory_config'"); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO memory_state(`key`,`value`) VALUES('memory_config',?)", raw); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.ConfigureMemoryOptions(options)
	if s.memoryLifecycle != nil {
		s.memoryMu.Lock()
		s.memoryLifecycle.configFingerprint = fullChecksum([]byte(raw))
		s.memoryMu.Unlock()
	}
	return nil
}
