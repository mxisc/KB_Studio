package store

import (
	"context"
	"errors"
	"strconv"

	"kbgo/internal/memory/policy"
	"kbgo/internal/vault"
)

// CheckMemoryFence must precede every filesystem write. Shared disk identity
// fences a still-open old SQL backend even in another process.
func (s *Store) CheckMemoryFence(ctx context.Context) (resultErr error) {
	defer func() {
		if resultErr != nil && ctx.Err() != nil {
			resultErr = ctx.Err()
		}
	}()
	if s.memoryLifecycle == nil {
		return errors.New("memory lifecycle is unavailable")
	}
	identity, err := s.memoryLifecycle.journal.Identity(ctx)
	if err != nil {
		return err
	}
	epoch, err := s.memoryNumber(ctx, s.db, "recovery_epoch")
	if err != nil || epoch != identity.RecoveryEpoch {
		return policy.ErrStale
	}
	vaultID, exists, err := memoryStateValue(ctx, s.db, "memory_vault_id")
	if err != nil || !exists || vaultID != string(identity.VaultID) {
		return policy.ErrStale
	}
	retired, _, err := memoryStateValue(ctx, s.db, "runtime_retired")
	if err != nil || retired == "1" {
		return policy.ErrStale
	}
	raw, exists, err := memoryStateValue(ctx, s.db, "memory_config")
	s.memoryMu.RLock()
	fingerprint := s.memoryLifecycle.configFingerprint
	s.memoryMu.RUnlock()
	if err != nil || exists && fullChecksum([]byte(raw)) != fingerprint {
		return policy.ErrStale
	}
	return nil
}

func (s *Store) AdvanceMemoryEpoch(ctx context.Context) (int64, error) {
	lease, err := s.acquire(ctx, "__memory_migration__")
	if err != nil {
		return 0, err
	}
	defer lease.Release()
	ctx = lease.Context()
	if err := s.CheckMemoryFence(ctx); err != nil {
		return 0, err
	}
	identity, err := s.memoryLifecycle.journal.Identity(ctx)
	if err != nil {
		return 0, err
	}
	identity, err = s.memoryLifecycle.journal.AdvanceEpoch(ctx, identity.RecoveryEpoch)
	if err != nil {
		return 0, err
	}
	return identity.RecoveryEpoch, s.FenceMemory(ctx, identity.RecoveryEpoch)
}

func (s *Store) RetireMemory(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "DELETE FROM memory_state WHERE `key`='runtime_retired'"); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO memory_state(`key`,`value`) VALUES('runtime_retired','1')"); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ActivateMemory(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM memory_state WHERE `key`='runtime_retired'")
	return err
}

// ResetMemoryVault retains global credentials/templates but discards their
// old concrete grants and bindings. Old Vault journals remain in their own
// namespace; new same-name files receive no previous rule authority.
func (s *Store) ResetMemoryVault(ctx context.Context, root vault.Root, dataDir string) error {
	lease, err := s.acquire(ctx, "__memory_vault_switch__")
	if err != nil {
		return err
	}
	defer lease.Release()
	ctx = lease.Context()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	oldRevision, err := s.lockAuthorization(ctx, tx)
	if err != nil {
		return err
	}
	for _, table := range memoryDataTables() {
		if _, err := tx.ExecContext(ctx, "DELETE FROM `"+table.name+"`"); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM memory_state WHERE `key`<>'schema_version' AND `key`<>'json_format' AND `key` NOT LIKE 'schema/%'"); err != nil {
		return err
	}
	for key, value := range map[string]string{"corpus_revision": "0", "auth_revision": strconv.FormatInt(oldRevision+1, 10),
		"recovery_epoch": "1", "memory_journal_namespace": fullChecksum([]byte(root.Path()))} {
		if _, err := tx.ExecContext(ctx, "INSERT INTO memory_state(`key`,`value`) VALUES(?,?)", key, value); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.memoryLifecycle = nil
	if err := s.initAuthorization(); err != nil {
		return err
	}
	// Bootstrap is an administrator recovery boundary, not a token grant.
	if _, err := s.db.ExecContext(ctx, "DELETE FROM memory_client_policy"); err != nil {
		return err
	}
	if err := s.ConfigureMemory(ctx, root, dataDir); err != nil {
		return err
	}
	return nil
}

// RebindMemory is used only after a complete state import or rollback.
func (s *Store) RebindMemory(ctx context.Context, root vault.Root, dataDir string) error {
	s.memoryLifecycle = nil
	return s.ConfigureMemory(ctx, root, dataDir)
}
