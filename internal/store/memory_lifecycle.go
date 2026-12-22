package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"kbgo/internal/config"
	"kbgo/internal/memory"
	"kbgo/internal/memory/journal"
	"kbgo/internal/memory/policy"
	"kbgo/internal/vault"
)

type memoryLifecycle struct {
	root              vault.Root
	journal           *journal.Journal
	dataDir           string
	configFingerprint string
}

type recoveryContextKey struct{}

func (s *Store) EnsureMemory(ctx context.Context, root vault.Root, dataDir string) error {
	lease, err := s.acquire(ctx, "__memory_initialization__")
	if err != nil {
		return err
	}
	defer lease.Release()
	if s.memoryLifecycle != nil {
		absolute, err := filepath.Abs(dataDir)
		if err != nil {
			return err
		}
		configured, err := filepath.Abs(s.memoryLifecycle.dataDir)
		if err != nil || absolute != configured || s.memoryLifecycle.root.Path() != root.Path() {
			return errors.New("memory Vault binding changed")
		}
		return s.CheckMemoryFence(lease.Context())
	}
	return s.ConfigureMemory(lease.Context(), root, dataDir)
}

// ConfigureMemory binds the durable directory to the same Vault identity as
// authorization. It must run before opening writes/watchers for this Store.
func (s *Store) ConfigureMemory(ctx context.Context, root vault.Root, dataDir string) error {
	if s.lock == nil {
		return errors.New("memory requires the shared Vault lock")
	}
	lease, err := s.acquire(ctx, "__memory_initialization__")
	if err != nil {
		return err
	}
	defer lease.Release()
	ctx = lease.Context()
	if err := root.EnsureLayout(); err != nil {
		return errors.New("cannot initialize knowledge base layout")
	}
	retired, _, err := memoryStateValue(ctx, s.db, "runtime_retired")
	if err != nil || retired == "1" {
		return errors.New("memory runtime has been retired")
	}
	var provider string
	if err := s.db.QueryRowContext(ctx, "SELECT `value` FROM memory_state WHERE `key`='authorization_local_provider'").Scan(&provider); err != nil {
		return err
	}
	bootstrap := memory.ID(strings.TrimPrefix(provider, "local:"))
	journalPath := filepath.Join(dataDir, "memory")
	namespace, _, err := memoryStateValue(ctx, s.db, "memory_journal_namespace")
	if err != nil {
		return err
	}
	if namespace != "" {
		if len(namespace) != 64 || strings.ContainsAny(namespace, "/\\.") {
			return errors.New("invalid memory journal namespace")
		}
		journalPath = filepath.Join(journalPath, "vaults", namespace)
	}
	log, created, err := journal.Open(ctx, journalPath, bootstrap, s.lock)
	if err != nil {
		return err
	}
	identity, err := log.Identity(ctx)
	if err != nil {
		return err
	}
	var initialized string
	err = s.db.QueryRowContext(ctx, "SELECT `value` FROM memory_state WHERE `key`='memory_vault_id'").Scan(&initialized)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if initialized != "" && initialized != string(identity.VaultID) {
		return errors.New("memory Vault identity mismatch")
	}
	// An existing disk identity without the DB binding means a rebuilt/lost
	// projection. Advance disk epoch first to fence every old executor.
	if initialized == "" && !created {
		identity, err = log.AdvanceEpoch(ctx, identity.RecoveryEpoch)
		if err != nil {
			return err
		}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := s.lockAuthorization(ctx, tx); err != nil {
		return err
	}
	if bootstrap != identity.VaultID {
		if err := s.rebindBootstrap(ctx, tx, provider, identity.VaultID); err != nil {
			return err
		}
	}
	diskEpoch := strconv.FormatInt(identity.RecoveryEpoch, 10)
	dbEpoch, _, err := memoryStateValue(ctx, tx, "recovery_epoch")
	if err != nil {
		return err
	}
	epoch, err := strconv.ParseInt(dbEpoch, 10, 64)
	if err != nil || epoch > identity.RecoveryEpoch {
		return errors.New("memory recovery epoch mismatch")
	}
	if _, err := tx.ExecContext(ctx, "UPDATE memory_state SET `value`=? WHERE `key`='recovery_epoch'", diskEpoch); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM memory_state WHERE `key`='memory_vault_id'"); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO memory_state(`key`,`value`) VALUES('memory_vault_id',?)", identity.VaultID); err != nil {
		return err
	}
	if err := s.ensureModelProviders(ctx, tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.memoryLifecycle = &memoryLifecycle{root: root, journal: log, dataDir: dataDir}
	if raw, exists, err := memoryStateValue(ctx, s.db, "memory_config"); err != nil {
		return err
	} else if exists {
		var options config.Memory
		if decodePolicyJSON(raw, &options) != nil || options.Validate() != nil {
			return errors.New("invalid persisted memory configuration")
		}
		s.ConfigureMemoryOptions(options)
		s.memoryMu.Lock()
		s.memoryLifecycle.configFingerprint = fullChecksum([]byte(raw))
		s.memoryMu.Unlock()
	}
	return s.RecoverMemory(ctx)
}

// Rebind only a newly bootstrapped database. Real authorization/source state
// requires S91's explicit full migration; it cannot be relabelled as another
// Vault. Credential bindings are translated only for this bootstrap Provider.
func (s *Store) rebindBootstrap(ctx context.Context, tx *sql.Tx, old string, id memory.ID) error {
	for _, table := range []string{"memory_sources", "memory_agent_rules", "memory_source_events"} {
		var count int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table).Scan(&count); err != nil {
			return err
		}
		if count != 0 {
			return errors.New("memory target requires explicit migration")
		}
	}
	providers, err := loadAuthorizationProviders(ctx, tx)
	if err != nil {
		return err
	}
	p, ok := providers[old]
	if !ok {
		return policy.ErrInvalid
	}
	newProvider := "local:" + string(id)
	p.Registration.ProviderID, p.Registration.VaultID = newProvider, id
	for i := range p.Limits {
		p.Limits[i].ProviderID = newProvider
	}
	if err := storeAuthorizationProvider(ctx, tx, p); err != nil {
		return err
	}
	for _, tableColumn := range [][2]string{{"memory_role_policy", "providers_json"}, {"memory_client_policy", "bindings_json"}} {
		table, column := tableColumn[0], tableColumn[1]
		key := "role_id"
		if table == "memory_client_policy" {
			key = "client_id"
		}
		rows, err := tx.QueryContext(ctx, "SELECT "+key+","+column+" FROM "+table)
		if err != nil {
			return err
		}
		updates := [][2]string{}
		for rows.Next() {
			var rowID, raw string
			if err := rows.Scan(&rowID, &raw); err != nil {
				rows.Close()
				return err
			}
			if table == "memory_role_policy" {
				var value []string
				if err := decodePolicyJSON(raw, &value); err != nil {
					rows.Close()
					return err
				}
				for i := range value {
					if value[i] == old {
						value[i] = newProvider
					}
				}
				raw, err = canonicalPolicyJSON(value)
			} else {
				var value []policy.Binding
				if err := decodePolicyJSON(raw, &value); err != nil {
					rows.Close()
					return err
				}
				for i := range value {
					if value[i].ProviderID == old {
						value[i].ProviderID = newProvider
					}
				}
				raw, err = canonicalPolicyJSON(value)
			}
			if err != nil {
				rows.Close()
				return err
			}
			updates = append(updates, [2]string{rowID, raw})
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		for _, row := range updates {
			if _, err := tx.ExecContext(ctx, "UPDATE "+table+" SET "+column+"=? WHERE "+key+"=?", row[1], row[0]); err != nil {
				return err
			}
		}
	}
	for _, table := range []string{"memory_scope_bindings", "memory_provider_policy", "memory_providers"} {
		if _, err := tx.ExecContext(ctx, "DELETE FROM "+table+" WHERE provider_id=?", old); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, "UPDATE memory_state SET `value`=? WHERE `key`='authorization_local_provider'", newProvider); err != nil {
		return err
	}
	_, err = s.bumpAuthorization(ctx, tx)
	return err
}

// BeginSourceOperation is an internal write plan. Body text and credentials
// never enter it; the actual bytes are still authoritative in the Vault.
func (s *Store) BeginSourceOperation(ctx context.Context, kind, path, destination, trashName string, before, after []byte) (journal.Operation, error) {
	if s.memoryLifecycle == nil {
		return journal.Operation{}, errors.New("memory lifecycle is not initialized")
	}
	if err := s.CheckMemoryFence(ctx); err != nil {
		return journal.Operation{}, err
	}
	if err := s.archiveCurrent(ctx, path); err != nil {
		return journal.Operation{}, err
	}
	if before != nil {
		if err := s.archiveObserved(ctx, path, before); err != nil {
			return journal.Operation{}, err
		}
	}
	if after != nil && kind == "source-observe" {
		if err := s.archiveObserved(ctx, path, after); err != nil {
			return journal.Operation{}, err
		}
	}
	var scope memory.ID
	if err := s.db.QueryRowContext(ctx, "SELECT `value` FROM memory_state WHERE `key`='authorization_local_scope'").Scan(&scope); err != nil {
		return journal.Operation{}, err
	}
	var registered memory.ID
	err := s.db.QueryRowContext(ctx, `SELECT scope_id FROM memory_sources WHERE path=? AND
		provider_id=(SELECT value FROM memory_state WHERE `+"`key`"+`='authorization_local_provider') LIMIT 1`, path).Scan(&registered)
	if err == nil {
		scope = registered
	} else if !errors.Is(err, sql.ErrNoRows) {
		return journal.Operation{}, err
	}
	principal := "source-observer"
	if p, ok := ctx.Value(authorizationKey{}).(AuthorizationPrincipal); ok {
		principal = p.ID()
	}
	identity, err := s.memoryLifecycle.journal.Identity(ctx)
	if err != nil {
		return journal.Operation{}, err
	}
	request := journal.Request{
		JobType: kind, PrincipalID: principal, ScopeID: scope, Path: path, Destination: destination, TrashName: trashName,
		RuntimeFingerprint: fmt.Sprintf("%x", sha256.Sum256([]byte("memory-source-v1:"+string(identity.VaultID)))),
	}
	if before != nil {
		request.ExpectedVersion, request.ExpectedSHA256 = vault.Checksum(before), fullChecksum(before)
	}
	if after != nil {
		request.PlannedSHA256 = fullChecksum(after)
	}
	return s.memoryLifecycle.journal.Begin(ctx, request)
}

func (s *Store) SourceCheckpoint(ctx context.Context, op journal.Operation, state, code string) (journal.Operation, error) {
	if s.memoryLifecycle == nil {
		return op, errors.New("memory lifecycle is not initialized")
	}
	return s.memoryLifecycle.journal.Advance(ctx, op, state, code)
}

// CompleteSourceOperation reads current bytes after filesystem publication.
// SQL commits the ordinary index and all memory invalidation together.
func (s *Store) CompleteSourceOperation(ctx context.Context, operation journal.Operation) (resultErr error) {
	started := time.Now()
	defer func() { s.memoryMetrics.observe("write", started, resultErr) }()
	if s.memoryLifecycle == nil {
		return errors.New("memory lifecycle is not initialized")
	}
	lease, err := s.acquire(ctx, "__source_commit__")
	if err != nil {
		return err
	}
	defer lease.Release()
	ctx = lease.Context()
	persisted, err := s.memoryLifecycle.journal.Load(ctx, operation.Request.OperationID)
	if err != nil || persisted.Request != operation.Request || persisted.Checkpoint != operation.Checkpoint {
		return journal.ErrInvalid
	}
	change, matched, err := s.recoverSourceChange(operation)
	if err != nil {
		return err
	}
	if !matched {
		s.memoryMetrics.count("write.readback-failed", 1)
		return errors.New("source changed before readback")
	}
	if err := s.ApplySourceChange(ctx, change); err != nil {
		s.memoryMetrics.count("write.index-recovery-pending", 1)
		return err
	}
	if change.Note != nil {
		if err := s.archiveObserved(ctx, change.Path, change.Note.Content); err != nil {
			return err
		}
	}
	_, err = s.SourceCheckpoint(ctx, operation, "done", "")
	return err
}

// RecoverMemory never repeats filesystem writes or rolls files back. A
// target with another digest is indexed as observed and the old plan is
// superseded. Intents from an old epoch remain immutable recovery evidence.
func (s *Store) RecoverMemory(ctx context.Context) (resultErr error) {
	started := time.Now()
	defer func() { s.memoryMetrics.observe("recovery", started, resultErr) }()
	if s.memoryLifecycle == nil {
		return nil
	}
	lease, err := s.acquire(ctx, "__memory_recovery__")
	if err != nil {
		return err
	}
	defer lease.Release()
	ctx = context.WithValue(lease.Context(), recoveryContextKey{}, true)
	operations, err := s.memoryLifecycle.journal.Operations(ctx)
	if err != nil {
		return err
	}
	identity, err := s.memoryLifecycle.journal.Identity(ctx)
	if err != nil {
		return err
	}
	for _, op := range operations {
		s.memoryMetrics.count("recovery.operations", 1)
		if op.Request.VaultID != identity.VaultID {
			return errors.New("journal belongs to another Vault")
		}
		change, matched, err := s.recoverSourceChange(op)
		if err != nil {
			return err
		}
		change.RecoveryEpoch = identity.RecoveryEpoch
		if !matched {
			s.memoryMetrics.count("recovery.superseded", 1)
			change.Outcome = "superseded"
		}
		if op.Checkpoint.State == "cancelled" {
			change.Outcome = "cancelled"
		}
		if err := s.ApplySourceChange(ctx, change); err != nil {
			return err
		}
		if change.Note != nil {
			if err := s.archiveObserved(ctx, change.Path, change.Note.Content); err != nil {
				return err
			}
		}
		if op.Request.RecoveryEpoch == identity.RecoveryEpoch && !journalTerminal(op.Checkpoint.State) {
			state, code := "done", ""
			if !matched {
				state, code = "superseded", "SOURCE_CHANGED"
			}
			if _, err := s.SourceCheckpoint(ctx, op, state, code); err != nil {
				return err
			}
		}
	}
	return nil
}

func journalTerminal(s string) bool {
	return s == "done" || s == "cancelled" || s == "superseded" || s == "failed"
}

func (s *Store) recoverSourceChange(op journal.Operation) (SourceChange, bool, error) {
	r := op.Request
	change := SourceChange{EventID: string(r.OperationID), Operation: &r, RecoveryEpoch: r.RecoveryEpoch,
		Path: r.Path, VaultID: r.VaultID}
	root := s.memoryLifecycle.root
	switch r.JobType {
	case "source-write", "source-observe", "source-register":
		note, err := root.ReadNote(r.Path)
		if errors.Is(err, os.ErrNotExist) {
			return change, false, nil
		}
		if err != nil {
			return change, false, errors.New("source recovery read failed")
		}
		change.Note = &note
		return change, fullChecksum(note.Content) == r.PlannedSHA256, nil
	case "source-delete":
		note, err := root.ReadNote(r.Path)
		if errors.Is(err, os.ErrNotExist) {
			return change, true, nil
		}
		if err != nil {
			return change, false, errors.New("source recovery read failed")
		}
		change.Note = &note
		return change, false, nil
	case "source-move":
		old, oldErr := root.ReadNote(r.Path)
		next, nextErr := root.ReadNote(r.Destination)
		if oldErr != nil && !errors.Is(oldErr, os.ErrNotExist) || nextErr != nil && !errors.Is(nextErr, os.ErrNotExist) {
			return change, false, errors.New("source recovery read failed")
		}
		if errors.Is(oldErr, os.ErrNotExist) && nextErr == nil && fullChecksum(next.Content) == r.PlannedSHA256 {
			change.Path, change.OldPath, change.Note = r.Destination, r.Path, &next
			return change, true, nil
		}
		// Scope follows an already-observed atomic move even if an external
		// editor changed the destination after rename. Match stable record ID.
		if errors.Is(oldErr, os.ErrNotExist) && nextErr == nil {
			var registered string
			err := s.db.QueryRow(`SELECT record_id FROM memory_sources WHERE path=? AND
				provider_id=(SELECT value FROM memory_state WHERE `+"`key`"+`='authorization_local_provider') LIMIT 1`, r.Path).Scan(&registered)
			actual, _ := next.Metadata.Extra["record_id"].(string)
			if err == nil && registered == actual {
				change.Path, change.OldPath, change.Note = r.Destination, r.Path, &next
				return change, false, nil
			}
		}
		if oldErr == nil {
			change.Note = &old
		}
		return change, false, nil
	}
	return change, false, journal.ErrInvalid
}

func fullChecksum(raw []byte) string { return fmt.Sprintf("%x", sha256.Sum256(raw)) }

// observeSource re-reads under the shared gate: watcher scan bytes may have
// become stale before it obtained the lock. It is never a write authority.
func (s *Store) observeSource(ctx context.Context, path string) error {
	note, err := s.memoryLifecycle.root.ReadNote(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.New("source observation failed")
	}
	kind := "source-observe"
	var data []byte
	if err == nil {
		data = note.Content
	} else {
		kind = "source-delete"
	}
	op, err := s.BeginSourceOperation(ctx, kind, path, "", "", nil, data)
	if err != nil {
		return err
	}
	return s.CompleteSourceOperation(ctx, op)
}

// ObserveSource suppresses echoes only after reading under the same lock as
// writers. A stale watcher snapshot can never replace a newer index version.
func (s *Store) ObserveSource(ctx context.Context, root vault.Root, path string) (bool, error) {
	lease, err := s.acquire(ctx, path)
	if err != nil {
		return false, err
	}
	defer lease.Release()
	ctx = lease.Context()
	note, readErr := root.ReadNote(path)
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return false, errors.New("source observation failed")
	}
	indexed, indexErr := s.Get(path)
	if indexErr != nil && !errors.Is(indexErr, sql.ErrNoRows) {
		return false, indexErr
	}
	if readErr == nil && indexErr == nil && indexed.Checksum == note.Checksum {
		var different int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM memory_sources WHERE path=?
			AND content_sha256<>? AND provider_id=(SELECT value FROM memory_state WHERE `+"`key`"+`='authorization_local_provider')`,
			path, fullChecksum(note.Content)).Scan(&different); err != nil {
			return false, err
		}
		if different == 0 {
			return false, nil
		}
	}
	if errors.Is(readErr, os.ErrNotExist) && errors.Is(indexErr, sql.ErrNoRows) {
		var live int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM memory_sources WHERE path=?
			AND lifecycle<>'deleted' AND provider_id=(SELECT value FROM memory_state WHERE `+"`key`"+`='authorization_local_provider')`, path).Scan(&live); err != nil {
			return false, err
		}
		if live == 0 {
			return false, nil
		}
	}
	if s.memoryLifecycle != nil {
		if s.memoryLifecycle.root.Path() != root.Path() {
			return false, errors.New("source Vault mismatch")
		}
		return true, s.observeSource(ctx, path)
	}
	change := SourceChange{Path: path}
	if readErr == nil {
		change.Note = &note
	}
	return true, s.ApplySourceChange(ctx, change)
}
