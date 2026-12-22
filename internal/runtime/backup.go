package runtime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"kbgo/internal/config"
	"kbgo/internal/locking"
	"kbgo/internal/memory"
	"kbgo/internal/settings"
	"kbgo/internal/store"
	"kbgo/internal/vault"
)

const backupFormat = "kb-studio-backup-v1"
const backupMaxBytes int64 = 2 << 30
const backupMaxFiles = 100000

type BackupFile struct {
	Path   string `json:"path"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}

type BackupManifest struct {
	Format        string       `json:"format"`
	ID            memory.ID    `json:"id"`
	CreatedAt     time.Time    `json:"created_at"`
	VaultID       memory.ID    `json:"vault_id"`
	RecoveryEpoch int64        `json:"recovery_epoch"`
	ConfigVersion uint64       `json:"config_version"`
	Files         []BackupFile `json:"entries"`
	Bytes         int64        `json:"bytes"`
}

type BackupSummary struct {
	ID        memory.ID `json:"id"`
	CreatedAt time.Time `json:"created_at"`
	Files     int       `json:"files"`
	Bytes     int64     `json:"bytes"`
}

func backupSummary(v BackupManifest) BackupSummary {
	return BackupSummary{v.ID, v.CreatedAt, len(v.Files), v.Bytes}
}

func privateDirectory(path string) error {
	if err := plainDirectory(path); err != nil {
		return err
	}
	if err := os.MkdirAll(path, 0700); err != nil {
		return err
	}
	return os.Chmod(path, 0700)
}

func plainDirectory(path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	// Check every existing ancestor rather than following a linked parent.
	for probe := abs; ; probe = filepath.Dir(probe) {
		info, err := os.Lstat(probe)
		// macOS exposes these two system aliases. User-created links remain
		// forbidden, including links below either canonical system directory.
		if err == nil && info.Mode()&os.ModeSymlink != 0 && (probe == "/var" || probe == "/tmp") {
			destination, linkErr := os.Readlink(probe)
			if linkErr == nil && destination == "private"+probe {
				continue
			}
		}
		if err == nil && (info.Mode()&os.ModeSymlink != 0 || !info.IsDir()) {
			return errors.New("backup directory is not a plain directory")
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if filepath.Dir(probe) == probe {
			break
		}
	}
	return nil
}

func syncDirectory(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func backupRelative(path string) bool {
	if path == "" || filepath.IsAbs(path) || filepath.ToSlash(filepath.Clean(path)) != path || strings.ContainsAny(path, "\\:") {
		return false
	}
	for _, part := range strings.Split(path, "/") {
		if part == ".." || strings.EqualFold(part, ".git") || strings.EqualFold(part, ".obsidian") {
			return false
		}
	}
	return true
}

func backupWrite(ctx context.Context, root, relative string, input io.Reader, manifest *BackupManifest) error {
	if !backupRelative(relative) || len(manifest.Files) >= backupMaxFiles {
		return errors.New("invalid backup entry")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	path := filepath.Join(root, filepath.FromSlash(relative))
	if err := privateDirectory(filepath.Dir(path)); err != nil {
		return err
	}
	out, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer out.Close()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), io.LimitReader(input, backupMaxBytes-manifest.Bytes+1))
	if err != nil {
		return err
	}
	if n+manifest.Bytes > backupMaxBytes {
		return errors.New("backup exceeds 2 GiB limit")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := out.Sync(); err != nil {
		return err
	}
	manifest.Files = append(manifest.Files, BackupFile{relative, n, hex.EncodeToString(h.Sum(nil))})
	manifest.Bytes += n
	return nil
}

func backupCopy(ctx context.Context, source, target, prefix string, manifest *BackupManifest) error {
	if err := privateDirectory(filepath.Join(target, filepath.FromSlash(prefix))); err != nil {
		return err
	}
	return filepath.WalkDir(source, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if strings.EqualFold(entry.Name(), ".git") || strings.EqualFold(entry.Name(), ".obsidian") {
			if entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return errors.New("backup refuses symbolic links")
		}
		if entry.IsDir() {
			return nil
		}
		if !entry.Type().IsRegular() {
			return errors.New("backup refuses special files")
		}
		relative, err := filepath.Rel(source, path)
		if err != nil {
			return err
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		return backupWrite(ctx, target, prefix+"/"+filepath.ToSlash(relative), f, manifest)
	})
}

func backupJSON(ctx context.Context, root, name string, value any, manifest *BackupManifest) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return backupWrite(ctx, root, name, strings.NewReader(string(raw)), manifest)
}

func backupIdentity(state store.AuthState) (memory.ID, int64, string, error) {
	if state.Memory == nil {
		return "", 0, "", errors.New("missing controlled authorization state")
	}
	values := state.Memory.State
	id := memory.ID(values["memory_vault_id"])
	epoch, err := strconv.ParseInt(values["recovery_epoch"], 10, 64)
	if err != nil || id.Validate() != nil || epoch < 1 || values["authorization_local_provider"] != "local:"+string(id) {
		return "", 0, "", errors.New("invalid backup identity")
	}
	namespace := values["memory_journal_namespace"]
	if namespace != "" {
		decoded, err := hex.DecodeString(namespace)
		if err != nil || len(decoded) != 32 {
			return "", 0, "", errors.New("invalid journal namespace")
		}
	}
	return id, epoch, namespace, nil
}

func (m *Manager) CreateBackup(ctx context.Context) (BackupSummary, error) {
	held, state, release := m.Acquire(ctx)
	defer release()
	id, err := memory.NewID()
	if err != nil {
		return BackupSummary{}, err
	}
	base := filepath.Join(m.opts.DataDir, "backups")
	if err := privateDirectory(base); err != nil {
		return BackupSummary{}, err
	}
	staging, err := os.MkdirTemp(base, ".pending-")
	if err != nil {
		return BackupSummary{}, err
	}
	defer os.RemoveAll(staging)
	manifest := BackupManifest{Format: backupFormat, ID: id, CreatedAt: time.Now().UTC(), ConfigVersion: state.Version, Files: []BackupFile{}}
	// Pin runtime and stop all cooperating file/SQL commits. No network/model
	// calls occur under this gate; copy and SQL snapshot are local bounded work.
	gate, _, err := m.lock.Acquire(held, "__backup__", locking.MaxWait)
	if err != nil {
		return BackupSummary{}, err
	}
	locked := true
	defer func() {
		if locked {
			_ = gate.Release()
		}
	}()
	held = gate.Context()
	if err := state.Store.CheckMemoryFence(held); err != nil {
		return BackupSummary{}, err
	}
	auth, err := state.Store.ExportAuthStateContext(held)
	if err != nil {
		return BackupSummary{}, err
	}
	var namespace string
	manifest.VaultID, manifest.RecoveryEpoch, namespace, err = backupIdentity(auth)
	if err != nil {
		return BackupSummary{}, err
	}
	if err := backupJSON(held, staging, "auth.json", auth, &manifest); err != nil {
		return BackupSummary{}, err
	}
	if err := backupJSON(held, staging, "config.json", state.Config, &manifest); err != nil {
		return BackupSummary{}, err
	}
	if err := backupCopy(held, state.Root.Path(), staging, "vault", &manifest); err != nil {
		return BackupSummary{}, err
	}
	journalRoot := filepath.Join(m.opts.DataDir, "memory")
	if namespace != "" {
		journalRoot = filepath.Join(journalRoot, "vaults", namespace)
	}
	if err := backupCopy(held, journalRoot, staging, "journal", &manifest); err != nil {
		return BackupSummary{}, err
	}
	for name, path := range map[string]string{"settings.json": state.Config.Settings.Path,
		"settings.key": filepath.Join(filepath.Dir(state.Config.Settings.Path), "settings.key"),
		"admin.secret": state.Config.Auth.AdminSecretPath} {
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !info.Mode().IsRegular() {
			return BackupSummary{}, errors.New("invalid backup configuration file")
		}
		f, err := os.Open(path)
		if err != nil {
			return BackupSummary{}, err
		}
		err = backupWrite(held, staging, name, f, &manifest)
		f.Close()
		if err != nil {
			return BackupSummary{}, err
		}
	}
	sort.Slice(manifest.Files, func(i, j int) bool { return manifest.Files[i].Path < manifest.Files[j].Path })
	raw, err := json.Marshal(manifest)
	if err != nil {
		return BackupSummary{}, err
	}
	if err := os.WriteFile(filepath.Join(staging, "manifest.json"), raw, 0600); err != nil {
		return BackupSummary{}, err
	}
	locked = false
	_ = gate.Release()
	if _, err := validateBackup(ctx, staging, id); err != nil {
		return BackupSummary{}, err
	}
	if err := filepath.WalkDir(staging, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return syncDirectory(path)
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		return f.Sync()
	}); err != nil {
		return BackupSummary{}, err
	}
	if err := os.Rename(staging, filepath.Join(base, string(id))); err != nil {
		return BackupSummary{}, err
	}
	if err := syncDirectory(base); err != nil {
		return BackupSummary{}, err
	}
	return backupSummary(manifest), nil
}

func readBackupJSON(root, name string, target any, limit int64) error {
	path := filepath.Join(root, name)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return errors.New("invalid backup metadata")
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	decoder := json.NewDecoder(io.LimitReader(f, limit+1))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return errors.New("invalid backup JSON")
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return errors.New("trailing backup JSON")
	}
	return nil
}

func validateBackup(ctx context.Context, root string, id memory.ID) (BackupManifest, error) {
	var result BackupManifest
	if id.Validate() != nil {
		return result, memory.ErrArgument
	}
	if err := plainDirectory(root); err != nil {
		return result, err
	}
	if err := readBackupJSON(root, "manifest.json", &result, 16<<20); err != nil {
		return result, err
	}
	if result.Format != backupFormat || result.ID != id || result.VaultID.Validate() != nil || result.RecoveryEpoch < 1 ||
		len(result.Files) > backupMaxFiles || result.Bytes > backupMaxBytes {
		return result, errors.New("invalid backup manifest")
	}
	expected := map[string]BackupFile{}
	var total int64
	for _, file := range result.Files {
		if !backupRelative(file.Path) || file.Bytes < 0 || len(file.SHA256) != 64 {
			return result, errors.New("invalid backup path")
		}
		if _, exists := expected[file.Path]; exists {
			return result, errors.New("duplicate backup entry")
		}
		expected[file.Path] = file
		total += file.Bytes
		if total > backupMaxBytes {
			return result, errors.New("backup size limit")
		}
	}
	if total != result.Bytes {
		return result, errors.New("backup size mismatch")
	}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return errors.New("linked backup entry")
		}
		if entry.IsDir() {
			return nil
		}
		if !entry.Type().IsRegular() {
			return errors.New("special backup entry")
		}
		relative, _ := filepath.Rel(root, path)
		relative = filepath.ToSlash(relative)
		if relative == "manifest.json" {
			return nil
		}
		spec, exists := expected[relative]
		if !exists {
			return errors.New("unexpected backup entry")
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		h := sha256.New()
		n, err := io.Copy(h, io.LimitReader(f, spec.Bytes+1))
		if err != nil || n != spec.Bytes || hex.EncodeToString(h.Sum(nil)) != spec.SHA256 {
			return errors.New("backup checksum mismatch")
		}
		delete(expected, relative)
		return nil
	})
	if err != nil {
		return result, err
	}
	if len(expected) != 0 {
		return result, errors.New("missing backup entry")
	}
	var auth store.AuthState
	if err := readBackupJSON(root, "auth.json", &auth, backupMaxBytes); err != nil {
		return result, err
	}
	vaultID, epoch, _, err := backupIdentity(auth)
	if err != nil || vaultID != result.VaultID || epoch != result.RecoveryEpoch {
		return result, errors.New("backup authorization identity mismatch")
	}
	var identity memory.Identity
	if err := readBackupJSON(root, "journal/identity.json", &identity, 4096); err != nil {
		return result, err
	}
	if identity.Validate() != nil || identity.VaultID != vaultID || identity.RecoveryEpoch != epoch {
		return result, errors.New("backup journal identity mismatch")
	}
	return result, nil
}

func (m *Manager) ValidateBackup(ctx context.Context, id memory.ID) (BackupSummary, error) {
	manifest, err := validateBackup(ctx, filepath.Join(m.opts.DataDir, "backups", string(id)), id)
	return backupSummary(manifest), err
}

func (m *Manager) Backups(ctx context.Context) ([]BackupSummary, error) {
	base := filepath.Join(m.opts.DataDir, "backups")
	entries, err := os.ReadDir(base)
	if errors.Is(err, os.ErrNotExist) {
		return []BackupSummary{}, nil
	}
	if err != nil {
		return nil, err
	}
	result := []BackupSummary{}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		id := memory.ID(entry.Name())
		if id.Validate() != nil || !entry.IsDir() {
			continue
		}
		var manifest BackupManifest
		if err := readBackupJSON(filepath.Join(base, string(id)), "manifest.json", &manifest, 16<<20); err != nil {
			continue
		}
		result = append(result, backupSummary(manifest))
	}
	sort.Slice(result, func(i, j int) bool { return result[i].CreatedAt.After(result[j].CreatedAt) })
	if len(result) > 100 {
		result = result[:100]
	}
	return result, nil
}

// RestoreBackup builds a new offline SQLite data directory. It never replaces
// live files or connects to the backed-up MySQL server. Full authorization is
// imported before source recovery; old contexts and worker leases are fenced.
func (m *Manager) RestoreBackup(ctx context.Context, id memory.ID) (string, error) {
	backup := filepath.Join(m.opts.DataDir, "backups", string(id))
	manifest, err := validateBackup(ctx, backup, id)
	if err != nil {
		return "", err
	}
	base := filepath.Join(m.opts.DataDir, "restores")
	if err := privateDirectory(base); err != nil {
		return "", err
	}
	target, err := os.MkdirTemp(base, "restore-")
	if err != nil {
		return "", err
	}
	target, err = filepath.Abs(target)
	if err != nil {
		return "", err
	}
	complete := false
	defer func() {
		if !complete {
			os.RemoveAll(target)
		}
	}()
	copyManifest := BackupManifest{Files: []BackupFile{}}
	if err := backupCopy(ctx, filepath.Join(backup, "vault"), target, "vault", &copyManifest); err != nil {
		return "", err
	}
	var auth store.AuthState
	var cfg config.Config
	if err := readBackupJSON(backup, "auth.json", &auth, backupMaxBytes); err != nil {
		return "", err
	}
	if err := readBackupJSON(backup, "config.json", &cfg, 1<<20); err != nil {
		return "", err
	}
	_, _, namespace, err := backupIdentity(auth)
	if err != nil {
		return "", err
	}
	journalRelative := "memory"
	if namespace != "" {
		journalRelative += "/vaults/" + namespace
	}
	if err := backupCopy(ctx, filepath.Join(backup, "journal"), target, journalRelative, &copyManifest); err != nil {
		return "", err
	}
	for _, name := range []string{"settings.json", "settings.key", "admin.secret"} {
		f, err := os.Open(filepath.Join(backup, name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		err = backupWrite(ctx, target, name, f, &copyManifest)
		f.Close()
		if err != nil {
			return "", err
		}
	}
	cfg.Vault.Path = filepath.Join(target, "vault")
	cfg.Storage.Backend, cfg.Storage.DBPath, cfg.Storage.LockPath = "sqlite", filepath.Join(target, "kb.sqlite"), filepath.Join(target, "write.lock")
	cfg.Search.FTSTokenizer = "auto"
	cfg.Settings.Path, cfg.Auth.AdminSecretPath = filepath.Join(target, "settings.json"), filepath.Join(target, "admin.secret")
	cfg.Watch.Enabled, cfg.Snapshot.Enabled = false, false
	if err := Validate(cfg, target); err != nil {
		return "", err
	}
	if err := settings.RestoreConfig(cfg.Settings.Path, cfg); err != nil {
		return "", err
	}
	lock, err := locking.New(cfg.Storage.LockPath)
	if err != nil {
		return "", err
	}
	database, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		return "", err
	}
	defer database.Close()
	database.ConfigureLock(lock)
	// An absent admin is not silently replaced with a bootstrap account.
	if auth.Admin == nil {
		return "", errors.New("backup requires controlled administrator recovery")
	}
	if err := database.ImportAuthStateContext(ctx, auth); err != nil {
		return "", err
	}
	root, err := vault.New(cfg.Vault.Path)
	if err != nil {
		return "", err
	}
	if err := database.RebindMemory(ctx, root, target); err != nil {
		return "", err
	}
	epoch, err := database.AdvanceMemoryEpoch(ctx)
	if err != nil || epoch <= manifest.RecoveryEpoch {
		return "", errors.New("restored epoch did not advance")
	}
	pending, err := database.PrepareIndex(ctx, root, "auto")
	if err != nil {
		return "", err
	}
	err = pending.Activate(ctx, func() error { return nil }, func() error { return nil })
	pending.Close()
	if err != nil {
		return "", err
	}
	if err := database.RecoverMemory(ctx); err != nil {
		return "", err
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(target, "config.json"), raw, 0600); err != nil {
		return "", err
	}
	if err := syncDirectory(target); err != nil {
		return "", err
	}
	complete = true
	return target, nil
}
