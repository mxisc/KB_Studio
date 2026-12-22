// Package settings persists panel-managed configuration and encrypted secrets.
package settings

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"kbgo/internal/config"
	"kbgo/internal/secretbox"
)

const (
	MySQLPasswordSecret   = "storage.mysql_password"
	EmbeddingAPIKeySecret = "embedding.api_key"
	SnapshotTokenSecret   = "snapshot.token"
	formatVersion         = 1
)

type SecretView struct {
	Configured bool   `json:"configured"`
	Masked     string `json:"masked"`
	Source     string `json:"source"`
}
type Secrets struct {
	MySQLPassword   string
	EmbeddingAPIKey string
	SnapshotToken   string
}

type StorageOverride struct {
	Backend string       `json:"backend"`
	DBPath  string       `json:"db_path"`
	MySQL   config.MySQL `json:"mysql"`
}
type configSections struct {
	Server    *config.Server    `json:"server,omitempty"`
	Auth      *config.Auth      `json:"auth,omitempty"`
	Storage   *StorageOverride  `json:"storage,omitempty"`
	Vault     *config.Vault     `json:"vault,omitempty"`
	Search    *config.Search    `json:"search,omitempty"`
	Watch     *config.Watch     `json:"watch,omitempty"`
	Snapshot  *config.Snapshot  `json:"snapshot,omitempty"`
	Embedding *config.Embedding `json:"embedding,omitempty"`
	Memory    *config.Memory    `json:"memory,omitempty"`
	Log       *config.Log       `json:"log,omitempty"`
}
type fileFormat struct {
	Version   int               `json:"version,omitempty"`
	Revision  uint64            `json:"revision,omitempty"`
	Config    configSections    `json:"config,omitempty"`
	Secrets   map[string]string `json:"secrets,omitempty"`
	UpdatedAt string            `json:"updated_at,omitempty"`
}

// All configuration writers share this lock.
var writeMu sync.Mutex

var ErrStaleVersion = errors.New("409 STALE_VERSION")

// Update owns a serialized, validated candidate until Commit or Close.
// SecretChanges contains plaintext only in memory; an empty value removes it.
type Update struct {
	Config   config.Config
	Secrets  Secrets
	Revision uint64
	path     string
	before   fileFormat
	after    fileFormat
	closed   bool
}

func Prepare(path string, base config.Config, sections map[string]any, secretChanges map[string]string, expected *uint64) (*Update, error) {
	writeMu.Lock()
	f, err := readForUpdate(path)
	if err != nil {
		writeMu.Unlock()
		return nil, err
	}
	if expected != nil && *expected != f.Revision {
		writeMu.Unlock()
		return nil, ErrStaleVersion
	}
	// Deep-copy the encrypted map and section pointers before merging.
	data, _ := json.Marshal(f)
	var next fileFormat
	_ = json.Unmarshal(data, &next)
	if next.Secrets == nil {
		next.Secrets = make(map[string]string)
	}
	if err = mergeSections(&next, sections); err != nil {
		writeMu.Unlock()
		return nil, err
	}
	for name, plain := range secretChanges {
		if !validSecretName(name) {
			writeMu.Unlock()
			return nil, fmt.Errorf("unknown secret %q", name)
		}
		if plain == "" {
			delete(next.Secrets, name)
			continue
		}
		box, boxErr := secretbox.LoadOrCreate(keyPath(path))
		if boxErr != nil {
			writeMu.Unlock()
			return nil, boxErr
		}
		next.Secrets[name], err = box.Encrypt(name, plain)
		if err != nil {
			writeMu.Unlock()
			return nil, err
		}
	}
	cfg := base
	applySections(&cfg, next.Config)
	beforeConfig := base
	applySections(&beforeConfig, f.Config)
	cfg.NormalizeModels()
	if sections["embedding"] != nil {
		next.Config.Embedding = &cfg.Embedding
	}
	if sections["memory"] != nil {
		next.Config.Memory = &cfg.Memory
	}
	for _, selection := range []struct{ before, after, secret string }{
		{beforeConfig.Embedding.Provider, cfg.Embedding.Provider, EmbeddingAPIKeySecret},
	} {
		if selection.after != "none" && selection.before != selection.after && secretChanges[selection.secret] == "" {
			writeMu.Unlock()
			return nil, errors.New("切换模型厂商时请填写该厂商的 API Key")
		}
	}
	if cfg.Storage.Backend != base.Storage.Backend && sections["search"] == nil {
		// A tokenizer chosen by the old backend cannot be carried blindly to
		// the new one. Let the target select its supported default.
		cfg.Search.FTSTokenizer = "auto"
		search := cfg.Search
		next.Config.Search = &search
	}
	if err = cfg.Validate(); err != nil {
		writeMu.Unlock()
		return nil, err
	}
	secrets, err := resolveSecrets(path, next.Secrets, cfg)
	if err == nil && cfg.Embedding.Provider != "none" && secrets.EmbeddingAPIKey == "" {
		err = errors.New("请填写 Embedding API Key")
	}
	if err == nil && cfg.Snapshot.Auth == "token_env" && secrets.SnapshotToken == "" {
		err = errors.New("请填写快照 Token")
	}
	if err != nil {
		writeMu.Unlock()
		return nil, err
	}
	return &Update{Config: cfg, Secrets: secrets, Revision: f.Revision + 1, path: path, before: f, after: next}, nil
}

func (u *Update) Commit() error {
	u.after.Revision = u.Revision
	return writeFile(u.path, u.after)
}

// Restore is used only if the database transaction fails after persistence.
func (u *Update) Restore() error { return writeFile(u.path, u.before) }

func (u *Update) Close() {
	if !u.closed {
		u.closed = true
		writeMu.Unlock()
	}
}

func Revision(path string) (uint64, error) {
	f, _, err := readFile(path)
	return f.Revision, err
}

// RestoreConfig changes only local paths and service switches in a private
// restored settings file. Encrypted secrets are carried without decrypting or
// materializing environment credentials.
func RestoreConfig(path string, cfg config.Config) error {
	writeMu.Lock()
	defer writeMu.Unlock()
	f, err := readForUpdate(path)
	if err != nil {
		return err
	}
	for name, value := range map[string]any{"server": cfg.Server, "auth": cfg.Auth,
		"storage": StorageOverride{Backend: cfg.Storage.Backend, DBPath: cfg.Storage.DBPath, MySQL: cfg.Storage.MySQL},
		"vault":   cfg.Vault, "search": cfg.Search, "watch": cfg.Watch,
		"snapshot": cfg.Snapshot, "embedding": cfg.Embedding, "memory": cfg.Memory, "log": cfg.Log} {
		if err := mergeSections(&f, map[string]any{name: value}); err != nil {
			return err
		}
	}
	return writeFile(path, f)
}

func Effective(path string, base config.Config) (config.Config, Secrets, error) {
	f, p, e := readFile(path)
	if e != nil {
		return base, Secrets{}, e
	}
	cfg := base
	if p {
		applySections(&cfg, f.Config)
	}
	cfg.NormalizeModels()
	if e = cfg.Validate(); e != nil {
		return base, Secrets{}, fmt.Errorf("invalid runtime settings: %w", e)
	}
	s, e := resolveSecrets(path, f.Secrets, cfg)
	if e != nil {
		return base, Secrets{}, e
	}
	if cfg.Embedding.Provider != "none" && s.EmbeddingAPIKey == "" {
		return base, Secrets{}, errors.New("embedding API key is not configured; save it in Settings or set " + cfg.Embedding.APIKeyEnv)
	}
	if cfg.Snapshot.Auth == "token_env" && s.SnapshotToken == "" {
		return base, Secrets{}, errors.New("snapshot token is not configured; save it in Settings or set " + cfg.Snapshot.TokenEnv)
	}
	return cfg, s, nil
}
func applySections(cfg *config.Config, s configSections) {
	if s.Server != nil {
		cfg.Server = *s.Server
	}
	if s.Auth != nil {
		cfg.Auth.Enabled = s.Auth.Enabled
	}
	if s.Storage != nil {
		cfg.Storage = applyStorage(*s.Storage, cfg.Storage)
	}
	if s.Vault != nil {
		cfg.Vault = *s.Vault
	}
	if s.Search != nil {
		cfg.Search = *s.Search
	}
	if s.Watch != nil {
		cfg.Watch = *s.Watch
	}
	if s.Snapshot != nil {
		cfg.Snapshot = *s.Snapshot
	}
	if s.Embedding != nil {
		cfg.Embedding = *s.Embedding
	}
	if s.Log != nil {
		cfg.Log = *s.Log
	}
	if s.Memory != nil {
		cfg.Memory = *s.Memory
	}
}
func applyStorage(v StorageOverride, b config.Storage) config.Storage {
	b.Backend = v.Backend
	b.DBPath = v.DBPath
	b.MySQL = v.MySQL
	return b
}

func mergeSections(f *fileFormat, sections map[string]any) error {
	for name, value := range sections {
		data, x := json.Marshal(value)
		if x != nil {
			return fmt.Errorf("encode config section %s: %w", name, x)
		}
		switch name {
		case "server":
			var v config.Server
			x = json.Unmarshal(data, &v)
			f.Config.Server = &v
		case "auth":
			var v config.Auth
			x = json.Unmarshal(data, &v)
			f.Config.Auth = &v
		case "storage":
			var v StorageOverride
			x = json.Unmarshal(data, &v)
			f.Config.Storage = &v
		case "vault":
			var v config.Vault
			x = json.Unmarshal(data, &v)
			f.Config.Vault = &v
		case "search":
			var v config.Search
			x = json.Unmarshal(data, &v)
			f.Config.Search = &v
		case "watch":
			var v config.Watch
			x = json.Unmarshal(data, &v)
			f.Config.Watch = &v
		case "snapshot":
			var v config.Snapshot
			x = json.Unmarshal(data, &v)
			f.Config.Snapshot = &v
		case "embedding":
			var v config.Embedding
			x = json.Unmarshal(data, &v)
			f.Config.Embedding = &v
		case "memory":
			v := config.DefaultMemory()
			x = json.Unmarshal(data, &v)
			f.Config.Memory = &v
		case "log":
			v := config.Default().Log
			x = json.Unmarshal(data, &v)
			f.Config.Log = &v
		default:
			return fmt.Errorf("unknown config section %q", name)
		}
		if x != nil {
			return fmt.Errorf("decode config section %s: %w", name, x)
		}
	}
	return nil
}
func LoadSecretViewsWithConfig(path string, base config.Config) (map[string]SecretView, error) {
	f, _, e := readFile(path)
	if e != nil {
		return nil, e
	}
	cfg := base
	applySections(&cfg, f.Config)
	views := make(map[string]SecretView, 3)
	for _, i := range []struct {
		name, env string
		allowed   func(string) bool
	}{
		{MySQLPasswordSecret, cfg.Storage.MySQL.PasswordEnv, config.ValidMySQLPasswordEnv},
		{EmbeddingAPIKeySecret, cfg.Embedding.APIKeyEnv, config.ValidEmbeddingAPIKeyEnv},
		{SnapshotTokenSecret, cfg.Snapshot.TokenEnv, config.ValidSnapshotTokenEnv},
	} {
		v := SecretView{Source: "none"}
		if f.Secrets[i.name] != "" {
			v.Configured = true
			v.Masked = "••••••"
			v.Source = "saved"
		} else if i.env != "" && i.allowed(i.env) && os.Getenv(i.env) != "" {
			v.Configured = true
			v.Masked = "••••••"
			v.Source = "env"
		}
		views[i.name] = v
	}
	return views, nil
}
func resolveSecrets(path string, encrypted map[string]string, cfg config.Config) (Secrets, error) {
	r := Secrets{}
	saved := make(map[string]bool, 3)
	if len(encrypted) > 0 {
		box, e := secretbox.LoadOrCreate(keyPath(path))
		if e != nil {
			return r, e
		}
		for name, value := range encrypted {
			if !validSecretName(name) {
				return r, fmt.Errorf("unknown secret %q", name)
			}
			plain, x := box.Decrypt(name, value)
			if x != nil {
				return r, fmt.Errorf("decrypt %s: %w", name, x)
			}
			switch name {
			case MySQLPasswordSecret:
				r.MySQLPassword = plain
			case EmbeddingAPIKeySecret:
				r.EmbeddingAPIKey = plain
			case SnapshotTokenSecret:
				r.SnapshotToken = plain
			}
			saved[name] = true
		}
	}
	if !saved[MySQLPasswordSecret] && config.ValidMySQLPasswordEnv(cfg.Storage.MySQL.PasswordEnv) {
		r.MySQLPassword = os.Getenv(cfg.Storage.MySQL.PasswordEnv)
	}
	if !saved[EmbeddingAPIKeySecret] && config.ValidEmbeddingAPIKeyEnv(cfg.Embedding.APIKeyEnv) {
		r.EmbeddingAPIKey = os.Getenv(cfg.Embedding.APIKeyEnv)
	}
	if !saved[SnapshotTokenSecret] && config.ValidSnapshotTokenEnv(cfg.Snapshot.TokenEnv) {
		r.SnapshotToken = os.Getenv(cfg.Snapshot.TokenEnv)
	}
	return r, nil
}
func validSecretName(n string) bool {
	return n == MySQLPasswordSecret || n == EmbeddingAPIKeySecret || n == SnapshotTokenSecret
}
func keyPath(p string) string { return filepath.Join(filepath.Dir(p), "settings.key") }
func readFile(path string) (fileFormat, bool, error) {
	var f fileFormat
	if path == "" {
		return f, false, nil
	}
	data, e := os.ReadFile(path)
	if errors.Is(e, os.ErrNotExist) {
		return f, false, nil
	}
	if e != nil {
		return f, false, fmt.Errorf("read settings %s: %w", path, e)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if e = decoder.Decode(&f); e != nil {
		return f, false, fmt.Errorf("parse settings %s: %w", path, e)
	}
	if e = decoder.Decode(new(any)); e != io.EOF {
		return f, false, fmt.Errorf("parse settings %s: trailing data", path)
	}
	if f.Version != formatVersion {
		return f, false, fmt.Errorf("parse settings %s: unsupported version %d", path, f.Version)
	}
	if f.Secrets == nil {
		f.Secrets = make(map[string]string)
	}
	return f, true, nil
}
func readForUpdate(path string) (fileFormat, error) {
	if path == "" {
		return fileFormat{}, errors.New("settings path is empty")
	}
	f, _, e := readFile(path)
	if f.Secrets == nil {
		f.Secrets = make(map[string]string)
	}
	return f, e
}
func writeFile(path string, f fileFormat) error {
	if path == "" {
		return errors.New("settings path is empty")
	}
	f.Version = formatVersion
	f.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	payload, e := json.MarshalIndent(f, "", "  ")
	if e != nil {
		return fmt.Errorf("encode settings: %w", e)
	}
	payload = append(payload, '\n')
	dir := filepath.Dir(path)
	if e = os.MkdirAll(dir, 0o755); e != nil {
		return fmt.Errorf("create settings directory: %w", e)
	}
	tmp, e := os.CreateTemp(dir, ".settings-*.tmp")
	if e != nil {
		return fmt.Errorf("create temporary settings file: %w", e)
	}
	name := tmp.Name()
	cleanup := func() { _ = tmp.Close(); _ = os.Remove(name) }
	if _, e = tmp.Write(payload); e == nil {
		e = tmp.Chmod(0o600)
	}
	if e == nil {
		e = tmp.Sync()
	}
	if e == nil {
		e = tmp.Close()
	}
	if e != nil {
		cleanup()
		return fmt.Errorf("write settings: %w", e)
	}
	if e = os.Rename(name, path); e != nil {
		_ = os.Remove(name)
		return fmt.Errorf("replace settings file: %w", e)
	}
	return nil
}
