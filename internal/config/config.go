package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"kbgo/internal/memory"
	"kbgo/internal/modelprovider"
)

import "github.com/BurntSushi/toml"

type Config struct {
	Server    Server    `toml:"server" json:"server"`
	Auth      Auth      `toml:"auth" json:"auth"`
	Storage   Storage   `toml:"storage" json:"storage"`
	Vault     Vault     `toml:"vault" json:"vault"`
	Search    Search    `toml:"search" json:"search"`
	Watch     Watch     `toml:"watch" json:"watch"`
	Snapshot  Snapshot  `toml:"snapshot" json:"snapshot"`
	Embedding Embedding `toml:"embedding" json:"embedding"`
	Memory    Memory    `toml:"memory" json:"memory"`
	Settings  Settings  `toml:"settings"`
	Log       Log       `toml:"log" json:"log"`
}

// Settings points at the local runtime settings file written by the admin panel.
type Settings struct {
	Path string `toml:"path"`
}

type Embedding struct {
	Provider       string             `toml:"provider" json:"provider"`
	BaseURL        string             `toml:"base_url" json:"base_url"`
	APIKeyEnv      string             `toml:"api_key_env" json:"api_key_env"`
	Model          string             `toml:"model" json:"model"`
	Dims           int                `toml:"dims" json:"dims"`
	OmitDimensions bool               `toml:"omit_dimensions" json:"omit_dimensions"`
	BatchSize      int                `toml:"batch_size" json:"batch_size"`
	Endpoint       memory.EndpointRef `toml:"endpoint" json:"endpoint"`
}

type Snapshot struct {
	Enabled        bool   `toml:"enabled" json:"enabled"`
	Repo           string `toml:"repo" json:"repo"`
	Branch         string `toml:"branch" json:"branch"`
	Auth           string `toml:"auth" json:"auth"`
	TokenEnv       string `toml:"token_env" json:"token_env"`
	SSHKey         string `toml:"ssh_key" json:"ssh_key"`
	AuthorName     string `toml:"author_name" json:"author_name"`
	AuthorEmail    string `toml:"author_email" json:"author_email"`
	Interval       string `toml:"interval" json:"interval"`
	CommitTemplate string `toml:"commit_template" json:"commit_template"`
	FFOnly         bool   `toml:"ff_only" json:"ff_only"`
	GitBin         string `toml:"git_bin" json:"git_bin"`
}

type Auth struct {
	Enabled         bool   `toml:"enabled" json:"enabled"`
	AdminSecretPath string `toml:"admin_secret_path"`
}

type Server struct {
	Addr           string `toml:"addr" json:"addr"`
	TrustedProxies string `toml:"trusted_proxies" json:"trusted_proxies"`
}

func (s Server) TrustsProxy(ip net.IP) bool {
	for _, entry := range strings.FieldsFunc(s.TrustedProxies, func(r rune) bool { return r == ',' || r == '\n' || r == ' ' || r == '\t' || r == '\r' }) {
		if addr := net.ParseIP(entry); addr != nil && addr.Equal(ip) {
			return true
		}
		if _, subnet, err := net.ParseCIDR(entry); err == nil && subnet.Contains(ip) {
			return true
		}
	}
	return false
}

type Storage struct {
	Backend  string `toml:"backend" json:"backend"`
	DBPath   string `toml:"db_path" json:"db_path"`
	LockPath string `toml:"lock_path" json:"lock_path"`
	MySQL    MySQL  `toml:"mysql" json:"mysql"`
}

// MySQL holds connection settings for the optional MySQL backend.
// The password itself is never stored in config: PasswordEnv names the
// environment variable that is read at startup.
type MySQL struct {
	Host        string `toml:"host" json:"host"`
	Port        int    `toml:"port" json:"port"`
	User        string `toml:"user" json:"user"`
	PasswordEnv string `toml:"password_env" json:"password_env"`
	Database    string `toml:"database" json:"database"`
	Charset     string `toml:"charset" json:"charset"`
	Params      string `toml:"params" json:"params"`
}

type Vault struct {
	Path string `toml:"path" json:"path"`
}

type Search struct {
	FTSTokenizer string `toml:"fts_tokenizer" json:"fts_tokenizer"`
}

type Watch struct {
	Enabled           bool   `toml:"enabled" json:"enabled"`
	DebounceMS        int    `toml:"debounce_ms" json:"debounce_ms"`
	ReconcileInterval string `toml:"reconcile_interval" json:"reconcile_interval"`
}

type Log struct {
	Level      string `toml:"level" json:"level"`
	MaxSpaceMB int    `toml:"max_space_mb" json:"max_space_mb"`
}

func (l *Log) UnmarshalJSON(data []byte) error {
	type plain Log
	value := plain{Level: "info", MaxSpaceMB: 100}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&value); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("trailing log config JSON")
	}
	*l = Log(value)
	return nil
}

func Default() Config {
	return Config{
		Server:    Server{Addr: "127.0.0.1:8787"},
		Auth:      Auth{Enabled: true, AdminSecretPath: "./data/admin.secret"},
		Storage:   Storage{Backend: "sqlite", DBPath: "./data/index.db", LockPath: "./data/vault.lock", MySQL: MySQL{Host: "127.0.0.1", Port: 3306, User: "kbgo", PasswordEnv: "KB_MYSQL_PASSWORD", Database: "kbgo", Charset: "utf8mb4"}},
		Vault:     Vault{Path: "./data/vault"},
		Search:    Search{FTSTokenizer: "trigram"},
		Watch:     Watch{Enabled: true, DebounceMS: 300, ReconcileInterval: "5m"},
		Snapshot:  Snapshot{Enabled: false, Branch: "main", Auth: "none", AuthorName: "KB Studio", AuthorEmail: "kb-go@localhost", Interval: "15m", CommitTemplate: "snapshot {{.Time}}", FFOnly: true, GitBin: "git"},
		Embedding: Embedding{Provider: "none", BaseURL: "https://api.openai.com/v1", APIKeyEnv: "KB_EMBEDDING_KEY", Model: "text-embedding-3-small", Dims: 512, BatchSize: 16},
		Memory:    DefaultMemory(),
		Settings:  Settings{Path: "./data/settings.json"},
		Log:       Log{Level: "info", MaxSpaceMB: 100},
	}
}

func Load(path string) (Config, error) {
	cfg := Default()
	if path != "" {
		metadata, err := toml.DecodeFile(path, &cfg)
		if err != nil {
			return Config{}, fmt.Errorf("read config: %w", err)
		}
		if undecoded := metadata.Undecoded(); len(undecoded) != 0 {
			return Config{}, fmt.Errorf("unknown config field: %s", undecoded[0])
		}
	}

	override(&cfg.Server.Addr, "KB_ADDR")
	override(&cfg.Storage.DBPath, "KB_DB")
	override(&cfg.Storage.LockPath, "KB_LOCK_PATH")
	override(&cfg.Vault.Path, "KB_VAULT")
	override(&cfg.Auth.AdminSecretPath, "KB_ADMIN_SECRET")
	override(&cfg.Settings.Path, "KB_SETTINGS_PATH")
	override(&cfg.Storage.Backend, "KB_STORAGE_BACKEND")
	override(&cfg.Storage.MySQL.Host, "KB_MYSQL_HOST")
	override(&cfg.Storage.MySQL.User, "KB_MYSQL_USER")
	override(&cfg.Storage.MySQL.PasswordEnv, "KB_MYSQL_PASSWORD_ENV")
	override(&cfg.Storage.MySQL.Database, "KB_MYSQL_DATABASE")

	cfg.NormalizeModels()
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate checks a complete effective configuration.
func (cfg Config) Validate() error {
	if cfg.Server.Addr == "" || cfg.Storage.LockPath == "" || cfg.Vault.Path == "" || cfg.Auth.AdminSecretPath == "" || cfg.Settings.Path == "" {
		return errors.New("server addr, lock path, vault path, admin secret path, and settings path must not be empty")
	}
	if err := cfg.Storage.Validate(); err != nil {
		return err
	}
	if _, _, err := net.SplitHostPort(cfg.Server.Addr); err != nil {
		return errors.New("server.addr must be a valid host:port")
	}
	for _, entry := range strings.FieldsFunc(cfg.Server.TrustedProxies, func(r rune) bool { return r == ',' || r == '\n' || r == ' ' || r == '\t' || r == '\r' }) {
		if net.ParseIP(entry) == nil {
			if _, _, err := net.ParseCIDR(entry); err != nil {
				return errors.New("server.trusted_proxies must contain IP addresses or CIDR ranges")
			}
		}
	}
	switch cfg.Search.FTSTokenizer {
	case "trigram", "unicode61", "auto", "ngram", "like":
	default:
		return errors.New("unsupported search.fts_tokenizer")
	}
	switch cfg.Log.Level {
	case "debug", "info", "warn", "error":
	default:
		return errors.New("unsupported log.level")
	}
	if cfg.Log.MaxSpaceMB < 10 || cfg.Log.MaxSpaceMB > 1024 {
		return errors.New("log.max_space_mb must be between 10 and 1024")
	}
	if cfg.Watch.DebounceMS < 1 {
		return errors.New("watch.debounce_ms must be positive")
	}
	interval, err := time.ParseDuration(cfg.Watch.ReconcileInterval)
	if err != nil || interval <= 0 {
		return errors.New("watch.reconcile_interval must be a positive duration")
	}
	if err := cfg.Snapshot.Validate(); err != nil {
		return err
	}
	switch cfg.Embedding.Provider {
	case "none":
	case "openai", "siliconflow":
		if cfg.Embedding.BaseURL == "" || cfg.Embedding.APIKeyEnv == "" || cfg.Embedding.Model == "" {
			return errors.New("embedding base_url, api_key_env, and model are required for the embedding provider")
		}
		u, err := url.Parse(cfg.Embedding.BaseURL)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
			return errors.New("embedding.base_url must be an HTTP URL without credentials")
		}
		p, _ := modelprovider.Lookup(cfg.Embedding.Provider)
		if cfg.Embedding.BaseURL != p.BaseURL || !p.AcceptModel("embedding", cfg.Embedding.Model) ||
			cfg.Embedding.Endpoint != (memory.EndpointRef{EndpointID: memory.ID(modelprovider.EndpointID(p.ID, "embedding")), Revision: 1}) {
			return errors.New("请选择内置向量厂商和模型")
		}
	default:
		return fmt.Errorf("unsupported embedding provider %q", cfg.Embedding.Provider)
	}
	if cfg.Embedding.APIKeyEnv != "" && !ValidEmbeddingAPIKeyEnv(cfg.Embedding.APIKeyEnv) {
		return errors.New("embedding.api_key_env must start with KB_EMBEDDING_ or be OPENAI_API_KEY/SILICONFLOW_API_KEY")
	}
	if cfg.Embedding.Dims < 1 || cfg.Embedding.BatchSize < 1 {
		return errors.New("embedding dims and batch_size must be positive")
	}
	return cfg.Memory.Validate()
}

// Validate checks the storage backend configuration. It is shared by TOML
// loading and runtime settings overrides (the admin panel persists a storage
// override in settings.json) so both reject the same invalid combinations.
func (s Storage) Validate() error {
	if s.MySQL.PasswordEnv != "" && !ValidMySQLPasswordEnv(s.MySQL.PasswordEnv) {
		return errors.New("storage.mysql.password_env must start with KB_MYSQL_")
	}
	switch s.Backend {
	case "sqlite":
		if s.DBPath == "" {
			return errors.New("storage.db_path is required for sqlite")
		}
	case "mysql":
		if s.MySQL.Host == "" || s.MySQL.User == "" || s.MySQL.Database == "" || s.MySQL.PasswordEnv == "" {
			return errors.New("storage.mysql host, user, database, and password_env are required for mysql")
		}
		if s.MySQL.Port < 1 || s.MySQL.Port > 65535 {
			return errors.New("storage.mysql.port must be between 1 and 65535")
		}
		if s.MySQL.Charset != "utf8mb4" {
			return errors.New("storage.mysql.charset must be utf8mb4")
		}
	default:
		return fmt.Errorf("unsupported storage backend %q", s.Backend)
	}
	return nil
}

// Validate checks a snapshot configuration. It is shared by file loading and
// the admin panel settings API so both reject the same invalid combinations.
func (s Snapshot) Validate() error {
	interval, err := time.ParseDuration(s.Interval)
	if err != nil || interval <= 0 {
		return errors.New("snapshot.interval must be a positive duration")
	}
	if s.Branch == "" || s.GitBin == "" || s.CommitTemplate == "" {
		return errors.New("snapshot branch, git_bin, and commit_template must not be empty")
	}
	if hasControlOrSpace(s.GitBin) {
		return errors.New("snapshot.git_bin must not contain whitespace or control characters")
	}
	baseGit := strings.ToLower(filepath.Base(s.GitBin))
	if baseGit != "git" && baseGit != "git.exe" {
		return errors.New("snapshot.git_bin must point to a git executable")
	}
	if strings.HasPrefix(s.Branch, "-") || hasControlOrSpace(s.Branch) || strings.Contains(s.Branch, "..") {
		return errors.New("snapshot.branch contains invalid characters")
	}
	if s.TokenEnv != "" && !ValidSnapshotTokenEnv(s.TokenEnv) {
		return errors.New("snapshot.token_env must start with KB_GIT_ or KB_SNAPSHOT_")
	}
	if s.SSHKey != "" && (hasControl(s.SSHKey) || strings.HasPrefix(strings.TrimSpace(s.SSHKey), "-")) {
		return errors.New("snapshot.ssh_key contains invalid characters")
	}
	if s.Repo != "" {
		if strings.HasPrefix(s.Repo, "-") || hasControlOrSpace(s.Repo) {
			return errors.New("snapshot.repo contains invalid characters")
		}
		lowerRepo := strings.ToLower(s.Repo)
		if strings.Contains(lowerRepo, "ext::") || strings.Contains(lowerRepo, "fd::") {
			return errors.New("snapshot.repo scheme is not allowed")
		}
	}
	repoURL, _ := url.Parse(s.Repo)
	scheme := ""
	if repoURL != nil {
		scheme = strings.ToLower(repoURL.Scheme)
		if (scheme == "http" || scheme == "https") && repoURL.User != nil {
			return errors.New("snapshot.repo must not contain embedded credentials")
		}
	}
	host, path, scpStyle := strings.Cut(s.Repo, ":")
	scpStyle = scpStyle && host != "" && path != "" && !strings.Contains(host, "/") && !strings.Contains(s.Repo, "://")
	switch s.Auth {
	case "none":
	case "token_env":
		if s.TokenEnv == "" {
			return errors.New("snapshot.token_env is required for token_env auth")
		}
		if scheme == "ssh" || scheme == "git+ssh" || scheme == "ssh+git" || scpStyle {
			return errors.New("SSH 仓库地址不能使用 Token 认证，请选择 SSH 私钥")
		}
	case "ssh_key":
		if s.SSHKey == "" {
			return errors.New("snapshot.ssh_key is required for ssh_key auth")
		}
		if scheme == "http" || scheme == "https" {
			return errors.New("SSH 私钥认证不能使用 HTTP(S) 仓库地址，请填写 SSH 地址")
		}
	default:
		return fmt.Errorf("unsupported snapshot auth %q", s.Auth)
	}
	if s.Enabled && s.Repo == "" {
		return errors.New("snapshot.repo is required when snapshots are enabled")
	}
	return nil
}

func override(target *string, name string) {
	if value, ok := os.LookupEnv(name); ok {
		*target = value
	}
}

func validEnvName(name string) bool {
	if name == "" || len(name) > 64 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if i == 0 && !(c >= 'A' && c <= 'Z') {
			return false
		}
		if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

// ValidMySQLPasswordEnv restricts MySQL password env var names to KB_MYSQL_*.
func ValidMySQLPasswordEnv(name string) bool {
	return validEnvName(name) && strings.HasPrefix(name, "KB_MYSQL_")
}

// ValidEmbeddingAPIKeyEnv restricts embedding API key env var names to KB_EMBEDDING_* or provider defaults.
func ValidEmbeddingAPIKeyEnv(name string) bool {
	return validEnvName(name) && (strings.HasPrefix(name, "KB_EMBEDDING_") || name == "OPENAI_API_KEY" || name == "SILICONFLOW_API_KEY")
}

// ValidSnapshotTokenEnv restricts snapshot token env var names to KB_GIT_* or KB_SNAPSHOT_*.
func ValidSnapshotTokenEnv(name string) bool {
	return validEnvName(name) && (strings.HasPrefix(name, "KB_GIT_") || strings.HasPrefix(name, "KB_SNAPSHOT_"))
}

func hasControlOrSpace(s string) bool {
	for _, r := range s {
		if r <= 32 || r == 127 {
			return true
		}
	}
	return false
}

func hasControl(s string) bool {
	for _, r := range s {
		if r < 32 || r == 127 {
			return true
		}
	}
	return false
}
