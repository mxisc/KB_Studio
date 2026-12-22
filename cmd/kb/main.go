package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"kbgo/internal/config"
	"kbgo/internal/embedding"
	"kbgo/internal/httpapi"
	"kbgo/internal/locking"
	"kbgo/internal/logging"
	"kbgo/internal/mcpserver"
	"kbgo/internal/progress"
	live "kbgo/internal/runtime"
	"kbgo/internal/settings"
	"kbgo/internal/snapshot"
	"kbgo/internal/store"
	"kbgo/internal/vault"
	appversion "kbgo/internal/version"
	watcher "kbgo/internal/watch"
)

func main() {
	logging.Configure(os.Stderr, &slog.LevelVar{})
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "serve":
		if err := serve(os.Args[2:]); err != nil {
			slog.Error(err.Error())
			os.Exit(1)
		}
	case "mcp":
		if err := runMCP(os.Args[2:]); err != nil {
			slog.Error(err.Error())
			os.Exit(1)
		}
	case "token":
		if err := tokenCommand(os.Args[2:]); err != nil {
			slog.Error(err.Error())
			os.Exit(1)
		}
	case "admin":
		if err := adminCommand(os.Args[2:]); err != nil {
			slog.Error(err.Error())
			os.Exit(1)
		}
	case "reindex":
		if err := indexCommand(os.Args[2:], false); err != nil {
			slog.Error(err.Error())
			os.Exit(1)
		}
	case "reconcile":
		if err := indexCommand(os.Args[2:], true); err != nil {
			slog.Error(err.Error())
			os.Exit(1)
		}
	case "snapshot":
		if err := snapshotCommand(os.Args[2:]); err != nil {
			slog.Error(err.Error())
			os.Exit(1)
		}
	case "embed":
		if err := embedCommand(os.Args[2:]); err != nil {
			slog.Error(err.Error())
			os.Exit(1)
		}
	case "progress":
		if err := progressCommand(os.Args[2:]); err != nil {
			slog.Error(err.Error())
			os.Exit(1)
		}
	case "version":
		fmt.Println(appversion.Version)
	default:
		usage()
		os.Exit(2)
	}
}

func runMCP(args []string) error {
	flags := flag.NewFlagSet("mcp", flag.ContinueOnError)
	addr := flags.String("addr", "", "shared Web and Streamable HTTP address")
	configPath := flags.String("config", "", "path to TOML config")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %s", strings.Join(flags.Args(), " "))
	}
	cfg, _, err := loadRuntimeConfig(*configPath)
	if err != nil {
		return err
	}
	if *addr != "" && *addr != cfg.Server.Addr {
		return fmt.Errorf("MCP shares the Web address %s; change server.addr in the service settings", cfg.Server.Addr)
	}
	serveArgs := []string{}
	if *configPath != "" {
		serveArgs = append(serveArgs, "--config", *configPath)
	}
	return serve(serveArgs)
}

func serveWorker(args []string) error {
	ctx, cancel := workerContext()
	defer cancel()
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	configPath := flags.String("config", "", "path to TOML config")
	if err := flags.Parse(args); err != nil {
		return err
	}
	baseCfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	cfg, secrets, err := settings.Effective(baseCfg.Settings.Path, baseCfg)
	if err != nil {
		return fmt.Errorf("apply runtime settings: %w", err)
	}
	dataDir := filepath.Dir(cfg.Storage.LockPath)
	if err := live.Validate(cfg, dataDir); err != nil {
		return err
	}
	root, err := vault.New(cfg.Vault.Path)
	if err != nil {
		return err
	}
	lockManager, err := locking.New(cfg.Storage.LockPath)
	if err != nil {
		return err
	}
	if err := cleanupTemps(root, lockManager); err != nil {
		return err
	}
	database, err := openDatabase(cfg, secrets)
	if err != nil {
		return err
	}
	defer database.Close()
	created, err := ensureAdminAccount(database, os.Stdout)
	if err != nil {
		return err
	}
	if created {
		log.Printf("administrator account created; change it with: kb admin passwd --username admin --password <new>")
	}
	database.ConfigureLock(lockManager)
	listener := live.NewListener()
	defer listener.Close()
	startWeb, abortWeb, err := listener.Prepare(cfg.Server.Addr)
	if err != nil {
		return err
	}
	defer abortWeb()
	manager, err := live.New(cfg, secrets, database, lockManager, live.Options{DataDir: dataDir, PrepareListener: listener.Prepare})
	if err != nil {
		return err
	}
	defer func() {
		listener.Close()
		manager.Close()
	}()
	warnNoClients(database)
	handler, err := httpapi.NewRuntime(manager)
	if err != nil {
		return err
	}
	mcpService := mcpserver.NewRuntime(manager)
	// MCP streams must not hold the Web middleware's runtime lease.
	mux := http.NewServeMux()
	mux.Handle("/mcp", mcpserver.RuntimeHTTPHandler(mcpService, manager))
	mux.Handle("/", handler)
	listener.SetHandler(mux)
	startWeb()
	if err := serviceReady(); err != nil {
		return fmt.Errorf("notify supervisor: %w", err)
	}
	log.Printf("KB Studio %s Web http://%s; MCP http://%s/mcp (%s, %s FTS)", appversion.Version, cfg.Server.Addr, cfg.Server.Addr, database.Backend(), database.Tokenizer())
	select {
	case <-ctx.Done():
		return nil
	case err := <-listener.Errors:
		return err
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: kb serve ... | kb mcp ... | kb admin init|passwd ... | kb token create|list|revoke ... | kb reindex ... | kb reconcile ... | kb snapshot ... | kb embed ... | kb progress sync [--url <mcp-url>] [--dry-run|--yes] | kb version")
}

func progressCommand(args []string) error {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: kb progress sync [--url <mcp-url>] [--dry-run] [--yes]")
		return nil
	}
	if args[0] != "sync" {
		return fmt.Errorf("unknown progress subcommand %q", args[0])
	}
	flags := flag.NewFlagSet("progress sync", flag.ContinueOnError)
	targetURL := flags.String("url", os.Getenv("KB_CENTRAL_MCP_URL"), "central KB Studio MCP URL")
	dryRun := flags.Bool("dry-run", false, "preview curated notes without connecting or writing")
	yes := flags.Bool("yes", false, "confirm writing to the central knowledge base")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %s", strings.Join(flags.Args(), " "))
	}
	_, err := progress.Sync(context.Background(), progress.Options{
		Root: ".", URL: *targetURL, TokenEnv: os.Getenv("KB_CENTRAL_TOKEN_ENV"),
		DryRun: *dryRun, Yes: *yes, Output: os.Stdout,
	})
	return err
}

func ensureAdminAccount(database *store.Store, output io.Writer) (bool, error) {
	if _, err := database.AdminAccount(); err == nil {
		return false, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	password := os.Getenv("KB_ADMIN_PASSWORD")
	if password == "" {
		var err error
		password, err = randomAdminPassword()
		if err != nil {
			return false, err
		}
	}
	if _, err := database.InitAdmin("admin", password); err != nil {
		return false, fmt.Errorf("initialize administrator: %w", err)
	}
	if os.Getenv("KB_ADMIN_PASSWORD") == "" {
		fmt.Fprintf(output, "Initial administrator password: %s\n", password)
	}
	return true, nil
}

func randomAdminPassword() (string, error) {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	for i := range raw {
		raw[i] = alphabet[int(raw[i])%len(alphabet)]
	}
	return string(raw), nil
}

func adminCommand(args []string) error {
	if len(args) == 0 || args[0] != "init" && args[0] != "passwd" {
		return fmt.Errorf("admin subcommand required: init or passwd")
	}
	flags := flag.NewFlagSet("admin "+args[0], flag.ContinueOnError)
	configPath := flags.String("config", "", "path to TOML config")
	username := flags.String("username", "admin", "administrator username")
	password := flags.String("password", "", "administrator password")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if *password == "" {
		return fmt.Errorf("--password is required")
	}
	cfg, secrets, err := loadRuntimeConfig(*configPath)
	if err != nil {
		return err
	}
	database, err := openDatabase(cfg, secrets)
	if err != nil {
		return err
	}
	defer database.Close()
	if _, err := database.InitAdmin(*username, *password); err != nil {
		return err
	}
	if args[0] == "passwd" {
		if err := database.WriteAudit(store.AuditEntry{ClientID: "local-admin", Tool: "admin_password_changed", ArgsSummary: "{}", OK: true}); err != nil {
			return fmt.Errorf("audit administrator password reset: %w", err)
		}
		fmt.Printf("password updated for %s\n", *username)
	} else {
		fmt.Printf("administrator initialized: %s\n", *username)
	}
	return nil
}

func cleanupTemps(root vault.Root, manager *locking.Manager) error {
	lease, _, err := manager.Acquire(context.Background(), "__startup_cleanup__", locking.MaxWait)
	if err != nil {
		return fmt.Errorf("acquire startup cleanup lock: %w", err)
	}
	defer lease.Release()
	if err := root.CleanupTemps(); err != nil {
		return fmt.Errorf("cleanup stale temp files: %w", err)
	}
	return nil
}

func snapshotCommand(args []string) error {
	flags := flag.NewFlagSet("snapshot", flag.ContinueOnError)
	configPath := flags.String("config", "", "path to TOML config")
	if err := flags.Parse(args); err != nil {
		return err
	}
	cfg, secrets, err := loadRuntimeConfig(*configPath)
	if err != nil {
		return err
	}
	root, err := vault.New(cfg.Vault.Path)
	if err != nil {
		return err
	}
	snapshotCfg := cfg.Snapshot
	if err := snapshotCfg.Validate(); err != nil {
		return fmt.Errorf("snapshot settings: %w", err)
	}
	snapshotManager := snapshot.New(snapshotCfg, root.Path(), filepath.Join(filepath.Dir(cfg.Storage.LockPath), "snapshot"))
	snapshotManager.SetTokenResolver(func() (string, error) { return secrets.SnapshotToken, nil })
	result, err := snapshotManager.Run(context.Background())
	if err != nil {
		return fmt.Errorf("run snapshot: %w", err)
	}
	fmt.Printf("status=%s", result.Status)
	if result.Commit != "" {
		fmt.Printf(" commit=%s", result.Commit)
	}
	fmt.Println()
	return nil
}

func indexCommand(args []string, reconcile bool) error {
	name := "reindex"
	if reconcile {
		name = "reconcile"
	}
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	configPath := flags.String("config", "", "path to TOML config")
	if err := flags.Parse(args); err != nil {
		return err
	}
	cfg, secrets, err := loadRuntimeConfig(*configPath)
	if err != nil {
		return err
	}
	root, err := vault.New(cfg.Vault.Path)
	if err != nil {
		return err
	}
	lockManager, err := locking.New(cfg.Storage.LockPath)
	if err != nil {
		return err
	}
	if err := cleanupTemps(root, lockManager); err != nil {
		return err
	}
	database, err := openDatabase(cfg, secrets)
	if err != nil {
		return err
	}
	defer database.Close()
	database.ConfigureLock(lockManager)
	if err := database.EnsureMemory(context.Background(), root, filepath.Dir(cfg.Storage.LockPath)); err != nil {
		return err
	}
	if err := configureEmbedding(database, cfg, secrets); err != nil {
		return err
	}
	if !reconcile {
		if err := database.ReindexAll(root); err != nil {
			return err
		}
		count, err := database.Count()
		if err != nil {
			return err
		}
		fmt.Printf("reindexed=%d\n", count)
		return nil
	}
	manager := watcher.New(root, database, false, 300*time.Millisecond, 5*time.Minute)
	result, err := manager.Reconcile()
	if err != nil {
		return err
	}
	fmt.Printf("checked=%d fixed=%d\n", result.Checked, result.Fixed)
	return nil
}

func embedCommand(args []string) error {
	flags := flag.NewFlagSet("embed", flag.ContinueOnError)
	configPath := flags.String("config", "", "path to TOML config")
	if err := flags.Parse(args); err != nil {
		return err
	}
	cfg, secrets, err := loadRuntimeConfig(*configPath)
	if err != nil {
		return err
	}
	if cfg.Embedding.Provider == "none" {
		fmt.Println("embedding provider is not enabled (provider=none)")
		return nil
	}
	database, err := openDatabase(cfg, secrets)
	if err != nil {
		return err
	}
	defer database.Close()
	root, err := vault.New(cfg.Vault.Path)
	if err != nil {
		return err
	}
	lock, err := locking.New(cfg.Storage.LockPath)
	if err != nil {
		return err
	}
	database.ConfigureLock(lock)
	if err := database.EnsureMemory(context.Background(), root, filepath.Dir(cfg.Storage.LockPath)); err != nil {
		return err
	}
	if err := configureEmbedding(database, cfg, secrets); err != nil {
		return err
	}
	result, err := database.EmbedPending(context.Background())
	if err != nil {
		return err
	}
	fmt.Printf("checked=%d updated=%d\n", result.Checked, result.Updated)
	return nil
}

func configureEmbedding(database *store.Store, cfg config.Config, secrets settings.Secrets) error {
	if cfg.Embedding.Provider == "none" {
		database.ConfigureEmbedding(nil, cfg.Embedding.Model, cfg.Embedding.Dims, cfg.Embedding.BatchSize)
		return nil
	}
	endpoint, err := database.RegisteredEndpoint(context.Background(), cfg.Embedding.Endpoint)
	if err != nil || strings.TrimRight(endpoint.URL, "/") != strings.TrimRight(cfg.Embedding.BaseURL, "/") {
		return fmt.Errorf("embedding endpoint is not registered")
	}
	key, err := live.ResolveCredential(endpoint.CredentialRef, secrets)
	if err != nil {
		return err
	}
	client, err := embedding.NewOpenAI(cfg.Embedding.BaseURL, key, cfg.Embedding.Model, cfg.Embedding.Dims, cfg.Embedding.OmitDimensions)
	if err != nil {
		return err
	}
	database.ConfigureEmbeddingIdentity(client, cfg.Embedding.Model, cfg.Embedding.Dims, cfg.Embedding.BatchSize, cfg.Embedding.Provider+":"+strings.TrimRight(cfg.Embedding.BaseURL, "/")+":"+embedding.CacheVersion)
	database.ConfigureEmbeddingEndpoint(cfg.Embedding.Endpoint, cfg.Embedding.BaseURL)
	return nil
}

func tokenCommand(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("token subcommand required: create, list, or revoke")
	}
	flags := flag.NewFlagSet("token "+args[0], flag.ContinueOnError)
	configPath := flags.String("config", "", "path to TOML config")
	name := flags.String("name", "", "client name")
	role := flags.String("role", "", "client role")
	allow := flags.String("allow", "", "comma-separated tool allowlist")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	cfg, secrets, err := loadRuntimeConfig(*configPath)
	if err != nil {
		return err
	}
	database, err := openDatabase(cfg, secrets)
	if err != nil {
		return err
	}
	defer database.Close()
	switch args[0] {
	case "create":
		var tools []string
		if strings.TrimSpace(*allow) != "" {
			for _, item := range strings.Split(*allow, ",") {
				tools = append(tools, strings.TrimSpace(item))
			}
		}
		client, token, err := database.CreateClient(*name, *role, tools, nil, false)
		if err != nil {
			return err
		}
		fmt.Printf("created %s (%s)\ntoken: %s\n", client.Name, client.Role, token)
		fmt.Println("save this token now; it will not be shown again")
		return nil
	case "list":
		clients, err := database.ListClients()
		if err != nil {
			return err
		}
		for _, client := range clients {
			fmt.Printf("%s\t%s\t%s\tenabled=%t\n", client.Name, client.Role, client.TokenPrefix, client.Enabled && client.RevokedAt == nil)
		}
		return nil
	case "revoke":
		if *name == "" {
			return fmt.Errorf("--name is required")
		}
		if err := database.RevokeClient(*name); err != nil {
			return err
		}
		fmt.Printf("revoked %s\n", *name)
		return nil
	default:
		return fmt.Errorf("unknown token subcommand %q", args[0])
	}
}

// loadRuntimeConfig loads the TOML configuration and then applies the storage
// and snapshot overrides written by the admin panel to settings.json. Every
// command uses this so runtime settings behave the same for serve, mcp,
// reindex, reconcile, embed, admin, token and snapshot.
func loadRuntimeConfig(path string) (config.Config, settings.Secrets, error) {
	cfg, err := config.Load(path)
	if err != nil {
		return config.Config{}, settings.Secrets{}, err
	}
	cfg, secrets, err := settings.Effective(cfg.Settings.Path, cfg)
	if err != nil {
		return config.Config{}, settings.Secrets{}, fmt.Errorf("apply runtime settings: %w", err)
	}
	return cfg, secrets, nil
}

// openDatabase opens the configured storage backend (sqlite or mysql).
// The MySQL password is read from the environment variable named in config and
// never logged.
func openDatabase(cfg config.Config, secrets settings.Secrets) (*store.Store, error) {
	password := secrets.MySQLPassword
	if password == "" {
		password = os.Getenv(cfg.Storage.MySQL.PasswordEnv)
	}
	return store.OpenOptions(store.Options{
		Driver: cfg.Storage.Backend,
		Path:   cfg.Storage.DBPath,
		MySQL: store.MySQLOptions{
			Host:     cfg.Storage.MySQL.Host,
			Port:     cfg.Storage.MySQL.Port,
			User:     cfg.Storage.MySQL.User,
			Password: password,
			Database: cfg.Storage.MySQL.Database,
			Charset:  cfg.Storage.MySQL.Charset,
			Params:   cfg.Storage.MySQL.Params,
		},
	})
}

func warnNoClients(database *store.Store) {
	count, err := database.ClientCount()
	if err == nil && count == 0 {
		log.Printf("no clients configured; create an administrator with: kb token create --name admin --role admin")
	}
}
