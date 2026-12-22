package store

import (
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite"
)

// sqliteDialect keeps all SQLite-only SQL: PRAGMAs, FTS5 virtual tables,
// sqlite_master introspection, AUTOINCREMENT, ON CONFLICT and snippet().
type sqliteDialect struct{}

func (sqliteDialect) backend() string { return "sqlite" }

func (sqliteDialect) open(opts Options) (*sql.DB, error) {
	path := opts.Path
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("sqlite database path is required")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("create database directory: %w", err)
	}
	params := url.Values{"_txlock": {"immediate"}, "_pragma": {"busy_timeout(5000)"}}
	dsn := "file::memory:?" + params.Encode()
	if path != ":memory:" {
		absolute, err := filepath.Abs(path)
		if err != nil {
			return nil, err
		}
		dsn = (&url.URL{Scheme: "file", Path: filepath.ToSlash(absolute), RawQuery: params.Encode()}).String()
	}
	// Acquire the writer reservation at BeginTx, before any schema/reference
	// reads. Read-only TxOptions still use a deferred read transaction.
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec("PRAGMA journal_mode=WAL;"); err != nil {
		db.Close()
		return nil, fmt.Errorf("configure sqlite: %w", err)
	}
	return db, nil
}

func (sqliteDialect) initSchema(db *sql.DB) (string, error) {
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS notes (
		path TEXT PRIMARY KEY,
		title TEXT NOT NULL,
		checksum TEXT NOT NULL,
		mtime INTEGER NOT NULL,
		status TEXT NOT NULL,
		scope TEXT NOT NULL,
		tags_json TEXT NOT NULL,
		content TEXT NOT NULL
	)`); err != nil {
		return "", fmt.Errorf("create notes schema: %w", err)
	}
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS roles (
		id TEXT PRIMARY KEY,
		name TEXT NOT NULL UNIQUE COLLATE NOCASE,
		tools_allow TEXT NOT NULL,
		created_at INTEGER NOT NULL
	);
	CREATE TABLE IF NOT EXISTS clients (
		id TEXT PRIMARY KEY,
		name TEXT NOT NULL UNIQUE,
		token_prefix TEXT NOT NULL,
		token_hash TEXT NOT NULL,
		role TEXT NOT NULL,
		tools_allow TEXT NOT NULL,
		enabled INTEGER NOT NULL DEFAULT 1,
		created_at INTEGER NOT NULL,
		last_used_at INTEGER,
		revoked_at INTEGER,
		expires_at INTEGER
	);
	CREATE INDEX IF NOT EXISTS clients_token_prefix ON clients(token_prefix);
	CREATE TABLE IF NOT EXISTS client_query_auth (
		client_id TEXT PRIMARY KEY,
		enabled INTEGER NOT NULL DEFAULT 0
	);
	CREATE TABLE IF NOT EXISTS audit (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		client_id TEXT NOT NULL,
		token_prefix TEXT NOT NULL,
		tool TEXT NOT NULL,
		args_summary TEXT NOT NULL,
		ok INTEGER NOT NULL,
		error_code TEXT NOT NULL,
		duration_ms INTEGER NOT NULL,
		waited_ms INTEGER NOT NULL DEFAULT 0,
		created_at INTEGER NOT NULL
	);
	CREATE INDEX IF NOT EXISTS audit_client_created ON audit(client_id, created_at DESC);`); err != nil {
		return "", fmt.Errorf("create auth schema: %w", err)
	}
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS admin_account (
		id INTEGER PRIMARY KEY CHECK(id=1),
		username TEXT UNIQUE NOT NULL,
		password_hash TEXT NOT NULL,
		password_updated_at INTEGER NOT NULL,
		session_version INTEGER NOT NULL DEFAULT 1
	)`); err != nil {
		return "", fmt.Errorf("create admin account schema: %w", err)
	}
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS note_vectors (
		path TEXT PRIMARY KEY,
		dims INTEGER NOT NULL,
		vector BLOB NOT NULL,
		model TEXT NOT NULL,
		checksum TEXT NOT NULL,
		updated_at INTEGER NOT NULL,
		FOREIGN KEY(path) REFERENCES notes(path) ON DELETE CASCADE
	)`); err != nil {
		return "", fmt.Errorf("create vector schema: %w", err)
	}
	tokenizer, err := createSQLiteFTS(db)
	if err != nil {
		return "", err
	}
	return tokenizer, nil
}

// createSQLiteFTS creates (or inspects) the FTS5 mirror, preferring the
// trigram tokenizer that makes Chinese substring search work.
func createSQLiteFTS(db *sql.DB) (string, error) {
	var existingSQL string
	err := db.QueryRow("SELECT sql FROM sqlite_master WHERE type='table' AND name='notes_fts'").Scan(&existingSQL)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	if err == nil {
		if strings.Contains(strings.ToLower(existingSQL), "trigram") {
			return "trigram", nil
		}
		return "unicode61", nil
	}
	if _, err := db.Exec("CREATE VIRTUAL TABLE notes_fts USING fts5(path, title, content, tokenize='trigram')"); err == nil {
		return "trigram", nil
	}
	if _, fallbackErr := db.Exec("CREATE VIRTUAL TABLE notes_fts USING fts5(path, title, content, tokenize='unicode61')"); fallbackErr != nil {
		return "", fmt.Errorf("create FTS5 table: %w", fallbackErr)
	}
	return "unicode61", nil
}

func (sqliteDialect) upsertNoteSQL() string {
	return `INSERT INTO notes(path, title, checksum, mtime, status, scope, tags_json, content)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(path) DO UPDATE SET title=excluded.title, checksum=excluded.checksum,
		mtime=excluded.mtime, status=excluded.status, scope=excluded.scope,
		tags_json=excluded.tags_json, content=excluded.content`
}

func (sqliteDialect) upsertVectorSQL() string {
	return `INSERT INTO note_vectors(path,dims,vector,model,checksum,updated_at) VALUES(?,?,?,?,?,?) ON CONFLICT(path) DO UPDATE SET dims=excluded.dims,vector=excluded.vector,model=excluded.model,checksum=excluded.checksum,updated_at=excluded.updated_at`
}

func (sqliteDialect) upsertAdminSQL() string {
	return `INSERT INTO admin_account(id,username,password_hash,password_updated_at,session_version)
		VALUES(1,?,?,?,1)
		ON CONFLICT(id) DO UPDATE SET username=excluded.username,password_hash=excluded.password_hash,
		password_updated_at=excluded.password_updated_at,session_version=admin_account.session_version+1`
}

// upsertAdminStateSQL keeps the imported session_version instead of bumping it
// so a backend switch does not invalidate the source configuration's sessions.
func (sqliteDialect) upsertAdminStateSQL() string {
	return `INSERT INTO admin_account(id,username,password_hash,password_updated_at,session_version)
		VALUES(1,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET username=excluded.username,password_hash=excluded.password_hash,
		password_updated_at=excluded.password_updated_at,session_version=excluded.session_version`
}

func (sqliteDialect) clearSearchIndex(tx *sql.Tx) error {
	_, err := tx.Exec("DELETE FROM notes_fts")
	return err
}

func (sqliteDialect) indexSearch(tx *sql.Tx, path, title, content string) error {
	_, err := tx.Exec("INSERT INTO notes_fts(path, title, content) VALUES (?, ?, ?)", path, title, content)
	return err
}

func (sqliteDialect) unindexSearch(tx *sql.Tx, paths ...string) error {
	if len(paths) == 0 {
		return nil
	}
	args := make([]any, len(paths))
	for i, path := range paths {
		args[i] = path
	}
	_, err := tx.Exec("DELETE FROM notes_fts WHERE path IN ("+questionMarks(len(paths))+")", args...)
	return err
}
