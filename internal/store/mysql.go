package store

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	mysqldriver "github.com/go-sql-driver/mysql"
)

// mysqlFulltextIndex is the name of the FULLTEXT index on notes(title, content).
const mysqlFulltextIndex = "notes_fts"

// mysqlDialect keeps every MySQL-only piece of SQL: InnoDB DDL, FULLTEXT with
// the ngram parser (or LIKE fallback), and ON DUPLICATE KEY UPDATE upserts.
type mysqlDialect struct{}

func (mysqlDialect) backend() string { return "mysql" }

func (mysqlDialect) open(opts Options) (*sql.DB, error) {
	o := opts.MySQL
	host := strings.TrimSpace(o.Host)
	if host == "" {
		host = "127.0.0.1"
	}
	port := o.Port
	if port == 0 {
		port = 3306
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("mysql port must be between 1 and 65535")
	}
	if strings.TrimSpace(o.User) == "" || strings.TrimSpace(o.Database) == "" {
		return nil, errors.New("mysql user and database are required")
	}
	charset := strings.TrimSpace(o.Charset)
	if charset == "" {
		charset = "utf8mb4"
	}
	if charset != "utf8mb4" {
		return nil, errors.New("mysql charset must be utf8mb4")
	}
	params, err := parseMySQLParams(o.Params)
	if err != nil {
		return nil, err
	}
	params["charset"] = charset

	// Build a connector instead of a DSN string so the password is never
	// concatenated into something that could leak through an error.
	cfg := mysqldriver.NewConfig()
	cfg.User = o.User
	cfg.Passwd = o.Password
	cfg.Net = "tcp"
	cfg.Addr = net.JoinHostPort(host, strconv.Itoa(port))
	cfg.DBName = o.Database
	cfg.ParseTime = false
	cfg.Timeout = 5 * time.Second
	cfg.ReadTimeout = 60 * time.Second
	cfg.WriteTimeout = 60 * time.Second
	cfg.Params = params
	connector, err := mysqldriver.NewConnector(cfg)
	if err != nil {
		return nil, fmt.Errorf("configure mysql connection: %w", err)
	}
	db := sql.OpenDB(connector)
	db.SetMaxOpenConns(10)
	db.SetMaxIdleConns(5)
	db.SetConnMaxLifetime(30 * time.Minute)
	db.SetConnMaxIdleTime(5 * time.Minute)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("connect to mysql %s/%s: %w", cfg.Addr, o.Database, err)
	}
	return db, nil
}

func parseMySQLParams(raw string) (map[string]string, error) {
	params := map[string]string{}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return params, nil
	}
	values, err := url.ParseQuery(strings.TrimPrefix(raw, "?"))
	if err != nil {
		return nil, fmt.Errorf("parse mysql params: %w", err)
	}
	for key, list := range values {
		if len(list) > 0 {
			params[key] = list[0]
		}
	}
	return params, nil
}

func (mysqlDialect) initSchema(db *sql.DB) (string, error) {
	statements := []struct {
		name string
		ddl  string
	}{
		{"notes", `CREATE TABLE IF NOT EXISTS notes (
			path VARCHAR(700) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
			title TEXT NOT NULL,
			checksum VARCHAR(128) NOT NULL,
			mtime BIGINT NOT NULL,
			status VARCHAR(255) NOT NULL,
			scope VARCHAR(255) NOT NULL,
			tags_json TEXT NOT NULL,
			content LONGTEXT NOT NULL,
			PRIMARY KEY (path)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`},
		{"roles", `CREATE TABLE IF NOT EXISTS roles (
			id VARCHAR(32) NOT NULL,
			name VARCHAR(80) NOT NULL,
			tools_allow TEXT NOT NULL,
			created_at BIGINT NOT NULL,
			PRIMARY KEY (id),
			UNIQUE KEY roles_name (name)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`},
		{"clients", `CREATE TABLE IF NOT EXISTS clients (
			id VARCHAR(64) NOT NULL,
			name VARCHAR(255) NOT NULL,
			token_prefix VARCHAR(32) NOT NULL,
			token_hash VARCHAR(255) NOT NULL,
			role VARCHAR(32) NOT NULL,
			tools_allow TEXT NOT NULL,
			enabled TINYINT NOT NULL DEFAULT 1,
			created_at BIGINT NOT NULL,
			last_used_at BIGINT NULL,
			revoked_at BIGINT NULL,
			expires_at BIGINT NULL,
			PRIMARY KEY (id),
			UNIQUE KEY clients_name (name),
			KEY clients_token_prefix (token_prefix)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`},
		{"client_query_auth", `CREATE TABLE IF NOT EXISTS client_query_auth (
			client_id VARCHAR(64) PRIMARY KEY,
			enabled TINYINT NOT NULL DEFAULT 0
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`},
		{"audit", `CREATE TABLE IF NOT EXISTS audit (
			id BIGINT NOT NULL AUTO_INCREMENT,
			client_id VARCHAR(64) NOT NULL,
			token_prefix VARCHAR(32) NOT NULL,
			tool VARCHAR(64) NOT NULL,
			args_summary TEXT NOT NULL,
			ok TINYINT NOT NULL,
			error_code VARCHAR(64) NOT NULL,
			duration_ms BIGINT NOT NULL,
			waited_ms BIGINT NOT NULL DEFAULT 0,
			created_at BIGINT NOT NULL,
			PRIMARY KEY (id),
			KEY audit_client_created (client_id, created_at)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`},
		{"admin account", `CREATE TABLE IF NOT EXISTS admin_account (
			id TINYINT NOT NULL,
			username VARCHAR(255) NOT NULL,
			password_hash VARCHAR(255) NOT NULL,
			password_updated_at BIGINT NOT NULL,
			session_version BIGINT NOT NULL DEFAULT 1,
			PRIMARY KEY (id),
			UNIQUE KEY admin_account_username (username),
			CONSTRAINT admin_account_single_row CHECK (id = 1)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`},
		{"vectors", `CREATE TABLE IF NOT EXISTS note_vectors (
			path VARCHAR(700) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
			dims INT NOT NULL,
			vector LONGBLOB NOT NULL,
			model VARCHAR(128) NOT NULL,
			checksum VARCHAR(128) NOT NULL,
			updated_at BIGINT NOT NULL,
			PRIMARY KEY (path),
			CONSTRAINT note_vectors_note_fk FOREIGN KEY (path) REFERENCES notes(path) ON DELETE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`},
	}
	for _, statement := range statements {
		if _, err := db.Exec(statement.ddl); err != nil {
			return "", fmt.Errorf("create %s schema: %w", statement.name, err)
		}
	}
	tokenizer, err := ensureMySQLFulltext(db)
	if err != nil {
		log.Printf("mysql ngram fulltext unavailable, falling back to LIKE search: %v", err)
		return "like", nil
	}
	return tokenizer, nil
}

// ensureMySQLFulltext creates the ngram FULLTEXT index when possible. It
// reports "ngram" when the index exists and "like" when the server cannot
// provide the ngram parser.
func ensureMySQLFulltext(db *sql.DB) (string, error) {
	var existing int
	if err := db.QueryRow(`SELECT COUNT(*) FROM information_schema.statistics
		WHERE table_schema = DATABASE() AND table_name = 'notes' AND index_name = ?`, mysqlFulltextIndex).Scan(&existing); err != nil {
		return "", fmt.Errorf("inspect fulltext index: %w", err)
	}
	if existing > 0 {
		return "ngram", nil
	}
	if _, err := db.Exec("ALTER TABLE notes ADD FULLTEXT INDEX " + mysqlFulltextIndex + " (title, content) WITH PARSER ngram"); err != nil {
		if isMySQLCode(err, 1061) { // duplicate key name: another process won the race
			return "ngram", nil
		}
		return "", fmt.Errorf("create ngram fulltext index: %w", err)
	}
	return "ngram", nil
}

func (mysqlDialect) upsertNoteSQL() string {
	return `INSERT INTO notes(path,title,checksum,mtime,status,scope,tags_json,content)
		VALUES(?,?,?,?,?,?,?,?)
		ON DUPLICATE KEY UPDATE title=VALUES(title),checksum=VALUES(checksum),mtime=VALUES(mtime),
		status=VALUES(status),scope=VALUES(scope),tags_json=VALUES(tags_json),content=VALUES(content)`
}

func (mysqlDialect) upsertVectorSQL() string {
	return `INSERT INTO note_vectors(path,dims,vector,model,checksum,updated_at) VALUES(?,?,?,?,?,?)
		ON DUPLICATE KEY UPDATE dims=VALUES(dims),vector=VALUES(vector),model=VALUES(model),
		checksum=VALUES(checksum),updated_at=VALUES(updated_at)`
}

func (mysqlDialect) upsertAdminSQL() string {
	return `INSERT INTO admin_account(id,username,password_hash,password_updated_at,session_version)
		VALUES(1,?,?,?,1)
		ON DUPLICATE KEY UPDATE username=VALUES(username),password_hash=VALUES(password_hash),
		password_updated_at=VALUES(password_updated_at),session_version=session_version+1`
}

// upsertAdminStateSQL keeps the imported session_version instead of bumping it
// so a backend switch does not invalidate the source configuration's sessions.
func (mysqlDialect) upsertAdminStateSQL() string {
	return `INSERT INTO admin_account(id,username,password_hash,password_updated_at,session_version)
		VALUES(1,?,?,?,?)
		ON DUPLICATE KEY UPDATE username=VALUES(username),password_hash=VALUES(password_hash),
		password_updated_at=VALUES(password_updated_at),session_version=VALUES(session_version)`
}

// InnoDB maintains the FULLTEXT index as part of ordinary INSERT/UPDATE/
// DELETE, so the mirror maintenance hooks are no-ops.
func (mysqlDialect) clearSearchIndex(*sql.Tx) error { return nil }

func (mysqlDialect) indexSearch(*sql.Tx, string, string, string) error { return nil }

func (mysqlDialect) unindexSearch(*sql.Tx, ...string) error { return nil }

// searchSnippet builds snippets for queries that do not use SQLite snippet():
// it centers a rune window on the first query occurrence.
func searchSnippet(content, query string) string {
	trimmed := strings.TrimSpace(content)
	runes := []rune(trimmed)
	if len(runes) == 0 {
		return ""
	}
	const width = 160
	start := 0
	if needle := strings.ToLower(strings.TrimSpace(query)); needle != "" {
		lower := strings.ToLower(trimmed)
		if byteIndex := strings.Index(lower, needle); byteIndex > 0 {
			pos := utf8.RuneCountInString(lower[:byteIndex])
			if pos > len(runes) {
				pos = len(runes)
			}
			start = pos - width/4
			if start < 0 {
				start = 0
			}
		}
	}
	end := start + width
	prefix := ""
	if start > 0 {
		prefix = "…"
	}
	if end >= len(runes) {
		return prefix + string(runes[start:])
	}
	return prefix + string(runes[start:end]) + "…"
}

func isMySQLCode(err error, codes ...uint16) bool {
	var mysqlErr *mysqldriver.MySQLError
	if !errors.As(err, &mysqlErr) {
		return false
	}
	for _, code := range codes {
		if mysqlErr.Number == code {
			return true
		}
	}
	return false
}
