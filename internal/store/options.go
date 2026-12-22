package store

import (
	"database/sql"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// MySQLOptions is the connection configuration for the optional MySQL backend.
// The password is provided by the caller (typically read from an environment
// variable) and is never persisted or logged.
type MySQLOptions struct {
	Host     string
	Port     int
	User     string
	Password string
	Database string
	Charset  string
	Params   string
}

// Options selects the storage backend. Driver is "sqlite" (default) or
// "mysql". Path is the SQLite database file and is ignored for MySQL.
type Options struct {
	Driver string
	Path   string
	MySQL  MySQLOptions
}

// Open opens the SQLite store at path. It is kept as the convenience entry
// point used by tests and single-backend tooling.
func Open(path string) (*Store, error) {
	return OpenOptions(Options{Driver: "sqlite", Path: path})
}

// OpenOptions opens the store for the configured backend. SQLite remains the
// default when Driver is empty.
func OpenOptions(opts Options) (*Store, error) {
	var d dialect
	switch strings.ToLower(strings.TrimSpace(opts.Driver)) {
	case "", "sqlite":
		d = sqliteDialect{}
	case "mysql":
		d = mysqlDialect{}
	default:
		return nil, fmt.Errorf("unsupported storage backend %q", opts.Driver)
	}
	db, err := d.open(opts)
	if err != nil {
		return nil, err
	}
	if err := d.initMemorySchema(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("initialize memory schema: %w", err)
	}
	tokenizer, err := d.initSchema(db)
	if err != nil {
		db.Close()
		return nil, err
	}
	path := opts.Path
	if d.backend() == "mysql" {
		path = mysqlLabel(opts.MySQL)
	}
	s := &Store{
		db:                 db,
		dialect:            d,
		path:               path,
		tokenizer:          tokenizer,
		availableTokenizer: tokenizer,
		embedStatus:        "disabled",
	}
	if err := s.initAuthorization(); err != nil {
		db.Close()
		return nil, fmt.Errorf("initialize authorization: %w", err)
	}
	return s, nil
}

func mysqlLabel(opts MySQLOptions) string {
	host := strings.TrimSpace(opts.Host)
	if host == "" {
		host = "127.0.0.1"
	}
	port := opts.Port
	if port == 0 {
		port = 3306
	}
	return "mysql://" + net.JoinHostPort(host, strconv.Itoa(port)) + "/" + opts.Database
}

// dialect isolates every backend-specific piece of SQL. Generic statements
// (plain SELECT/INSERT/DELETE and parameter placeholders) stay in the shared
// code because SQLite and MySQL both accept them.
type dialect interface {
	backend() string
	open(Options) (*sql.DB, error)
	initSchema(*sql.DB) (tokenizer string, err error)
	initMemorySchema(*sql.DB) error

	upsertNoteSQL() string
	upsertVectorSQL() string
	upsertAdminSQL() string
	// upsertAdminStateSQL writes an imported admin row verbatim, including its
	// session_version; unlike upsertAdminSQL it must not bump the version.
	upsertAdminStateSQL() string

	// Search index maintenance, executed inside the caller's transaction.
	clearSearchIndex(*sql.Tx) error
	indexSearch(tx *sql.Tx, path, title, content string) error
	unindexSearch(tx *sql.Tx, paths ...string) error
}

// questionMarks builds "?,?,?" placeholders for an IN clause.
func questionMarks(n int) string {
	if n <= 0 {
		return ""
	}
	return strings.TrimSuffix(strings.Repeat("?,", n), ",")
}
