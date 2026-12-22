package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const memorySchemaVersion = 1

// A transaction or a pinned connection supplies all initialization operations.
// In particular, SQLite must not re-enter sql.DB while holding its only conn.
type memorySQL interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

type memoryInitialization struct {
	q          memorySQL
	format     memorySQLFormat
	ensure     func(context.Context, memorySQL, memoryTable, bool) error
	checkpoint func(context.Context, string, string) error
}

func (m memoryInitialization) run(ctx context.Context) error {
	state := memoryStateTable()
	if err := m.ensure(ctx, m.q, state, true); err != nil {
		return err
	}
	versionText, exists, err := memoryStateValue(ctx, m.q, "schema_version")
	if err != nil {
		return err
	}
	version := 0
	if exists {
		version, err = strconv.Atoi(versionText)
		if err != nil || version < 0 || strconv.Itoa(version) != versionText {
			return errors.New("invalid memory schema version")
		}
	}
	if version != 0 && version != memorySchemaVersion {
		return fmt.Errorf("unsupported memory schema version %d", version)
	}
	format, hasFormat, err := memoryStateValue(ctx, m.q, "json_format")
	if err != nil {
		return err
	}
	if hasFormat && format != "memory-json-v1" || version > 0 && !hasFormat {
		return errors.New("incompatible memory JSON format")
	}
	if !exists {
		if err := m.checkpoint(ctx, "schema_version", "0"); err != nil {
			return err
		}
	}
	// Inspect the actual schema on every open. An interrupted first initialization
	// can resume; a published schema is never repaired or upgraded automatically.
	tables := append([]memoryTable{state}, memorySchemaTables()...)
	tables = append(tables, memoryAuthSchemaTables()...)
	tables = append(tables, memoryEventSchemaTables()...)
	tables = append(tables, memoryRecordSchemaTables()...)
	tables = append(tables, memoryCurationSchemaTables()...)
	for _, table := range tables {
		key := "schema/1/" + table.name
		expected := m.digest(table)
		marker, present, err := memoryStateValue(ctx, m.q, key)
		if err != nil {
			return err
		}
		if present && marker != expected {
			return fmt.Errorf("incompatible memory schema marker for %s", table.name)
		}
		if version == memorySchemaVersion && !present {
			return fmt.Errorf("missing memory schema marker for %s", table.name)
		}
		if err := m.ensure(ctx, m.q, table, version == 0 && !present); err != nil {
			return err
		}
		if !present {
			if err := m.checkpoint(ctx, key, expected); err != nil {
				return err
			}
		}
	}
	for _, initial := range [][2]string{
		{"json_format", "memory-json-v1"}, {"corpus_revision", "0"}, {"auth_revision", "1"}, {"recovery_epoch", "1"},
	} {
		value, present, err := memoryStateValue(ctx, m.q, initial[0])
		if err != nil {
			return err
		}
		if !present {
			if version > 0 {
				return fmt.Errorf("missing memory state %s", initial[0])
			}
			if err := m.checkpoint(ctx, initial[0], initial[1]); err != nil {
				return err
			}
		} else if initial[0] != "json_format" {
			n, err := strconv.ParseInt(value, 10, 64)
			if err != nil || strconv.FormatInt(n, 10) != value || n < 0 || initial[0] != "corpus_revision" && n == 0 {
				return fmt.Errorf("invalid memory state %s", initial[0])
			}
		}
	}
	if version == 0 {
		return m.checkpoint(ctx, "schema_version", strconv.Itoa(memorySchemaVersion))
	}
	return nil
}

func (m memoryInitialization) digest(t memoryTable) string {
	items := []string{"memory-schema-v1", m.format.tableDDL(t)}
	for _, index := range t.indexes {
		items = append(items, memoryIndexDDL(t, index))
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Join(items, "\n"))))
}

func memoryStateValue(ctx context.Context, q memorySQL, key string) (string, bool, error) {
	var value string
	err := q.QueryRowContext(ctx, "SELECT `value` FROM memory_state WHERE `key` = ?", key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return value, err == nil, err
}
