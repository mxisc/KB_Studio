package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

func (sqliteDialect) initMemorySchema(db *sql.DB) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	format := memorySQLFormat{}
	// sqliteDialect configures BEGIN IMMEDIATE. Bootstrap and all memory DDL
	// therefore share one writer transaction.
	ddl := strings.Replace(format.tableDDL(memoryStateTable()), "CREATE TABLE ", "CREATE TABLE IF NOT EXISTS ", 1)
	if _, err := tx.ExecContext(ctx, ddl); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO memory_state(`key`,`value`) VALUES('schema_version','0') ON CONFLICT(`key`) DO NOTHING"); err != nil {
		return err
	}
	m := memoryInitialization{
		q: tx, format: format, ensure: ensureSQLiteMemoryTable,
		checkpoint: func(ctx context.Context, key, value string) error {
			_, err := tx.ExecContext(ctx, "INSERT INTO memory_state(`key`,`value`) VALUES(?,?) "+
				"ON CONFLICT(`key`) DO UPDATE SET `value`=excluded.`value`", key, value)
			return err
		},
	}
	if err := m.run(ctx); err != nil {
		return err
	}
	return tx.Commit()
}

func ensureSQLiteMemoryTable(ctx context.Context, q memorySQL, t memoryTable, create bool) error {
	format := memorySQLFormat{}
	var actual string
	err := q.QueryRowContext(ctx, "SELECT sql FROM sqlite_master WHERE type='table' AND name=?", t.name).Scan(&actual)
	if errors.Is(err, sql.ErrNoRows) && create {
		if _, err = q.ExecContext(ctx, format.tableDDL(t)); err != nil {
			return fmt.Errorf("create %s: %w", t.name, err)
		}
		actual = format.tableDDL(t)
	} else if err != nil {
		return fmt.Errorf("inspect memory table %s: %w", t.name, err)
	}
	if normalizeSQLiteMemoryDDL(actual) != normalizeSQLiteMemoryDDL(format.tableDDL(t)) {
		return fmt.Errorf("incompatible memory table %s", t.name)
	}
	for _, index := range t.indexes {
		var table string
		err := q.QueryRowContext(ctx, "SELECT tbl_name,sql FROM sqlite_master WHERE type='index' AND name=?", index.name).Scan(&table, &actual)
		if errors.Is(err, sql.ErrNoRows) && create {
			if _, err := q.ExecContext(ctx, memoryIndexDDL(t, index)); err != nil {
				return fmt.Errorf("create %s: %w", index.name, err)
			}
		} else if err != nil {
			return fmt.Errorf("inspect memory index %s: %w", index.name, err)
		} else if table != t.name || normalizeSQLiteMemoryDDL(actual) != normalizeSQLiteMemoryDDL(memoryIndexDDL(t, index)) {
			return fmt.Errorf("incompatible memory index %s", index.name)
		}
	}
	// Additional unique or partial indexes would change the promised semantics.
	// SQLite's own primary-key autoindex is the only unnamed allowed index.
	rows, err := q.QueryContext(ctx, "PRAGMA index_list(`"+t.name+"`)")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var seq, unique, partial int
		var name, origin string
		if err := rows.Scan(&seq, &name, &unique, &origin, &partial); err != nil {
			return err
		}
		if origin == "pk" {
			continue
		}
		known := false
		for _, index := range t.indexes {
			if index.name == name {
				known = true
				break
			}
		}
		if !known {
			return fmt.Errorf("unexpected memory index %s", name)
		}
	}
	return rows.Err()
}

func normalizeSQLiteMemoryDDL(ddl string) string {
	ddl = strings.Replace(ddl, "CREATE TABLE IF NOT EXISTS ", "CREATE TABLE ", 1)
	return strings.Join(strings.Fields(ddl), " ")
}
