package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

func (mysqlDialect) initMemorySchema(db *sql.DB) (result error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	var version, database string
	if err := conn.QueryRowContext(ctx, "SELECT VERSION(),DATABASE()").Scan(&version, &database); err != nil {
		return err
	}
	if !memoryMySQLVersionSupported(version) {
		return errors.New("memory schema requires MySQL 8.0.16 or later with enforced CHECK constraints")
	}
	lockName := fmt.Sprintf("kb-memory:%x", sha256.Sum256([]byte(database)))[:64]
	var acquired sql.NullInt64
	if err := conn.QueryRowContext(ctx, "SELECT GET_LOCK(?,10)", lockName).Scan(&acquired); err != nil {
		// A timeout may leave a connection with an acquired lock. Never return
		// that ambiguous connection to the pool.
		conn.Raw(func(any) error { return driver.ErrBadConn })
		return err
	}
	if !acquired.Valid || acquired.Int64 != 1 {
		return errors.New("memory schema initialization lock timeout")
	}
	defer func() {
		releaseCtx, releaseCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer releaseCancel()
		var released sql.NullInt64
		err := conn.QueryRowContext(releaseCtx, "SELECT RELEASE_LOCK(?)", lockName).Scan(&released)
		if err != nil || !released.Valid || released.Int64 != 1 {
			conn.Raw(func(any) error { return driver.ErrBadConn })
			result = errors.Join(result, errors.New("release memory schema initialization lock failed"))
		}
	}()
	m := memoryInitialization{
		q: conn, format: memorySQLFormat{mysql: true}, ensure: ensureMySQLMemoryTable,
		checkpoint: func(ctx context.Context, key, value string) error {
			// DDL is outside this transaction. Only a fully inspected item gets
			// a committed marker, so crashes before the marker can safely resume.
			tx, err := conn.BeginTx(ctx, nil)
			if err != nil {
				return err
			}
			defer tx.Rollback()
			if _, err := tx.ExecContext(ctx, "INSERT INTO memory_state(`key`,`value`) VALUES(?,?) ON DUPLICATE KEY UPDATE `value`=VALUES(`value`)", key, value); err != nil {
				return err
			}
			return tx.Commit()
		},
	}
	return m.run(ctx)
}

func memoryMySQLVersionSupported(version string) bool {
	if strings.Contains(strings.ToLower(version), "mariadb") {
		return false
	}
	parts := strings.Split(strings.SplitN(version, "-", 2)[0], ".")
	if len(parts) != 3 {
		return false
	}
	n := [3]int{}
	for i, part := range parts {
		value, err := strconv.Atoi(part)
		if err != nil || value < 0 {
			return false
		}
		n[i] = value
	}
	return n[0] > 8 || n[0] == 8 && (n[1] > 0 || n[1] == 0 && n[2] >= 16)
}

func ensureMySQLMemoryTable(ctx context.Context, q memorySQL, t memoryTable, create bool) error {
	var engine, collation string
	err := q.QueryRowContext(ctx, `SELECT ENGINE,TABLE_COLLATION FROM information_schema.TABLES
		WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=?`, t.name).Scan(&engine, &collation)
	if errors.Is(err, sql.ErrNoRows) && create {
		if _, err := q.ExecContext(ctx, (memorySQLFormat{mysql: true}).tableDDL(t)); err != nil {
			return fmt.Errorf("create %s: %w", t.name, err)
		}
		engine, collation = "InnoDB", "utf8mb4_bin"
	} else if err != nil {
		return fmt.Errorf("inspect memory table %s: %w", t.name, err)
	}
	if engine != "InnoDB" || collation != "utf8mb4_bin" {
		return fmt.Errorf("incompatible memory table %s engine or collation", t.name)
	}
	if err := inspectMySQLMemoryColumns(ctx, q, t); err != nil {
		return err
	}
	if err := inspectMySQLMemoryChecks(ctx, q, t); err != nil {
		return err
	}
	return ensureMySQLMemoryIndexes(ctx, q, t, create)
}

func inspectMySQLMemoryColumns(ctx context.Context, q memorySQL, t memoryTable) error {
	rows, err := q.QueryContext(ctx, `SELECT COLUMN_NAME,COLUMN_TYPE,IS_NULLABLE,COLLATION_NAME,COLUMN_DEFAULT,EXTRA
		FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=? ORDER BY ORDINAL_POSITION`, t.name)
	if err != nil {
		return err
	}
	defer rows.Close()
	i := 0
	for rows.Next() {
		var name, typ, nullable, extra string
		var collation, defaultValue sql.NullString
		if err := rows.Scan(&name, &typ, &nullable, &collation, &defaultValue, &extra); err != nil {
			return err
		}
		if i >= len(t.columns) {
			return fmt.Errorf("unexpected column in memory table %s", t.name)
		}
		c := t.columns[i]
		wantType, wantCollation := "", ""
		switch c.kind {
		case "ascii", "hash":
			wantType, wantCollation = fmt.Sprintf("varchar(%d)", c.maxBytes), "ascii_bin"
		case "bytes":
			wantType = fmt.Sprintf("varbinary(%d)", c.maxBytes)
		case "number", "positive", "bool":
			wantType = "bigint"
		case "blob":
			wantType = "longblob"
		default:
			wantType, wantCollation = "longtext", "utf8mb4_bin"
		}
		wantNullable := "NO"
		if c.nullable {
			wantNullable = "YES"
		}
		// 8.0 versions can still report integer display widths.
		typ = strings.Replace(typ, "bigint(20)", "bigint", 1)
		if name != c.name || typ != wantType || collation.String != wantCollation ||
			nullable != wantNullable || defaultValue.Valid || extra != "" {
			return fmt.Errorf("incompatible memory column %s.%s", t.name, c.name)
		}
		i++
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if i != len(t.columns) {
		return fmt.Errorf("missing memory columns in %s", t.name)
	}
	return nil
}

func inspectMySQLMemoryChecks(ctx context.Context, q memorySQL, t memoryTable) error {
	rows, err := q.QueryContext(ctx, `SELECT cc.CONSTRAINT_NAME,cc.CHECK_CLAUSE,tc.ENFORCED
		FROM information_schema.CHECK_CONSTRAINTS cc JOIN information_schema.TABLE_CONSTRAINTS tc
		ON cc.CONSTRAINT_SCHEMA=tc.CONSTRAINT_SCHEMA AND cc.CONSTRAINT_NAME=tc.CONSTRAINT_NAME
		WHERE tc.TABLE_SCHEMA=DATABASE() AND tc.TABLE_NAME=? AND tc.CONSTRAINT_TYPE='CHECK'`, t.name)
	if err != nil {
		return err
	}
	defer rows.Close()
	expected := make(map[string]string)
	for i, check := range (memorySQLFormat{mysql: true}).checks(t) {
		normalized, err := normalizeMySQLMemoryCheck(check)
		if err != nil {
			return err
		}
		expected[memoryCheckName(t, i)] = normalized
	}
	for rows.Next() {
		var name, clause, enforced string
		if err := rows.Scan(&name, &clause, &enforced); err != nil {
			return err
		}
		want, exists := expected[name]
		normalized, err := normalizeMySQLMemoryCheck(clause)
		if !exists || err != nil || normalized != want || enforced != "YES" {
			return fmt.Errorf("incompatible memory CHECK %s.%s", t.name, name)
		}
		delete(expected, name)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(expected) > 0 {
		return fmt.Errorf("missing memory CHECK in %s", t.name)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	var references int
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM information_schema.TABLE_CONSTRAINTS
		WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=? AND CONSTRAINT_TYPE='FOREIGN KEY'`, t.name).Scan(&references); err != nil {
		return err
	}
	if references != 0 {
		return fmt.Errorf("unexpected memory foreign key in %s", t.name)
	}
	return nil
}

func ensureMySQLMemoryIndexes(ctx context.Context, q memorySQL, t memoryTable, create bool) error {
	rows, err := q.QueryContext(ctx, `SELECT INDEX_NAME,NON_UNIQUE,SEQ_IN_INDEX,COLUMN_NAME,SUB_PART,COLLATION,INDEX_TYPE,IS_VISIBLE
		FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=? ORDER BY INDEX_NAME,SEQ_IN_INDEX`, t.name)
	if err != nil {
		return err
	}
	actual := make(map[string]memoryIndex)
	for rows.Next() {
		var name, column, direction, typ, visible string
		var nonUnique, sequence int
		var subPart sql.NullInt64
		if err := rows.Scan(&name, &nonUnique, &sequence, &column, &subPart, &direction, &typ, &visible); err != nil {
			rows.Close()
			return err
		}
		item := actual[name]
		if subPart.Valid || direction != "A" || typ != "BTREE" || visible != "YES" || sequence != len(item.columns)+1 {
			rows.Close()
			return fmt.Errorf("incompatible memory index %s", name)
		}
		item.name, item.unique = name, nonUnique == 0
		item.columns = append(item.columns, column)
		actual[name] = item
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	expected := append([]memoryIndex{memoryUnique("PRIMARY", t.primary...)}, t.indexes...)
	created := false
	for _, index := range expected {
		found, exists := actual[index.name]
		if !exists && create && index.name != "PRIMARY" {
			if _, err := q.ExecContext(ctx, memoryIndexDDL(t, index)); err != nil {
				return fmt.Errorf("create memory index %s: %w", index.name, err)
			}
			created = true
		} else if !exists || found.unique != index.unique || strings.Join(found.columns, ",") != strings.Join(index.columns, ",") {
			return fmt.Errorf("incompatible or missing memory index %s.%s", t.name, index.name)
		}
		delete(actual, index.name)
	}
	if len(actual) != 0 {
		return fmt.Errorf("unexpected memory index in %s", t.name)
	}
	if created {
		return ensureMySQLMemoryIndexes(ctx, q, t, false)
	}
	return nil
}
