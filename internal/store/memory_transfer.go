package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// MemoryState is carried only by the privileged credential backup/migration
// path. Typed cells preserve SQL NULL, exact integers and binary vectors across
// dialects and JSON backups; no content is exposed through diagnostics.
type MemoryState struct {
	Tables map[string][][]MemoryCell `json:"tables"`
	State  map[string]string         `json:"state"`
}

type MemoryCell struct {
	Text   *string `json:"text,omitempty"`
	Number *int64  `json:"number,omitempty"`
	Blob   []byte  `json:"blob,omitempty"`
}

func memoryDataTables() []memoryTable {
	tables := memorySchemaTables()
	for _, more := range [][]memoryTable{memoryAuthSchemaTables(), memoryEventSchemaTables(),
		memoryRecordSchemaTables(), memoryCurationSchemaTables()} {
		tables = append(tables, more...)
	}
	return tables
}

func exportMemoryState(ctx context.Context, tx *sql.Tx) (*MemoryState, error) {
	state := &MemoryState{Tables: map[string][][]MemoryCell{}, State: map[string]string{}}
	rows, err := tx.QueryContext(ctx, "SELECT `key`,`value` FROM memory_state ORDER BY `key`")
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			rows.Close()
			return nil, err
		}
		if key != "schema_version" && key != "json_format" && !strings.HasPrefix(key, "schema/") {
			state.State[key] = value
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	for _, table := range memoryDataTables() {
		columns := make([]string, len(table.columns))
		for i, column := range table.columns {
			columns[i] = column.name
		}
		rows, err := tx.QueryContext(ctx, "SELECT "+memoryColumnList(columns)+" FROM `"+table.name+"` ORDER BY "+memoryColumnList(table.primary))
		if err != nil {
			return nil, err
		}
		values := [][]MemoryCell{}
		for rows.Next() {
			row := make([]MemoryCell, len(columns))
			targets := make([]any, len(columns))
			raw := make([]any, len(columns))
			for i := range raw {
				targets[i] = &raw[i]
			}
			if err := rows.Scan(targets...); err != nil {
				rows.Close()
				return nil, err
			}
			for i, value := range raw {
				if value == nil {
					continue
				}
				switch table.columns[i].kind {
				case "number", "positive", "bool":
					number, ok := value.(int64)
					if !ok {
						rows.Close()
						return nil, errors.New("invalid migration integer")
					}
					row[i].Number = &number
				case "blob":
					bytes, ok := value.([]byte)
					if !ok {
						rows.Close()
						return nil, errors.New("invalid migration vector")
					}
					row[i].Blob = append([]byte{}, bytes...)
				default:
					var text string
					switch value := value.(type) {
					case []byte:
						text = string(value)
					case string:
						text = value
					default:
						rows.Close()
						return nil, errors.New("invalid migration text")
					}
					row[i].Text = &text
				}
			}
			values = append(values, row)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
		state.Tables[table.name] = values
	}
	return state, nil
}

func importMemoryState(ctx context.Context, tx *sql.Tx, state *MemoryState) error {
	if state == nil || len(state.Tables) != len(memoryDataTables()) {
		return errors.New("incomplete memory migration")
	}
	for _, table := range memoryDataTables() {
		rows, exists := state.Tables[table.name]
		if !exists {
			return errors.New("missing memory migration table")
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM `"+table.name+"`"); err != nil {
			return err
		}
		columns := make([]string, len(table.columns))
		for i, column := range table.columns {
			columns[i] = column.name
		}
		query := "INSERT INTO `" + table.name + "` (" + memoryColumnList(columns) + ") VALUES(" +
			strings.TrimSuffix(strings.Repeat("?,", len(columns)), ",") + ")"
		for _, row := range rows {
			if len(row) != len(columns) {
				return errors.New("invalid migration row")
			}
			values := make([]any, len(row))
			for i, cell := range row {
				count := 0
				if cell.Text != nil {
					values[i] = *cell.Text
					count++
				}
				if cell.Number != nil {
					values[i] = *cell.Number
					count++
				}
				if cell.Blob != nil {
					values[i] = cell.Blob
					count++
				}
				if count > 1 || count == 0 && !table.columns[i].nullable {
					return errors.New("invalid migration cell")
				}
			}
			if _, err := tx.ExecContext(ctx, query, values...); err != nil {
				return fmt.Errorf("memory migration %s failed", table.name)
			}
		}
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM memory_state WHERE `key`<>'schema_version' AND `key`<>'json_format' AND `key` NOT LIKE 'schema/%'"); err != nil {
		return err
	}
	for key, value := range state.State {
		if key == "schema_version" || key == "json_format" || strings.HasPrefix(key, "schema/") {
			return errors.New("invalid migration state")
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO memory_state(`key`,`value`) VALUES(?,?)", key, value); err != nil {
			return err
		}
	}
	return nil
}

// FenceMemory invalidates captured executors while retaining immutable
// journal evidence. It is called under the shared Vault lock at publication.
func (s *Store) FenceMemory(ctx context.Context, epoch int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := s.lockAuthorization(ctx, tx); err != nil {
		return err
	}
	if epoch < 1 {
		return errors.New("invalid recovery epoch")
	}
	if _, err := tx.ExecContext(ctx, "UPDATE memory_state SET `value`=? WHERE `key`='recovery_epoch'", strconv.FormatInt(epoch, 10)); err != nil {
		return err
	}
	auth, err := s.bumpAuthorization(ctx, tx)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM memory_state WHERE `key`='runtime_rebind_auth_revision'"); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO memory_state(`key`,`value`) VALUES('runtime_rebind_auth_revision',?)",
		strconv.FormatInt(auth, 10)); err != nil {
		return err
	}
	return tx.Commit()
}
