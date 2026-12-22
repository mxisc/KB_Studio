package store

import (
	"context"
	"database/sql"
)

// SetClientQueryAuth changes only this client's optional URL authentication.
func (s *Store) SetClientQueryAuth(id string, enabled bool) error {
	ctx := context.Background()
	lease, err := s.acquire(ctx, "__authorization__")
	if err != nil {
		return err
	}
	defer lease.Release()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := s.lockAuthorization(ctx, tx); err != nil {
		return err
	}
	var exists string
	if err := tx.QueryRow("SELECT id FROM clients WHERE id=? AND enabled=1 AND revoked_at IS NULL", id).Scan(&exists); err != nil {
		return err
	}
	if exists == "" {
		return sql.ErrNoRows
	}
	if _, err := tx.Exec("DELETE FROM client_query_auth WHERE client_id=?", id); err != nil {
		return err
	}
	if _, err := tx.Exec("INSERT INTO client_query_auth(client_id,enabled) VALUES(?,?)", id, enabled); err != nil {
		return err
	}
	if _, err := s.bumpAuthorization(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}
