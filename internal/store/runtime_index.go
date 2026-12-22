package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"kbgo/internal/vault"
)

// PendingIndex builds private tables without changing the live notes or FTS.
// Runtime serializes preparation, drains writers, refreshes, then activates it.
type PendingIndex struct {
	store     *Store
	db        *sql.DB
	tokenizer string
	notes     []vault.Note
	prepared  bool
}

func (s *Store) PrepareIndex(ctx context.Context, root vault.Root, tokenizer string) (*PendingIndex, error) {
	actual, err := s.resolveTokenizer(tokenizer)
	if err != nil {
		return nil, err
	}
	db := s.db
	// A separate WAL connection lets readers use the live index during preparation.
	if s.Backend() == "sqlite" && s.path != ":memory:" {
		db, err = (sqliteDialect{}).open(Options{Path: s.path})
		if err != nil {
			return nil, err
		}
	}
	p := &PendingIndex{store: s, db: db, tokenizer: actual}
	if err = p.Refresh(ctx, root); err != nil {
		p.Close()
		return nil, err
	}
	return p, nil
}

func (s *Store) resolveTokenizer(wanted string) (string, error) {
	if wanted == "" || wanted == "auto" {
		return s.tokenizer, nil
	}
	if s.Backend() == "sqlite" {
		if wanted == "trigram" || wanted == "unicode61" {
			return wanted, nil
		}
		return "", errors.New("SQLite 仅支持 trigram / unicode61")
	}
	if wanted == "like" {
		return wanted, nil
	}
	if wanted == "ngram" && s.availableTokenizer == "ngram" {
		return wanted, nil
	}
	return "", errors.New("MySQL 仅支持服务端可用的 ngram 或 like")
}

func (p *PendingIndex) Refresh(ctx context.Context, root vault.Root) error {
	notes, err := root.Scan()
	if err != nil {
		return err
	}
	if !p.prepared {
		// Run staging DDL outside a transaction so MySQL never triggers implicit
		// commits mid-transaction and retains the primary key on kb_pending_notes.
		for _, table := range []string{"kb_pending_notes", "kb_pending_fts"} {
			if _, err = p.db.ExecContext(ctx, "DROP TABLE IF EXISTS "+table); err != nil {
				return err
			}
		}
		if p.store.Backend() == "mysql" {
			if _, err = p.db.ExecContext(ctx, "CREATE TABLE kb_pending_notes LIKE notes"); err != nil {
				return err
			}
		} else {
			if _, err = p.db.ExecContext(ctx, `CREATE TABLE kb_pending_notes (
				path TEXT PRIMARY KEY,
				title TEXT NOT NULL,
				checksum TEXT NOT NULL,
				mtime INTEGER NOT NULL,
				status TEXT NOT NULL,
				scope TEXT NOT NULL,
				tags_json TEXT NOT NULL,
				content TEXT NOT NULL
			)`); err != nil {
				return err
			}
			if _, err = p.db.ExecContext(ctx, "CREATE VIRTUAL TABLE kb_pending_fts USING fts5(path,title,content,tokenize='"+p.tokenizer+"')"); err != nil {
				return err
			}
		}
	}
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if p.prepared {
		before := make(map[string]string, len(p.notes))
		for _, note := range p.notes {
			before[note.Path] = note.Checksum
		}
		for _, note := range notes {
			checksum, exists := before[note.Path]
			delete(before, note.Path)
			if exists && checksum == note.Checksum {
				continue
			}
			if err = p.remove(tx, note.Path); err != nil {
				return err
			}
			if err = p.insert(tx, note); err != nil {
				return err
			}
		}
		for path := range before {
			if err = p.remove(tx, path); err != nil {
				return err
			}
		}
		if err = tx.Commit(); err == nil {
			p.notes = notes
		}
		return err
	}
	for _, note := range notes {
		if err = ctx.Err(); err != nil {
			return err
		}
		if err = p.insert(tx, note); err != nil {
			return err
		}
	}
	if err = tx.Commit(); err == nil {
		p.notes = notes
		p.prepared = true
	}
	return err
}

func (p *PendingIndex) remove(tx *sql.Tx, path string) error {
	if _, err := tx.Exec("DELETE FROM kb_pending_notes WHERE path=?", path); err != nil {
		return err
	}
	if p.store.Backend() == "sqlite" {
		_, err := tx.Exec("DELETE FROM kb_pending_fts WHERE path=?", path)
		return err
	}
	return nil
}

func (p *PendingIndex) insert(tx *sql.Tx, note vault.Note) error {
	tags, _ := json.Marshal(note.Metadata.Tags)
	title := note.Metadata.Title
	if title == "" {
		title = strings.TrimSuffix(filepath.Base(note.Path), filepath.Ext(note.Path))
	}
	if _, err := tx.Exec("INSERT INTO kb_pending_notes(path,title,checksum,mtime,status,scope,tags_json,content) VALUES(?,?,?,?,?,?,?,?)",
		note.Path, title, note.Checksum, note.MTime.UnixNano(), note.Metadata.Status, note.Metadata.Scope, string(tags), string(note.Content)); err != nil {
		return err
	}
	if p.store.Backend() == "sqlite" {
		_, err := tx.Exec("INSERT INTO kb_pending_fts(path,title,content) VALUES(?,?,?)", note.Path, title, string(note.Content))
		return err
	}
	return nil
}

// Activate calls persist while the index transaction can still be rolled back.
// If SQL commit fails after persistence, restore returns the settings to the old version.
func (p *PendingIndex) Activate(ctx context.Context, persist, restore func() error) error {
	lease, err := p.store.acquire(ctx, "__index_publication__")
	if err != nil {
		return err
	}
	defer lease.Release()
	ctx = lease.Context()
	// The prepared notes become visible only after source invalidation has
	// committed. A later publication failure can leave safe invalidation.
	paths := make(map[string]bool, len(p.notes))
	for _, note := range p.notes {
		paths[note.Path] = true
		if p.store.memoryLifecycle != nil {
			if _, err := p.store.ObserveSource(ctx, p.store.memoryLifecycle.root, note.Path); err != nil {
				return err
			}
		}
	}
	if p.store.memoryLifecycle != nil {
		entries, err := p.store.IndexEntries()
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if !paths[entry.Path] {
				if _, err := p.store.ObserveSource(ctx, p.store.memoryLifecycle.root, entry.Path); err != nil {
					return err
				}
			}
		}
		if err := p.Refresh(ctx, p.store.memoryLifecycle.root); err != nil {
			return err
		}
	}
	tx, err := p.store.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec("DELETE FROM notes WHERE path NOT IN (SELECT path FROM kb_pending_notes)"); err != nil {
		return err
	}
	if p.store.Backend() == "mysql" {
		if _, err = tx.Exec(`INSERT INTO notes(path,title,checksum,mtime,status,scope,tags_json,content)
			SELECT path,title,checksum,mtime,status,scope,tags_json,content FROM kb_pending_notes
			ON DUPLICATE KEY UPDATE title=VALUES(title),checksum=VALUES(checksum),mtime=VALUES(mtime),
			status=VALUES(status),scope=VALUES(scope),tags_json=VALUES(tags_json),content=VALUES(content)`); err != nil {
			return err
		}
	} else {
		if _, err = tx.Exec(`INSERT INTO notes(path,title,checksum,mtime,status,scope,tags_json,content)
			SELECT path,title,checksum,mtime,status,scope,tags_json,content FROM kb_pending_notes WHERE true
			ON CONFLICT(path) DO UPDATE SET title=excluded.title,checksum=excluded.checksum,mtime=excluded.mtime,
			status=excluded.status,scope=excluded.scope,tags_json=excluded.tags_json,content=excluded.content`); err != nil {
			return err
		}
	}
	if _, err = tx.Exec("DELETE FROM note_vectors WHERE path NOT IN (SELECT path FROM notes)"); err != nil {
		return err
	}
	if p.store.Backend() == "sqlite" {
		if _, err = tx.Exec("DROP TABLE notes_fts"); err != nil {
			return err
		}
		if _, err = tx.Exec("ALTER TABLE kb_pending_fts RENAME TO notes_fts"); err != nil {
			return err
		}
	}
	if err = persist(); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		if restoreErr := restore(); restoreErr != nil {
			return fmt.Errorf("commit index and restore settings failed")
		}
		return err
	}
	p.store.setTokenizer(p.tokenizer)
	return nil
}

func (p *PendingIndex) Close() {
	_, _ = p.db.Exec("DROP TABLE IF EXISTS kb_pending_notes")
	_, _ = p.db.Exec("DROP TABLE IF EXISTS kb_pending_fts")
	if p.db != p.store.db {
		_ = p.db.Close()
	}
}
