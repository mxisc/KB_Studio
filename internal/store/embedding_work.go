package store

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"kbgo/internal/embedding"
	"kbgo/internal/memory"
	"kbgo/internal/memory/source"
)

// EmbeddingWork owns an immutable batch and provider. Its compute callback
// captures neither Store nor sql.DB; the runtime may switch/close either while
// an HTTP provider is finishing. Commit resolves the current Store separately.
type EmbeddingWork struct {
	notes      []Note
	model      string
	dims       int
	generation uint64
	cursor     string
	Compute    func(context.Context) ([][]float32, error)
}

func (w *EmbeddingWork) Size() int      { return len(w.notes) }
func (w *EmbeddingWork) Cursor() string { return w.cursor }

func (s *Store) CaptureEmbedding(ctx context.Context, ref memory.EndpointRef, url string) (*EmbeddingWork, error) {
	return s.CaptureEmbeddingAfter(ctx, ref, url, "")
}

func (s *Store) CaptureEmbeddingAfter(ctx context.Context, ref memory.EndpointRef, url, after string) (*EmbeddingWork, error) {
	s.embedMu.RLock()
	e, modelID, dims, batch, generation := s.embedder, s.embedModel, s.embedDims, s.embedBatch, s.embedGeneration
	s.embedMu.RUnlock()
	if e == nil {
		return nil, nil
	}
	// Scan past excluded imports and exports, rather than letting the first
	// excluded batch permanently starve eligible notes later in path order.
	rows, err := s.db.QueryContext(ctx, `SELECT n.path,n.checksum,n.content FROM notes n LEFT JOIN note_vectors v ON v.path=n.path
		WHERE n.path>? AND (v.path IS NULL OR v.checksum<>n.checksum OR v.model<>? OR v.dims<>?) ORDER BY n.path LIMIT ?`, after, modelID, dims, 4096)
	if err != nil {
		return nil, err
	}
	notes := []Note{}
	scanned, cursor := 0, after
	for rows.Next() {
		var n Note
		if err := rows.Scan(&n.Path, &n.Checksum, &n.Content); err != nil {
			rows.Close()
			return nil, err
		}
		scanned++
		cursor = n.Path
		if source.EligiblePath(n.Path) {
			notes = append(notes, n)
			if len(notes) >= batch {
				break
			}
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	allowed := []Note{}
	for _, n := range notes {
		if !source.EligiblePath(n.Path) {
			continue
		}
		if err := s.authorizeEmbeddingPath(ctx, n.Path, ref, url); err != nil {
			return nil, err
		}
		allowed = append(allowed, n)
	}
	if len(allowed) == 0 {
		if scanned == 4096 {
			return &EmbeddingWork{cursor: cursor}, nil
		}
		return nil, nil
	}
	texts := make([]string, len(allowed))
	for i, n := range allowed {
		texts[i] = n.Content
	}
	return &EmbeddingWork{notes: allowed, model: modelID, dims: dims, generation: generation, cursor: cursor,
		Compute: func(ctx context.Context) ([][]float32, error) { return e.Embed(ctx, texts) }}, nil
}

func (s *Store) CommitEmbedding(ctx context.Context, work *EmbeddingWork, vectors [][]float32) error {
	if work == nil || len(work.notes) != len(vectors) {
		return errors.New("invalid embedding batch")
	}
	if err := s.CheckMemoryFence(ctx); err != nil {
		return err
	}
	if err := s.authorizeEmbeddingNotes(ctx, work.notes); err != nil {
		return err
	}
	s.embedMu.RLock()
	defer s.embedMu.RUnlock()
	if work.generation != s.embedGeneration || work.model != s.embedModel || work.dims != s.embedDims {
		return context.Canceled
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for i, vector := range vectors {
		if len(vector) != work.dims {
			return errors.New("invalid embedding dimensions")
		}
		for _, number := range vector {
			if math.IsNaN(float64(number)) || math.IsInf(float64(number), 0) {
				return errors.New("invalid embedding vector")
			}
		}
		var checksum string
		if err := tx.QueryRowContext(ctx, "SELECT checksum FROM notes WHERE path=?", work.notes[i].Path).Scan(&checksum); err != nil || checksum != work.notes[i].Checksum {
			continue
		}
		if _, err := tx.ExecContext(ctx, s.dialect.upsertVectorSQL(), work.notes[i].Path, work.dims, embedding.Encode(vector),
			work.model, work.notes[i].Checksum, time.Now().UTC().UnixNano()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) authorizeEmbeddingPath(ctx context.Context, path string, ref memory.EndpointRef, url string) error {
	if !source.EligiblePath(path) {
		return fmt.Errorf("embedding source is excluded")
	}
	rows, err := s.db.QueryContext(ctx, "SELECT DISTINCT scope_id FROM memory_sources WHERE path=? AND lifecycle IN ('current','moved')", path)
	if err != nil {
		return err
	}
	scopes := []memory.ID{}
	for rows.Next() {
		var scope memory.ID
		if err := rows.Scan(&scope); err != nil {
			rows.Close()
			return err
		}
		scopes = append(scopes, scope)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	if len(scopes) == 0 {
		var scope memory.ID
		if err := s.db.QueryRowContext(ctx, "SELECT `value` FROM memory_state WHERE `key`='authorization_local_scope'").Scan(&scope); err != nil {
			return err
		}
		scopes = append(scopes, scope)
	}
	for _, scope := range scopes {
		endpoint, err := s.egressEndpoint(ctx, s.db, scope, "embedding", ref)
		if err != nil || strings.TrimRight(endpoint.URL, "/") != strings.TrimRight(url, "/") {
			return fmt.Errorf("embedding egress is not authorized")
		}
	}
	return nil
}

func (s *Store) authorizeEmbeddingNotes(ctx context.Context, notes []Note) error {
	s.embedMu.RLock()
	ref, url := s.embedEndpoint, s.embedURL
	s.embedMu.RUnlock()
	if err := s.CheckMemoryFence(ctx); err != nil {
		return err
	}
	for _, note := range notes {
		if err := s.authorizeEmbeddingPath(ctx, note.Path, ref, url); err != nil {
			return err
		}
	}
	return nil
}

func (a *DataAccess) authorizeEmbeddingQuery(ctx context.Context, notes []Note) error {
	s := a.store
	s.embedMu.RLock()
	ref, url := s.embedEndpoint, s.embedURL
	s.embedMu.RUnlock()
	scopes := map[memory.ID]bool{}
	for _, note := range notes {
		for _, resource := range a.resources[note.Path] {
			scopes[resource.ScopeID] = true
		}
	}
	if len(scopes) == 0 {
		scopes[a.local.ScopeID] = true
	}
	for scope := range scopes {
		e, err := s.egressEndpoint(ctx, s.db, scope, "embedding", ref)
		if err != nil || strings.TrimRight(e.URL, "/") != strings.TrimRight(url, "/") {
			return fmt.Errorf("embedding egress is not authorized")
		}
	}
	return a.Validate(ctx)
}
