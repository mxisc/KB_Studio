package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"kbgo/internal/config"
	"kbgo/internal/embedding"
	"kbgo/internal/locking"
	"kbgo/internal/memory"
	"kbgo/internal/memory/source"
	"kbgo/internal/vault"
)

type Store struct {
	db                 *sql.DB
	dialect            dialect
	path               string
	tokenizerMu        sync.RWMutex
	tokenizer          string
	availableTokenizer string
	embedder           embedding.Embedder
	embedModel         string
	embedDims          int
	embedBatch         int
	embedMu            sync.RWMutex
	embedStatus        string
	embedGeneration    uint64
	embedEndpoint      memory.EndpointRef
	embedURL           string
	lock               *locking.Manager
	memoryLifecycle    *memoryLifecycle
	memoryMu           sync.RWMutex
	memoryOptions      *config.Memory
	memoryMetrics      memoryMetrics
	accessMu           sync.RWMutex
	accessCache        *dataResourceCache
	graphMu            sync.Mutex
	graphLinksCache    map[string]graphLinkEntry
	ruleMu             sync.Mutex
	ruleCache          *fixedRuleCache
	guidanceMu         sync.RWMutex
	guidanceRev        int64
	guidanceCache      map[string]bool
}

type Note struct {
	Path      string    `json:"path"`
	Title     string    `json:"title"`
	Checksum  string    `json:"checksum,omitempty"`
	MTime     time.Time `json:"mtime"`
	Status    string    `json:"status"`
	Scope     string    `json:"scope"`
	UpdatedBy string    `json:"updated_by,omitempty"`
	Tags      []string  `json:"tags,omitempty"`
	Content   string    `json:"content,omitempty"`
}

type SearchResult struct {
	Path    string `json:"path"`
	Title   string `json:"title"`
	Snippet string `json:"snippet"`
}

type IndexEntry struct {
	Path     string
	Checksum string
}

type EmbedResult struct{ Checked, Updated int }

func (s *Store) Close() error { return s.db.Close() }

// Backend reports the active storage backend ("sqlite" or "mysql").
func (s *Store) Backend() string { return s.dialect.backend() }

func (s *Store) Tokenizer() string {
	s.tokenizerMu.RLock()
	defer s.tokenizerMu.RUnlock()
	return s.tokenizer
}

func (s *Store) setTokenizer(tokenizer string) {
	s.tokenizerMu.Lock()
	s.tokenizer = tokenizer
	s.tokenizerMu.Unlock()
}

func (s *Store) Tokenizers() []string {
	if s.Backend() == "sqlite" {
		return []string{"trigram", "unicode61"}
	}
	if s.availableTokenizer == "ngram" {
		return []string{"ngram", "like"}
	}
	return []string{"like"}
}

// Path returns the SQLite database path, or a password-free MySQL label such
// as "mysql://127.0.0.1:3306/kbgo".
func (s *Store) Path() string { return s.path }

func (s *Store) ConfigureLock(manager *locking.Manager) { s.lock = manager }

func (s *Store) LockStatus() string {
	if s.lock == nil {
		return "ok"
	}
	return s.lock.Status()
}

func (s *Store) LockPath() string {
	if s.lock == nil {
		return ""
	}
	return s.lock.Path()
}

func (s *Store) ConfigureEmbedding(embedder embedding.Embedder, model string, dims, batch int) {
	s.ConfigureEmbeddingIdentity(embedder, model, dims, batch, "")
}

func (s *Store) ConfigureEmbeddingEndpoint(ref memory.EndpointRef, url string) {
	s.embedMu.Lock()
	defer s.embedMu.Unlock()
	s.embedEndpoint, s.embedURL = ref, url
}

// Identity distinguishes providers that offer the same model name. It never
// contains credentials; only its digest is included in vector-cache metadata.
func (s *Store) ConfigureEmbeddingIdentity(embedder embedding.Embedder, model string, dims, batch int, identity string) {
	s.embedMu.Lock()
	defer s.embedMu.Unlock()
	if identity != "" {
		model = fmt.Sprintf("%s@%x", model, sha256.Sum256([]byte(identity)))
	}
	s.embedGeneration++
	s.embedder, s.embedModel, s.embedDims, s.embedBatch = embedder, model, dims, batch
	if embedder == nil {
		s.embedStatus = "disabled"
	} else {
		s.embedStatus = "ready"
	}
}

func (s *Store) EmbeddingStatus() string {
	s.embedMu.RLock()
	defer s.embedMu.RUnlock()
	return s.embedStatus
}

func (s *Store) setEmbeddingStatus(status string) {
	s.embedMu.Lock()
	s.embedStatus = status
	s.embedMu.Unlock()
}

func (s *Store) ReindexAll(root vault.Root) error {
	return s.ReindexAllContext(context.Background(), root)
}

func (s *Store) ReindexAllContext(ctx context.Context, root vault.Root) error {
	lease, err := s.acquire(ctx, "__reindex__")
	if err != nil {
		return err
	}
	defer lease.Release()
	ctx = lease.Context()
	notes, err := root.Scan()
	if err != nil {
		return err
	}
	// Publish observations through the same boundary before a full ordinary
	// index rebuild; source versions remain consistent with the FTS index.
	present := make(map[string]bool, len(notes))
	for _, note := range notes {
		present[note.Path] = true
		if _, err := s.ObserveSource(ctx, root, note.Path); err != nil {
			return err
		}
	}
	entries, err := s.IndexEntries()
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !present[entry.Path] {
			if _, err := s.ObserveSource(ctx, root, entry.Path); err != nil {
				return err
			}
		}
	}
	notes, err = root.Scan()
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := s.dialect.clearSearchIndex(tx); err != nil {
		return err
	}
	scanned := make(map[string]bool, len(notes))
	for _, note := range notes {
		scanned[note.Path] = true
		tags, err := json.Marshal(note.Metadata.Tags)
		if err != nil {
			return err
		}
		title := note.Metadata.Title
		if title == "" {
			title = strings.TrimSuffix(filepath.Base(note.Path), filepath.Ext(note.Path))
		}
		if _, err := tx.Exec(s.dialect.upsertNoteSQL(), note.Path, title, note.Checksum, note.MTime.UnixNano(), note.Metadata.Status, note.Metadata.Scope, string(tags), string(note.Content)); err != nil {
			return err
		}
		if err := s.dialect.indexSearch(tx, note.Path, title, string(note.Content)); err != nil {
			return err
		}
	}
	rows, err := tx.Query("SELECT path FROM notes")
	if err != nil {
		return err
	}
	var removed []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			rows.Close()
			return err
		}
		if !scanned[p] {
			removed = append(removed, p)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for start := 0; start < len(removed); start += 200 {
		end := start + 200
		if end > len(removed) {
			end = len(removed)
		}
		args := make([]any, end-start)
		for i, p := range removed[start:end] {
			args[i] = p
		}
		if _, err := tx.Exec("DELETE FROM notes WHERE path IN ("+questionMarks(len(args))+")", args...); err != nil {
			return err
		}
	}
	if _, err := tx.Exec("DELETE FROM note_vectors WHERE path NOT IN (SELECT path FROM notes)"); err != nil {
		return err
	}
	return tx.Commit()
}

// UpsertNote updates the notes table and its FTS mirror in one transaction.
func (s *Store) UpsertNote(note vault.Note) error {
	return s.UpsertNoteContext(context.Background(), note)
}

func (s *Store) UpsertNoteContext(ctx context.Context, note vault.Note) error {
	lease, err := s.acquire(ctx, note.Path)
	if err != nil {
		return err
	}
	defer lease.Release()
	ctx = lease.Context()
	if s.memoryLifecycle != nil {
		return s.observeSource(ctx, note.Path)
	}
	return s.ApplySourceChange(ctx, SourceChange{Path: note.Path, Note: &note})
}

// DeleteNote removes a note and its FTS mirror in one transaction.
func (s *Store) DeleteNote(path string) error {
	return s.DeleteNoteContext(context.Background(), path)
}

func (s *Store) DeleteNoteContext(ctx context.Context, path string) error {
	lease, err := s.acquire(ctx, path)
	if err != nil {
		return err
	}
	defer lease.Release()
	ctx = lease.Context()
	if s.memoryLifecycle != nil {
		return s.observeSource(ctx, path)
	}
	return s.ApplySourceChange(ctx, SourceChange{Path: path})
}

// MoveNote replaces the old path with the renamed note in notes and FTS atomically.
func (s *Store) MoveNote(oldPath string, note vault.Note) error {
	return s.MoveNoteContext(context.Background(), oldPath, note)
}

func (s *Store) MoveNoteContext(ctx context.Context, oldPath string, note vault.Note) error {
	lease, err := s.acquire(ctx, oldPath+"\x00"+note.Path)
	if err != nil {
		return err
	}
	defer lease.Release()
	ctx = lease.Context()
	if s.memoryLifecycle != nil {
		op, err := s.BeginSourceOperation(ctx, "source-move", oldPath, note.Path, "", note.Content, note.Content)
		if err != nil {
			return err
		}
		return s.CompleteSourceOperation(ctx, op)
	}
	return s.ApplySourceChange(ctx, SourceChange{OldPath: oldPath, Path: note.Path, Note: &note})
}

type noopLease struct{ ctx context.Context }

func (l noopLease) Context() context.Context { return l.ctx }
func (noopLease) Release() error             { return nil }

type lockLease interface {
	Context() context.Context
	Release() error
}

func (s *Store) acquire(ctx context.Context, key string) (lockLease, error) {
	if s.lock == nil {
		return noopLease{ctx: ctx}, nil
	}
	lease, _, err := s.lock.Acquire(ctx, key, locking.MaxWait)
	return lease, err
}

func (s *Store) IndexEntries() ([]IndexEntry, error) {
	rows, err := s.db.Query("SELECT path, checksum FROM notes ORDER BY path")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var entries []IndexEntry
	for rows.Next() {
		var entry IndexEntry
		if err := rows.Scan(&entry.Path, &entry.Checksum); err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}
	return entries, rows.Err()
}

func (s *Store) Count() (int, error) {
	var count int
	err := s.db.QueryRow("SELECT COUNT(*) FROM notes").Scan(&count)
	return count, err
}

func (s *Store) Get(path string) (Note, error) {
	var note Note
	var mtime int64
	var tagsJSON string
	err := s.db.QueryRow(`SELECT path, title, checksum, mtime, status, scope, tags_json, content
		FROM notes WHERE path = ?`, path).Scan(&note.Path, &note.Title, &note.Checksum, &mtime, &note.Status, &note.Scope, &tagsJSON, &note.Content)
	if err != nil {
		return Note{}, err
	}
	note.MTime = time.Unix(0, mtime).UTC()
	if err := json.Unmarshal([]byte(tagsJSON), &note.Tags); err != nil {
		return Note{}, err
	}
	if meta, err := vault.Parse([]byte(note.Content)); err == nil {
		if raw, ok := meta.Extra["updated_by"].(string); ok {
			note.UpdatedBy = vault.NormalizeUpdatedBy(raw)
		}
	}
	return note, nil
}

func (s *Store) EmbedPending(ctx context.Context) (EmbedResult, error) {
	return s.EmbedPendingProgress(ctx, nil)
}

func (s *Store) EmbedPendingProgress(ctx context.Context, progress func(EmbedResult)) (EmbedResult, error) {
	s.embedMu.RLock()
	embedder, model, dims, batch := s.embedder, s.embedModel, s.embedDims, s.embedBatch
	generation := s.embedGeneration
	s.embedMu.RUnlock()
	if embedder == nil {
		return EmbedResult{}, fmt.Errorf("embedding provider is not enabled")
	}
	rows, err := s.db.Query(`SELECT n.path,n.checksum,n.content FROM notes n LEFT JOIN note_vectors v ON v.path=n.path
		WHERE v.path IS NULL OR v.checksum<>n.checksum OR v.model<>? OR v.dims<>? ORDER BY n.path`, model, dims)
	if err != nil {
		return EmbedResult{}, err
	}
	var notes []Note
	for rows.Next() {
		var n Note
		if err := rows.Scan(&n.Path, &n.Checksum, &n.Content); err != nil {
			rows.Close()
			return EmbedResult{}, err
		}
		if source.EligiblePath(n.Path) {
			notes = append(notes, n)
		}
	}
	if err := rows.Close(); err != nil {
		return EmbedResult{}, err
	}
	if batch < 1 {
		batch = 16
	}
	result := EmbedResult{Checked: len(notes)}
	if progress != nil {
		progress(result)
	}
	for start := 0; start < len(notes); start += batch {
		end := start + batch
		if end > len(notes) {
			end = len(notes)
		}
		if err := s.embedNotesWith(ctx, notes[start:end], embedder, model, dims, generation); err != nil {
			s.setGenerationStatus(generation, "error")
			return result, err
		}
		result.Updated += end - start
		if progress != nil {
			progress(result)
		}
	}
	s.setGenerationStatus(generation, "ready")
	return result, nil
}

func (s *Store) embedNotesWith(ctx context.Context, notes []Note, e embedding.Embedder, model string, dims int, generation uint64) error {
	if e == nil {
		return context.Canceled
	}
	if err := s.authorizeEmbeddingNotes(ctx, notes); err != nil {
		return err
	}
	texts := make([]string, len(notes))
	for i, n := range notes {
		texts[i] = n.Content
	}
	vectors, err := e.Embed(ctx, texts)
	if err != nil {
		return err
	}
	if len(vectors) != len(notes) {
		return fmt.Errorf("embedder returned wrong batch size")
	}
	// Reconfiguration cannot race with a checked generation's transaction.
	s.embedMu.RLock()
	defer s.embedMu.RUnlock()
	if generation != s.embedGeneration {
		return context.Canceled
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for i, v := range vectors {
		if len(v) != dims {
			return fmt.Errorf("embedder returned %d dimensions, expected %d", len(v), dims)
		}
		var checksum string
		if err := tx.QueryRow("SELECT checksum FROM notes WHERE path=?", notes[i].Path).Scan(&checksum); err != nil || checksum != notes[i].Checksum {
			continue
		}
		if _, err := tx.Exec(s.dialect.upsertVectorSQL(), notes[i].Path, dims, embedding.Encode(v), model, notes[i].Checksum, time.Now().UTC().UnixNano()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) setGenerationStatus(generation uint64, status string) {
	s.embedMu.Lock()
	defer s.embedMu.Unlock()
	if generation == s.embedGeneration {
		s.embedStatus = status
	}
}

type scored struct {
	SearchResult
	score float64
}

func cosine(a, b []float32) float64 {
	var dot, aa, bb float64
	for i := range a {
		x, y := float64(a[i]), float64(b[i])
		dot += x * y
		aa += x * x
		bb += y * y
	}
	if aa == 0 || bb == 0 {
		return 0
	}
	return dot / (math.Sqrt(aa) * math.Sqrt(bb))
}
func snippet(content string) string {
	r := []rune(strings.TrimSpace(content))
	if len(r) > 160 {
		r = r[:160]
		return string(r) + "…"
	}
	return string(r)
}
