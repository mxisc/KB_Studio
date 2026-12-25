package knowledge

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"kbgo/internal/locking"
	"kbgo/internal/memory"
	"kbgo/internal/memory/policy"
	"kbgo/internal/store"
	"kbgo/internal/vault"
)

type Error struct {
	Status  int    `json:"status"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string { return fmt.Sprintf("%d %s: %s", e.Status, e.Code, e.Message) }

type Service struct {
	root    vault.Root
	store   *store.Store
	lock    *locking.Manager
	dataDir string
}

type updatedByContextKey struct{}

// WithUpdatedBy attaches the latest updater label (e.g. client or client / model)
// so WriteContext and EditContext record it in frontmatter `updated_by`.
func WithUpdatedBy(ctx context.Context, actor string) context.Context {
	actor = vault.NormalizeUpdatedBy(actor)
	if actor == "" {
		return ctx
	}
	return context.WithValue(ctx, updatedByContextKey{}, actor)
}

func updatedByFromContext(ctx context.Context) string {
	value, _ := ctx.Value(updatedByContextKey{}).(string)
	return value
}

func New(root vault.Root, database *store.Store, manager *locking.Manager, dataDir string) *Service {
	database.ConfigureLock(manager)
	return &Service{root: root, store: database, lock: manager, dataDir: dataDir}
}

func (s *Service) ReadNote(path string) (vault.Note, error) {
	return s.ReadNoteContext(context.Background(), path)
}

func (s *Service) ReadNoteContext(ctx context.Context, path string) (vault.Note, error) {
	access, err := s.access(ctx, "read_note", path)
	if err != nil {
		return vault.Note{}, err
	}
	note, err := s.root.ReadNote(path)
	if err != nil {
		return vault.Note{}, classifyReadError(err)
	}
	if err := access.Validate(ctx); err != nil {
		return vault.Note{}, classifyAccessError(err)
	}
	return note, nil
}

func (s *Service) ReadContent(path string) ([]byte, string, error) {
	return s.ReadContentContext(context.Background(), path)
}

func (s *Service) ReadContentContext(ctx context.Context, path string) ([]byte, string, error) {
	access, err := s.access(ctx, "read_content", path)
	if err != nil {
		return nil, "", err
	}
	content, err := s.root.Read(path)
	if err != nil {
		return nil, "", classifyReadError(err)
	}
	if err := access.Validate(ctx); err != nil {
		return nil, "", classifyAccessError(err)
	}
	return content, vault.Checksum(content), nil
}

func (s *Service) ListDirectory(path string) ([]vault.DirectoryEntry, error) {
	return s.ListDirectoryContext(context.Background(), path)
}

func (s *Service) ListDirectoryContext(ctx context.Context, path string) ([]vault.DirectoryEntry, error) {
	canonical, err := policy.CanonicalPath(path)
	if err != nil {
		return nil, invalid("unsafe path")
	}
	access, err := s.store.DataAccess(ctx, "list_directory")
	if err != nil {
		return nil, classifyAccessError(err)
	}
	// Construct directories solely from readable files. Empty or hidden
	// directories are indistinguishable; no filesystem count is returned.
	paths, err := s.root.NotePathsUnder(canonical)
	if err != nil {
		return nil, classifyReadError(err)
	}
	entries := []vault.DirectoryEntry{}
	seen := map[string]bool{}
	for _, notePath := range paths {
		if access.Check(notePath) != nil {
			continue
		}
		relative := notePath
		if canonical != "" {
			prefix := canonical + "/"
			if !strings.HasPrefix(relative, prefix) {
				continue
			}
			relative = strings.TrimPrefix(relative, prefix)
		}
		name, _, directory := strings.Cut(relative, "/")
		entryPath := name
		if canonical != "" {
			entryPath = canonical + "/" + name
		}
		if !seen[entryPath] {
			seen[entryPath] = true
			entries = append(entries, vault.DirectoryEntry{Name: name, Path: entryPath, IsDir: directory})
		}
	}
	if err := access.Validate(ctx); err != nil {
		return nil, classifyAccessError(err)
	}
	return entries, nil
}

func (s *Service) Search(query string, limit int) ([]store.SearchResult, error) {
	return s.SearchMode(query, limit, "keyword")
}

func (s *Service) SearchMode(query string, limit int, mode string) ([]store.SearchResult, error) {
	return s.SearchModeContext(context.Background(), query, limit, mode)
}

func (s *Service) SearchModeContext(ctx context.Context, query string, limit int, mode string) ([]store.SearchResult, error) {
	if strings.TrimSpace(query) == "" {
		return nil, invalid("query must not be empty")
	}
	if limit == 0 {
		limit = 10
	}
	if limit < 1 || limit > 100 {
		return nil, invalid("limit must be between 1 and 100")
	}
	if mode == "" {
		mode = "keyword"
	}
	if mode != "keyword" && mode != "vector" && mode != "hybrid" {
		return nil, invalid("mode must be keyword, vector, or hybrid")
	}
	results, err := s.store.AuthorizedSearch(ctx, query, limit, mode)
	return results, classifyAccessError(err)
}

func (s *Service) Write(path, content string, ifMatch *string, create bool) (vault.Note, error) {
	return s.WriteContext(context.Background(), path, content, ifMatch, create, 2000)
}

func (s *Service) WriteContext(ctx context.Context, path, content string, ifMatch *string, create bool, waitMS int) (vault.Note, error) {
	if err := validateNotePath(path); err != nil {
		return vault.Note{}, err
	}
	ctx, release, err := s.acquire(ctx, path, waitMS)
	if err != nil {
		return vault.Note{}, err
	}
	defer release()

	access, err := s.access(ctx, "write_note", path)
	if err != nil {
		return vault.Note{}, err
	}
	current, err := s.root.Read(path)
	exists := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return vault.Note{}, classifyReadError(err)
	}
	if !exists && !create {
		return vault.Note{}, notFound("note does not exist; pass create=true to create it")
	}
	if exists {
		if ifMatch == nil {
			return vault.Note{}, stale("existing note requires if_match; read it first")
		}
		if *ifMatch != vault.Checksum(current) {
			return vault.Note{}, stale("if_match does not match current checksum")
		}
	}
	if !exists && ifMatch != nil {
		return vault.Note{}, stale("if_match supplied for a note that does not exist")
	}
	rawContent := []byte(content)
	if actor := updatedByFromContext(ctx); actor != "" {
		rawContent = vault.SetFrontmatterUpdatedBy(path, rawContent, actor)
	}
	prepared, err := access.PrepareNoteClassification(ctx, path, rawContent)
	if err != nil {
		return vault.Note{}, classifyAccessError(err)
	}
	if err := access.Validate(ctx); err != nil {
		return vault.Note{}, classifyAccessError(err)
	}
	return s.commit(ctx, path, current, prepared)
}

type Replacement struct {
	Old string `json:"old"`
	New string `json:"new"`
}

func (s *Service) Edit(path string, replacements []Replacement, ifMatch *string, expectedCount int) (vault.Note, error) {
	return s.EditContext(context.Background(), path, replacements, ifMatch, expectedCount, 2000)
}

func (s *Service) EditContext(ctx context.Context, path string, replacements []Replacement, ifMatch *string, expectedCount, waitMS int) (vault.Note, error) {
	if err := validateNotePath(path); err != nil {
		return vault.Note{}, err
	}
	if len(replacements) == 0 {
		return vault.Note{}, invalid("find_replace must contain at least one replacement")
	}
	if expectedCount < 0 {
		return vault.Note{}, invalid("expected_count must not be negative")
	}
	ctx, release, err := s.acquire(ctx, path, waitMS)
	if err != nil {
		return vault.Note{}, err
	}
	defer release()

	access, err := s.access(ctx, "edit_note", path)
	if err != nil {
		return vault.Note{}, err
	}
	current, err := s.root.Read(path)
	if err != nil {
		return vault.Note{}, classifyReadError(err)
	}
	if ifMatch != nil && *ifMatch != vault.Checksum(current) {
		return vault.Note{}, stale("if_match does not match current checksum")
	}
	updated := string(current)
	for _, replacement := range replacements {
		if replacement.Old == "" {
			return vault.Note{}, invalid("find_replace old must not be empty")
		}
		count := strings.Count(updated, replacement.Old)
		if count != expectedCount {
			return vault.Note{}, conflict(fmt.Sprintf("find_replace count for %q is %d, expected %d", replacement.Old, count, expectedCount))
		}
		updated = strings.ReplaceAll(updated, replacement.Old, replacement.New)
	}
	rawUpdated := []byte(updated)
	if actor := updatedByFromContext(ctx); actor != "" {
		rawUpdated = vault.SetFrontmatterUpdatedBy(path, rawUpdated, actor)
	}
	prepared, err := access.PrepareNoteClassification(ctx, path, rawUpdated)
	if err != nil {
		return vault.Note{}, classifyAccessError(err)
	}
	if err := access.Validate(ctx); err != nil {
		return vault.Note{}, classifyAccessError(err)
	}
	return s.commit(ctx, path, current, prepared)
}

type Context struct {
	Root  string       `json:"root"`
	Notes []vault.Note `json:"notes"`
}

type MoveResult struct {
	Path         string `json:"path"`
	DestPath     string `json:"dest_path"`
	Checksum     string `json:"checksum"`
	LinksUpdated int    `json:"links_updated"`
}

func (s *Service) Move(path, destPath string, ifMatch *string, updateLinks bool) (MoveResult, error) {
	return s.MoveContext(context.Background(), path, destPath, ifMatch, updateLinks, 2000)
}

func (s *Service) MoveContext(ctx context.Context, path, destPath string, ifMatch *string, updateLinks bool, waitMS int) (MoveResult, error) {
	baseCtx := ctx
	if err := validateNotePath(path); err != nil {
		return MoveResult{}, err
	}
	if err := validateNotePath(destPath); err != nil {
		return MoveResult{}, err
	}
	if normalizeKey(path) == normalizeKey(destPath) {
		return MoveResult{}, conflict("source and destination paths are the same")
	}
	ctx, release, err := s.acquire(ctx, path+"\x00"+destPath, waitMS)
	if err != nil {
		return MoveResult{}, err
	}
	locked := true
	defer func() {
		if locked {
			release()
		}
	}()
	access, err := s.access(ctx, "move_note", path, destPath)
	if err != nil {
		return MoveResult{}, err
	}
	if err := access.CheckMove(path, destPath); err != nil {
		return MoveResult{}, classifyAccessError(err)
	}
	current, err := s.root.Read(path)
	if err != nil {
		return MoveResult{}, classifyReadError(err)
	}
	if ifMatch != nil && *ifMatch != vault.Checksum(current) {
		return MoveResult{}, stale("if_match does not match current checksum")
	}
	if _, err := s.root.Read(destPath); err == nil {
		return MoveResult{}, conflict("destination note already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return MoveResult{}, classifyReadError(err)
	}
	if vault.IsRulePath(destPath) {
		if _, err := vault.RuleText(string(current), "original"); err != nil {
			return MoveResult{}, invalid("invalid rule text")
		}
	}
	if err := access.Validate(ctx); err != nil {
		return MoveResult{}, classifyAccessError(err)
	}
	operation, err := s.store.BeginSourceOperation(ctx, "source-move", path, destPath, "", current, current)
	if err != nil {
		return MoveResult{}, err
	}
	if err := s.checkUnchanged(path, current); err != nil {
		_, _ = s.store.SourceCheckpoint(ctx, operation, "cancelled", "SOURCE_CHANGED")
		return MoveResult{}, err
	}
	if err := s.root.Rename(path, destPath); err != nil {
		if errors.Is(err, os.ErrExist) {
			_, _ = s.store.SourceCheckpoint(ctx, operation, "cancelled", "DESTINATION_EXISTS")
			return MoveResult{}, conflict("destination note already exists")
		}
		return MoveResult{}, pendingRecovery(operation.Request.OperationID)
	}
	operation, err = s.store.SourceCheckpoint(ctx, operation, "file-written", "")
	if err != nil {
		return MoveResult{}, pendingRecovery(operation.Request.OperationID)
	}
	note, err := s.root.ReadNote(destPath)
	if err != nil {
		return MoveResult{}, pendingRecovery(operation.Request.OperationID)
	}
	if err := s.store.CompleteSourceOperation(ctx, operation); err != nil {
		return MoveResult{}, pendingRecovery(operation.Request.OperationID)
	}
	release()
	locked = false
	updated := 0
	if updateLinks {
		updated, err = s.rewriteExactLinks(baseCtx, path, destPath, waitMS)
		if err != nil {
			return MoveResult{}, err
		}
	}
	return MoveResult{Path: path, DestPath: destPath, Checksum: note.Checksum, LinksUpdated: updated}, nil
}

type DeleteResult struct {
	Path      string `json:"path"`
	TrashedTo string `json:"trashed_to"`
}

func (s *Service) Delete(path string, ifMatch *string, confirm bool) (DeleteResult, error) {
	return s.DeleteContext(context.Background(), path, ifMatch, confirm, 2000)
}

func (s *Service) DeleteContext(ctx context.Context, path string, ifMatch *string, confirm bool, waitMS int) (DeleteResult, error) {
	if !confirm {
		return DeleteResult{}, invalid("delete_note requires confirm=true")
	}
	if err := validateNotePath(path); err != nil {
		return DeleteResult{}, err
	}
	ctx, release, err := s.acquire(ctx, path, waitMS)
	if err != nil {
		return DeleteResult{}, err
	}
	defer release()
	access, err := s.access(ctx, "delete_note", path)
	if err != nil {
		return DeleteResult{}, err
	}
	current, err := s.root.Read(path)
	if err != nil {
		return DeleteResult{}, classifyReadError(err)
	}
	if ifMatch != nil && *ifMatch != vault.Checksum(current) {
		return DeleteResult{}, stale("if_match does not match current checksum")
	}
	trashDirectory := filepath.Join(s.dataDir, "trash")
	name := time.Now().UTC().Format("20060102T150405.000000000Z") + "-" + filepath.Base(filepath.FromSlash(path))
	if err := access.Validate(ctx); err != nil {
		return DeleteResult{}, classifyAccessError(err)
	}
	operation, err := s.store.BeginSourceOperation(ctx, "source-delete", path, "", name, current, nil)
	if err != nil {
		return DeleteResult{}, err
	}
	if err := s.checkUnchanged(path, current); err != nil {
		_, _ = s.store.SourceCheckpoint(ctx, operation, "cancelled", "SOURCE_CHANGED")
		return DeleteResult{}, err
	}
	if err := s.root.MoveToDirectory(path, trashDirectory, name); err != nil {
		return DeleteResult{}, pendingRecovery(operation.Request.OperationID)
	}
	operation, err = s.store.SourceCheckpoint(ctx, operation, "file-written", "")
	if err != nil {
		return DeleteResult{}, pendingRecovery(operation.Request.OperationID)
	}
	if err := s.store.CompleteSourceOperation(ctx, operation); err != nil {
		return DeleteResult{}, pendingRecovery(operation.Request.OperationID)
	}
	trashedTo := filepath.ToSlash(filepath.Join(s.dataDir, "trash", name))
	return DeleteResult{Path: path, TrashedTo: trashedTo}, nil
}

func (s *Service) rewriteExactLinks(ctx context.Context, oldPath, newPath string, waitMS int) (int, error) {
	oldTitle := strings.TrimSuffix(filepath.Base(oldPath), filepath.Ext(oldPath))
	newTitle := strings.TrimSuffix(filepath.Base(newPath), filepath.Ext(newPath))
	if oldTitle == newTitle {
		return 0, nil
	}
	paths, err := s.root.NotePaths()
	if err != nil {
		return 0, classifyReadError(err)
	}
	total := 0
	for _, notePath := range paths {
		if notePath == newPath {
			continue
		}
		access, accessErr := s.access(ctx, "edit_note", notePath)
		if accessErr != nil {
			if isForbidden(accessErr) {
				continue
			}
			return total, accessErr
		}
		note, readErr := s.root.ReadNote(notePath)
		if errors.Is(readErr, os.ErrNotExist) {
			continue
		}
		if readErr != nil {
			return total, classifyReadError(readErr)
		}
		updated, count := replaceLinksOutsideCodeBlocks(string(note.Content), oldTitle, newTitle)
		if count == 0 {
			continue
		}
		lockedCtx, release, lockErr := s.acquire(ctx, note.Path, waitMS)
		if lockErr != nil {
			return total, lockErr
		}
		// Read after locking: external edits cannot be overwritten from a
		// stale scan. Hidden backlinks are never inspected or changed.
		current, readErr := s.root.Read(note.Path)
		var commitErr error
		if readErr != nil {
			commitErr = classifyReadError(readErr)
		} else if vault.Checksum(current) != note.Checksum {
			commitErr = stale("backlink changed")
		} else if prepared, prepErr := access.PrepareNoteClassification(lockedCtx, note.Path, []byte(updated)); prepErr != nil {
			commitErr = classifyAccessError(prepErr)
		} else if commitErr = access.Validate(lockedCtx); commitErr == nil {
			_, commitErr = s.commit(lockedCtx, note.Path, current, prepared)
		}
		release()
		if commitErr != nil {
			return total, commitErr
		}
		total += count
	}
	return total, nil
}

func replaceLinksOutsideCodeBlocks(content, oldTitle, newTitle string) (string, int) {
	lines := strings.SplitAfter(content, "\n")
	inFence := false
	fence := ""
	needle := "[[" + oldTitle + "]]"
	replacement := "[[" + newTitle + "]]"
	count := 0
	for index, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
			marker := trimmed[:3]
			if !inFence {
				inFence, fence = true, marker
			} else if marker == fence {
				inFence, fence = false, ""
			}
			continue
		}
		if !inFence {
			found := strings.Count(line, needle)
			if found > 0 {
				lines[index] = strings.ReplaceAll(line, needle, replacement)
				count += found
			}
		}
	}
	return strings.Join(lines, ""), count
}

var wikiLink = regexp.MustCompile(`\[\[([^\]|#]+)(?:#[^\]|]+)?(?:\|[^\]]+)?\]\]`)

func (s *Service) BuildContext(url string, depth int) (Context, error) {
	return s.BuildContextContext(context.Background(), url, depth)
}

func (s *Service) BuildContextContext(ctx context.Context, url string, depth int) (Context, error) {
	if depth < 0 {
		return Context{}, invalid("depth must not be negative")
	}
	rawKey := strings.TrimPrefix(strings.TrimSpace(url), "memory://")
	if rawKey == "" {
		return Context{}, notFound("root note not found")
	}
	access, err := s.store.DataAccess(ctx, "build_context")
	if err != nil {
		return Context{}, classifyAccessError(err)
	}
	notes, err := s.store.AuthorizedNotes(ctx, "build_context")
	if err != nil {
		return Context{}, classifyAccessError(err)
	}
	byKey := make(map[string]string, len(notes)*3)
	ambiguous := map[string]bool{}
	add := func(key, notePath string) {
		k := normalizeKey(key)
		if k == "" {
			return
		}
		if old, exists := byKey[k]; exists && old != notePath {
			ambiguous[k] = true
		}
		byKey[k] = notePath
	}
	for _, note := range notes {
		byKey[normalizeKey(note.Path)] = note.Path
		add(strings.TrimSuffix(note.Path, filepath.Ext(note.Path)), note.Path)
		add(strings.TrimSuffix(filepath.Base(note.Path), filepath.Ext(note.Path)), note.Path)
		if note.Title != "" {
			add(note.Title, note.Path)
		}
	}
	resolveKey := func(raw string) (string, bool) {
		k := normalizeKey(raw)
		if p, ok := byKey[k]; ok && !ambiguous[k] {
			return p, true
		}
		if filepath.Ext(raw) == "" {
			kMD := normalizeKey(raw + ".md")
			if p, ok := byKey[kMD]; ok && !ambiguous[kMD] {
				return p, true
			}
		}
		return "", false
	}
	rootPath, ok := resolveKey(rawKey)
	if !ok {
		return Context{}, notFound("root note not found")
	}
	root, err := s.root.ReadNote(rootPath)
	if err != nil {
		return Context{}, classifyReadError(err)
	}
	result := Context{Root: root.Path, Notes: []vault.Note{root}}
	seen := map[string]bool{root.Path: true}
	frontier := []vault.Note{root}
	for level := 0; level < depth && len(frontier) > 0 && len(result.Notes) < 20; level++ {
		next := make([]vault.Note, 0)
		for _, note := range frontier {
			for _, match := range wikiLink.FindAllStringSubmatch(string(note.Content), -1) {
				linkedPath, found := resolveKey(match[1])
				if !found || seen[linkedPath] {
					continue
				}
				linked, readErr := s.root.ReadNote(linkedPath)
				if errors.Is(readErr, os.ErrNotExist) {
					continue
				}
				if readErr != nil {
					return Context{}, classifyReadError(readErr)
				}
				seen[linked.Path] = true
				result.Notes = append(result.Notes, linked)
				next = append(next, linked)
				if len(result.Notes) == 20 {
					break
				}
			}
			if len(result.Notes) == 20 {
				break
			}
		}
		frontier = next
	}
	if err := access.Validate(ctx); err != nil {
		return Context{}, classifyAccessError(err)
	}
	return result, nil
}

func (s *Service) RecentContext(ctx context.Context, limit int) ([]store.Note, error) {
	notes, err := s.store.AuthorizedRecent(ctx, limit)
	return notes, classifyAccessError(err)
}

func (s *Service) access(ctx context.Context, action string, paths ...string) (*store.DataAccess, error) {
	access, err := s.store.DataAccess(ctx, action)
	if err != nil {
		return nil, classifyAccessError(err)
	}
	for _, path := range paths {
		if err := access.Check(path); err != nil {
			return nil, classifyAccessError(err)
		}
		target, err := access.MovedPath(path)
		if err != nil {
			return nil, classifyAccessError(err)
		}
		if target != "" {
			return nil, &Error{Status: 410, Code: "PATH_MOVED", Message: "note moved to " + target}
		}
	}
	return access, nil
}

func classifyAccessError(err error) error {
	if errors.Is(err, policy.ErrForbidden) || errors.Is(err, policy.ErrInvalid) {
		return &Error{Status: 403, Code: "FORBIDDEN", Message: "data access denied"}
	}
	if errors.Is(err, policy.ErrStale) {
		return stale("authorization changed; retry")
	}
	return err
}

func isForbidden(err error) bool {
	var classified *Error
	return errors.As(err, &classified) && classified.Code == "FORBIDDEN"
}

func (s *Service) commit(ctx context.Context, path string, before, data []byte) (vault.Note, error) {
	if vault.IsRulePath(path) {
		if _, err := vault.RuleText(string(data), "original"); err != nil {
			return vault.Note{}, invalid("invalid rule text")
		}
	}
	if _, err := vault.Parse(data); err != nil {
		return vault.Note{}, invalid(err.Error())
	}
	operation, err := s.store.BeginSourceOperation(ctx, "source-write", path, "", "", before, data)
	if err != nil {
		return vault.Note{}, err
	}
	if err := s.checkUnchanged(path, before); err != nil {
		_, _ = s.store.SourceCheckpoint(ctx, operation, "cancelled", "SOURCE_CHANGED")
		return vault.Note{}, err
	}
	if err := s.root.AtomicWrite(path, data); err != nil {
		return vault.Note{}, pendingRecovery(operation.Request.OperationID)
	}
	operation, err = s.store.SourceCheckpoint(ctx, operation, "file-written", "")
	if err != nil {
		return vault.Note{}, pendingRecovery(operation.Request.OperationID)
	}
	note, err := s.root.ReadNote(path)
	if err != nil {
		return vault.Note{}, pendingRecovery(operation.Request.OperationID)
	}
	if err := s.store.CompleteSourceOperation(ctx, operation); err != nil {
		return vault.Note{}, pendingRecovery(operation.Request.OperationID)
	}
	return note, nil
}

func (s *Service) prepareMemory(ctx context.Context) error {
	return s.store.EnsureMemory(ctx, s.root, s.dataDir)
}

func (s *Service) checkUnchanged(path string, expected []byte) error {
	actual, err := s.root.Read(path)
	if errors.Is(err, os.ErrNotExist) && expected == nil {
		return nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return stale("source changed before write")
	}
	if err != nil {
		return classifyReadError(err)
	}
	if expected == nil || sha256.Sum256(actual) != sha256.Sum256(expected) {
		return stale("source changed before write")
	}
	return nil
}

func pendingRecovery(id memory.ID) error {
	return &Error{Status: 503, Code: "RECOVERY_PENDING", Message: "file may be written; recovery pending for operation " + string(id)}
}

type waitObserverKey struct{}

func WithWaitObserver(ctx context.Context, observer func(time.Duration)) context.Context {
	return context.WithValue(ctx, waitObserverKey{}, observer)
}

func (s *Service) acquire(ctx context.Context, key string, waitMS int) (context.Context, func(), error) {
	if waitMS < 0 || waitMS > 2000 {
		return ctx, func() {}, invalid("wait_ms must be between 0 and 2000")
	}
	if s.lock == nil {
		if err := s.prepareMemory(ctx); err != nil {
			return ctx, func() {}, err
		}
		return ctx, func() {}, nil
	}
	lease, waited, err := s.lock.Acquire(ctx, normalizeKey(key), time.Duration(waitMS)*time.Millisecond)
	if observer, ok := ctx.Value(waitObserverKey{}).(func(time.Duration)); ok {
		observer(waited)
	}
	if errors.Is(err, locking.ErrTimeout) {
		return ctx, func() {}, &Error{Status: 423, Code: "LOCK_TIMEOUT", Message: "write lock timed out; retry with a larger wait_ms"}
	}
	if err != nil {
		return ctx, func() {}, err
	}
	if err := s.prepareMemory(lease.Context()); err != nil {
		_ = lease.Release()
		return ctx, func() {}, err
	}
	return lease.Context(), func() { _ = lease.Release() }, nil
}

func normalizeKey(value string) string {
	return strings.ToLower(filepath.ToSlash(filepath.Clean(strings.TrimSpace(value))))
}

func validateNotePath(path string) error {
	if strings.TrimSpace(path) == "" || !strings.EqualFold(filepath.Ext(path), ".md") {
		return invalid("path must name a Markdown file")
	}
	return nil
}

func classifyReadError(err error) error {
	if errors.Is(err, os.ErrNotExist) {
		return notFound("note or directory not found")
	}
	if errors.Is(err, vault.ErrUnsafePath) {
		return invalid("unsafe path")
	}
	return &Error{Status: 500, Code: "INTERNAL", Message: "vault access failed"}
}

func invalid(message string) error {
	return &Error{Status: 400, Code: "INVALID_ARGUMENT", Message: message}
}
func notFound(message string) error { return &Error{Status: 404, Code: "NOT_FOUND", Message: message} }
func stale(message string) error    { return &Error{Status: 409, Code: "STALE_VERSION", Message: message} }
func conflict(message string) error { return &Error{Status: 409, Code: "CONFLICT", Message: message} }
