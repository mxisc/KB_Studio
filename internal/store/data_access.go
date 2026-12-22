package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"kbgo/internal/embedding"
	"kbgo/internal/memory"
	"kbgo/internal/memory/policy"
	"kbgo/internal/vault"
)

type authorizationKey struct{}

// WithAuthorization carries a transport-verified identity, never request data.
func WithAuthorization(ctx context.Context, p AuthorizationPrincipal) context.Context {
	return context.WithValue(ctx, authorizationKey{}, p)
}

// DataAccess pins one authorization snapshot for an assembly. Validate must
// succeed before returning it; it also detects revocation during remote calls.
type DataAccess struct {
	store     *Store
	principal AuthorizationPrincipal
	revision  int64
	action    string
	snapshot  policy.Snapshot
	compiled  *policy.CompiledSnapshot
	local     policy.Resource
	resources map[string][]policy.Resource
	blocked   map[string]bool
	sources   map[string]policy.Resource
	links     map[string][]string
	states    map[string]sourceDataState
}

type sourceDataState struct {
	Freshness memory.FreshnessState
	Lifecycle memory.LifecycleState
}

// Only immutable resource metadata is shared. Principals, grants and tool
// authorization are always read afresh under the authorization transaction.
type dataResourceCache struct {
	auth, corpus, epoch int64
	local               policy.Resource
	resources           map[string][]policy.Resource
	blocked             map[string]bool
	sources             map[string]policy.Resource
	links               map[string][]string
	states              map[string]sourceDataState
}

func (s *Store) DataAccess(ctx context.Context, action string) (access *DataAccess, resultErr error) {
	started := time.Now()
	defer func() { s.memoryMetrics.observe("authorization", started, resultErr) }()
	if s.memoryLifecycle != nil {
		if err := s.CheckMemoryFence(ctx); err != nil {
			return nil, err
		}
	}
	toolAction := action
	p, ok := ctx.Value(authorizationKey{}).(AuthorizationPrincipal)
	if !ok || !policy.ValidAction(action) {
		return nil, policy.ErrForbidden
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	revision, err := s.lockAuthorization(ctx, tx)
	if err != nil {
		return nil, err
	}
	client, err := s.principalRole(ctx, tx, p)
	if err != nil {
		return nil, err
	}
	allowed, err := s.authorizationTool(ctx, tx, client, toolAction)
	if err != nil {
		return nil, err
	}
	if !allowed {
		return nil, policy.ErrForbidden
	}
	snapshot, err := s.authorizationSnapshot(ctx, tx, client, p.kind == "client")
	if err != nil {
		return nil, err
	}
	compiled, err := snapshot.Compile()
	if err != nil {
		return nil, policy.ErrInvalid
	}
	a := &DataAccess{store: s, principal: p, revision: revision, action: action, snapshot: snapshot, compiled: compiled,
		resources: map[string][]policy.Resource{}, blocked: map[string]bool{},
		sources: map[string]policy.Resource{}, links: map[string][]string{}, states: map[string]sourceDataState{}}
	if err := tx.QueryRowContext(ctx, "SELECT `value` FROM memory_state WHERE `key`='authorization_local_provider'").Scan(&a.local.ProviderID); err != nil {
		return nil, err
	}
	if err := tx.QueryRowContext(ctx, "SELECT `value` FROM memory_state WHERE `key`='authorization_local_scope'").Scan(&a.local.ScopeID); err != nil {
		return nil, err
	}
	corpus, err := s.memoryNumber(ctx, tx, "corpus_revision")
	if err != nil {
		return nil, err
	}
	epoch, err := s.memoryNumber(ctx, tx, "recovery_epoch")
	if err != nil {
		return nil, err
	}
	s.accessMu.RLock()
	cached := s.accessCache
	s.accessMu.RUnlock()
	if cached != nil && cached.auth == revision && cached.corpus == corpus && cached.epoch == epoch && cached.local == a.local {
		a.resources, a.blocked, a.sources = cached.resources, cached.blocked, cached.sources
		a.links, a.states = cached.links, cached.states
		if err := tx.Commit(); err != nil {
			return nil, err
		}
		return a, nil
	}
	// Only controlled registration determines a note's scope and rule status.
	// Ordinary frontmatter and imported AGENTS/README files confer no authority.
	rows, err := tx.QueryContext(ctx, `SELECT s.source_id,s.provider_id,s.path,s.scope_id,s.lifecycle,s.fresh_state,s.metadata_json,
		EXISTS(SELECT 1 FROM memory_agent_rules r WHERE r.source_id=s.source_id),
		EXISTS(SELECT 1 FROM memory_agent_rules r WHERE r.source_id=s.source_id AND r.kind<>'preference')
		FROM memory_sources s WHERE s.path IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		r := a.local
		var id, lifecycle, raw string
		var privileged bool
		var freshness memory.FreshnessState
		if err := rows.Scan(&id, &r.ProviderID, &r.Path, &r.ScopeID, &lifecycle, &freshness, &raw, &r.Rule, &privileged); err != nil {
			rows.Close()
			return nil, err
		}
		r.Preference = r.Rule && !privileged
		r.History = isHistoryPath(r.Path)
		a.sources[id] = r
		a.states[id] = sourceDataState{freshness, memory.LifecycleState(lifecycle)}
		var record memory.Record
		if decodePolicyJSON(raw, &record) == nil {
			links := []memory.RecordLink{}
			if record.RevisionOf != nil {
				links = append(links, record.RevisionOf.RecordLink)
			}
			if record.Curation != nil {
				for _, ref := range curationRefs(*record.Curation) {
					links = append(links, ref.RecordLink)
				}
			}
			for _, link := range links {
				dependency, err := memory.SourceID(link.ProviderID, link.RecordID)
				if err == nil {
					a.links[id] = append(a.links[id], dependency)
				}
			}
		}
		if lifecycle == "quarantined" || lifecycle == "identity-conflict" || lifecycle == "deleted" {
			a.blocked[r.Path] = true
		}
		if r.ProviderID == a.local.ProviderID {
			a.resources[r.Path] = append(a.resources[r.Path], r)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	// Resolve protected history/control closures before accepting raw paths.
	for id, r := range a.sources {
		if r.ProviderID != a.local.ProviderID {
			continue
		}
		closure, err := a.sourceClosure(id, map[string]bool{})
		if err != nil {
			a.blocked[r.Path] = true
		} else {
			a.resources[r.Path] = append(a.resources[r.Path], closure...)
		}
	}
	rows, err = tx.QueryContext(ctx, `SELECT p.path,p.scope_id,p.state,p.source_id
		FROM memory_source_paths p WHERE p.provider_id=?`, a.local.ProviderID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		r := a.local
		var lifecycle, sourceID string
		if err := rows.Scan(&r.Path, &r.ScopeID, &lifecycle, &sourceID); err != nil {
			rows.Close()
			return nil, err
		}
		original := a.sources[sourceID]
		r.Rule, r.Preference = original.Rule, original.Preference
		closure, err := a.sourceClosure(sourceID, map[string]bool{})
		if err != nil {
			a.blocked[r.Path] = true
		} else {
			a.resources[r.Path] = append(a.resources[r.Path], closure...)
		}
		if lifecycle == "quarantined" || lifecycle == "identity-conflict" || lifecycle == "deleted" {
			a.blocked[r.Path] = true
		}
		a.resources[r.Path] = append(a.resources[r.Path], r)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	for path, list := range a.resources {
		if len(list) <= 1 {
			continue
		}
		seen := make(map[policy.Resource]struct{}, len(list))
		deduped := make([]policy.Resource, 0, len(list))
		for _, item := range list {
			if _, ok := seen[item]; ok {
				continue
			}
			seen[item] = struct{}{}
			deduped = append(deduped, item)
		}
		a.resources[path] = deduped
	}
	s.accessMu.Lock()
	s.accessCache = &dataResourceCache{auth: revision, corpus: corpus, epoch: epoch, local: a.local,
		resources: a.resources, blocked: a.blocked, sources: a.sources, links: a.links, states: a.states}
	s.accessMu.Unlock()
	return a, nil
}

func (a *DataAccess) sourceClosure(id string, visiting map[string]bool) ([]policy.Resource, error) {
	r, ok := a.sources[id]
	if !ok || visiting[id] || len(visiting) >= 128 {
		return nil, policy.ErrForbidden
	}
	visiting[id] = true
	defer delete(visiting, id)
	result := []policy.Resource{r}
	for _, link := range a.links[id] {
		closure, err := a.sourceClosure(link, visiting)
		if err != nil || len(result)+len(closure) > 128 {
			return nil, policy.ErrForbidden
		}
		result = append(result, closure...)
	}
	return result, nil
}

func (a *DataAccess) Check(value string) error {
	canonical, err := policy.CanonicalPath(value)
	if err != nil || canonical == "" || a.blocked[canonical] {
		return policy.ErrForbidden
	}
	switch a.action {
	case "write_note", "edit_note", "move_note", "delete_note", "source.register":
		if strings.EqualFold(canonical, "README.md") || strings.EqualFold(canonical, "CONNECT.md") ||
			(vault.IsRulePath(canonical) && (canonical != vault.AgentRulePath || a.action == "source.register")) || isCurationPath(canonical) || isHistoryPath(canonical) {
			return policy.ErrForbidden
		}
	}
	resources := a.resources[canonical]
	if len(resources) == 0 {
		r := a.local
		r.Path = canonical
		resources = []policy.Resource{r}
	}
	for i := range resources {
		r := resources[i]
		r.History = r.History || isHistoryPath(canonical)
		if r.History && (a.action == "write_note" || a.action == "edit_note" || a.action == "move_note" || a.action == "delete_note") {
			return policy.ErrForbidden
		}
		if a.compiled.Authorize(policy.Request{Action: a.action, Resources: []policy.Resource{r}}) != nil {
			return policy.ErrForbidden
		}
	}
	return nil
}

func (a *DataAccess) CheckMove(source, destination string) error {
	oldPath, err := policy.CanonicalPath(source)
	if err != nil {
		return policy.ErrForbidden
	}
	newPath, err := policy.CanonicalPath(destination)
	if err != nil || a.Check(oldPath) != nil || a.Check(newPath) != nil {
		return policy.ErrForbidden
	}
	// The moved record carries its registered scope and rule status with it.
	// Permission on an unregistered destination alone cannot change that scope.
	for _, original := range a.resources[oldPath] {
		original.Path = newPath
		if a.compiled.Authorize(policy.Request{Action: a.action, Resources: []policy.Resource{original}}) != nil {
			return policy.ErrForbidden
		}
	}
	return nil
}

func (a *DataAccess) Validate(ctx context.Context) error {
	return a.store.ValidateAuthorization(ctx, a.principal, a.revision)
}

func (a *DataAccess) notes(ctx context.Context) ([]Note, error) {
	rows, err := a.store.db.QueryContext(ctx, `SELECT path,title,checksum,mtime,status,scope,tags_json,content
		FROM notes WHERE status <> 'deleted' ORDER BY path`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	notes := []Note{}
	for rows.Next() {
		var n Note
		var mtime int64
		var tags string
		if err := rows.Scan(&n.Path, &n.Title, &n.Checksum, &mtime, &n.Status, &n.Scope, &tags, &n.Content); err != nil {
			return nil, err
		}
		if vault.IsGlobalRuleDocument(n.Path) || a.Check(n.Path) != nil {
			continue
		}
		n.MTime = time.Unix(0, mtime).UTC()
		notes = append(notes, n)
	}
	return notes, rows.Err()
}

func decodeNoteTags(raw string) []string {
	if raw == "" || raw == "[]" || raw == "null" {
		return nil
	}
	var tags []string
	if json.Unmarshal([]byte(raw), &tags) != nil || len(tags) == 0 {
		return nil
	}
	return tags
}

func (a *DataAccess) noteMeta(ctx context.Context, byMTime bool, limit int) ([]Note, error) {
	order := "ORDER BY path"
	if byMTime {
		order = "ORDER BY mtime DESC, path"
	}
	rows, err := a.store.db.QueryContext(ctx, `SELECT path,title,checksum,mtime,status,scope,tags_json
		FROM notes WHERE status <> 'deleted' `+order)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	notes := []Note{}
	for rows.Next() {
		var n Note
		var mtime int64
		var tags string
		if err := rows.Scan(&n.Path, &n.Title, &n.Checksum, &mtime, &n.Status, &n.Scope, &tags); err != nil {
			return nil, err
		}
		if vault.IsGlobalRuleDocument(n.Path) || a.Check(n.Path) != nil {
			continue
		}
		n.MTime = time.Unix(0, mtime).UTC()
		n.Tags = decodeNoteTags(tags)
		notes = append(notes, n)
		if limit > 0 && len(notes) >= limit {
			break
		}
	}
	return notes, rows.Err()
}

func (a *DataAccess) notesByPaths(ctx context.Context, paths []string) ([]Note, error) {
	if len(paths) == 0 {
		return []Note{}, nil
	}
	notes := make([]Note, 0, len(paths))
	const chunkSize = 400
	for start := 0; start < len(paths); start += chunkSize {
		end := min(start+chunkSize, len(paths))
		chunk := paths[start:end]
		args := make([]any, len(chunk))
		for i, p := range chunk {
			args[i] = p
		}
		rows, err := a.store.db.QueryContext(ctx, `SELECT path,title,checksum,mtime,status,scope,tags_json,content
			FROM notes WHERE status <> 'deleted' AND path IN (`+questionMarks(len(chunk))+`) ORDER BY path`, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var n Note
			var mtime int64
			var tags string
			if err := rows.Scan(&n.Path, &n.Title, &n.Checksum, &mtime, &n.Status, &n.Scope, &tags, &n.Content); err != nil {
				rows.Close()
				return nil, err
			}
			if vault.IsGlobalRuleDocument(n.Path) || a.Check(n.Path) != nil {
				continue
			}
			n.MTime = time.Unix(0, mtime).UTC()
			n.Tags = decodeNoteTags(tags)
			notes = append(notes, n)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, err
		}
		rows.Close()
	}
	sort.Slice(notes, func(i, j int) bool { return notes[i].Path < notes[j].Path })
	return notes, nil
}

func (a *DataAccess) noteContents(ctx context.Context, paths []string) (map[string]string, error) {
	contents := make(map[string]string, len(paths))
	if len(paths) == 0 {
		return contents, nil
	}
	const chunkSize = 400
	for start := 0; start < len(paths); start += chunkSize {
		end := min(start+chunkSize, len(paths))
		chunk := paths[start:end]
		args := make([]any, len(chunk))
		for i, p := range chunk {
			args[i] = p
		}
		rows, err := a.store.db.QueryContext(ctx, `SELECT path,content FROM notes WHERE status <> 'deleted' AND path IN (`+questionMarks(len(chunk))+`)`, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var path, content string
			if err := rows.Scan(&path, &content); err != nil {
				rows.Close()
				return nil, err
			}
			contents[path] = content
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, err
		}
		rows.Close()
	}
	return contents, nil
}

func (s *Store) AuthorizedNotes(ctx context.Context, action string) ([]Note, error) {
	a, err := s.DataAccess(ctx, action)
	if err != nil {
		return nil, err
	}
	notes, err := a.noteMeta(ctx, false, 0)
	if err != nil {
		return nil, err
	}
	if err := a.Validate(ctx); err != nil {
		return nil, err
	}
	return notes, nil
}

func (s *Store) AuthorizedRecent(ctx context.Context, limit int) ([]Note, error) {
	if limit < 1 || limit > 100 {
		limit = 5
	}
	a, err := s.DataAccess(ctx, "recent_activity")
	if err != nil {
		return nil, err
	}
	notes, err := a.noteMeta(ctx, true, limit)
	if err != nil {
		return nil, err
	}
	if err := a.Validate(ctx); err != nil {
		return nil, err
	}
	for i := range notes {
		notes[i].Checksum = ""
	}
	return notes, nil
}

func (s *Store) AuthorizedGet(ctx context.Context, path string) (Note, error) {
	if vault.IsGlobalRuleDocument(path) {
		return Note{}, sql.ErrNoRows
	}
	a, err := s.DataAccess(ctx, "read_note")
	if err != nil {
		return Note{}, err
	}
	if err := a.Check(path); err != nil {
		return Note{}, err
	}
	note, err := s.Get(path)
	if err != nil {
		return Note{}, err
	}
	if note.Status == "deleted" {
		return Note{}, sql.ErrNoRows
	}
	if err := a.Validate(ctx); err != nil {
		return Note{}, err
	}
	return note, nil
}

func (a *DataAccess) keywordCandidates(ctx context.Context, needle, mode string) ([]Note, error) {
	if needle == "" {
		return []Note{}, nil
	}
	if a.store.Backend() == "sqlite" && a.store.Tokenizer() == "trigram" {
		terms := []string{}
		if mode == "fuzzy" {
			for _, term := range strings.Fields(needle) {
				if utf8.RuneCountInString(term) >= 3 {
					terms = append(terms, `"`+strings.ReplaceAll(term, `"`, `""`)+`"`)
				}
			}
		} else if utf8.RuneCountInString(needle) >= 3 {
			terms = append(terms, `"`+strings.ReplaceAll(needle, `"`, `""`)+`"`)
		}
		if len(terms) > 0 {
			rows, err := a.store.db.QueryContext(ctx, `SELECT path FROM notes_fts WHERE notes_fts MATCH ?`, strings.Join(terms, " "))
			if err == nil {
				seen := map[string]struct{}{}
				paths := []string{}
				for rows.Next() {
					var path string
					if scanErr := rows.Scan(&path); scanErr != nil {
						rows.Close()
						return nil, scanErr
					}
					if _, ok := seen[path]; !ok {
						seen[path] = struct{}{}
						paths = append(paths, path)
					}
				}
				if rowErr := rows.Err(); rowErr != nil {
					rows.Close()
					return nil, rowErr
				}
				rows.Close()
				return a.notesByPaths(ctx, paths)
			}
		}
	}
	return a.notes(ctx)
}

func (s *Store) AuthorizedSearch(ctx context.Context, query string, limit int, mode string) ([]SearchResult, error) {
	switch mode {
	case "", "keyword", "fuzzy", "vector", "hybrid":
	default:
		return nil, policy.ErrInvalid
	}
	a, err := s.DataAccess(ctx, "search_notes")
	if err != nil {
		return nil, err
	}
	if limit < 1 || limit > 100 {
		limit = 20
	}
	needle := strings.ToLower(strings.TrimSpace(query))
	var keyword, exact []scored
	if mode != "vector" && needle != "" {
		notes, err := a.keywordCandidates(ctx, needle, mode)
		if err != nil {
			return nil, err
		}
		terms := []string{}
		if mode == "fuzzy" {
			terms = strings.Fields(needle)
		}
		for _, n := range notes {
			title, path := strings.ToLower(n.Title), strings.ToLower(n.Path)
			content := strings.ToLower(n.Content)
			match := true
			if mode == "fuzzy" {
				for _, term := range terms {
					if !(strings.Contains(title, term) || strings.Contains(path, term) || strings.Contains(content, term)) {
						match = false
						break
					}
				}
			} else {
				match = strings.Contains(title, needle) || strings.Contains(path, needle) || strings.Contains(content, needle)
			}
			if !match {
				continue
			}
			var score float64
			if mode == "fuzzy" {
				for _, term := range terms {
					score += float64(min(strings.Count(content, term), 20))
					if strings.Contains(title, term) {
						score += 100
					}
					if strings.HasPrefix(path, term) {
						score += 50
					}
				}
			} else {
				score = float64(min(strings.Count(content, needle), 20))
				if strings.Contains(title, needle) {
					score += 100
				}
				if strings.HasPrefix(path, needle) {
					score += 50
				}
			}
			if title == needle || path == needle {
				score += 1000
			}
			item := scored{SearchResult: SearchResult{Path: n.Path, Title: n.Title, Snippet: searchSnippet(n.Content, query)}, score: score}
			keyword = append(keyword, item)
			if title == needle || path == needle {
				if path == needle {
					item.score += 100
				}
				exact = append(exact, item)
			}
		}
		sortDataResults(keyword)
	}
	all := keyword
	switch mode {
	case "", "keyword", "fuzzy":
		if mode == "fuzzy" && len(exact) > 0 {
			sortDataResults(exact)
			all = exact[:1]
		}
	case "vector", "hybrid":
		meta, err := a.noteMeta(ctx, false, 0)
		if err != nil {
			return nil, err
		}
		vector, err := a.vectors(ctx, meta, query)
		if err != nil {
			return nil, err
		}
		all = vector
		if mode == "hybrid" {
			scores := map[string]scored{}
			for _, ranking := range [][]scored{keyword, vector} {
				for i, item := range ranking {
					current := scores[item.Path]
					if current.Path == "" || current.Snippet == "" {
						current.SearchResult = item.SearchResult
					}
					current.score += 1 / float64(61+i)
					scores[item.Path] = current
				}
			}
			all = make([]scored, 0, len(scores))
			for _, item := range scores {
				all = append(all, item)
			}
			sortDataResults(all)
		}
	}
	if len(all) > limit {
		all = all[:limit]
	}
	if mode == "vector" || mode == "hybrid" {
		needContent := []string{}
		for _, item := range all {
			if item.Snippet == "" {
				needContent = append(needContent, item.Path)
			}
		}
		if len(needContent) > 0 {
			contents, err := a.noteContents(ctx, needContent)
			if err != nil {
				return nil, err
			}
			for i := range all {
				if all[i].Snippet == "" {
					all[i].Snippet = snippet(contents[all[i].Path])
				}
			}
		}
	}
	results := make([]SearchResult, len(all))
	for i, item := range all {
		results[i] = item.SearchResult
	}
	if err := a.Validate(ctx); err != nil {
		return nil, err
	}
	return results, nil
}

func sortDataResults(items []scored) {
	sort.Slice(items, func(i, j int) bool {
		if items[i].score == items[j].score {
			return items[i].Path < items[j].Path
		}
		return items[i].score > items[j].score
	})
}

func (a *DataAccess) vectors(ctx context.Context, notes []Note, query string) ([]scored, error) {
	s := a.store
	s.embedMu.RLock()
	e, dims, model, generation := s.embedder, s.embedDims, s.embedModel, s.embedGeneration
	s.embedMu.RUnlock()
	if e == nil {
		return nil, errors.New("embedding provider is not enabled")
	}
	all := []scored{}
	if strings.TrimSpace(query) == "" {
		return all, nil
	}
	if err := a.authorizeEmbeddingQuery(ctx, notes); err != nil {
		return nil, err
	}
	q, err := e.Embed(ctx, []string{query})
	if err != nil {
		return nil, errors.New("embedding query failed")
	}
	if len(q) != 1 || len(q[0]) != dims {
		return nil, errors.New("invalid embedding query vector")
	}
	byPath := make(map[string]Note, len(notes))
	for _, n := range notes {
		byPath[n.Path] = n
	}
	rows, err := s.db.QueryContext(ctx, `SELECT path, checksum, vector FROM note_vectors WHERE model=? AND dims=?`, model, dims)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var path, checksum string
		var blob []byte
		if err := rows.Scan(&path, &checksum, &blob); err != nil {
			return nil, err
		}
		n, ok := byPath[path]
		if !ok || n.Checksum != checksum {
			continue
		}
		v, err := embedding.Decode(blob, dims)
		if err != nil {
			return nil, err
		}
		sn := ""
		if n.Content != "" {
			sn = snippet(n.Content)
		}
		all = append(all, scored{SearchResult: SearchResult{Path: n.Path, Title: n.Title, Snippet: sn}, score: cosine(q[0], v)})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	s.embedMu.RLock()
	changed := generation != s.embedGeneration
	s.embedMu.RUnlock()
	if changed {
		return nil, policy.ErrStale
	}
	sortDataResults(all)
	return all, nil
}

func (s *Store) AuthorizedTools(ctx context.Context, tools []string) (map[string]bool, error) {
	if s.memoryLifecycle != nil {
		if err := s.CheckMemoryFence(ctx); err != nil {
			return nil, err
		}
	}
	p, ok := ctx.Value(authorizationKey{}).(AuthorizationPrincipal)
	if !ok {
		return nil, policy.ErrForbidden
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := s.lockAuthorization(ctx, tx); err != nil {
		return nil, err
	}
	client, err := s.principalRole(ctx, tx, p)
	if err != nil {
		return nil, err
	}
	allowed := make(map[string]bool, len(tools))
	for _, tool := range tools {
		if !policy.ValidAction(tool) {
			continue
		}
		ok, err := s.authorizationTool(ctx, tx, client, tool)
		if err != nil {
			return nil, err
		}
		allowed[tool] = ok
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return allowed, nil
}
