package store

import (
	"context"
	"errors"

	"kbgo/internal/memory"
	"kbgo/internal/memory/source"
)

// sourceGraph resolves the current evidence/control/history closure. It
// validates source identity and evidence versions before verification.
type sourceGraph struct {
	store       *Store
	provider    source.Provider
	snapshots   map[string]source.SourceSnapshot
	closures    map[string][]sourceDependency
	frozen      map[string]source.SourceSnapshot
	bytes       int
	depthLimit  int
	sourceLimit int
	byteLimit   int
}

func (s *Store) sourceGraph(ctx context.Context) (*sourceGraph, error) {
	a, err := s.SourceAccess(ctx)
	if err != nil {
		return nil, err
	}
	if s.memoryLifecycle == nil {
		return nil, source.ErrUnknown
	}
	identity, err := s.memoryLifecycle.journal.Identity(ctx)
	if err != nil {
		return nil, err
	}
	p, err := source.NewLocal(s.memoryLifecycle.root, identity.VaultID, a)
	if err != nil {
		return nil, err
	}
	return &sourceGraph{store: s, provider: p, snapshots: map[string]source.SourceSnapshot{},
		closures: map[string][]sourceDependency{}, frozen: map[string]source.SourceSnapshot{}}, nil
}

func memoryGraphKey(ref memory.VersionRef) string {
	return ref.ProviderID + "\x00" + ref.RecordID + "\x00" + ref.Version + "\x00" + ref.ContentSHA256
}

func fullDependency(snapshot source.SourceSnapshot) sourceDependency {
	start, end := int64(0), int64(len(snapshot.Content))
	return sourceDependency{SourceRef: memory.SourceRef{VersionRef: snapshot.VersionRef, Path: snapshot.Path,
		Locator: memory.Locator{Kind: "byte", Start: &start, End: &end}}, ScopeID: snapshot.ScopeID}
}

func (g *sourceGraph) read(ctx context.Context, ref memory.SourceRef) (source.SourceSnapshot, error) {
	key := memoryGraphKey(ref.VersionRef)
	if cached, ok := g.snapshots[key]; ok {
		if ref.Path != "" && cached.Path != ref.Path {
			return source.SourceSnapshot{}, source.ErrMoved
		}
		return cached, nil
	}
	sourceLimit, byteLimit := 8192, 64<<20
	if g.sourceLimit > 0 {
		sourceLimit = g.sourceLimit
	}
	if g.byteLimit > 0 {
		byteLimit = g.byteLimit
	}
	if len(g.snapshots) >= sourceLimit || g.bytes >= byteLimit {
		return source.SourceSnapshot{}, source.ErrLimit
	}
	snapshot, err := g.provider.ReadVersion(ctx, ref)
	if err != nil {
		return source.SourceSnapshot{}, err
	}
	g.bytes += len(snapshot.Content)
	if g.bytes > byteLimit {
		return source.SourceSnapshot{}, source.ErrLimit
	}
	g.snapshots[memoryGraphKey(snapshot.VersionRef)] = snapshot
	return snapshot, nil
}

func (g *sourceGraph) walk(ctx context.Context, ref memory.SourceRef, stack map[string]bool) ([]sourceDependency, source.SourceSnapshot, error) {
	return g.walkRecord(ctx, ref, stack, false)
}

func (g *sourceGraph) walkRecord(ctx context.Context, ref memory.SourceRef, stack map[string]bool, historical bool) ([]sourceDependency, source.SourceSnapshot, error) {
	if g.depthLimit > 0 && len(stack) > g.depthLimit {
		return nil, source.SourceSnapshot{}, source.ErrLimit
	}
	id, err := memory.SourceID(ref.ProviderID, ref.RecordID)
	if err != nil || stack[id] || len(stack) >= 128 {
		return nil, source.SourceSnapshot{}, source.ErrIdentity
	}
	snapshot, err := g.read(ctx, ref)
	if historical && (errors.Is(err, source.ErrStale) || errors.Is(err, source.ErrDeleted)) && ref.Version != "" {
		var archive memory.RecordLink
		err = g.store.db.QueryRowContext(ctx, `SELECT s.provider_id,s.record_id FROM memory_revisions r
			JOIN memory_sources s ON s.path=r.archive_path AND s.provider_id=?
			WHERE r.source_id=? AND r.version=? AND r.content_sha256=?`, ref.ProviderID, id,
			ref.Version, ref.ContentSHA256).Scan(&archive.ProviderID, &archive.RecordID)
		if err != nil {
			return nil, source.SourceSnapshot{}, source.ErrStale
		}
		deps, wrapper, err := g.walkRecord(ctx, memory.SourceRef{VersionRef: memory.VersionRef{RecordLink: archive}}, stack, true)
		if err != nil {
			return nil, wrapper, err
		}
		r, err := memory.ParseRecord(wrapper.Content)
		if err != nil || r.RevisionOf == nil || *r.RevisionOf != ref.VersionRef ||
			fullChecksum(r.Body) != ref.ContentSHA256 {
			return nil, wrapper, source.ErrIdentity
		}
		logical := source.SourceSnapshot{VersionRef: ref.VersionRef, ScopeID: wrapper.ScopeID,
			Path: ref.Path, State: memory.Fresh, Content: r.Body}
		g.frozen[memoryGraphKey(logical.VersionRef)] = wrapper
		return deps, logical, nil
	}
	if err != nil {
		return nil, snapshot, err
	}
	key := memoryGraphKey(snapshot.VersionRef)
	if historical {
		key += "\x00historical"
	}
	if closure, ok := g.closures[key]; ok {
		for _, d := range closure {
			dependency, _ := memory.SourceID(d.ProviderID, d.RecordID)
			if stack[dependency] {
				return nil, snapshot, source.ErrIdentity
			}
		}
		return closure, snapshot, nil
	}
	stack[id] = true
	defer delete(stack, id)
	r, err := memory.ParseRecord(snapshot.Content)
	if err != nil {
		return nil, snapshot, source.ErrIdentity
	}
	result := []sourceDependency{fullDependency(snapshot)}
	refs := append([]memory.SourceRef{}, r.SourceRefs...)
	if r.Curation != nil {
		refs = append(refs, curationRefs(*r.Curation)...)
	}
	if r.RevisionOf != nil {
		historical = true
		if fullChecksum(r.Body) != r.RevisionOf.ContentSHA256 {
			return nil, snapshot, source.ErrIdentity
		}
		original, err := memory.ParseRecord(r.Body)
		if err != nil || string(original.RecordID) != r.RevisionOf.RecordID {
			return nil, snapshot, source.ErrIdentity
		}
		refs = append(refs, original.SourceRefs...)
	}
	for _, edge := range refs {
		child, actual, err := g.walkRecord(ctx, edge, stack, historical)
		if err != nil {
			return nil, snapshot, err
		}
		if edge.Locator.Kind != "" {
			slice, err := actual.Slice(edge.Locator)
			if err != nil {
				return nil, snapshot, err
			}
			locator := edge.Locator
			if wrapper, ok := g.frozen[memoryGraphKey(actual.VersionRef)]; ok {
				offset := int64(len(wrapper.Content) - len(actual.Content))
				start, end := offset+*slice.ByteRange.Start, offset+*slice.ByteRange.End
				actual, locator = wrapper, memory.Locator{Kind: "byte", Start: &start, End: &end}
			}
			child = append(append([]sourceDependency{}, child...), sourceDependency{SourceRef: memory.SourceRef{
				VersionRef: actual.VersionRef, Path: actual.Path, Locator: locator}, ScopeID: actual.ScopeID})
		}
		result, err = mergeSourceDependencies(result, child)
		if err != nil {
			return nil, snapshot, err
		}
	}
	g.closures[key] = result
	return result, snapshot, nil
}
