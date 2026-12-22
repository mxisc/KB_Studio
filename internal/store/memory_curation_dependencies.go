package store

import (
	"context"
	"database/sql"
	"errors"
	"sort"

	"kbgo/internal/memory"
	"kbgo/internal/memory/policy"
	"kbgo/internal/memory/source"
)

func curationRefs(c memory.Curation) []memory.SourceRef {
	return append([]memory.SourceRef{{VersionRef: c.Target}}, c.Evidence...)
}

func mustSourceID(link memory.RecordLink) string {
	id, _ := memory.SourceID(link.ProviderID, link.RecordID)
	return id
}

// SQL metadata supplies dependency edges, never evidence truth. File reads
// happen before acceptance and again on use; this closure lets a later source
// event invalidate controls whose immediate evidence file did not change.
func curationDependencyRefs(ctx context.Context, q memorySQL, roots []memory.SourceRef) ([]memory.SourceRef, error) {
	refs := map[string]memory.SourceRef{}
	var visit func(memory.SourceRef, int) error
	visit = func(ref memory.SourceRef, depth int) error {
		id := mustSourceID(ref.RecordLink)
		if depth >= 128 || len(refs) >= 8192 || id == "" {
			return source.ErrLimit
		}
		if previous, exists := refs[id]; exists {
			if previous.VersionRef != ref.VersionRef {
				return source.ErrStale
			}
			return nil
		}
		refs[id] = ref
		var raw string
		err := q.QueryRowContext(ctx, "SELECT metadata_json FROM memory_sources WHERE source_id=? AND version=? AND content_sha256=?",
			id, ref.Version, ref.ContentSHA256).Scan(&raw)
		if errors.Is(err, sql.ErrNoRows) {
			return nil // Preserve the missing/stale binding for state validation.
		}
		if err != nil {
			return err
		}
		var record memory.Record
		if decodePolicyJSON(raw, &record) != nil {
			return policy.ErrInvalid
		}
		children := append([]memory.SourceRef{}, record.SourceRefs...)
		if record.Curation != nil {
			children = append(children, curationRefs(*record.Curation)...)
		}
		for _, child := range children {
			if err := visit(child, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	for _, ref := range roots {
		if err := visit(ref, 0); err != nil {
			return nil, err
		}
	}
	ids := []string{}
	for id := range refs {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	result := []memory.SourceRef{}
	for _, id := range ids {
		result = append(result, refs[id])
	}
	return result, nil
}
