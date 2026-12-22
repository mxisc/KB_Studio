package source

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"

	"kbgo/internal/memory"
)

const maxAssemblySources = 128

// Assembly holds the complete, server-resolved leaf closure.
// Validate must succeed after rendering and before any
// bytes are delivered. These are verified read snapshots, not an atomic
// multi-file filesystem snapshot.
type Assembly struct {
	providers map[string]Provider
	refs      []memory.SourceRef
	snapshots []SourceSnapshot
}

func ReadSet(ctx context.Context, providers map[string]Provider, refs []memory.SourceRef) (*Assembly, error) {
	if len(refs) == 0 || len(refs) > maxAssemblySources {
		return nil, ErrLimit
	}
	a := &Assembly{providers: map[string]Provider{}}
	seen := map[string]memory.SourceRef{}
	total := 0
	for _, ref := range refs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !validRef(ref) {
			return nil, ErrInvalid
		}
		id, _ := memory.SourceID(ref.ProviderID, ref.RecordID)
		if previous, ok := seen[id]; ok {
			if ref.Version != previous.Version || ref.ContentSHA256 != previous.ContentSHA256 ||
				ref.Path != previous.Path {
				return nil, ErrStale
			}
			continue // Different locators on the same leaf share one full snapshot.
		}
		seen[id] = ref
		provider := providers[ref.ProviderID]
		if provider == nil {
			return nil, ErrUnknown
		}
		snapshot, err := provider.ReadVersion(ctx, ref)
		if err != nil {
			return nil, err
		}
		if snapshot.State != memory.Fresh || snapshot.RecordLink != ref.RecordLink ||
			snapshot.ScopeID.Validate() != nil || len(snapshot.Content) > MaxSourceBytes ||
			!validRef(memory.SourceRef{VersionRef: snapshot.VersionRef, Path: snapshot.Path}) ||
			snapshot.Version == "" {
			return nil, ErrUnknown
		}
		if fmt.Sprintf("%x", sha256.Sum256(snapshot.Content)) != snapshot.ContentSHA256 {
			return nil, ErrUnknown
		}
		if ref.Version != "" && (snapshot.Version != ref.Version || snapshot.ContentSHA256 != ref.ContentSHA256) ||
			ref.Path != "" && ref.Path != snapshot.Path {
			return nil, ErrStale
		}
		total += len(snapshot.Content)
		if total > MaxSourceBytes {
			return nil, ErrLimit
		}
		a.providers[ref.ProviderID] = provider
		// Pin the actual version even when the initial request asked for latest.
		a.refs = append(a.refs, memory.SourceRef{VersionRef: snapshot.VersionRef, Path: snapshot.Path})
		snapshot.Content = bytes.Clone(snapshot.Content)
		a.snapshots = append(a.snapshots, snapshot)
	}
	return a, nil
}

func (a *Assembly) Validate(ctx context.Context) error {
	if a == nil || len(a.refs) == 0 {
		return ErrInvalid
	}
	for i, ref := range a.refs {
		current, err := a.providers[ref.ProviderID].ReadVersion(ctx, ref)
		if err != nil {
			return err
		}
		before := a.snapshots[i]
		if current.State != memory.Fresh || current.VersionRef != before.VersionRef ||
			current.Path != before.Path || current.ScopeID != before.ScopeID ||
			!bytes.Equal(current.Content, before.Content) {
			return ErrStale
		}
	}
	return ctx.Err()
}
