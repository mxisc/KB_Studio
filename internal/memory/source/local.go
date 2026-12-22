package source

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"strings"
	"unicode/utf8"

	"kbgo/internal/memory"
	"kbgo/internal/vault"
)

type local struct {
	root     vault.Root
	id       string
	registry Registry
}

func NewLocal(root vault.Root, vaultID memory.ID, registry Registry) (Provider, error) {
	if vaultID.Validate() != nil || root.Path() == "" || registry == nil {
		return nil, ErrInvalid
	}
	return &local{root: root, id: "local:" + string(vaultID), registry: registry}, nil
}

func (p *local) Capabilities() Capabilities {
	return Capabilities{ProviderID: p.id, Transport: "vault", Connected: true,
		ReadOnly: true, Version: "checksum-16", FullFingerprint: true,
		Locators: []string{"line", "byte", "section"}}
}

func (p *local) ReadVersion(ctx context.Context, ref memory.SourceRef) (SourceSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return failure(err), err
	}
	if !validRef(ref) {
		return failure(ErrInvalid), ErrInvalid
	}
	if ref.ProviderID != p.id {
		return failure(ErrForbidden), ErrForbidden
	}
	binding, err := p.registry.Resolve(ctx, ref.RecordLink)
	if err != nil {
		return failure(err), err
	}
	if binding.RecordLink != ref.RecordLink || binding.ScopeID.Validate() != nil ||
		!EligiblePath(binding.Path) {
		return failure(ErrForbidden), ErrForbidden
	}
	switch binding.Lifecycle {
	case memory.Deleted:
		return failure(ErrDeleted), ErrDeleted
	case memory.Quarantined, memory.IdentityConflict:
		return failure(ErrIdentity), ErrIdentity
	case memory.Current, memory.Moved:
	default:
		return failure(ErrUnknown), ErrUnknown
	}
	if ref.Path != "" && binding.Path != ref.Path {
		return failure(ErrMoved), ErrMoved
	}
	// The registered path, never a request-provided alias, is read.
	limit := int64(MaxSourceBytes)
	if strings.HasPrefix(strings.ToLower(binding.Path), vault.HistoryDirectory+"/") {
		limit += 1 << 20 // Wrapper metadata around an 8 MiB original.
	}
	data, err := p.root.ReadBounded(binding.Path, limit)
	if err != nil {
		switch {
		case errors.Is(err, fs.ErrNotExist):
			err = ErrMissing
		case errors.Is(err, fs.ErrPermission), errors.Is(err, vault.ErrUnsafePath):
			err = ErrForbidden
		case errors.Is(err, vault.ErrReadLimit):
			err = ErrLimit
		default:
			err = ErrUnknown // Do not return OS errors containing real paths.
		}
		return failure(err), err
	}
	metadata, err := vault.Parse(data)
	if err != nil || !utf8.Valid(data) || metadata.Extra["record_id"] != binding.RecordID {
		return failure(ErrIdentity), ErrIdentity
	}
	digest := sha256.Sum256(data)
	actual := SourceSnapshot{VersionRef: memory.VersionRef{RecordLink: binding.RecordLink,
		Version: vault.Checksum(data), ContentSHA256: hex.EncodeToString(digest[:])},
		Path: binding.Path, ScopeID: binding.ScopeID, State: memory.Fresh}
	expected := binding.VersionRef
	if ref.Version != "" {
		expected = ref.VersionRef
	}
	// No SQL transaction or Vault write lock spans file IO. Revalidate both
	// the registration and principal after the read, including Scope changes.
	current, err := p.registry.Resolve(ctx, ref.RecordLink)
	if err != nil {
		return failure(err), err
	}
	if current != binding {
		return failure(ErrStale), ErrStale
	}
	if err := p.registry.Validate(ctx); err != nil {
		return failure(err), err
	}
	if actual.Version != binding.Version || actual.ContentSHA256 != binding.ContentSHA256 ||
		actual.Version != expected.Version || actual.ContentSHA256 != expected.ContentSHA256 {
		actual.State = memory.Stale
		return actual, ErrStale
	}
	actual.Content = data
	return actual, nil
}

func (p *local) ReadSlice(ctx context.Context, ref memory.SourceRef, locator memory.Locator) (SourceSlice, error) {
	snapshot, err := p.ReadVersion(ctx, ref)
	if err != nil {
		return SourceSlice{SourceSnapshot: snapshot}, err
	}
	return snapshot.Slice(locator)
}
