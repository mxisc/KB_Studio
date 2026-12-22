// Package source reads registered, versioned evidence. It never registers
// knowledge, grants permissions, writes files, or discovers remote endpoints.
package source

import (
	"context"
	"errors"
	"strings"

	"kbgo/internal/memory"
	"kbgo/internal/memory/policy"
	"kbgo/internal/vault"
)

var (
	ErrInvalid     = errors.New("invalid source reference")
	ErrStale       = errors.New("source version changed")
	ErrUnknown     = errors.New("source unavailable")
	ErrMissing     = errors.New("source missing")
	ErrForbidden   = errors.New("source access denied")
	ErrDeleted     = errors.New("source deleted")
	ErrIdentity    = errors.New("source identity conflict")
	ErrMoved       = errors.New("source path moved")
	ErrLocator     = errors.New("invalid source locator")
	ErrUnsupported = errors.New("source locator unsupported")
	ErrLimit       = errors.New("source read limit exceeded")
)

const MaxSourceBytes = 8 << 20

type Capabilities struct {
	ProviderID      string   `json:"provider_id"`
	ExternalProject string   `json:"external_project,omitempty"`
	Transport       string   `json:"transport"`
	Connected       bool     `json:"connected"`
	ReadOnly        bool     `json:"read_only"`
	Version         string   `json:"version"`
	FullFingerprint bool     `json:"full_fingerprint"`
	Locators        []string `json:"locators"`
}

type SourceSnapshot struct {
	memory.VersionRef
	Path    string                `json:"path,omitempty"`
	ScopeID memory.ID             `json:"scope_id"`
	State   memory.FreshnessState `json:"fresh_state"`
	Content []byte                `json:"-"`
}

// Slice locates bytes inside an already version-checked snapshot. It also
// supports embedded immutable history bytes without re-reading a newer file.
func (s SourceSnapshot) Slice(locator memory.Locator) (SourceSlice, error) {
	content, err := locate(s.Content, locator)
	if err != nil {
		return SourceSlice{}, err
	}
	start, end, _ := locateRange(s.Content, locator)
	s.Content = content
	return SourceSlice{SourceSnapshot: s, Locator: cloneLocator(locator),
		ByteRange: memory.Locator{Kind: "byte", Start: &start, End: &end}}, nil
}

type SourceSlice struct {
	SourceSnapshot
	Locator   memory.Locator `json:"locator"`
	ByteRange memory.Locator `json:"byte_range"`
}

type Provider interface {
	ReadVersion(context.Context, memory.SourceRef) (SourceSnapshot, error)
	ReadSlice(context.Context, memory.SourceRef, memory.Locator) (SourceSlice, error)
	Capabilities() Capabilities
}

// Binding is supplied only by a controlled registry, never request metadata.
// Version is the last registered observation, not a fresh filesystem read.
type Binding struct {
	memory.VersionRef
	Path      string
	ScopeID   memory.ID
	Lifecycle memory.LifecycleState
}

// Registry pins the transport-verified principal and authorization revision.
// Resolve must authorize the registered resource before disclosing it.
type Registry interface {
	Resolve(context.Context, memory.RecordLink) (Binding, error)
	Validate(context.Context) error
}

// EligiblePath excludes display imports and derived export trees even when
// their files carry convincing L5 metadata. No directory grants admission.
func EligiblePath(value string) bool {
	if vault.IsProtocolPath(value) {
		return false
	}
	canonical, err := policy.CanonicalPath(value)
	if err != nil || canonical == "" || canonical != value {
		return false
	}
	for _, part := range strings.Split(canonical, "/") {
		if strings.EqualFold(part, "central") || strings.EqualFold(part, "exports") ||
			strings.EqualFold(part, "_exports") || strings.HasPrefix(part, ".tmp-") {
			return false
		}
	}
	return true
}

func validRef(ref memory.SourceRef) bool {
	if _, err := memory.SourceID(ref.ProviderID, ref.RecordID); err != nil {
		return false
	}
	if ref.Path != "" {
		canonical, err := policy.CanonicalPath(ref.Path)
		if err != nil || canonical != ref.Path || canonical == "" {
			return false
		}
	}
	if ref.Version == "" && ref.ContentSHA256 == "" {
		return true // Read latest registered version; assembly subsequently pins it.
	}
	if ref.Version == "" || len(ref.Version) > 256 || len(ref.ContentSHA256) != 64 {
		return false
	}
	for _, c := range ref.ContentSHA256 {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return false
		}
	}
	return true
}

func failure(err error) SourceSnapshot {
	state := memory.Unknown
	switch {
	case errors.Is(err, ErrForbidden), errors.Is(err, ErrIdentity):
		state = memory.Forbidden
	case errors.Is(err, ErrMissing):
		state = memory.Missing
	case errors.Is(err, ErrDeleted):
		state = memory.SourceDeleted
	case errors.Is(err, ErrStale), errors.Is(err, ErrMoved):
		state = memory.Stale
	}
	return SourceSnapshot{State: state}
}
