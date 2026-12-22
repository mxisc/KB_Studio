// Package policy evaluates registered data boundaries. It performs no IO and
// trusts only the snapshot supplied by the store, never note frontmatter.
package policy

import (
	"errors"
	"path"
	"strings"
	"unicode"
	"unicode/utf8"

	"kbgo/internal/memory"
)

var (
	ErrForbidden = errors.New("authorization denied")
	ErrInvalid   = errors.New("invalid authorization policy")
	ErrStale     = errors.New("stale authorization revision")
)

var actions = []string{
	"read_note", "read_content", "list_directory", "search_notes", "build_context", "recent_activity",
	"write_note", "edit_note", "move_note", "delete_note",
	"memory.read", "source.register", "source.manage",
	"history.read", "rule.read", "rule.manage", "preference.manage",
}

func Actions() []string { return append([]string{}, actions...) }

func ValidAction(action string) bool {
	for _, candidate := range actions {
		if candidate == action {
			return true
		}
	}
	return false
}

// CanonicalPath accepts only Vault-relative, slash-separated paths. Dot
// segments are resolved before comparison; escaping or reserved paths fail.
// The caller must additionally enforce the Vault's filesystem/symlink guard.
func CanonicalPath(value string) (string, error) {
	if !utf8.ValidString(value) || len(value) > 1024 || strings.HasPrefix(value, "/") ||
		strings.ContainsAny(value, "\\:") {
		return "", ErrInvalid
	}
	depth := 0
	for _, part := range strings.Split(value, "/") {
		for _, c := range part {
			if unicode.IsControl(c) {
				return "", ErrInvalid
			}
		}
		switch part {
		case "", ".":
		case "..":
			depth--
			if depth < 0 {
				return "", ErrInvalid
			}
		default:
			if strings.EqualFold(part, ".git") || strings.EqualFold(part, ".obsidian") {
				return "", ErrInvalid
			}
			depth++
		}
	}
	value = path.Clean(value)
	if value == "." {
		value = ""
	}
	return value, nil
}

type Grant struct {
	PathPrefix string `json:"path_prefix"`
	Action     string `json:"action"`
	Effect     string `json:"effect"`
}

func (g Grant) Validate() error {
	prefix, err := CanonicalPath(g.PathPrefix)
	if err != nil || prefix != g.PathPrefix ||
		!ValidAction(g.Action) || g.Effect != "allow" && g.Effect != "deny" {
		return ErrInvalid
	}
	return nil
}

// Binding fixes a provider as well as an action/path boundary. Provider
// limits and token bindings contain allows only; role denies always win.
type Binding struct {
	ProviderID string `json:"provider_id"`
	Grant
}

func (b Binding) Validate() error {
	if b.Grant.Validate() != nil || b.Effect != "allow" {
		return ErrInvalid
	}
	return memory.ValidateProviderID(b.ProviderID)
}

type Provider struct {
	Registration memory.ProviderRegistration `json:"registration"`
	Enabled      bool                        `json:"enabled"`
	Limits       []Binding                   `json:"limits"`
}

func (p Provider) Validate() error {
	if p.Registration.Validate() != nil || p.Limits == nil || len(p.Limits) > 4096 {
		return ErrInvalid
	}
	for _, limit := range p.Limits {
		if limit.Validate() != nil || limit.ProviderID != p.Registration.ProviderID {
			return ErrInvalid
		}
		// Home writes require a line-specific protocol operation, not raw file
		// permission. Publishing must use that protocol; broad central grants fail.
		if limit.ProviderID == "central" && !withinPath(limit.PathPrefix, "NOTES/项目/KB Studio") &&
			!(limit.PathPrefix == "README.md" && (limit.Action == "read_note" || limit.Action == "read_content")) {
			return ErrInvalid
		}
	}
	return nil
}

type Resource struct {
	ProviderID string
	ScopeID    memory.ID
	Path       string
	History    bool
	Rule       bool
	Preference bool
}

type Request struct {
	Action    string
	Scopes    []memory.ID
	Resources []Resource // Target and complete leaf-source closure, from trusted metadata.
}

type Snapshot struct {
	Scopes    map[memory.ID]memory.Scope
	Grants    []Grant
	Providers map[string]Provider
	Allowed   []string
	Bindings  []Binding
}

// WithinScope follows only registered parents. Corrupt or cyclic trees fail
// closed, including cases where the ancestor appears before a later cycle.
func WithinScope(scopes map[memory.ID]memory.Scope, scope, ancestor memory.ID, descendants bool) bool {
	matched := false
	seen := make(map[memory.ID]bool)
	for current := scope; current != ""; {
		s, ok := scopes[current]
		if !ok || seen[current] || s.ID != current || s.Validate() != nil {
			return false
		}
		seen[current] = true
		if current == ancestor && (current == scope || descendants) {
			matched = true
		}
		current = s.ParentID
	}
	return matched
}

func withinPath(value, prefix string) bool {
	return prefix == "" || value == prefix || strings.HasPrefix(value, prefix+"/")
}

func match(g Grant, r Resource, action string, withPath bool) bool {
	return g.Action == action &&
		(!withPath || withinPath(r.Path, g.PathPrefix))
}

func roleAllows(s Snapshot, r Resource, action string, withPath bool) bool {
	allow := false
	for _, grant := range s.Grants {
		if grant.Validate() != nil {
			return false
		}
		if match(grant, r, action, withPath) {
			if grant.Effect == "deny" {
				// A path deny does not deny the entire query scope. Each
				// returned resource is still checked against that deny.
				if withPath || grant.PathPrefix == "" {
					return false
				}
			} else {
				allow = true
			}
		}
	}
	return allow
}

func bindingsAllow(bindings []Binding, r Resource, action string, withPath bool) bool {
	allow := false
	for _, binding := range bindings {
		if binding.Validate() != nil {
			return false
		}
		if binding.ProviderID == r.ProviderID && match(binding.Grant, r, action, withPath) {
			allow = true
		}
	}
	return allow
}

func providerAllows(s Snapshot, r Resource, action string, withPath bool) bool {
	provider, ok := s.Providers[r.ProviderID]
	if !ok || !provider.Enabled || provider.Validate() != nil {
		return false
	}
	allowed := false
	for _, id := range s.Allowed {
		allowed = allowed || id == r.ProviderID
	}
	return allowed && bindingsAllow(provider.Limits, r, action, withPath)
}

func permits(s Snapshot, r Resource, action string, withPath bool) bool {
	return roleAllows(s, r, action, withPath) && providerAllows(s, r, action, withPath) &&
		bindingsAllow(s.Bindings, r, action, withPath)
}

func Authorize(s Snapshot, request Request) error {
	if !ValidAction(request.Action) || len(request.Resources) == 0 || len(request.Resources) > 8192 {
		return ErrForbidden
	}
	// Scopes select classifications only. Access is determined independently
	// by the role, provider, token and path boundaries of every resource.
	for _, resource := range request.Resources {
		canonical, err := CanonicalPath(resource.Path)
		if err != nil || !permits(s, Resource{ProviderID: resource.ProviderID, ScopeID: resource.ScopeID, Path: canonical}, request.Action, true) {
			return ErrForbidden
		}
		if len(request.Scopes) > 0 {
			selected := false
			for _, scope := range request.Scopes {
				selected = selected || WithinScope(s.Scopes, resource.ScopeID, scope, true)
			}
			if !selected {
				return ErrForbidden
			}
		}
		r := resource
		r.Path = canonical
		if r.History && !permits(s, r, "history.read", true) {
			return ErrForbidden
		}
		if r.Rule {
			action := "rule.manage"
			if r.Preference {
				action = "preference.manage"
			}
			switch request.Action {
			case "read_note", "read_content", "list_directory", "search_notes", "build_context", "recent_activity",
				"memory.read", "history.read", "rule.read":
				action = "rule.read"
			}
			if !permits(s, r, action, true) {
				return ErrForbidden
			}
		}
	}
	return nil
}

// CompiledSnapshot pre-validates and indexes a Snapshot so per-resource checks
// avoid repeated JSON/provider validation and linear scans.
type CompiledSnapshot struct {
	scopes         map[memory.ID]memory.Scope
	roleAllows     map[string][]string
	roleDenies     map[string][]string
	providerAllows map[string]map[string][]string
	bindingAllows  map[string]map[string][]string
}

func (s Snapshot) Compile() (*CompiledSnapshot, error) {
	c := &CompiledSnapshot{
		scopes:         s.Scopes,
		roleAllows:     make(map[string][]string),
		roleDenies:     make(map[string][]string),
		providerAllows: make(map[string]map[string][]string),
		bindingAllows:  make(map[string]map[string][]string),
	}
	for _, grant := range s.Grants {
		if grant.Validate() != nil {
			return nil, ErrInvalid
		}
		if grant.Effect == "deny" {
			c.roleDenies[grant.Action] = append(c.roleDenies[grant.Action], grant.PathPrefix)
		} else {
			c.roleAllows[grant.Action] = append(c.roleAllows[grant.Action], grant.PathPrefix)
		}
	}
	allowed := make(map[string]bool, len(s.Allowed))
	for _, id := range s.Allowed {
		allowed[id] = true
	}
	for id, provider := range s.Providers {
		if provider.Validate() != nil {
			return nil, ErrInvalid
		}
		if !provider.Enabled || !allowed[id] {
			continue
		}
		byAction := make(map[string][]string)
		for _, limit := range provider.Limits {
			byAction[limit.Action] = append(byAction[limit.Action], limit.PathPrefix)
		}
		c.providerAllows[id] = byAction
	}
	for _, binding := range s.Bindings {
		if binding.Validate() != nil {
			return nil, ErrInvalid
		}
		byAction := c.bindingAllows[binding.ProviderID]
		if byAction == nil {
			byAction = make(map[string][]string)
			c.bindingAllows[binding.ProviderID] = byAction
		}
		byAction[binding.Action] = append(byAction[binding.Action], binding.PathPrefix)
	}
	return c, nil
}

func matchPrefixes(prefixes []string, path string) bool {
	for _, prefix := range prefixes {
		if withinPath(path, prefix) {
			return true
		}
	}
	return false
}

func (c *CompiledSnapshot) permits(providerID, path, action string) bool {
	if !matchPrefixes(c.roleAllows[action], path) || matchPrefixes(c.roleDenies[action], path) {
		return false
	}
	pActions := c.providerAllows[providerID]
	if pActions == nil || !matchPrefixes(pActions[action], path) {
		return false
	}
	bActions := c.bindingAllows[providerID]
	return bActions != nil && matchPrefixes(bActions[action], path)
}

func (c *CompiledSnapshot) Authorize(request Request) error {
	if c == nil || !ValidAction(request.Action) || len(request.Resources) == 0 || len(request.Resources) > 8192 {
		return ErrForbidden
	}
	for _, resource := range request.Resources {
		canonical, err := CanonicalPath(resource.Path)
		if err != nil || !c.permits(resource.ProviderID, canonical, request.Action) {
			return ErrForbidden
		}
		if len(request.Scopes) > 0 {
			selected := false
			for _, scope := range request.Scopes {
				selected = selected || WithinScope(c.scopes, resource.ScopeID, scope, true)
			}
			if !selected {
				return ErrForbidden
			}
		}
		if resource.History && !c.permits(resource.ProviderID, canonical, "history.read") {
			return ErrForbidden
		}
		if resource.Rule {
			action := "rule.manage"
			if resource.Preference {
				action = "preference.manage"
			}
			switch request.Action {
			case "read_note", "read_content", "list_directory", "search_notes", "build_context", "recent_activity",
				"memory.read", "history.read", "rule.read":
				action = "rule.read"
			}
			if !c.permits(resource.ProviderID, canonical, action) {
				return ErrForbidden
			}
		}
	}
	return nil
}
