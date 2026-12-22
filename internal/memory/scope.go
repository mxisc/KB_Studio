package memory

import (
	"fmt"
	"strings"
)

type ScopeKey string

func (s ScopeKey) Validate() error {
	if s == "global" {
		return nil
	}
	kind, slug, ok := strings.Cut(string(s), ":")
	if !ok || !validSlug(slug) || (kind != "project" && kind != "device" && kind != "service") {
		return fmt.Errorf("invalid scope key")
	}
	return nil
}

// CentralScope translates syntax only. It neither registers nor grants scope.
func (s ScopeKey) CentralScope() (string, error) {
	if err := s.Validate(); err != nil {
		return "", err
	}
	if s == "global" {
		return "global", nil
	}
	kind, slug, _ := strings.Cut(string(s), ":")
	if kind == "project" {
		kind = "repo"
	}
	return kind + "/" + slug, nil
}

func ScopeFromCentral(external string) (ScopeKey, error) {
	if external == "global" {
		return "global", nil
	}
	kind, slug, ok := strings.Cut(external, "/")
	if !ok || (kind != "repo" && kind != "device" && kind != "service") {
		return "", fmt.Errorf("invalid central scope")
	}
	if kind == "repo" {
		kind = "project"
	}
	key := ScopeKey(kind + ":" + slug)
	return key, key.Validate()
}

type Scope struct {
	ID       ID       `json:"scope_id"`
	Key      ScopeKey `json:"scope_key"`
	Name     string   `json:"name"`
	ParentID ID       `json:"parent_id,omitempty"`
}

func (s Scope) Validate() error {
	if err := s.ID.Validate(); err != nil {
		return err
	}
	if err := s.Key.Validate(); err != nil {
		return err
	}
	if !validText(s.Name, 256) {
		return fmt.Errorf("invalid scope name")
	}
	if s.ParentID != "" {
		if err := s.ParentID.Validate(); err != nil {
			return err
		}
		if s.ParentID == s.ID {
			return fmt.Errorf("scope cannot parent itself")
		}
	}
	return nil // Existence, uniqueness and graph cycles belong to registration.
}

type Topic struct {
	ID      ID     `json:"topic_id"`
	ScopeID ID     `json:"scope_id"`
	Name    string `json:"name"`
}

type ProviderRegistration struct {
	ProviderID      string         `json:"provider_id"`
	VaultID         ID             `json:"vault_id,omitempty"`
	ExternalProject string         `json:"external_project,omitempty"`
	CredentialRef   *CredentialRef `json:"credential_ref,omitempty"`
	Registration    Registration   `json:"registration"`
}

func (p ProviderRegistration) Validate() error {
	if err := validateProviderID(p.ProviderID); err != nil {
		return err
	}
	switch {
	case strings.HasPrefix(p.ProviderID, "local:"):
		if err := p.VaultID.Validate(); err != nil {
			return err
		}
		if p.ProviderID != "local:"+string(p.VaultID) || p.ExternalProject != "" || p.CredentialRef != nil {
			return fmt.Errorf("local provider must match vault identity")
		}
	case p.ProviderID == "central":
		if p.VaultID != "" || p.ExternalProject != "central" {
			return fmt.Errorf("central provider must use project central")
		}
		if p.CredentialRef != nil && p.CredentialRef.Kind != "env" {
			return fmt.Errorf("central credentials must reference an environment variable")
		}
	default:
		if p.VaultID != "" || !validText(p.ExternalProject, 256) {
			return fmt.Errorf("external provider requires an external project")
		}
	}
	if p.CredentialRef != nil {
		if err := p.CredentialRef.Validate(); err != nil {
			return err
		}
	}
	return p.Registration.Validate()
}

type ScopeBinding struct {
	ProviderID    string       `json:"provider_id"`
	ExternalScope string       `json:"external_scope"`
	ScopeID       ID           `json:"scope_id"`
	Registration  Registration `json:"registration"`
}

// Validate checks an explicit binding against its destination, without lookup.
func (b ScopeBinding) Validate(scope Scope) error {
	if err := scope.Validate(); err != nil {
		return err
	}
	if err := validateProviderID(b.ProviderID); err != nil {
		return err
	}
	if b.ScopeID != scope.ID || !validText(b.ExternalScope, 256) {
		return fmt.Errorf("invalid scope binding")
	}
	if b.ProviderID == "central" {
		key, err := ScopeFromCentral(b.ExternalScope)
		if err != nil || key != scope.Key {
			return fmt.Errorf("central scope mapping mismatch")
		}
	}
	return b.Registration.Validate()
}

func validateProviderID(s string) error {
	if s == "central" {
		return nil
	}
	if strings.HasPrefix(s, "local:") {
		return ID(strings.TrimPrefix(s, "local:")).Validate()
	}
	if strings.HasPrefix(s, "external:") && validSlug(strings.TrimPrefix(s, "external:")) {
		return nil
	}
	return fmt.Errorf("invalid provider ID")
}
