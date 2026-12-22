package memory

import (
	"fmt"
	"net/url"
	"strings"
)

type CredentialRef struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
}

func (r CredentialRef) Validate() error {
	if err := enum(r.Kind, "env", "secret"); err != nil {
		return err
	}
	if len(r.Name) == 0 || len(r.Name) > 128 {
		return fmt.Errorf("invalid credential reference")
	}
	for i, c := range r.Name {
		letter := c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c == '_'
		if !letter && !(i > 0 && c >= '0' && c <= '9') {
			return fmt.Errorf("credential reference must be a name, not a secret value")
		}
	}
	return nil
}

type Endpoint struct {
	EndpointID    ID                `json:"endpoint_id"`
	URL           string            `json:"url"`
	CredentialRef *CredentialRef    `json:"credential_ref,omitempty"`
	State         RegistrationState `json:"state"`
	Registration  Registration      `json:"registration"`
}

func (e Endpoint) Validate() error {
	if err := e.EndpointID.Validate(); err != nil {
		return err
	}
	if !validText(e.URL, 2048) || strings.Contains(e.URL, "\\") {
		return fmt.Errorf("invalid endpoint URL")
	}
	u, err := url.Parse(e.URL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" ||
		u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return fmt.Errorf("endpoint must be HTTP(S) without URL credentials, query or fragment")
	}
	if e.CredentialRef != nil {
		if err := e.CredentialRef.Validate(); err != nil {
			return err
		}
	}
	if err := e.State.Validate(); err != nil {
		return err
	}
	return e.Registration.Validate()
}

// EgressPolicy is deny by default. It is not a runtime authorization decision.
type EgressPolicy struct {
	PolicyID               ID            `json:"policy_id"`
	ScopeID                ID            `json:"scope_id"`
	IncludeDescendants     bool          `json:"include_descendants"`
	Mode                   string        `json:"mode,omitempty"`
	EndpointRefs           []EndpointRef `json:"endpoint_refs,omitempty"`
	Purposes               []string      `json:"purposes,omitempty"`
	LocalTokenizerRequired bool          `json:"local_tokenizer_required"`
	Registration           Registration  `json:"registration"`
}

func (p EgressPolicy) Validate() error {
	for _, id := range []ID{p.PolicyID, p.ScopeID} {
		if err := id.Validate(); err != nil {
			return err
		}
	}
	mode := p.Mode
	if mode == "" {
		mode = "deny"
	}
	if err := enum(mode, "deny", "allow"); err != nil {
		return err
	}
	if mode == "deny" {
		if len(p.EndpointRefs) > 0 || len(p.Purposes) > 0 {
			return fmt.Errorf("deny policy cannot contain allow entries")
		}
	} else {
		if len(p.EndpointRefs) == 0 {
			return fmt.Errorf("allow policy requires fixed endpoints")
		}
		if err := validateStrings(p.Purposes, true); err != nil {
			return err
		}
		for _, purpose := range p.Purposes {
			if err := enum(purpose, "embedding", "tokenizer"); err != nil {
				return err
			}
			if purpose == "tokenizer" && p.LocalTokenizerRequired {
				return fmt.Errorf("local tokenizer requirement forbids tokenizer egress")
			}
		}
		seen := make(map[ID]bool)
		for _, ref := range p.EndpointRefs {
			if err := ref.Validate(); err != nil {
				return err
			}
			if seen[ref.EndpointID] {
				return fmt.Errorf("duplicate egress endpoint")
			}
			seen[ref.EndpointID] = true
		}
	}
	return p.Registration.Validate()
}
