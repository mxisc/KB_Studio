package memory

import (
	"fmt"
	"sort"
	"unicode/utf8"
)

type EndpointRef struct {
	EndpointID ID    `json:"endpoint_id"`
	Revision   int64 `json:"revision"`
}

func (r EndpointRef) Validate() error {
	if err := r.EndpointID.Validate(); err != nil {
		return err
	}
	if r.Revision <= 0 {
		return fmt.Errorf("endpoint revision must be positive")
	}
	return nil
}

type TokenizerSpec struct {
	Kind            string       `json:"kind"`
	Implementation  string       `json:"implementation"`
	Version         string       `json:"version"`
	Encoding        string       `json:"encoding"`
	ResourcesSHA256 string       `json:"resources_sha256"`
	SpecialPolicy   string       `json:"special_policy"`
	AllowedSpecials []string     `json:"allowed_specials,omitempty"`
	AddBOS          bool         `json:"add_bos"`
	AddEOS          bool         `json:"add_eos"`
	Endpoint        *EndpointRef `json:"endpoint,omitempty"`
	ServiceVersion  string       `json:"service_version,omitempty"`
}

func (t TokenizerSpec) Validate() error {
	if err := enum(t.Kind, "pure-go", "http"); err != nil {
		return err
	}
	if !validText(t.Implementation, 256) || !validText(t.Version, 256) ||
		!validText(t.Encoding, 256) || !validDigest(t.ResourcesSHA256) {
		return fmt.Errorf("tokenizer requires pinned implementation, encoding and resources")
	}
	if err := enum(t.SpecialPolicy, "literal", "reject", "allow-listed"); err != nil {
		return err
	}
	if t.SpecialPolicy != "allow-listed" && len(t.AllowedSpecials) != 0 {
		return fmt.Errorf("special token list requires allow-listed policy")
	}
	if err := validateStrings(t.AllowedSpecials, t.SpecialPolicy == "allow-listed"); err != nil {
		return err
	}
	if t.Kind == "pure-go" {
		if t.Endpoint != nil || t.ServiceVersion != "" {
			return fmt.Errorf("local tokenizer cannot have an HTTP endpoint")
		}
	} else {
		if t.Endpoint == nil || !validText(t.ServiceVersion, 256) {
			return fmt.Errorf("HTTP tokenizer requires endpoint and service version")
		}
		return t.Endpoint.Validate()
	}
	return nil
}

type RenderingSpec struct {
	TemplateVersion string `json:"template_version"`
	TemplateSHA256  string `json:"template_sha256"`
	CountScope      string `json:"count_scope"`
	AppendSeparator string `json:"append_separator"`
}

func (r RenderingSpec) Validate() error {
	if !validText(r.TemplateVersion, 256) || !validDigest(r.TemplateSHA256) ||
		!utf8.ValidString(r.AppendSeparator) || len(r.AppendSeparator) > 4096 {
		return fmt.Errorf("invalid rendering template")
	}
	return enum(r.CountScope, "service-block", "tool-message", "full-request")
}

type ModelProfile struct {
	ProfileID     ID                `json:"profile_id"`
	Name          string            `json:"name"`
	ModelID       string            `json:"model_id"`
	ModelRevision string            `json:"model_revision"`
	ContextWindow int64             `json:"context_window"`
	Tokenizer     TokenizerSpec     `json:"tokenizer"`
	Rendering     RenderingSpec     `json:"rendering"`
	State         RegistrationState `json:"state"`
	ValidationRef *VersionRef       `json:"validation_ref,omitempty"`
	Registration  Registration      `json:"registration"`
}

func (p ModelProfile) Validate() error {
	if err := p.ProfileID.Validate(); err != nil {
		return err
	}
	if !validText(p.Name, 256) || !validText(p.ModelID, 256) ||
		!validText(p.ModelRevision, 256) || p.ContextWindow <= 0 {
		return fmt.Errorf("profile requires model revision and positive context window")
	}
	if err := p.State.Validate(); err != nil {
		return err
	}
	if err := p.Tokenizer.Validate(); err != nil {
		return err
	}
	if err := p.Rendering.Validate(); err != nil {
		return err
	}
	if p.State == Active && p.ValidationRef == nil {
		return fmt.Errorf("active profile requires a compatibility validation reference")
	}
	if p.ValidationRef != nil {
		if err := validateVersionRef(*p.ValidationRef); err != nil {
			return err
		}
	}
	return p.Registration.Validate()
}

// Fingerprint covers counting behavior. Names and registration IDs can change
// without changing it. A fingerprint is not proof of tokenizer compatibility.
func (p ModelProfile) Fingerprint() (string, error) {
	if err := p.Validate(); err != nil {
		return "", err
	}
	t := p.Tokenizer
	t.AllowedSpecials = append([]string(nil), t.AllowedSpecials...)
	sort.Strings(t.AllowedSpecials) // A set, unlike ordered claim steps.
	return digestJSON("", struct {
		Format        string        `json:"format"`
		ModelID       string        `json:"model_id"`
		ModelRevision string        `json:"model_revision"`
		ContextWindow int64         `json:"context_window"`
		Tokenizer     TokenizerSpec `json:"tokenizer"`
		Rendering     RenderingSpec `json:"rendering"`
	}{canonicalVersion + "/profile-v1", p.ModelID, p.ModelRevision, p.ContextWindow, t, p.Rendering})
}

type DeliveryMode string

const (
	Replace DeliveryMode = "replace"
	Append  DeliveryMode = "append"
)

type HostCapabilities struct {
	Replace          bool `json:"replace"`
	Append           bool `json:"append"`
	FullRequestCount bool `json:"full_request_count"`
	Invalidation     bool `json:"invalidation"`
	HideControl      bool `json:"hide_control"`
	SeparateRules    bool `json:"separate_rules"`
}

type ProfileBinding struct {
	ProfileID   ID     `json:"profile_id"`
	Fingerprint string `json:"fingerprint"`
}

type HostRegistration struct {
	HostID         ID                `json:"host_id"`
	ClientID       string            `json:"client_id"`
	Profiles       []ProfileBinding  `json:"profile_bindings"`
	Capabilities   HostCapabilities  `json:"capabilities"`
	RulePlacements []string          `json:"rule_placements,omitempty"`
	State          RegistrationState `json:"state"`
	Registration   Registration      `json:"registration"`
}

func (h HostRegistration) Validate() error {
	if err := h.HostID.Validate(); err != nil {
		return err
	}
	if !validText(h.ClientID, 256) || len(h.Profiles) == 0 {
		return fmt.Errorf("host requires client and profile bindings")
	}
	if err := h.State.Validate(); err != nil {
		return err
	}
	seen := make(map[ID]bool)
	for _, binding := range h.Profiles {
		if err := binding.ProfileID.Validate(); err != nil {
			return err
		}
		if seen[binding.ProfileID] || !validDigest(binding.Fingerprint) {
			return fmt.Errorf("invalid or duplicate profile binding")
		}
		seen[binding.ProfileID] = true
	}
	if h.Capabilities.Replace && !h.Capabilities.Invalidation {
		return fmt.Errorf("replace requires invalidation cleanup")
	}
	if h.Capabilities.SeparateRules != (len(h.RulePlacements) > 0) {
		return fmt.Errorf("rule capability and placements must agree")
	}
	if err := validateStrings(h.RulePlacements, false); err != nil {
		return err
	}
	for _, placement := range h.RulePlacements {
		if err := enum(placement, "system", "developer", "user"); err != nil {
			return err
		}
	}
	return h.Registration.Validate()
}

// Compatible checks configuration only. The runtime must load an authenticated
// registration and validate its claims; request self-reports are not inputs.
func (h HostRegistration) Compatible(p ModelProfile, mode DeliveryMode) error {
	if err := h.Validate(); err != nil {
		return err
	}
	if err := p.Validate(); err != nil {
		return err
	}
	if h.State != Active || p.State != Active {
		return fmt.Errorf("host and profile must be active")
	}
	fingerprint, err := p.Fingerprint()
	if err != nil {
		return err
	}
	bound := false
	for _, b := range h.Profiles {
		if b.ProfileID == p.ProfileID && b.Fingerprint == fingerprint {
			bound = true
		}
	}
	if !bound {
		return fmt.Errorf("MODEL_PROFILE_MISMATCH")
	}
	if mode == Replace {
		if !h.Capabilities.Replace || !h.Capabilities.Invalidation {
			return fmt.Errorf("host cannot replace and invalidate memory")
		}
	} else if mode == Append {
		if !h.Capabilities.Append {
			return fmt.Errorf("host cannot append memory")
		}
	} else {
		return fmt.Errorf("invalid delivery mode")
	}
	if p.Rendering.CountScope == "service-block" && !h.Capabilities.HideControl {
		return fmt.Errorf("visible control data requires a wrapping-aware profile")
	}
	if p.Rendering.CountScope == "full-request" && !h.Capabilities.FullRequestCount {
		return fmt.Errorf("profile requires full request counting capability")
	}
	return nil
}
