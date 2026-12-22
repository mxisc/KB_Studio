package memory

import (
	"encoding/json"
	"fmt"
)

// AgentRule is an explicitly approved statement. Key/value provide a
// deterministic conflict boundary; Body preserves the reviewed wording.
type AgentRule struct {
	Kind          AgentKind       `json:"kind"`
	Key           string          `json:"key"`
	Value         json.RawMessage `json:"value"`
	Body          string          `json:"body"`
	Placement     string          `json:"placement"`
	Required      bool            `json:"required"`
	AllowOverride bool            `json:"allow_override"`
	Validity
}

func (r AgentRule) Validate() error {
	if r.Kind.Validate() != nil || !validSlug(r.Key) || !validText(r.Body, 16384) ||
		enum(r.Placement, "system", "developer", "user") != nil {
		return fmt.Errorf("invalid registered rule")
	}
	if r.Kind == Preference && (r.Required || r.Placement != "user") {
		return fmt.Errorf("preferences cannot require privileged placement")
	}
	if r.Kind == Constraint && !r.Required {
		return fmt.Errorf("constraints must be required")
	}
	if _, err := CanonicalJSON(r.Value); err != nil {
		return err
	}
	return r.Validity.Validate()
}

// Curation lives in protected Markdown. A parsed approval has no authority
// until the store matches its accepted registration and source fingerprint.
type Curation struct {
	Kind         string            `json:"kind"`
	Target       VersionRef        `json:"target"`
	Evidence     []SourceRef       `json:"evidence,omitempty"`
	Method       string            `json:"method"`
	Rationale    string            `json:"rationale"`
	ClaimKey     string            `json:"claim_key,omitempty"`
	Wording      string            `json:"wording,omitempty"`
	Rule         *AgentRule        `json:"rule,omitempty"`
	Authority    string            `json:"authority"`
	State        RegistrationState `json:"state"`
	Registration Registration      `json:"registration"`
}

func (c Curation) Validate() error {
	if enum(c.Kind, "verification", "wording", "agent-rule") != nil ||
		validateVersionRef(c.Target) != nil || c.Registration.Validate() != nil ||
		enum(string(c.State), "active", "disabled") != nil ||
		!validText(c.Rationale, 4096) ||
		c.Method != "user-confirmation" ||
		enum(c.Authority, "administrator", "authorized-user") != nil || len(c.Evidence) > 64 {
		return fmt.Errorf("invalid curation")
	}
	seen := map[string]bool{}
	for _, ref := range c.Evidence {
		if validateVersionRef(ref.VersionRef) != nil || ref.Locator.Validate() != nil ||
			!validSlug(ref.Key) || seen[ref.Key] {
			return fmt.Errorf("invalid curation evidence")
		}
		seen[ref.Key] = true
	}
	switch c.Kind {
	case "verification":
		if len(c.Evidence) == 0 || c.Rule != nil || c.Wording != "" || c.ClaimKey != "" {
			return fmt.Errorf("verification requires evidence only")
		}
	case "wording":
		if !validSlug(c.ClaimKey) || !validText(c.Wording, 16384) || c.Rule != nil {
			return fmt.Errorf("wording requires a claim and reviewed text")
		}
	case "agent-rule":
		if c.Rule == nil || c.Rule.Validate() != nil || c.Wording != "" || c.ClaimKey != "" {
			return fmt.Errorf("invalid curation rule")
		}
		if c.Rule.Kind != Preference && c.Authority != "administrator" {
			return fmt.Errorf("privileged rules require administrator registration")
		}
	}
	return nil
}
