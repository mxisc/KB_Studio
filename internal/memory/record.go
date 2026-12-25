package memory

import (
	"encoding/json"
	"fmt"
)

type RecordLink struct {
	ProviderID string `json:"provider_id"`
	RecordID   string `json:"record_id"`
}

type VersionRef struct {
	RecordLink
	Version       string `json:"version"`
	ContentSHA256 string `json:"content_sha256"`
}

type Locator struct {
	Kind  string `json:"kind"`
	Start *int64 `json:"start,omitempty"`
	End   *int64 `json:"end,omitempty"`
	Value string `json:"value,omitempty"`
}

func (l Locator) Validate() error {
	switch l.Kind {
	case "line", "byte":
		if l.Start == nil || l.End == nil || l.Value != "" {
			return fmt.Errorf("range locator requires start/end only")
		}
		if l.Kind == "line" && (*l.Start < 1 || *l.End < *l.Start) ||
			l.Kind == "byte" && (*l.Start < 0 || *l.End <= *l.Start) {
			return fmt.Errorf("invalid locator range")
		}
	case "section", "symbol":
		if !validText(l.Value, 1024) || l.Start != nil || l.End != nil {
			return fmt.Errorf("named locator requires value only")
		}
	default:
		return fmt.Errorf("invalid locator kind")
	}
	return nil // Actual bounds and UTF-8 boundaries require a versioned source.
}

type SourceRef struct {
	Key string `json:"key"`
	VersionRef
	Path    string  `json:"path,omitempty"`
	Locator Locator `json:"locator"`
}

type ProcedureDetails struct {
	Preconditions   []string `json:"preconditions"`
	Steps           []string `json:"steps"`
	FailureHandling []string `json:"failure_handling"`
	Acceptance      []string `json:"acceptance"`
}

type ExperienceDetails struct {
	Context    string   `json:"context"`
	Action     string   `json:"action"`
	Outcome    string   `json:"outcome"`
	Boundaries []string `json:"boundaries"`
}

type Claim struct {
	Key          string                     `json:"key"`
	Subject      string                     `json:"subject"`
	Predicate    string                     `json:"predicate"`
	Value        json.RawMessage            `json:"value"`
	Qualifiers   map[string]json.RawMessage `json:"qualifiers,omitempty"`
	EvidenceKeys []string                   `json:"evidence_keys,omitempty"`
	Procedure    *ProcedureDetails          `json:"procedure,omitempty"`
	Experience   *ExperienceDetails         `json:"experience,omitempty"`
}

type Verification struct {
	Method       string   `json:"method"`
	VerifiedAt   UTCTime  `json:"verified_at"`
	ActorID      string   `json:"actor_id"`
	EvidenceKeys []string `json:"evidence_keys"`
}

// Record contains declared knowledge metadata, not an effective authorization or
// verification decision. Body is the original Markdown after frontmatter.
type Record struct {
	Title     string            `json:"title"`
	Date      Date              `json:"date"`
	Updated   Date              `json:"updated"`
	UpdatedBy string            `json:"updated_by,omitempty"`
	Status    VerificationState `json:"status"`
	Scope     ScopeKey          `json:"scope"`
	ScopeID   ID                `json:"scope_id"`
	Tags      []string          `json:"tags,omitempty"`
	RecordID  ID                `json:"record_id"`
	TopicID   ID                `json:"topic_id"`
	Layer     string            `json:"layer"`
	Kind      KnowledgeKind     `json:"kind"`
	Derived   bool              `json:"derived"`
	Validity
	Claims       []Claim       `json:"claims,omitempty"`
	SourceRefs   []SourceRef   `json:"source_refs,omitempty"`
	Verification *Verification `json:"verification,omitempty"`
	RevisionOf   *VersionRef   `json:"revision_of,omitempty"`
	CurationRef  ID            `json:"curation_ref,omitempty"`
	Curation     *Curation     `json:"curation,omitempty"`
	Body         []byte        `json:"-"`
}

func (r Record) Validate() error {
	if !validText(r.Title, 1024) || r.Layer != "L5" || r.Derived {
		return fmt.Errorf("record must be an original titled knowledge record")
	}
	if r.UpdatedBy != "" && !validText(r.UpdatedBy, 256) {
		return fmt.Errorf("invalid updated_by")
	}
	for _, id := range []ID{r.RecordID, r.TopicID, r.ScopeID} {
		if err := id.Validate(); err != nil {
			return err
		}
	}
	if err := r.Scope.Validate(); err != nil {
		return err
	}
	if err := r.Status.Validate(); err != nil {
		return err
	}
	if err := r.Kind.Validate(); err != nil {
		return err
	}
	for _, date := range []Date{r.Date, r.Updated} {
		if err := date.Validate(); err != nil {
			return err
		}
	}
	if r.Updated < r.Date {
		return fmt.Errorf("updated date precedes creation date")
	}
	if err := r.Validity.Validate(); err != nil {
		return err
	}
	if err := validateStrings(r.Tags, false); err != nil {
		return err
	}
	evidence := make(map[string]bool)
	for _, source := range r.SourceRefs {
		if !validSlug(source.Key) || evidence[source.Key] {
			return fmt.Errorf("invalid or duplicate source key")
		}
		evidence[source.Key] = true
		if err := validateVersionRef(source.VersionRef); err != nil {
			return err
		}
		if source.Path != "" && !validText(source.Path, 1024) {
			return fmt.Errorf("invalid source path description")
		}
		if err := source.Locator.Validate(); err != nil {
			return err
		}
	}
	keys := make(map[string]bool)
	for _, claim := range r.Claims {
		if !validSlug(claim.Key) || keys[claim.Key] || !validText(claim.Subject, 1024) ||
			!validText(claim.Predicate, 256) {
			return fmt.Errorf("invalid or duplicate claim")
		}
		keys[claim.Key] = true
		if _, err := CanonicalJSON(claim.Value); err != nil {
			return fmt.Errorf("invalid claim value: %w", err)
		}
		for key, value := range claim.Qualifiers {
			if !validText(key, 256) {
				return fmt.Errorf("invalid qualifier key")
			}
			if _, err := CanonicalJSON(value); err != nil {
				return fmt.Errorf("invalid qualifier value: %w", err)
			}
		}
		if err := validateEvidence(claim.EvidenceKeys, evidence, r.Status == Verified); err != nil {
			return err
		}
		if err := validateClaimDetails(claim, r.Kind); err != nil {
			return err
		}
	}
	if r.Status == Verified && r.Verification == nil {
		return fmt.Errorf("verified declaration requires verification metadata")
	}
	if r.Verification != nil {
		v := r.Verification
		if !validText(v.Method, 256) || !validText(v.ActorID, 256) {
			return fmt.Errorf("invalid verification metadata")
		}
		if err := v.VerifiedAt.Validate(); err != nil {
			return err
		}
		if err := validateEvidence(v.EvidenceKeys, evidence, true); err != nil {
			return err
		}
	}
	if r.RevisionOf != nil {
		if err := validateVersionRef(*r.RevisionOf); err != nil {
			return err
		}
		if r.RevisionOf.RecordID == string(r.RecordID) {
			return fmt.Errorf("history wrapper requires an independent record ID")
		}
	}
	if r.CurationRef != "" && r.CurationRef.Validate() != nil {
		return fmt.Errorf("invalid curation reference")
	}
	if r.Curation != nil {
		if r.Kind != Reference || r.RevisionOf != nil || r.CurationRef != "" || len(r.Claims) != 0 {
			return fmt.Errorf("control record cannot be knowledge or history")
		}
		if err := r.Curation.Validate(); err != nil {
			return err
		}
	}
	return nil
}

func validateVersionRef(v VersionRef) error {
	if err := validateSourceIdentity(v.ProviderID, v.RecordID); err != nil {
		return err
	}
	if !validText(v.Version, 1024) || !validDigest(v.ContentSHA256) {
		return fmt.Errorf("source requires version and full SHA-256")
	}
	return nil
}

func validateEvidence(keys []string, sources map[string]bool, required bool) error {
	if required && len(keys) == 0 {
		return fmt.Errorf("evidence is required")
	}
	seen := make(map[string]bool)
	for _, key := range keys {
		if !sources[key] || seen[key] {
			return fmt.Errorf("unknown or duplicate evidence key")
		}
		seen[key] = true
	}
	return nil
}

func validateStrings(values []string, required bool) error {
	if required && len(values) == 0 {
		return fmt.Errorf("nonempty list required")
	}
	seen := make(map[string]bool)
	for _, value := range values {
		if !validText(value, 4096) || seen[value] {
			return fmt.Errorf("invalid or duplicate list item")
		}
		seen[value] = true
	}
	return nil
}

func validateClaimDetails(c Claim, kind KnowledgeKind) error {
	if kind == Procedure {
		if c.Procedure == nil || c.Experience != nil {
			return fmt.Errorf("procedure claim requires procedure details only")
		}
		p := c.Procedure
		for _, list := range [][]string{p.Preconditions, p.Steps, p.FailureHandling, p.Acceptance} {
			if len(list) == 0 {
				return fmt.Errorf("procedure lists must be nonempty")
			}
			for _, text := range list {
				if !validText(text, 4096) {
					return fmt.Errorf("invalid procedure detail")
				}
			}
		}
	} else if kind == Experience {
		if c.Experience == nil || c.Procedure != nil {
			return fmt.Errorf("experience claim requires experience details only")
		}
		e := c.Experience
		if !validText(e.Context, 4096) || !validText(e.Action, 4096) || !validText(e.Outcome, 4096) {
			return fmt.Errorf("experience requires context, action and outcome")
		}
		return validateStrings(e.Boundaries, true)
	} else if c.Procedure != nil || c.Experience != nil {
		return fmt.Errorf("claim details do not match record kind")
	}
	return nil
}
