package memory

import (
	"fmt"
	"strings"
	"time"
)

type VerificationState string
type FreshnessState string
type LifecycleState string
type KnowledgeKind string
type AgentKind string
type RegistrationState string

const (
	Verified          VerificationState = "verified"
	NeedsVerification VerificationState = "needs-verification"
	Fresh             FreshnessState    = "fresh"
	Stale             FreshnessState    = "stale"
	Unknown           FreshnessState    = "unknown"
	Missing           FreshnessState    = "missing"
	Forbidden         FreshnessState    = "forbidden"
	SourceDeleted     FreshnessState    = "deleted"
	Current           LifecycleState    = "current"
	Moved             LifecycleState    = "moved"
	Deleted           LifecycleState    = "deleted"
	Quarantined       LifecycleState    = "quarantined"
	IdentityConflict  LifecycleState    = "identity-conflict"
	Fact              KnowledgeKind     = "fact"
	Decision          KnowledgeKind     = "decision"
	Experience        KnowledgeKind     = "experience"
	Procedure         KnowledgeKind     = "procedure"
	Reference         KnowledgeKind     = "reference"
	Constraint        AgentKind         = "constraint"
	Rule              AgentKind         = "rule"
	Preference        AgentKind         = "preference"
	RetrievalPolicy   AgentKind         = "retrieval-policy"
	Draft             RegistrationState = "draft"
	Active            RegistrationState = "active"
	Disabled          RegistrationState = "disabled"
)

func (s VerificationState) Validate() error {
	return enum(string(s), "verified", "needs-verification")
}
func (s FreshnessState) Validate() error {
	return enum(string(s), "fresh", "stale", "unknown", "missing", "forbidden", "deleted")
}
func (s LifecycleState) Validate() error {
	return enum(string(s), "current", "moved", "deleted", "quarantined", "identity-conflict")
}
func (s KnowledgeKind) Validate() error {
	return enum(string(s), "fact", "decision", "experience", "procedure", "reference")
}
func (s AgentKind) Validate() error {
	return enum(string(s), "constraint", "rule", "preference", "retrieval-policy")
}
func (s RegistrationState) Validate() error { return enum(string(s), "draft", "active", "disabled") }

func enum(s string, allowed ...string) error {
	for _, a := range allowed {
		if s == a {
			return nil
		}
	}
	return fmt.Errorf("invalid enum value")
}

type UTCTime string
type Date string

func (s UTCTime) Validate() error {
	t, err := time.Parse(time.RFC3339Nano, string(s))
	if err != nil || !strings.HasSuffix(string(s), "Z") || t.UnixMilli() < 0 ||
		t.Nanosecond()%int(time.Millisecond) != 0 {
		return fmt.Errorf("timestamp must be UTC RFC3339 with millisecond precision")
	}
	// time.Parse is more permissive than the domain's RFC3339 representation.
	base := strings.TrimSuffix(string(s), "Z")
	whole, fraction, fractional := strings.Cut(base, ".")
	if whole != t.Format("2006-01-02T15:04:05") ||
		fractional && (len(fraction) < 1 || len(fraction) > 3) {
		return fmt.Errorf("invalid timestamp representation")
	}
	return nil
}

func (d Date) Validate() error {
	t, err := time.Parse("2006-01-02", string(d))
	if err != nil || t.Format("2006-01-02") != string(d) {
		return fmt.Errorf("invalid calendar date")
	}
	return nil
}

type Validity struct {
	From  UTCTime `json:"valid_from,omitempty"`
	Until UTCTime `json:"valid_until,omitempty"`
}

func (v Validity) Validate() error {
	for _, bound := range []UTCTime{v.From, v.Until} {
		if bound != "" {
			if err := bound.Validate(); err != nil {
				return err
			}
		}
	}
	if v.From != "" && v.Until != "" {
		from, _ := time.Parse(time.RFC3339Nano, string(v.From))
		until, _ := time.Parse(time.RFC3339Nano, string(v.Until))
		if !until.After(from) {
			return fmt.Errorf("valid_until must be after valid_from")
		}
	}
	return nil
}

// At returns current/future/expired from [From, Until); no wall clock is read.
func (v Validity) At(now time.Time) (string, error) {
	if err := v.Validate(); err != nil {
		return "", err
	}
	if v.From != "" {
		from, _ := time.Parse(time.RFC3339Nano, string(v.From))
		if now.Before(from) {
			return "future", nil
		}
	}
	if v.Until != "" {
		until, _ := time.Parse(time.RFC3339Nano, string(v.Until))
		if !now.Before(until) {
			return "expired", nil
		}
	}
	return "current", nil
}

// Registration is control data; these fields alone never establish authority.
type Registration struct {
	Revision   int64   `json:"revision"`
	ApprovedBy string  `json:"approved_by"`
	ApprovedAt UTCTime `json:"approved_at"`
}

func (r Registration) Validate() error {
	if r.Revision <= 0 || !validText(r.ApprovedBy, 256) {
		return fmt.Errorf("invalid registration revision or approver")
	}
	return r.ApprovedAt.Validate()
}
