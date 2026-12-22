package memory

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"unicode/utf8"
)

// PrepareRegistration preserves the body bytes and accepts declared fields only.
// Supplied defaults contain controlled identity and
// scope, not an approval of the note's verification declaration.
func PrepareRegistration(raw []byte, defaults Record) (Record, []byte, error) {
	if !utf8.Valid(raw) {
		return Record{}, nil, fmt.Errorf("record must be UTF-8")
	}
	body := raw
	fields := map[string]any{}
	first, rest, newline := nextLine(raw)
	if newline && bytes.Equal(first, []byte("---")) {
		start, end := len(raw)-len(rest), len(raw)-len(rest)
		for {
			line, remaining, ok := nextLine(rest)
			if bytes.Equal(line, []byte("---")) {
				if end-start > maxJSONBytes {
					return Record{}, nil, fmt.Errorf("frontmatter size limit exceeded")
				}
				var err error
				fields, err = metadataObject(raw[start:end])
				if err != nil {
					return Record{}, nil, err
				}
				body = remaining
				break
			}
			if !ok {
				return Record{}, nil, fmt.Errorf("unclosed frontmatter")
			}
			end += len(rest) - len(remaining)
			rest = remaining
		}
	}
	for key := range fields {
		if _, known := jsonFieldType(reflect.TypeOf(defaults), key); !known {
			return Record{}, nil, fmt.Errorf("unknown record field %q", key)
		}
	}
	base, err := json.Marshal(defaults)
	if err != nil {
		return Record{}, nil, err
	}
	var merged map[string]any
	decoder := json.NewDecoder(bytes.NewReader(base))
	decoder.UseNumber()
	if err := decoder.Decode(&merged); err != nil {
		return Record{}, nil, err
	}
	for key, value := range fields {
		merged[key] = value
	}
	// Existing identity may be retained but cannot be silently replaced.
	for _, key := range []string{"record_id", "scope_id", "scope", "topic_id", "layer", "derived", "kind"} {
		if declared, exists := fields[key]; exists && !reflect.DeepEqual(declared, mergedDefault(base, key)) {
			return Record{}, nil, fmt.Errorf("existing %s requires explicit reconciliation", key)
		}
	}
	meta, err := json.Marshal(merged)
	if err != nil {
		return Record{}, nil, err
	}
	meta, err = CanonicalJSON(meta)
	if err != nil {
		return Record{}, nil, err
	}
	content := append([]byte("---\n"), meta...)
	content = append(content, []byte("\n---\n")...)
	content = append(content, body...)
	record, err := ParseRecord(content)
	return record, content, err
}

func mergedDefault(raw []byte, key string) any {
	var fields map[string]any
	_ = json.Unmarshal(raw, &fields)
	return fields[key]
}

// MarshalRecord emits canonical JSON frontmatter, which is also valid YAML.
// The original body is appended without normalization.
func MarshalRecord(record Record) ([]byte, error) {
	if err := record.Validate(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(record)
	if err != nil {
		return nil, err
	}
	raw, err = CanonicalJSON(raw)
	if err != nil {
		return nil, err
	}
	content := append([]byte("---\n"), raw...)
	content = append(content, []byte("\n---\n")...)
	return append(content, record.Body...), nil
}

// SourceRegistration is an accepted durable control decision. It contains no
// body or verification grant. History registration is made only by the service.
type SourceRegistration struct {
	RecordID      ID            `json:"record_id"`
	TopicID       ID            `json:"topic_id"`
	ScopeID       ID            `json:"scope_id"`
	Scope         ScopeKey      `json:"scope"`
	Kind          KnowledgeKind `json:"kind"`
	RevisionOf    *VersionRef   `json:"revision_of,omitempty"`
	ControlSHA256 string        `json:"control_sha256,omitempty"`
	Control       *Curation     `json:"control,omitempty"`
}

func (r SourceRegistration) Validate() error {
	for _, id := range []ID{r.RecordID, r.TopicID, r.ScopeID} {
		if err := id.Validate(); err != nil {
			return err
		}
	}
	if err := r.Scope.Validate(); err != nil {
		return err
	}
	if err := r.Kind.Validate(); err != nil {
		return err
	}
	if r.RevisionOf != nil {
		if r.ControlSHA256 != "" {
			return fmt.Errorf("history cannot grant control registration")
		}
		return validateVersionRef(*r.RevisionOf)
	}
	if r.ControlSHA256 != "" && !validDigest(r.ControlSHA256) {
		return fmt.Errorf("invalid control fingerprint")
	}
	if r.Control != nil {
		if r.Control.Validate() != nil || r.ControlSHA256 == "" {
			return fmt.Errorf("invalid accepted control")
		}
	}
	return nil
}
