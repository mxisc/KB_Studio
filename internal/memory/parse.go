package memory

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// ParseRecord reads only supplied bytes. Ordinary vault parsing is unaffected.
func ParseRecord(raw []byte) (Record, error) {
	var record Record
	if !utf8.Valid(raw) {
		return record, fmt.Errorf("record must be UTF-8")
	}
	line, rest, ok := nextLine(raw)
	if !ok || !bytes.Equal(line, []byte("---")) {
		return record, fmt.Errorf("knowledge frontmatter is required")
	}
	start := len(raw) - len(rest)
	end := start
	for {
		line, remaining, newline := nextLine(rest)
		if bytes.Equal(line, []byte("---")) {
			body := remaining
			metadata, err := parseMetadata(raw[start:end])
			if err != nil {
				return record, err
			}
			if err := validateFieldNames(metadata, reflect.TypeOf(record)); err != nil {
				return record, err
			}
			b, err := json.Marshal(metadata)
			if err != nil {
				return record, err
			}
			b, err = CanonicalJSON(b)
			if err != nil {
				return record, err
			}
			d := json.NewDecoder(bytes.NewReader(b))
			d.DisallowUnknownFields()
			if err := d.Decode(&record); err != nil {
				return Record{}, fmt.Errorf("invalid knowledge fields: %w", err)
			}
			record.Body = bytes.Clone(body)
			return record, record.Validate()
		}
		if !newline {
			return record, fmt.Errorf("unclosed knowledge frontmatter")
		}
		end += len(rest) - len(remaining)
		if end-start > maxJSONBytes {
			return record, fmt.Errorf("frontmatter size limit exceeded")
		}
		rest = remaining
	}
}

// DisallowUnknownFields accepts case-insensitive aliases. Enforce the declared
// spelling before decoding, including fields nested through embedded structs.
func validateFieldNames(value any, typ reflect.Type) error {
	if typ == reflect.TypeOf(json.RawMessage{}) {
		return nil // Claim values are arbitrary JSON, not metadata fields.
	}
	if value == nil {
		if typ.Kind() == reflect.Pointer || typ.Kind() == reflect.Slice || typ.Kind() == reflect.Map {
			return nil
		}
		return fmt.Errorf("nonnullable knowledge field")
	}
	if typ.Kind() == reflect.Pointer {
		return validateFieldNames(value, typ.Elem())
	}
	switch typ.Kind() {
	case reflect.Struct:
		fields, ok := value.(map[string]any)
		if !ok {
			return fmt.Errorf("knowledge object required")
		}
		for key, child := range fields {
			fieldType, ok := jsonFieldType(typ, key)
			if !ok {
				return fmt.Errorf("unknown knowledge field: %s", key)
			}
			if err := validateFieldNames(child, fieldType); err != nil {
				return err
			}
		}
	case reflect.Slice:
		if array, ok := value.([]any); ok {
			for _, child := range array {
				if err := validateFieldNames(child, typ.Elem()); err != nil {
					return err
				}
			}
		}
	case reflect.Map:
		if fields, ok := value.(map[string]any); ok {
			for _, child := range fields {
				if err := validateFieldNames(child, typ.Elem()); err != nil {
					return err
				}
			}
		}
	}
	return nil // Scalar/collection type mismatches are rejected by the decoder.
}

func jsonFieldType(typ reflect.Type, key string) (reflect.Type, bool) {
	for i := 0; i < typ.NumField(); i++ {
		field := typ.Field(i)
		if field.Anonymous {
			if nested, ok := jsonFieldType(field.Type, key); ok {
				return nested, true
			}
			continue
		}
		tag := field.Tag.Get("json")
		name, _, _ := strings.Cut(tag, ",")
		if name != "" && name != "-" && name == key {
			return field.Type, true
		}
	}
	return nil, false
}

func nextLine(raw []byte) ([]byte, []byte, bool) {
	index := bytes.IndexByte(raw, '\n')
	if index < 0 {
		return bytes.TrimSuffix(raw, []byte("\r")), nil, false
	}
	return bytes.TrimSuffix(raw[:index], []byte("\r")), raw[index+1:], true
}

func parseMetadata(raw []byte) (map[string]any, error) {
	fields, err := metadataObject(raw)
	if err != nil {
		return nil, err
	}
	for _, key := range []string{"title", "date", "updated", "status", "scope", "scope_id",
		"record_id", "topic_id", "layer", "kind", "derived"} {
		if fields[key] == nil {
			return nil, fmt.Errorf("missing required knowledge field: %s", key)
		}
	}
	return fields, nil
}

func metadataObject(raw []byte) (map[string]any, error) {
	d := yaml.NewDecoder(bytes.NewReader(raw))
	var node yaml.Node
	if err := d.Decode(&node); err != nil {
		return nil, err
	}
	var extra yaml.Node
	if err := d.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("multiple YAML documents are not allowed")
	}
	if len(node.Content) != 1 {
		return nil, fmt.Errorf("frontmatter object required")
	}
	value, err := yamlJSON(node.Content[0], 0)
	if err != nil {
		return nil, err
	}
	fields, ok := value.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("frontmatter object required")
	}
	return fields, nil
}

func yamlJSON(n *yaml.Node, depth int) (any, error) {
	if n.Anchor != "" || n.Kind == yaml.AliasNode {
		return nil, fmt.Errorf("YAML anchors and aliases are not allowed")
	}
	switch n.Kind {
	case yaml.MappingNode:
		if n.Tag != "!!map" || depth >= maxJSONDepth {
			return nil, fmt.Errorf("invalid or deeply nested YAML object")
		}
		object := make(map[string]any)
		for i := 0; i < len(n.Content); i += 2 {
			key := n.Content[i]
			if key.Kind != yaml.ScalarNode || key.Tag != "!!str" || key.Anchor != "" ||
				key.Value == "<<" || !utf8.ValidString(key.Value) {
				return nil, fmt.Errorf("YAML keys must be strings; merge is forbidden")
			}
			if _, exists := object[key.Value]; exists {
				return nil, fmt.Errorf("duplicate YAML key")
			}
			value, err := yamlJSON(n.Content[i+1], depth+1)
			if err != nil {
				return nil, err
			}
			object[key.Value] = value
		}
		return object, nil
	case yaml.SequenceNode:
		if n.Tag != "!!seq" || depth >= maxJSONDepth {
			return nil, fmt.Errorf("invalid or deeply nested YAML array")
		}
		array := make([]any, 0, len(n.Content))
		for _, child := range n.Content {
			value, err := yamlJSON(child, depth+1)
			if err != nil {
				return nil, err
			}
			array = append(array, value)
		}
		return array, nil
	case yaml.ScalarNode:
		switch n.Tag {
		case "!!str", "!!timestamp":
			if !utf8.ValidString(n.Value) {
				return nil, fmt.Errorf("YAML string must be UTF-8")
			}
			return n.Value, nil
		case "!!null":
			return nil, nil
		case "!!bool":
			if n.Value == "true" {
				return true, nil
			}
			if n.Value == "false" {
				return false, nil
			}
		case "!!int", "!!float":
			return normalizeNumber(n.Value)
		}
	}
	return nil, fmt.Errorf("YAML value is not JSON compatible")
}
