package memory

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	canonicalVersion = "memory-json-v1"
	maxJSONBytes     = 1 << 20
	maxJSONDepth     = 64
	maxNumberBytes   = 4096
	maxExponent      = 1000000
)

// CanonicalJSON implements memory-json-v1, not RFC 8785. Numbers stay decimal.
func CanonicalJSON(raw []byte) ([]byte, error) {
	if len(raw) > maxJSONBytes || !utf8.Valid(raw) {
		return nil, fmt.Errorf("JSON size or UTF-8 limit exceeded")
	}
	if err := validateEscapes(raw); err != nil {
		return nil, err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	value, err := decodeJSONValue(d, 0)
	if err != nil {
		return nil, err
	}
	if _, err = d.Token(); err != io.EOF {
		return nil, fmt.Errorf("trailing JSON data")
	}
	result, err := json.Marshal(value) // encoding/json sorts string map keys.
	if len(result) > maxJSONBytes {
		return nil, fmt.Errorf("canonical JSON size limit exceeded")
	}
	return result, err
}

func decodeJSONValue(d *json.Decoder, depth int) (any, error) {
	token, err := d.Token()
	if err != nil {
		return nil, err
	}
	switch t := token.(type) {
	case json.Delim:
		if depth >= maxJSONDepth {
			return nil, fmt.Errorf("JSON nesting limit exceeded")
		}
		switch t {
		case '{':
			m := make(map[string]any)
			for d.More() {
				key, err := d.Token()
				if err != nil {
					return nil, err
				}
				k, ok := key.(string)
				if !ok {
					return nil, fmt.Errorf("object key must be a string")
				}
				if _, exists := m[k]; exists {
					return nil, fmt.Errorf("duplicate JSON key")
				}
				value, err := decodeJSONValue(d, depth+1)
				if err != nil {
					return nil, err
				}
				m[k] = value
			}
			if end, err := d.Token(); err != nil || end != json.Delim('}') {
				return nil, fmt.Errorf("invalid JSON object")
			}
			return m, nil
		case '[':
			a := make([]any, 0)
			for d.More() {
				value, err := decodeJSONValue(d, depth+1)
				if err != nil {
					return nil, err
				}
				a = append(a, value)
			}
			if end, err := d.Token(); err != nil || end != json.Delim(']') {
				return nil, fmt.Errorf("invalid JSON array")
			}
			return a, nil
		default:
			return nil, fmt.Errorf("unexpected JSON delimiter")
		}
	case json.Number:
		return normalizeNumber(string(t))
	default:
		return token, nil
	}
}

func normalizeNumber(s string) (json.Number, error) {
	if len(s) == 0 || len(s) > maxNumberBytes || !json.Valid([]byte(s)) {
		return "", fmt.Errorf("invalid or oversized JSON number")
	}
	negative := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	coefficient, exponentText, hasExponent := strings.Cut(strings.ToLower(s), "e")
	exponent := int64(0)
	if hasExponent {
		var err error
		exponent, err = strconv.ParseInt(exponentText, 10, 64)
		if err != nil || exponent < -maxExponent || exponent > maxExponent {
			return "", fmt.Errorf("JSON number exponent limit exceeded")
		}
	}
	integer, fraction, _ := strings.Cut(coefficient, ".")
	digits := strings.TrimLeft(integer+fraction, "0")
	if digits == "" {
		return "0", nil
	}
	exponent -= int64(len(fraction))
	trimmed := strings.TrimRight(digits, "0")
	exponent += int64(len(digits) - len(trimmed))
	if exponent < -maxExponent || exponent > maxExponent {
		return "", fmt.Errorf("normalized exponent limit exceeded")
	}
	result := trimmed
	signBytes := int64(0)
	if negative {
		signBytes = 1
	}
	if exponent >= 0 && int64(len(trimmed))+exponent+signBytes <= maxNumberBytes {
		result += strings.Repeat("0", int(exponent))
		exponent = 0
	} else if exponent < 0 && exponent > -maxNumberBytes {
		point := int64(len(trimmed)) + exponent
		if point > 0 {
			result = trimmed[:point] + "." + trimmed[point:]
			exponent = 0
		} else if 2-point+int64(len(trimmed))+signBytes <= maxNumberBytes {
			result = "0." + strings.Repeat("0", int(-point)) + trimmed
			exponent = 0
		}
	}
	if negative {
		result = "-" + result
	}
	if exponent != 0 {
		result += "e" + strconv.FormatInt(exponent, 10)
	}
	if len(result) > maxNumberBytes {
		return "", fmt.Errorf("normalized number size limit exceeded")
	}
	return json.Number(result), nil
}

// encoding/json replaces unpaired surrogates; reject them before decoding.
func validateEscapes(raw []byte) error {
	quoted := false
	for i := 0; i < len(raw); i++ {
		if raw[i] == '"' {
			quoted = !quoted
			continue
		}
		if !quoted || raw[i] != '\\' {
			continue
		}
		i++
		if i >= len(raw) {
			return fmt.Errorf("incomplete JSON escape")
		}
		if raw[i] != 'u' {
			continue
		}
		code, err := escapeCode(raw, i+1)
		if err != nil {
			return err
		}
		i += 4
		if code >= 0xdc00 && code <= 0xdfff {
			return fmt.Errorf("unpaired low surrogate")
		}
		if code >= 0xd800 && code <= 0xdbff {
			if i+6 >= len(raw) || raw[i+1] != '\\' || raw[i+2] != 'u' {
				return fmt.Errorf("unpaired high surrogate")
			}
			low, err := escapeCode(raw, i+3)
			if err != nil || low < 0xdc00 || low > 0xdfff {
				return fmt.Errorf("unpaired high surrogate")
			}
			i += 6
		}
	}
	return nil
}

func escapeCode(raw []byte, start int) (uint64, error) {
	if start+4 > len(raw) {
		return 0, fmt.Errorf("incomplete Unicode escape")
	}
	code, err := strconv.ParseUint(string(raw[start:start+4]), 16, 16)
	if err != nil {
		return 0, fmt.Errorf("invalid Unicode escape")
	}
	return code, nil
}
