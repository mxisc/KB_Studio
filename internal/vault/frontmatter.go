package vault

import (
	"bytes"
	"encoding/json"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"
)

const maxUpdatedByRunes = 128

// NormalizeUpdatedBy cleans an updater label into a single-line bounded string.
func NormalizeUpdatedBy(value string) string {
	fields := strings.FieldsFunc(value, func(r rune) bool {
		return unicode.IsControl(r)
	})
	cleaned := strings.TrimSpace(strings.Join(fields, " "))
	if cleaned == "" {
		return ""
	}
	runes := []rune(cleaned)
	if len(runes) > maxUpdatedByRunes {
		cleaned = strings.TrimSpace(string(runes[:maxUpdatedByRunes]))
	}
	return cleaned
}

// SetFrontmatterUpdatedBy sets or replaces the single-value `updated_by` field
// in notes that already have YAML or JSON-object frontmatter, leaving protocol
// files and frontmatter-less documents untouched.
func SetFrontmatterUpdatedBy(path string, raw []byte, updatedBy string) []byte {
	actor := NormalizeUpdatedBy(updatedBy)
	if actor == "" || IsProtocolPath(path) {
		return raw
	}
	lines := bytes.Split(raw, []byte("\n"))
	if len(lines) < 3 || strings.TrimSpace(string(lines[0])) != "---" {
		return raw
	}
	end := -1
	for i := 1; i < len(lines); i++ {
		if strings.TrimSpace(string(lines[i])) == "---" {
			end = i
			break
		}
	}
	if end < 0 {
		return raw
	}
	lineEnding := "\n"
	if bytes.HasSuffix(lines[0], []byte("\r")) {
		lineEnding = "\r\n"
	}
	fmRaw := bytes.Join(lines[1:end], []byte("\n"))
	fmTrimmed := strings.TrimSpace(string(fmRaw))
	var out []byte
	if strings.HasPrefix(fmTrimmed, "{") && strings.HasSuffix(fmTrimmed, "}") {
		var obj map[string]any
		if err := json.Unmarshal([]byte(fmTrimmed), &obj); err != nil {
			return raw
		}
		obj["updated_by"] = actor
		var encoded bytes.Buffer
		enc := json.NewEncoder(&encoded)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(obj); err != nil {
			return raw
		}
		jsonLine := bytes.TrimSuffix(encoded.Bytes(), []byte("\n"))
		rebuilt := make([][]byte, 0, len(lines)-end+2)
		rebuilt = append(rebuilt, lines[0], withCR(jsonLine, lineEnding))
		rebuilt = append(rebuilt, lines[end:]...)
		out = bytes.Join(rebuilt, []byte("\n"))
	} else {
		encodedScalar, err := yaml.Marshal(actor)
		if err != nil {
			return raw
		}
		scalar := strings.TrimSpace(string(encodedScalar))
		if strings.ContainsAny(scalar, "\r\n") {
			return raw
		}
		newLine := withCR([]byte("updated_by: "+scalar), lineEnding)
		fmLines := lines[1:end]
		updatedLines := make([][]byte, 0, len(fmLines)+1)
		replaced := false
		updatedIdx := -1
		for i := 0; i < len(fmLines); i++ {
			text := strings.TrimSuffix(string(fmLines[i]), "\r")
			if isTopLevelKey(text, "updated_by") {
				if !replaced {
					updatedLines = append(updatedLines, newLine)
					replaced = true
				}
				for i+1 < len(fmLines) {
					next := strings.TrimSuffix(string(fmLines[i+1]), "\r")
					if strings.HasPrefix(next, " ") || strings.HasPrefix(next, "\t") {
						i++
						continue
					}
					break
				}
				continue
			}
			if isTopLevelKey(text, "updated") {
				updatedIdx = len(updatedLines)
			}
			updatedLines = append(updatedLines, fmLines[i])
		}
		if !replaced {
			if updatedIdx >= 0 {
				insertAt := updatedIdx + 1
				updatedLines = append(updatedLines, nil)
				copy(updatedLines[insertAt+1:], updatedLines[insertAt:])
				updatedLines[insertAt] = newLine
			} else {
				updatedLines = append(updatedLines, newLine)
			}
		}
		rebuilt := make([][]byte, 0, len(lines)+1)
		rebuilt = append(rebuilt, lines[0])
		rebuilt = append(rebuilt, updatedLines...)
		rebuilt = append(rebuilt, lines[end:]...)
		out = bytes.Join(rebuilt, []byte("\n"))
	}
	if _, err := Parse(out); err != nil {
		return raw
	}
	return out
}

func isTopLevelKey(line, key string) bool {
	if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
		return false
	}
	if !strings.HasPrefix(line, key+":") {
		return false
	}
	rest := line[len(key)+1:]
	return rest == "" || rest[0] == ' ' || rest[0] == '\t'
}

func withCR(line []byte, lineEnding string) []byte {
	if lineEnding == "\r\n" {
		return append(bytes.Clone(line), '\r')
	}
	return line
}
