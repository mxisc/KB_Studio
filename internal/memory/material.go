package memory

import (
	"encoding/json"
	"errors"
	"regexp"
)

var (
	ErrSensitive = errors.New("record contains prohibited sensitive material")
	ErrConflict  = errors.New("knowledge conflict requires an explicit resolution")
)

var secretPattern = regexp.MustCompile(`(?im)(-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----|(?:authorization\s*:\s*bearer|bearer)\s+[A-Za-z0-9._~+/=-]{8,}|(?:password|passwd|api[_ -]?key|access[_ -]?token|secret|cookie|密码|口令|令牌)\s*["']?\s*[:=]\s*["']?[^\s"',;}]{3,})`)

// CheckMaterial checks authoritative body bytes as well as metadata.
// Deterministic checks cannot find all secrets.
func CheckMaterial(value any) error {
	switch record := value.(type) {
	case Record:
		if len(record.Body) > 8<<20 {
			return ErrArgument
		}
		if secretPattern.Match(record.Body) {
			return ErrSensitive
		}
	case *Record:
		if record == nil {
			return ErrArgument
		}
		return CheckMaterial(*record)
	}
	raw, err := json.Marshal(value)
	if err != nil || len(raw) > 128<<10 {
		return ErrArgument
	}
	if secretPattern.Match(raw) {
		return ErrSensitive
	}
	return nil
}
