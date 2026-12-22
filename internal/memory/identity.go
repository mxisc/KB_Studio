// Package memory defines the memory domain. Validation does not authorize,
// verify evidence, access providers, or persist registrations.
package memory

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

type ID string

// NewID creates a UUID v4. Callers persist it once; names and paths are not IDs.
func NewID() (ID, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	s := hex.EncodeToString(b[:])
	return ID(s[:8] + "-" + s[8:12] + "-" + s[12:16] + "-" + s[16:20] + "-" + s[20:]), nil
}

func (id ID) Validate() error {
	s := string(id)
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' ||
		s[14] != '4' || !strings.ContainsRune("89ab", rune(s[19])) {
		return fmt.Errorf("invalid UUID v4")
	}
	for i, c := range s {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		if !strings.ContainsRune("0123456789abcdef", c) {
			return fmt.Errorf("UUID must use lowercase hexadecimal")
		}
	}
	return nil
}

type Identity struct {
	FormatVersion int   `json:"format_version"`
	VaultID       ID    `json:"vault_id"`
	RecoveryEpoch int64 `json:"recovery_epoch"`
}

func (i Identity) Validate() error {
	if i.FormatVersion != 1 || i.RecoveryEpoch <= 0 {
		return fmt.Errorf("invalid identity version or recovery epoch")
	}
	return i.VaultID.Validate()
}

func ValidateProviderID(provider string) error {
	return validateProviderID(provider)
}

func SourceID(providerID, recordID string) (string, error) {
	if err := validateSourceIdentity(providerID, recordID); err != nil {
		return "", err
	}
	return digestJSON("source:", []string{canonicalVersion, "memory-id-v1", "source", providerID, recordID})
}

func digestJSON(prefix string, value any) (string, error) {
	b, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	b, err = CanonicalJSON(b)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return prefix + hex.EncodeToString(sum[:]), nil
}

func validSlug(s string) bool {
	alnum := func(c byte) bool { return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' }
	if len(s) < 1 || len(s) > 64 || !alnum(s[0]) || !alnum(s[len(s)-1]) {
		return false
	}
	for i := range s {
		if !alnum(s[i]) && s[i] != '-' && s[i] != '_' {
			return false
		}
	}
	return true
}

func validText(s string, max int) bool {
	if !utf8.ValidString(s) || len(s) > max || strings.TrimSpace(s) == "" {
		return false
	}
	for _, c := range s {
		if unicode.IsControl(c) {
			return false
		}
	}
	return true
}

func validDigest(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return false
		}
	}
	return true
}

func validateSourceIdentity(provider, record string) error {
	if err := validateProviderID(provider); err != nil {
		return err
	}
	if strings.HasPrefix(provider, "local:") {
		return ID(record).Validate()
	}
	if !validText(record, 1024) {
		return fmt.Errorf("invalid external record ID")
	}
	return nil
}
