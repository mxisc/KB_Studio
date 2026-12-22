package runtime

import (
	"errors"
	"os"

	"kbgo/internal/memory"
	"kbgo/internal/settings"
)

// ResolveCredential reads only a named reference. Values never enter SQL,
// configuration JSON, journal descriptors or diagnostic responses.
func ResolveCredential(ref *memory.CredentialRef, secrets settings.Secrets) (string, error) {
	if ref == nil {
		return "", nil
	}
	if ref.Validate() != nil {
		return "", errors.New("invalid credential reference")
	}
	var value string
	if ref.Kind == "env" {
		value = os.Getenv(ref.Name)
	} else {
		switch ref.Name {
		case "embedding_api_key":
			value = secrets.EmbeddingAPIKey
		default:
			return "", errors.New("unsupported credential reference")
		}
	}
	if value == "" {
		return "", errors.New("referenced credential is unavailable")
	}
	return value, nil
}
