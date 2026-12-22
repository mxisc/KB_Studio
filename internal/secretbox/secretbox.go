package secretbox

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const keySize = 32

type Box struct{ aead cipher.AEAD }

func LoadOrCreate(path string) (*Box, error) {
	if path == "" {
		return nil, errors.New("secret key path is empty")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("create secret key directory: %w", err)
	}
	key, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("read secret key: %w", err)
		}
		generated := make([]byte, keySize)
		if _, err := io.ReadFull(rand.Reader, generated); err != nil {
			return nil, fmt.Errorf("generate secret key: %w", err)
		}
		tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-secret-")
		if err != nil {
			return nil, fmt.Errorf("create secret key: %w", err)
		}
		tmpName := tmp.Name()
		cleanup := true
		defer func() {
			if cleanup {
				_ = os.Remove(tmpName)
			}
		}()
		if err := tmp.Chmod(0o600); err != nil {
			_ = tmp.Close()
			return nil, fmt.Errorf("secure secret key: %w", err)
		}
		if _, err := tmp.Write(generated); err != nil {
			_ = tmp.Close()
			return nil, fmt.Errorf("write secret key: %w", err)
		}
		if err := tmp.Sync(); err != nil {
			_ = tmp.Close()
			return nil, fmt.Errorf("sync secret key: %w", err)
		}
		if err := tmp.Close(); err != nil {
			return nil, fmt.Errorf("close secret key: %w", err)
		}
		if err := os.Link(tmpName, path); err == nil {
			key = generated
			if dir, dirErr := os.Open(filepath.Dir(path)); dirErr == nil {
				_ = dir.Sync()
				_ = dir.Close()
			}
		} else if errors.Is(err, os.ErrExist) {
			key, err = os.ReadFile(path)
			if err != nil {
				return nil, fmt.Errorf("read secret key: %w", err)
			}
		} else {
			if existing, readErr := os.ReadFile(path); readErr == nil {
				key = existing
			} else if !errors.Is(readErr, os.ErrNotExist) {
				return nil, fmt.Errorf("read secret key: %w", readErr)
			} else if renameErr := os.Rename(tmpName, path); renameErr != nil {
				return nil, fmt.Errorf("install secret key: %w", renameErr)
			} else {
				cleanup = false
				key = generated
				if dir, dirErr := os.Open(filepath.Dir(path)); dirErr == nil {
					_ = dir.Sync()
					_ = dir.Close()
				}
			}
		}
	}
	if len(key) != keySize {
		return nil, fmt.Errorf("invalid secret key length: got %d, want %d", len(key), keySize)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("initialize secret cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("initialize secret box: %w", err)
	}
	return &Box{aead: aead}, nil
}

func (b *Box) Encrypt(secretName, plaintext string) (string, error) {
	if b == nil || b.aead == nil {
		return "", errors.New("secret box is not initialized")
	}
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("generate secret nonce: %w", err)
	}
	sealed := b.aead.Seal(nil, nonce, []byte(plaintext), []byte(secretName))
	return "v1:" + base64.StdEncoding.EncodeToString(append(nonce, sealed...)), nil
}

func (b *Box) Decrypt(secretName, encoded string) (string, error) {
	if b == nil || b.aead == nil {
		return "", errors.New("secret box is not initialized")
	}
	if !strings.HasPrefix(encoded, "v1:") {
		return "", errors.New("unsupported secret ciphertext version")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(encoded, "v1:"))
	if err != nil {
		return "", errors.New("invalid secret ciphertext encoding")
	}
	if len(raw) < b.aead.NonceSize()+b.aead.Overhead() {
		return "", errors.New("invalid secret ciphertext length")
	}
	plain, err := b.aead.Open(nil, raw[:b.aead.NonceSize()], raw[b.aead.NonceSize():], []byte(secretName))
	if err != nil {
		return "", errors.New("secret ciphertext authentication failed")
	}
	return string(plain), nil
}
