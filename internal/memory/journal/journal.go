// Package journal persists note operation intents independently of SQL.
// It shares the Vault lock; no SQL transaction is held during disk access.
package journal

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"kbgo/internal/locking"
	"kbgo/internal/memory"
	"kbgo/internal/memory/policy"
)

var ErrInvalid = errors.New("invalid durable journal")

type Request struct {
	OperationID        memory.ID `json:"operation_id"`
	RetryOf            memory.ID `json:"retry_of,omitempty"`
	VaultID            memory.ID `json:"vault_id"`
	RecoveryEpoch      int64     `json:"recovery_epoch"`
	JobType            string    `json:"job_type"`
	PrincipalID        string    `json:"principal_id"`
	ScopeID            memory.ID `json:"scope_id"`
	IdempotencyDigest  string    `json:"idempotency_digest,omitempty"`
	InputDigest        string    `json:"input_digest"`
	Path               string    `json:"path"`
	Destination        string    `json:"destination,omitempty"`
	TrashName          string    `json:"trash_name,omitempty"`
	ExpectedVersion    string    `json:"expected_version,omitempty"`
	ExpectedSHA256     string    `json:"expected_sha256,omitempty"`
	PlannedSHA256      string    `json:"planned_output_digest,omitempty"`
	CreatedAt          int64     `json:"created_at"`
	RuntimeFingerprint string    `json:"runtime_fingerprint"`
	RegistrationJSON   string    `json:"registration_json,omitempty"`
}

type Checkpoint struct {
	Sequence int    `json:"sequence"`
	State    string `json:"state"`
	At       int64  `json:"at"`
	Code     string `json:"code,omitempty"`
}

type Operation struct {
	Request    Request
	Checkpoint Checkpoint
}

type Journal struct {
	path string
	lock *locking.Manager
}

// Open creates the identity only if absent. The caller supplies the existing
// bootstrap Vault ID; an existing on-disk identity is never silently replaced.
func Open(ctx context.Context, path string, vaultID memory.ID, lock *locking.Manager) (*Journal, bool, error) {
	if vaultID.Validate() != nil || lock == nil {
		return nil, false, ErrInvalid
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, false, ErrInvalid
	}
	j := &Journal{path: absolute, lock: lock}
	lease, _, err := lock.Acquire(ctx, "__memory_journal__", locking.MaxWait)
	if err != nil {
		return nil, false, err
	}
	defer lease.Release()
	if err := secureDirectory(absolute); err != nil {
		return nil, false, err
	}
	if err := secureDirectory(filepath.Join(absolute, "journal")); err != nil {
		return nil, false, err
	}
	_, err = j.readIdentity()
	if err == nil {
		return j, false, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, false, err
	}
	identity := memory.Identity{FormatVersion: 1, VaultID: vaultID, RecoveryEpoch: 1}
	if err := writeJSON(filepath.Join(absolute, "identity.json"), identity); err != nil {
		return nil, false, err
	}
	return j, true, nil
}

func (j *Journal) Identity(ctx context.Context) (memory.Identity, error) {
	lease, _, err := j.lock.Acquire(ctx, "__memory_journal__", locking.MaxWait)
	if err != nil {
		return memory.Identity{}, err
	}
	defer lease.Release()
	return j.readIdentity()
}

func (j *Journal) Load(ctx context.Context, id memory.ID) (Operation, error) {
	lease, _, err := j.lock.Acquire(ctx, "__memory_journal__", locking.MaxWait)
	if err != nil {
		return Operation{}, err
	}
	defer lease.Release()
	return j.readOperation(id)
}

func (j *Journal) AdvanceEpoch(ctx context.Context, expected int64) (memory.Identity, error) {
	lease, _, err := j.lock.Acquire(ctx, "__memory_recovery__", locking.MaxWait)
	if err != nil {
		return memory.Identity{}, err
	}
	defer lease.Release()
	identity, err := j.readIdentity()
	if err != nil {
		return identity, err
	}
	if expected != identity.RecoveryEpoch || expected == math.MaxInt64 {
		return identity, ErrInvalid
	}
	identity.RecoveryEpoch++
	err = writeJSON(filepath.Join(j.path, "identity.json"), identity)
	return identity, err
}

func (j *Journal) Begin(ctx context.Context, request Request) (Operation, error) {
	lease, _, err := j.lock.Acquire(ctx, "__memory_journal__", locking.MaxWait)
	if err != nil {
		return Operation{}, err
	}
	defer lease.Release()
	identity, err := j.readIdentity()
	if err != nil {
		return Operation{}, err
	}
	if request.OperationID == "" {
		request.OperationID, err = memory.NewID()
		if err != nil {
			return Operation{}, err
		}
	}
	request.VaultID, request.RecoveryEpoch = identity.VaultID, identity.RecoveryEpoch
	request.CreatedAt = time.Now().UTC().UnixMilli()
	if request.RetryOf != "" {
		previous, err := j.readOperation(request.RetryOf)
		if err != nil || previous.Request.VaultID != identity.VaultID ||
			previous.Request.RecoveryEpoch >= identity.RecoveryEpoch ||
			previous.Request.PlannedSHA256 != request.PlannedSHA256 ||
			previous.Request.Path != request.Path || previous.Request.InputDigest != request.InputDigest {
			return Operation{}, ErrInvalid
		}
	}
	request.InputDigest = ""
	request.InputDigest, err = requestDigest(request)
	if err != nil || request.validate() != nil {
		return Operation{}, ErrInvalid
	}
	directory := j.directory(request.OperationID)
	if _, err := os.Lstat(directory); err == nil || !errors.Is(err, os.ErrNotExist) {
		return Operation{}, ErrInvalid
	}
	if err := secureDirectory(directory); err != nil {
		return Operation{}, err
	}
	if err := writeJSON(filepath.Join(directory, "request.json"), request); err != nil {
		return Operation{}, err
	}
	return Operation{Request: request}, nil
}

// Advance appends an immutable numbered checkpoint. Stale callers cannot
// overwrite a checkpoint or resurrect an operation from another recovery epoch.
func (j *Journal) Advance(ctx context.Context, operation Operation, state, code string) (Operation, error) {
	lease, _, err := j.lock.Acquire(ctx, "__memory_journal__", locking.MaxWait)
	if err != nil {
		return operation, err
	}
	defer lease.Release()
	identity, err := j.readIdentity()
	if err != nil {
		return operation, err
	}
	current, err := j.readOperation(operation.Request.OperationID)
	if err != nil {
		return operation, err
	}
	if current.Request.InputDigest != operation.Request.InputDigest ||
		current.Checkpoint.Sequence != operation.Checkpoint.Sequence ||
		current.Request.VaultID != identity.VaultID || operation.Request.RecoveryEpoch != identity.RecoveryEpoch {
		return operation, ErrInvalid
	}
	if current.Checkpoint.Sequence >= 10000 || len(code) > 96 || !validState(state) {
		return operation, ErrInvalid
	}
	for _, c := range code {
		if !(c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_') {
			return operation, ErrInvalid
		}
	}
	if terminal(current.Checkpoint.State) {
		return operation, ErrInvalid
	}
	current.Checkpoint = Checkpoint{Sequence: current.Checkpoint.Sequence + 1, State: state, Code: code, At: time.Now().UTC().UnixMilli()}
	name := fmt.Sprintf("%08d.json", current.Checkpoint.Sequence)
	err = writeJSON(filepath.Join(j.directory(current.Request.OperationID), name), current.Checkpoint)
	return current, err
}

// Operations includes terminal intents: they are still recovery authorities
// after the SQL projection is lost. No contents from the Vault are read here.
func (j *Journal) Operations(ctx context.Context) ([]Operation, error) {
	lease, _, err := j.lock.Acquire(ctx, "__memory_journal__", locking.MaxWait)
	if err != nil {
		return nil, err
	}
	defer lease.Release()
	entries, err := os.ReadDir(filepath.Join(j.path, "journal"))
	if err != nil {
		return nil, err
	}
	result := []Operation{}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".tmp-") {
			continue
		}
		id := memory.ID(entry.Name())
		if !entry.IsDir() || entry.Type()&os.ModeSymlink != 0 || id.Validate() != nil {
			return nil, ErrInvalid
		}
		if _, err := os.Lstat(filepath.Join(j.directory(id), "request.json")); errors.Is(err, os.ErrNotExist) {
			// Crash before request rename: no intent was accepted.
			continue
		}
		operation, err := j.readOperation(id)
		if err != nil {
			return nil, err
		}
		result = append(result, operation)
	}
	sort.Slice(result, func(i, k int) bool {
		if result[i].Request.CreatedAt == result[k].Request.CreatedAt {
			return result[i].Request.OperationID < result[k].Request.OperationID
		}
		return result[i].Request.CreatedAt < result[k].Request.CreatedAt
	})
	return result, nil
}

func (j *Journal) directory(id memory.ID) string { return filepath.Join(j.path, "journal", string(id)) }

func (j *Journal) readIdentity() (memory.Identity, error) {
	var identity memory.Identity
	if err := readJSON(filepath.Join(j.path, "identity.json"), &identity); err != nil {
		return identity, err
	}
	return identity, identity.Validate()
}

func (j *Journal) readOperation(id memory.ID) (Operation, error) {
	if id.Validate() != nil {
		return Operation{}, ErrInvalid
	}
	var operation Operation
	directory := j.directory(id)
	if err := readJSON(filepath.Join(directory, "request.json"), &operation.Request); err != nil {
		return operation, err
	}
	requestHash, err := requestDigest(operation.Request)
	if err != nil || operation.Request.OperationID != id || operation.Request.validate() != nil || requestHash != operation.Request.InputDigest {
		return operation, ErrInvalid
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return operation, err
	}
	for _, entry := range entries {
		if entry.Name() == "request.json" || strings.HasPrefix(entry.Name(), ".tmp-") {
			continue
		}
		n, err := strconv.Atoi(strings.TrimSuffix(entry.Name(), ".json"))
		if err != nil || n != operation.Checkpoint.Sequence+1 || entry.Name() != fmt.Sprintf("%08d.json", n) || n > 10000 {
			return operation, ErrInvalid
		}
		var checkpoint Checkpoint
		if err := readJSON(filepath.Join(directory, entry.Name()), &checkpoint); err != nil {
			return operation, err
		}
		if checkpoint.Sequence != n || !validState(checkpoint.State) || checkpoint.At < operation.Request.CreatedAt ||
			terminal(operation.Checkpoint.State) || len(checkpoint.Code) > 96 {
			return operation, ErrInvalid
		}
		operation.Checkpoint = checkpoint
	}
	return operation, nil
}

func requestDigest(request Request) (string, error) {
	request.InputDigest = ""
	raw, err := json.Marshal(request)
	if err != nil {
		return "", err
	}
	raw, err = memory.CanonicalJSON(raw)
	return fmt.Sprintf("%x", sha256.Sum256(raw)), err
}

func (r Request) validate() error {
	canonical, err := policy.CanonicalPath(r.Path)
	if err != nil || canonical != r.Path || canonical == "" || r.OperationID.Validate() != nil ||
		r.RetryOf != "" && r.RetryOf.Validate() != nil ||
		r.VaultID.Validate() != nil || r.ScopeID.Validate() != nil || r.RecoveryEpoch <= 0 ||
		r.CreatedAt <= 0 || r.PrincipalID == "" || len(r.PrincipalID) > 256 || !digest(r.InputDigest) ||
		!digest(r.RuntimeFingerprint) {
		return ErrInvalid
	}
	for _, hash := range []string{r.ExpectedSHA256, r.PlannedSHA256, r.IdempotencyDigest} {
		if hash != "" && !digest(hash) {
			return ErrInvalid
		}
	}
	if (r.ExpectedVersion == "") != (r.ExpectedSHA256 == "") ||
		r.ExpectedVersion != "" && (len(r.ExpectedVersion) != 16 || r.ExpectedSHA256[:16] != r.ExpectedVersion) {
		return ErrInvalid
	}
	switch r.JobType {
	case "source-register":
		if r.PlannedSHA256 == "" || r.Destination != "" || r.TrashName != "" || r.RegistrationJSON == "" {
			return ErrInvalid
		}
		canonical, err := memory.CanonicalJSON([]byte(r.RegistrationJSON))
		if err != nil || string(canonical) != r.RegistrationJSON {
			return ErrInvalid
		}
		var registration memory.SourceRegistration
		d := json.NewDecoder(bytes.NewReader(canonical))
		d.DisallowUnknownFields()
		if d.Decode(&registration) != nil || registration.Validate() != nil {
			return ErrInvalid
		}
	case "source-write", "source-observe":
		if r.PlannedSHA256 == "" || r.Destination != "" || r.TrashName != "" {
			return ErrInvalid
		}
	case "source-move":
		dest, err := policy.CanonicalPath(r.Destination)
		if err != nil || dest != r.Destination || dest == "" || dest == r.Path ||
			r.ExpectedSHA256 == "" || r.PlannedSHA256 != r.ExpectedSHA256 || r.TrashName != "" {
			return ErrInvalid
		}
	case "source-delete":
		if r.Destination != "" || r.PlannedSHA256 != "" ||
			r.TrashName != "" && (filepath.Base(r.TrashName) != r.TrashName || strings.HasPrefix(r.TrashName, ".")) {
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	if r.JobType != "source-register" && r.RegistrationJSON != "" {
		return ErrInvalid
	}
	return nil
}

func digest(s string) bool {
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

func validState(s string) bool {
	switch s {
	case "file-written", "done", "cancelled", "superseded", "failed":
		return true
	}
	return false
}

func terminal(s string) bool {
	return s == "done" || s == "cancelled" || s == "superseded" || s == "failed"
}

func secureDirectory(path string) error {
	if err := safePath(path); err != nil {
		return err
	}
	if err := os.MkdirAll(path, 0o700); err != nil {
		return errors.New("cannot create journal directory")
	}
	if err := os.Chmod(path, 0o700); err != nil {
		return err
	}
	return syncDirectory(filepath.Dir(path))
}

func safePath(path string) error {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return ErrInvalid
	}
	// /tmp on macOS is a system alias; canonicalize the existing ancestor
	// once at Open, while rejecting symlinks within the controlled directory.
	for current := absolute; current != filepath.Dir(current); current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || info.Mode()&os.ModeSymlink != 0 && current != "/tmp" && current != "/var" {
			return ErrInvalid
		}
	}
	return nil
}

func readJSON(path string, target any) error {
	if err := safePath(path); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() > 1<<20 {
		return ErrInvalid
	}
	file, err := os.Open(path)
	if err != nil {
		return errors.New("cannot read journal")
	}
	defer file.Close()
	actual, err := file.Stat()
	if err != nil || !os.SameFile(info, actual) {
		return ErrInvalid
	}
	raw, err := io.ReadAll(io.LimitReader(file, (1<<20)+1))
	if err != nil || len(raw) > 1<<20 {
		return ErrInvalid
	}
	canonical, err := memory.CanonicalJSON(raw)
	if err != nil || !bytes.Equal(raw, canonical) {
		return ErrInvalid
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return ErrInvalid
	}
	return nil
}

func writeJSON(path string, value any) error {
	if err := safePath(path); err != nil {
		return err
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	raw, err = memory.CanonicalJSON(raw)
	if err != nil || len(raw) > 1<<20 {
		return ErrInvalid
	}
	directory := filepath.Dir(path)
	file, err := os.CreateTemp(directory, ".tmp-")
	if err != nil {
		return errors.New("cannot create journal checkpoint")
	}
	defer os.Remove(file.Name())
	if err = file.Chmod(0o600); err == nil {
		_, err = file.Write(raw)
	}
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return errors.New("cannot persist journal checkpoint")
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return errors.New("cannot publish journal checkpoint")
	}
	return syncDirectory(directory)
}

func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return errors.New("cannot open journal directory")
	}
	defer directory.Close()
	if err := directory.Sync(); err != nil {
		return errors.New("cannot sync journal directory")
	}
	return nil
}
