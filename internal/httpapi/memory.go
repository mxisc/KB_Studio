package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"kbgo/internal/memory"
	"kbgo/internal/memory/model"
	"kbgo/internal/memory/policy"
	"kbgo/internal/memory/source"
	"kbgo/internal/store"
)

func decodeMemoryRequest(w http.ResponseWriter, r *http.Request, actor principal, target any) bool {
	return decodeMemoryBody(w, r, actor, target, 32<<10)
}

func decodeMemoryBody(w http.ResponseWriter, r *http.Request, actor principal, target any, limit int64) bool {
	if actor.Kind == "session" && !hasCSRF(r) {
		writeError(w, http.StatusForbidden, "FORBIDDEN", "missing csrf header")
		return false
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		writeMemoryError(w, memory.ErrArgument)
		return false
	}
	raw, err = memory.CanonicalJSON(raw)
	if err != nil {
		writeMemoryError(w, memory.ErrArgument)
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(target) != nil {
		writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "invalid request")
		return false
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "invalid request")
		return false
	}
	return true
}

func writeMemoryError(w http.ResponseWriter, err error) {
	status, code := http.StatusServiceUnavailable, "SOURCE_UNAVAILABLE"
	switch {
	case errors.Is(err, memory.ErrSensitive):
		status, code = http.StatusBadRequest, "SENSITIVE_CONTENT"
	case errors.Is(err, memory.ErrConflict):
		status, code = http.StatusConflict, "CONFLICT"
	case errors.Is(err, memory.ErrArgument), errors.Is(err, policy.ErrInvalid):
		status, code = http.StatusBadRequest, "INVALID_ARGUMENT"
	case errors.Is(err, policy.ErrStale):
		status, code = http.StatusGone, "AUTHORIZATION_EXPIRED"
	case errors.Is(err, policy.ErrForbidden), errors.Is(err, source.ErrForbidden), err.Error() == "403 FORBIDDEN":
		status, code = http.StatusForbidden, "FORBIDDEN"
	case errors.Is(err, model.ErrBudget):
		status, code = http.StatusUnprocessableEntity, "BUDGET_TOO_SMALL"
	case errors.Is(err, model.ErrMismatch):
		code = "MODEL_PROFILE_MISMATCH"
	case errors.Is(err, context.DeadlineExceeded):
		status, code = http.StatusGatewayTimeout, "TIMEOUT"
	case errors.Is(err, context.Canceled):
		status, code = http.StatusRequestTimeout, "REQUEST_CANCELLED"
	case errors.Is(err, model.ErrUnavailable):
		code = "TOKENIZER_UNAVAILABLE"
	case errors.Is(err, source.ErrStale):
		status, code = http.StatusConflict, "STALE_VERSION"
	case errors.Is(err, store.ErrRulesUnavailable):
		code = "RULES_UNAVAILABLE"
	}
	writeError(w, status, code, code)
}
