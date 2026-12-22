package httpapi

import (
	"net/http"
	"strconv"
	"time"

	"kbgo/internal/settings"
)

var secretNames = map[string]struct{}{
	settings.MySQLPasswordSecret: {}, settings.EmbeddingAPIKeySecret: {}, settings.SnapshotTokenSecret: {},
}

func validateSecretChanges(w http.ResponseWriter, changes map[string]string, allowed ...string) bool {
	for key, value := range changes {
		permitted := false
		for _, name := range allowed {
			permitted = permitted || key == name
		}
		if _, ok := secretNames[key]; !ok || !permitted {
			writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "该配置不支持此密钥")
			return false
		}
		if value == "••••••" {
			writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "密钥不能使用掩码")
			return false
		}
	}
	return true
}

func (a *API) revealSecret(w http.ResponseWriter, r *http.Request, actor principal) {
	w.Header().Set("Cache-Control", "no-store")
	if !hasCSRF(r) {
		writeError(w, http.StatusForbidden, "CSRF_REQUIRED", "X-KB-CSRF header required")
		return
	}
	if actor.Kind != "session" {
		writeError(w, http.StatusForbidden, "FORBIDDEN", "仅主管理会话可以查看密钥")
		return
	}
	defer r.Body.Close()
	var input struct {
		Key string `json:"key"`
	}
	if err := decodeStrict(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "请求 JSON 无效")
		return
	}
	if _, ok := secretNames[input.Key]; !ok {
		writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "未知的密钥名称")
		return
	}
	managementTarget(r, "secret", input.Key, "")
	if !a.allowReveal(actor) {
		writeError(w, http.StatusTooManyRequests, "RATE_LIMITED", "操作过于频繁，请稍后再试")
		return
	}
	views, err := settings.LoadSecretViewsWithConfig(a.settingsPath, a.baseConfig)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "读取密钥状态失败")
		return
	}
	if views[input.Key].Source != "saved" {
		writeError(w, http.StatusConflict, "SECRET_NOT_CONFIGURED", "该密钥未保存，环境变量来源不可查看")
		return
	}
	_, secrets, err := settings.Effective(a.settingsPath, a.baseConfig)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "读取密钥失败")
		return
	}
	value := secretValue(secrets, input.Key)
	if value == "" {
		writeError(w, http.StatusConflict, "SECRET_NOT_CONFIGURED", "该密钥未配置")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"key": input.Key, "value": value})
}

func (a *API) allowReveal(actor principal) bool {
	now := time.Now()
	cutoff := now.Add(-time.Minute)
	key := actor.Username + ":" + strconv.FormatInt(actor.SessionVersion, 10)
	mu, limits := &a.sharedReveal.mu, a.sharedReveal.limits
	mu.Lock()
	defer mu.Unlock()
	items := limits[key]
	kept := items[:0]
	for _, item := range items {
		if item.After(cutoff) {
			kept = append(kept, item)
		}
	}
	if len(kept) >= 10 {
		limits[key] = kept
		return false
	}
	limits[key] = append(kept, now)
	return true
}

func secretValue(secrets settings.Secrets, key string) string {
	switch key {
	case settings.MySQLPasswordSecret:
		return secrets.MySQLPassword
	case settings.EmbeddingAPIKeySecret:
		return secrets.EmbeddingAPIKey
	case settings.SnapshotTokenSecret:
		return secrets.SnapshotToken
	default:
		return ""
	}
}
