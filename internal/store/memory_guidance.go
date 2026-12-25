package store

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"kbgo/internal/memory/policy"
	"kbgo/internal/vault"
)

const retrievalGuidance = "使用`search_notes` 针对任务关键词检索；需要核对原文、协议或写入版本时，使用`read_note` /`read_content` 。关联资料可通过`build_context` 读取。"

// CallerRules adds capability-dependent guidance outside the shared file cache.
func (s *Store) CallerRules(ctx context.Context) (FixedRuleBundle, error) {
	bundle, err := s.FixedRules(ctx)
	if err != nil {
		return FixedRuleBundle{}, err
	}
	allowed, err := s.retrievalGuidanceAllowed(ctx)
	if err != nil || !allowed {
		return bundle, err
	}
	var entries []ruleEntry
	if err := json.Unmarshal([]byte(bundle.Payload), &entries); err != nil {
		return FixedRuleBundle{}, ErrRulesUnavailable
	}
	guidanceEntry := ruleEntry{"RETRIEVAL-GUIDANCE", retrievalGuidance}
	// Place RETRIEVAL-GUIDANCE in P0 right after RULE-PRECEDENCE.
	if len(entries) > 0 && entries[0].Type == "RULE-PRECEDENCE" {
		reordered := make([]ruleEntry, 0, len(entries)+1)
		reordered = append(reordered, entries[0], guidanceEntry)
		reordered = append(reordered, entries[1:]...)
		entries = reordered
	} else {
		entries = append([]ruleEntry{guidanceEntry}, entries...)
	}
	types := make([]string, 0, len(entries))
	for _, item := range entries {
		types = append(types, item.Type)
	}
	var encoded bytes.Buffer
	encoder := json.NewEncoder(&encoded)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(entries); err != nil {
		return FixedRuleBundle{}, ErrRulesUnavailable
	}
	bundle.Payload = string(bytes.TrimSuffix(encoded.Bytes(), []byte("\n")))
	bundle.Types = types
	bundle.Version = fullChecksum([]byte(bundle.Version + "\n" + retrievalGuidance))
	return bundle, nil
}

func (s *Store) retrievalGuidanceAllowed(ctx context.Context) (bool, error) {
	if s.memoryLifecycle != nil {
		if err := s.CheckMemoryFence(ctx); err != nil {
			return false, err
		}
	}
	p, ok := ctx.Value(authorizationKey{}).(AuthorizationPrincipal)
	if !ok {
		return false, policy.ErrForbidden
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	revision, err := s.lockAuthorization(ctx, tx)
	if err != nil {
		return false, err
	}
	client, err := s.principalRole(ctx, tx, p)
	if err != nil {
		return false, err
	}
	cacheKey := fmt.Sprintf("%s|%s|%s", p.kind, client.ID, client.Role)
	s.guidanceMu.RLock()
	if s.guidanceRev == revision && s.guidanceCache != nil {
		if cached, hit := s.guidanceCache[cacheKey]; hit {
			s.guidanceMu.RUnlock()
			if err := tx.Commit(); err != nil {
				return false, err
			}
			return cached, nil
		}
	}
	s.guidanceMu.RUnlock()

	tools := []string{"search_notes", "read_note", "read_content", "build_context"}
	for _, tool := range tools {
		toolOK, err := s.authorizationTool(ctx, tx, client, tool)
		if err != nil {
			return false, err
		}
		if !toolOK {
			if err := tx.Commit(); err != nil {
				return false, err
			}
			s.storeGuidanceCache(revision, cacheKey, false)
			return false, nil
		}
	}
	snapshot, err := s.authorizationSnapshot(ctx, tx, client, p.kind == "client")
	if err != nil {
		return false, err
	}
	var localProvider string
	if err := tx.QueryRowContext(ctx, "SELECT `value` FROM memory_state WHERE `key`='authorization_local_provider'").Scan(&localProvider); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	compiled, err := snapshot.Compile()
	if err != nil {
		return false, policy.ErrInvalid
	}
	// Ordinary raw-note tools operate on the local Vault. Require an actual
	// intersection of role, provider and client boundaries, not tool names alone.
	paths := map[string]bool{vault.NotesDirectory + "/retrieval-guidance.md": true}
	prefixes := []string{}
	for _, grant := range snapshot.Grants {
		prefixes = append(prefixes, grant.PathPrefix)
	}
	for _, binding := range snapshot.Bindings {
		if binding.ProviderID == localProvider {
			prefixes = append(prefixes, binding.PathPrefix)
		}
	}
	for _, binding := range snapshot.Providers[localProvider].Limits {
		prefixes = append(prefixes, binding.PathPrefix)
	}
	for _, prefix := range prefixes {
		if prefix == "" {
			continue
		}
		path := prefix
		if !strings.HasSuffix(path, ".md") {
			path += "/retrieval-guidance.md"
		}
		if strings.HasPrefix(path, vault.NotesDirectory+"/") {
			paths[path] = true
		}
	}
	allowed := false
	for path := range paths {
		match := true
		resource := policy.Resource{ProviderID: localProvider, Path: path}
		for _, tool := range tools {
			if compiled.Authorize(policy.Request{Action: tool, Resources: []policy.Resource{resource}}) != nil {
				match = false
				break
			}
		}
		if match {
			allowed = true
			break
		}
	}
	if err := s.ValidateAuthorization(ctx, p, revision); err != nil {
		return false, err
	}
	s.storeGuidanceCache(revision, cacheKey, allowed)
	return allowed, nil
}

func (s *Store) storeGuidanceCache(revision int64, key string, allowed bool) {
	s.guidanceMu.Lock()
	defer s.guidanceMu.Unlock()
	if s.guidanceRev != revision || s.guidanceCache == nil || len(s.guidanceCache) >= 256 {
		s.guidanceRev = revision
		s.guidanceCache = make(map[string]bool)
	}
	s.guidanceCache[key] = allowed
}
