package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"

	"kbgo/internal/memory"
	"kbgo/internal/memory/policy"
	"kbgo/internal/memory/source"
	"kbgo/internal/vault"
)

var ErrRulesUnavailable = errors.New("503 RULES_UNAVAILABLE")

type ruleEntry struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type fixedRuleCache struct {
	version string
	payload string
}

type FixedRuleDocument struct {
	vault.RuleFile
	Content string `json:"content"`
	Version string `json:"version"`
}

type FixedRuleBundle struct {
	Version    string              `json:"version"`
	Payload    string              `json:"payload"`
	Whitespace string              `json:"whitespace"`
	Files      []FixedRuleDocument `json:"files,omitempty"`
}

// FixedRules is the baseline MCP usage protocol, visible to every authorized
// business-tool caller. Its authority comes only from these fixed paths.
// Full file hashes are read every time; the cache never trusts mtime alone.
func (s *Store) FixedRules(ctx context.Context) (FixedRuleBundle, error) {
	if s.memoryLifecycle == nil {
		return FixedRuleBundle{}, ErrRulesUnavailable
	}
	if err := s.CheckMemoryFence(ctx); err != nil {
		return FixedRuleBundle{}, err
	}
	mode := s.MemoryOptions().Rules.Mode()
	result := FixedRuleBundle{Whitespace: mode, Files: []FixedRuleDocument{}}
	versions := []string{mode}
	for _, file := range vault.RuleFiles() {
		raw, err := s.memoryLifecycle.root.ReadBounded(file.Path, vault.MaxRuleBytes)
		if err != nil {
			return FixedRuleBundle{}, ErrRulesUnavailable
		}
		version := fullChecksum(raw)
		versions = append(versions, file.Type, version)
		result.Files = append(result.Files, FixedRuleDocument{file, string(raw), version})
	}
	agent, err := s.memoryLifecycle.root.ReadBounded(vault.AgentRulePath, vault.MaxRuleBytes)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return FixedRuleBundle{}, ErrRulesUnavailable
	}
	presence, agentHash := "present", fullChecksum(agent)
	agentVersion := agentHash
	if errors.Is(err, os.ErrNotExist) {
		presence, agentVersion = "absent", "absent"
	}
	result.Files = append(result.Files, FixedRuleDocument{
		RuleFile: vault.RuleFile{Type: vault.AgentRuleType, Path: vault.AgentRulePath},
		Content:  string(agent),
		Version:  agentVersion,
	})
	versions = append(versions, vault.AgentRuleType, presence, agentHash, vault.AgentRulePrecedence)
	clientFP, hasClientFP := s.ClientRulesFingerprint(ctx)
	if hasClientFP {
		versions = append(versions, "CLIENT-RULES-SYNC", clientFP)
	}
	key, err := json.Marshal(versions)
	if err != nil {
		return FixedRuleBundle{}, ErrRulesUnavailable
	}
	result.Version = fullChecksum(key)
	s.ruleMu.Lock()
	defer s.ruleMu.Unlock()
	if s.ruleCache != nil && s.ruleCache.version == result.Version {
		result.Payload = s.ruleCache.payload
		return result, nil
	}
	entries := []ruleEntry{}
	for _, doc := range result.Files {
		if doc.Type == vault.AgentRuleType && presence == "absent" {
			continue
		}
		text, err := vault.RuleText(doc.Content, mode)
		if err != nil {
			return FixedRuleBundle{}, ErrRulesUnavailable
		}
		entries = append(entries, ruleEntry{doc.Type, text})
	}
	entries = append(entries, ruleEntry{"RULE-PRECEDENCE", vault.AgentRulePrecedence})
	if hasClientFP {
		entries = append(entries, ruleEntry{"CLIENT-RULES-SYNC", vault.ClientRulesSyncInstruction(clientFP)})
	}
	var encoded bytes.Buffer
	encoder := json.NewEncoder(&encoded)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(entries); err != nil {
		return FixedRuleBundle{}, ErrRulesUnavailable
	}
	result.Payload = string(bytes.TrimSuffix(encoded.Bytes(), []byte("\n")))
	s.ruleCache = &fixedRuleCache{result.Version, result.Payload}
	return result, nil
}

func (s *Store) adminRules(ctx context.Context) (*DataAccess, error) {
	a, err := s.DataAccess(ctx, "rule.manage")
	if err != nil {
		return nil, err
	}
	if a.principal.kind != "admin" && a.principal.kind != "local" {
		return nil, policy.ErrForbidden
	}
	return a, nil
}

func (s *Store) RuleDocuments(ctx context.Context) (FixedRuleBundle, error) {
	a, err := s.adminRules(ctx)
	if err != nil {
		return FixedRuleBundle{}, err
	}
	bundle, err := s.CallerRules(ctx)
	if err != nil {
		return FixedRuleBundle{}, err
	}
	if err := a.Validate(ctx); err != nil {
		return FixedRuleBundle{}, err
	}
	return bundle, nil
}

// SaveRule only accepts a fixed enum and a full source version. The file is the
// publication point; the derived cache is disposable, including after a crash.
func (s *Store) SaveRule(ctx context.Context, kind, content, ifMatch string) (FixedRuleBundle, error) {
	if s.memoryLifecycle == nil {
		return FixedRuleBundle{}, ErrRulesUnavailable
	}
	file, ok := vault.RuleFileByType(kind)
	if !ok {
		return FixedRuleBundle{}, memory.ErrArgument
	}
	path := file.Path
	if _, err := vault.RuleText(content, s.MemoryOptions().Rules.Mode()); err != nil {
		return FixedRuleBundle{}, memory.ErrArgument
	}
	if _, err := vault.Parse([]byte(content)); err != nil {
		return FixedRuleBundle{}, memory.ErrArgument
	}
	lease, err := s.acquire(ctx, "__fixed_rules_save__")
	if err != nil {
		return FixedRuleBundle{}, err
	}
	defer lease.Release()
	ctx = lease.Context()
	a, err := s.adminRules(ctx)
	if err != nil {
		return FixedRuleBundle{}, err
	}
	current, err := s.memoryLifecycle.root.ReadBounded(path, vault.MaxRuleBytes)
	existed, currentVersion := true, ""
	if err != nil {
		if kind == vault.AgentRuleType && errors.Is(err, os.ErrNotExist) {
			existed, currentVersion = false, "absent"
		} else {
			return FixedRuleBundle{}, ErrRulesUnavailable
		}
	} else {
		currentVersion = fullChecksum(current)
	}
	if ifMatch == "" || currentVersion != ifMatch {
		return FixedRuleBundle{}, source.ErrStale
	}
	if err := a.Validate(ctx); err != nil {
		return FixedRuleBundle{}, err
	}
	// Recheck after authorization and before the atomic file publication.
	checked, checkErr := s.memoryLifecycle.root.ReadBounded(path, vault.MaxRuleBytes)
	if existed {
		if checkErr != nil || !bytes.Equal(checked, current) {
			return FixedRuleBundle{}, source.ErrStale
		}
	} else if !errors.Is(checkErr, os.ErrNotExist) {
		return FixedRuleBundle{}, source.ErrStale
	}
	if !existed || !bytes.Equal(current, []byte(content)) {
		if err := s.memoryLifecycle.root.AtomicWrite(path, []byte(content)); err != nil {
			return FixedRuleBundle{}, ErrRulesUnavailable
		}
	}
	bundle, err := s.CallerRules(ctx)
	if err != nil {
		return FixedRuleBundle{}, err
	}
	for _, doc := range bundle.Files {
		if doc.Type == kind && (doc.Version == "absent" || doc.Content != content) {
			return FixedRuleBundle{}, source.ErrStale
		}
	}
	return bundle, nil
}

// ClientRulesFingerprint reads CONNECT.md from the Vault and returns the
// 8-character MD5 fingerprint of its canonical client global-rule block.
func (s *Store) ClientRulesFingerprint(ctx context.Context) (string, bool) {
	if s.memoryLifecycle == nil {
		return "", false
	}
	raw, err := s.memoryLifecycle.root.ReadBounded(vault.ConnectPath, vault.MaxRuleBytes)
	if err != nil {
		return "", false
	}
	return vault.ClientRulesFingerprint(string(raw))
}

func (s *Store) ResetRule(ctx context.Context, kind, ifMatch string) (FixedRuleBundle, error) {
	content, ok := vault.DefaultRule(kind)
	if !ok {
		return FixedRuleBundle{}, memory.ErrArgument
	}
	return s.SaveRule(ctx, kind, content, ifMatch)
}
