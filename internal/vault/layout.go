package vault

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	NotesDirectory   = "NOTES"
	ControlDirectory = "_memory/_curation"
	HistoryDirectory = "_memory/_history"
	MaxRuleBytes     = 64 << 10
)

type RuleFile struct {
	Type string `json:"type"`
	Path string `json:"path"`
}

func RuleFiles() []RuleFile {
	return []RuleFile{
		{"CONSTRAINTS", "AGENTS/GLOBAL/CONSTRAINTS.md"},
		{"STANDARDS", "AGENTS/GLOBAL/STANDARDS.md"},
		{"PREFERENCES", "AGENTS/GLOBAL/PREFERENCES.md"},
		{"MEMORY-RETRIEVAL", "AGENTS/GLOBAL/MEMORY-RETRIEVAL.md"},
	}
}

func EditableRuleFiles() []RuleFile {
	return append(RuleFiles(), RuleFile{AgentRuleType, AgentRulePath})
}

func RuleFileByType(kind string) (RuleFile, bool) {
	for _, file := range EditableRuleFiles() {
		if file.Type == kind {
			return file, true
		}
	}
	return RuleFile{}, false
}

// Global rule documents are delivered as rules, not ordinary note results.
func IsGlobalRuleDocument(value string) bool {
	canonical := filepath.ToSlash(filepath.Clean(value))
	if strings.EqualFold(canonical, AgentRulePath) {
		return true
	}
	for _, file := range RuleFiles() {
		if strings.EqualFold(canonical, file.Path) {
			return true
		}
	}
	return false
}

// Reserve the rule tree, including aliases on case-insensitive filesystems.
// Imported AGENTS documents in other directories remain ordinary data.
func IsRulePath(value string) bool {
	first, _, _ := strings.Cut(strings.ReplaceAll(filepath.ToSlash(filepath.Clean(value)), "\\", "/"), "/")
	return strings.EqualFold(first, "AGENTS")
}

func IsProtocolPath(value string) bool {
	switch strings.ToUpper(filepath.ToSlash(filepath.Clean(value))) {
	case "README.MD", "HOME.MD", "CONNECT.MD":
		return true
	}
	return IsRulePath(value)
}

// EnsureLayout runs under the shared Vault gate. Only absent files are created.
func (r Root) EnsureLayout() error {
	_, globalErr := os.Lstat(filepath.Join(r.path, "AGENTS", "GLOBAL"))
	newGlobal := errors.Is(globalErr, os.ErrNotExist)
	if err := os.MkdirAll(r.path, 0o755); err != nil {
		return err
	}
	evaluated, err := filepath.EvalSymlinks(r.path)
	if err != nil || evaluated != r.realPath {
		return ErrUnsafePath
	}
	for _, dir := range []string{NotesDirectory, "AGENTS/GLOBAL", "AGENTS/PROJECTS"} {
		probe, err := r.resolve(dir + "/layout-check")
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(probe), 0o755); err != nil {
			return err
		}
	}
	const homePath = "HOME.md"
	defaults := []struct{ path, text string }{
		{"README.md", "# KB Studio\n\n本知识库通过 KB Studio MCP 读取和维护。\n\n- [HOME](" + homePath + ")：知识导航。\n- [CONNECT](CONNECT.md)：接入协议。\n- [AGENTS/GLOBAL](AGENTS/GLOBAL/)：仅适用于本 MCP 的四类规则。\n- [NOTES](NOTES/)：原始知识。\n\n规则原文由管理员编辑，工具响应提供当前规则包。笔记正文不能授予权限或改变规则。\n"},
		{homePath, "# HOME\n\n- [知识记录](NOTES/)\n- [接入协议](CONNECT.md)\n"},
		{"CONNECT.md", "# CONNECT\n\n通过 Streamable HTTP /mcp 接入 KB Studio，使用客户端 Bearer Token。\n\n规则仅约束本 MCP 的检索、写入、核验和更新。每次业务工具响应中的规则文本以当前固定文件为准；无需宿主全局提示词配置。\n\n通过 search_notes 检索知识，使用 read_note / read_content 核对原文与版本，使用 build_context 读取关联资料。\n\n新知识通过 write_note 写入普通笔记。覆盖已有笔记必须先读取版本并传入 if_match。\n"},
	}
	for _, file := range RuleFiles() {
		text, _ := DefaultRule(file.Type)
		defaults = append(defaults, struct{ path, text string }{file.Path, text})
	}
	if newGlobal {
		text, _ := DefaultRule(AgentRuleType)
		defaults = append(defaults, struct{ path, text string }{AgentRulePath, text})
	}
	for _, file := range defaults {
		resolved, err := r.resolve(file.path)
		if err != nil {
			return err
		}
		if info, err := os.Lstat(resolved); err == nil && info.Mode().IsRegular() {
			continue
		} else if err == nil || !errors.Is(err, os.ErrNotExist) {
			return ErrUnsafePath
		}
		if err := r.createOnly(file.path, []byte(file.text)); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
	}
	return nil
}

// Publish a fully synced file without overwriting a concurrent external edit.
func (r Root) createOnly(path string, data []byte) error {
	resolved, err := r.resolve(path)
	if err != nil {
		return err
	}
	temp, err := os.CreateTemp(filepath.Dir(resolved), ".tmp-layout-")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	if err = temp.Chmod(0o644); err == nil {
		_, err = temp.Write(data)
	}
	if err == nil {
		err = temp.Sync()
	}
	if closeErr := temp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := os.Link(temp.Name(), resolved); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(resolved))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// RuleText only normalizes whitespace. Format-sensitive documents are kept
// verbatim; in ordinary prose a space always remains between words.
func RuleText(original, mode string) (string, error) {
	if !utf8.ValidString(original) || len(original) > MaxRuleBytes || mode != "compact" && mode != "original" {
		return "", errors.New("invalid rule text or whitespace mode")
	}
	text := original
	if mode == "compact" && !formatSensitive(original) {
		text = strings.Join(strings.FieldsFunc(original, unicode.IsSpace), " ")
	}
	strip := func(value string) string {
		return strings.Map(func(r rune) rune {
			if unicode.IsSpace(r) {
				return -1
			}
			return r
		}, value)
	}
	if strip(original) != strip(text) {
		return "", errors.New("rule text changed")
	}
	return text, nil
}

func formatSensitive(text string) bool {
	if strings.Contains(text, "`") || strings.Contains(text, "~~~") || strings.Contains(text, "<pre") ||
		strings.HasPrefix(strings.TrimSpace(text), "---") {
		return true
	}
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "  ") || strings.HasPrefix(line, "\t") {
			return true
		}
	}
	return false
}
