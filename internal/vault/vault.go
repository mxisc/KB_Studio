package vault

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

var ErrUnsafePath = errors.New("path escapes vault")
var ErrReadLimit = errors.New("vault read limit exceeded")

type Root struct {
	path     string
	realPath string
}

type Metadata struct {
	Title  string
	Status string
	Scope  string
	Tags   []string
	Extra  map[string]any
}

type Note struct {
	Path     string
	Metadata Metadata
	Content  []byte
	Checksum string
	MTime    time.Time
}

func New(root string) (Root, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return Root{}, fmt.Errorf("resolve vault root: %w", err)
	}
	clean := filepath.Clean(abs)
	realPath := clean
	if evaluated, evalErr := filepath.EvalSymlinks(clean); evalErr == nil {
		realPath = evaluated
	} else if !errors.Is(evalErr, os.ErrNotExist) {
		return Root{}, fmt.Errorf("evaluate vault root: %w", evalErr)
	} else {
		// A new Vault still needs a canonical ancestor (macOS /var and /tmp
		// are aliases). Keep that identity stable after its creation.
		ancestor := clean
		for {
			ancestor = filepath.Dir(ancestor)
			evaluated, ancestorErr := filepath.EvalSymlinks(ancestor)
			if ancestorErr == nil {
				suffix, err := filepath.Rel(ancestor, clean)
				if err != nil {
					return Root{}, err
				}
				realPath = filepath.Join(evaluated, suffix)
				break
			}
			if !errors.Is(ancestorErr, os.ErrNotExist) || ancestor == filepath.Dir(ancestor) {
				return Root{}, ErrUnsafePath
			}
		}
	}
	return Root{path: clean, realPath: realPath}, nil
}

func (r Root) Path() string { return r.path }

// CleanupTemps removes only atomic-write temporary files inside the Vault.
func (r Root) CleanupTemps() error {
	return filepath.WalkDir(r.path, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if errors.Is(walkErr, os.ErrNotExist) {
				return nil
			}
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		if strings.HasPrefix(entry.Name(), ".tmp-") {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		return nil
	})
}

func (r Root) Scan() ([]Note, error) {
	var notes []Note
	err := filepath.WalkDir(r.path, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		name := entry.Name()
		if entry.IsDir() && path != r.path && ignoredName(name) {
			return filepath.SkipDir
		}
		if entry.Type()&os.ModeSymlink != 0 || entry.IsDir() || ignoredName(name) || !strings.EqualFold(filepath.Ext(name), ".md") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		metadata, err := Parse(data)
		if err != nil {
			return fmt.Errorf("parse %s: %w", path, err)
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(r.path, path)
		if err != nil {
			return err
		}
		notes = append(notes, Note{
			Path:     filepath.ToSlash(rel),
			Metadata: metadata,
			Content:  data,
			Checksum: Checksum(data),
			MTime:    info.ModTime(),
		})
		return nil
	})
	return notes, err
}

// NotePaths walks names without reading content. Symlinks are excluded so a
// readable alias cannot expose a file in a forbidden directory.
func (r Root) NotePaths() ([]string, error) {
	return r.walkNotePaths(r.path)
}

// NotePathsUnder walks only the requested Vault-relative directory prefix.
func (r Root) NotePathsUnder(prefix string) ([]string, error) {
	if prefix == "" {
		return r.NotePaths()
	}
	dir, err := r.resolve(prefix)
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []string{}, nil
		}
		return nil, err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return []string{}, nil
	}
	return r.walkNotePaths(dir)
}

func (r Root) walkNotePaths(base string) ([]string, error) {
	paths := []string{}
	err := filepath.WalkDir(base, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() && path != r.path && ignoredName(entry.Name()) {
			return filepath.SkipDir
		}
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 || ignoredName(entry.Name()) || !strings.EqualFold(filepath.Ext(entry.Name()), ".md") {
			return nil
		}
		rel, err := filepath.Rel(r.path, path)
		if err != nil {
			return err
		}
		paths = append(paths, filepath.ToSlash(rel))
		return nil
	})
	return paths, err
}

func Parse(data []byte) (Metadata, error) {
	metadata := Metadata{Extra: make(map[string]any)}
	lines := bytes.Split(data, []byte("\n"))
	if len(lines) == 0 || strings.TrimSpace(string(lines[0])) != "---" {
		return metadata, nil
	}
	end := -1
	for i := 1; i < len(lines); i++ {
		if strings.TrimSpace(string(lines[i])) == "---" {
			end = i
			break
		}
	}
	if end < 0 {
		return Metadata{}, errors.New("unterminated YAML frontmatter")
	}
	if err := yaml.Unmarshal(bytes.Join(lines[1:end], []byte("\n")), &metadata.Extra); err != nil {
		return Metadata{}, fmt.Errorf("decode YAML frontmatter: %w", err)
	}
	metadata.Title = stringValue(metadata.Extra["title"])
	metadata.Status = stringValue(metadata.Extra["status"])
	metadata.Scope = stringValue(metadata.Extra["scope"])
	metadata.Tags = stringSlice(metadata.Extra["tags"])
	return metadata, nil
}

func stringValue(value any) string {
	if value == nil {
		return ""
	}
	return fmt.Sprint(value)
}

func stringSlice(value any) []string {
	switch values := value.(type) {
	case []any:
		result := make([]string, 0, len(values))
		for _, item := range values {
			result = append(result, fmt.Sprint(item))
		}
		return result
	case []string:
		return append([]string(nil), values...)
	case string:
		if values == "" {
			return nil
		}
		return []string{values}
	default:
		return nil
	}
}

func (r Root) Read(path string) ([]byte, error) {
	resolved, err := r.resolve(path)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(resolved)
}

// ReadBounded reads a regular file without following a registered symlink
// alias. Both its size and the actual stream are bounded; replaced paths are
// rejected before content is returned.
func (r Root) ReadBounded(path string, limit int64) ([]byte, error) {
	if limit < 1 || limit == int64(^uint64(0)>>1) {
		return nil, ErrReadLimit
	}
	resolved, err := r.resolve(path)
	if err != nil {
		return nil, err
	}
	before, err := os.Lstat(resolved)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, ErrUnsafePath
	}
	if before.Size() > limit {
		return nil, ErrReadLimit
	}
	file, err := os.Open(resolved)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || !os.SameFile(before, info) {
		return nil, ErrUnsafePath
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, ErrReadLimit
	}
	checked, err := r.resolve(path)
	if err != nil {
		return nil, err
	}
	after, err := os.Lstat(checked)
	if err != nil {
		return nil, err
	}
	if !os.SameFile(info, after) {
		return nil, ErrUnsafePath
	}
	return data, nil
}

func (r Root) ReadNote(path string) (Note, error) {
	resolved, err := r.resolve(path)
	if err != nil {
		return Note{}, err
	}
	data, err := os.ReadFile(resolved)
	if err != nil {
		return Note{}, err
	}
	metadata, err := Parse(data)
	if err != nil {
		return Note{}, err
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return Note{}, err
	}
	return Note{Path: filepath.ToSlash(filepath.Clean(path)), Metadata: metadata, Content: data, Checksum: Checksum(data), MTime: info.ModTime()}, nil
}

type DirectoryEntry struct {
	Name  string `json:"name"`
	Path  string `json:"path"`
	IsDir bool   `json:"is_dir"`
}

func (r Root) ListDirectory(path string) ([]DirectoryEntry, error) {
	resolved := r.path
	if path != "" {
		var err error
		resolved, err = r.resolve(path)
		if err != nil {
			return nil, err
		}
	}
	entries, err := os.ReadDir(resolved)
	if err != nil {
		return nil, err
	}
	result := make([]DirectoryEntry, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if ignoredName(name) {
			continue
		}
		if !entry.IsDir() && !strings.EqualFold(filepath.Ext(name), ".md") {
			continue
		}
		rel, err := filepath.Rel(r.path, filepath.Join(resolved, name))
		if err != nil {
			return nil, err
		}
		result = append(result, DirectoryEntry{Name: name, Path: filepath.ToSlash(rel), IsDir: entry.IsDir()})
	}
	return result, nil
}

func ignoredName(name string) bool {
	return strings.EqualFold(name, ".git") || strings.EqualFold(name, ".obsidian") || name == "_memory" || name == "data" || strings.HasPrefix(name, ".tmp-")
}

func (r Root) AtomicWrite(path string, data []byte) error {
	resolved, err := r.resolve(path)
	if err != nil {
		return err
	}
	dir := filepath.Dir(resolved)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create note directory: %w", err)
	}
	temp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("create temporary note: %w", err)
	}
	tempPath := temp.Name()
	defer os.Remove(tempPath)
	if err := temp.Chmod(0o644); err != nil {
		temp.Close()
		return err
	}
	if _, err := temp.Write(data); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tempPath, resolved); err != nil {
		return fmt.Errorf("replace note: %w", err)
	}
	directory, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}

// Rename atomically moves a file within the vault and fsyncs both directories.
func (r Root) Rename(path, destPath string) error {
	source, err := r.resolve(path)
	if err != nil {
		return err
	}
	destination, err := r.resolve(destPath)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(destination); err == nil {
		return os.ErrExist
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(destination), 0o755); err != nil {
		return fmt.Errorf("create destination directory: %w", err)
	}
	if err := os.Rename(source, destination); err != nil {
		return fmt.Errorf("rename note: %w", err)
	}
	if err := syncDirectory(filepath.Dir(source)); err != nil {
		return err
	}
	if filepath.Dir(source) != filepath.Dir(destination) {
		if err := syncDirectory(filepath.Dir(destination)); err != nil {
			return err
		}
	}
	return nil
}

// MoveToDirectory atomically moves a vault file into a caller-controlled directory.
func (r Root) MoveToDirectory(path, destinationDirectory, destinationName string) error {
	source, err := r.resolve(path)
	if err != nil {
		return err
	}
	if filepath.Base(destinationName) != destinationName || destinationName == "." || destinationName == ".." || destinationName == "" || strings.ContainsAny(destinationName, "/\\") {
		return ErrUnsafePath
	}
	if err := os.MkdirAll(destinationDirectory, 0o755); err != nil {
		return err
	}
	destination := filepath.Join(destinationDirectory, destinationName)
	if _, err := os.Lstat(destination); err == nil {
		return os.ErrExist
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(source, destination); err != nil {
		return fmt.Errorf("trash note: %w", err)
	}
	if err := syncDirectory(filepath.Dir(source)); err != nil {
		return err
	}
	return syncDirectory(destinationDirectory)
}

func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}

func (r Root) resolve(path string) (string, error) {
	if path == "" || filepath.IsAbs(path) {
		return "", ErrUnsafePath
	}
	clean := filepath.Clean(filepath.FromSlash(path))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", ErrUnsafePath
	}
	resolved := filepath.Join(r.path, clean)
	walk := r.path
	for _, component := range strings.Split(clean, string(filepath.Separator)) {
		if strings.EqualFold(component, ".git") || strings.EqualFold(component, ".obsidian") || strings.HasPrefix(component, ".tmp-") {
			return "", ErrUnsafePath
		}
		walk = filepath.Join(walk, component)
		if info, err := os.Lstat(walk); err == nil && info.Mode()&os.ModeSymlink != 0 {
			return "", ErrUnsafePath
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
	}
	rel, err := filepath.Rel(r.path, resolved)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", ErrUnsafePath
	}
	ancestor := resolved
	for {
		_, statErr := os.Lstat(ancestor)
		if statErr == nil {
			break
		}
		if !errors.Is(statErr, os.ErrNotExist) {
			return "", statErr
		}
		parent := filepath.Dir(ancestor)
		if parent == ancestor {
			return "", ErrUnsafePath
		}
		ancestor = parent
	}
	realAncestor, err := filepath.EvalSymlinks(ancestor)
	if err != nil {
		return "", err
	}
	realRel, err := filepath.Rel(r.realPath, realAncestor)
	if err != nil || realRel == ".." || strings.HasPrefix(realRel, ".."+string(filepath.Separator)) {
		return "", ErrUnsafePath
	}
	return resolved, nil
}

func Checksum(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])[:16]
}
