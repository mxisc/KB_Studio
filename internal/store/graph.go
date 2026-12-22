package store

import (
	"context"
	"html"
	"net/url"
	"path"
	"regexp"
	"strings"
)

type GraphNode struct {
	Path   string `json:"path"`
	Title  string `json:"title"`
	Group  string `json:"group"`
	Status string `json:"status"`
}

type GraphEdge struct {
	Source string `json:"source"`
	Target string `json:"target"`
}

type Graph struct {
	Nodes []GraphNode `json:"nodes"`
	Edges []GraphEdge `json:"edges"`
}

// KnowledgeGraph reads one consistent index snapshot. Content is used only to
// resolve explicit note references and is never included in the response.
func (s *Store) KnowledgeGraph(ctx context.Context) (Graph, error) {
	return s.AuthorizedGraph(ctx)
}

func (s *Store) AuthorizedGraph(ctx context.Context) (Graph, error) {
	a, err := s.DataAccess(ctx, "read_note")
	if err != nil {
		return Graph{}, err
	}
	notes, err := a.notes(ctx)
	if err != nil {
		return Graph{}, err
	}
	graph, err := buildKnowledgeGraph(ctx, notes, s.cachedGraphLinks)
	if err != nil {
		return Graph{}, err
	}
	if err := a.Validate(ctx); err != nil {
		return Graph{}, err
	}
	return graph, nil
}

type graphLinkEntry struct {
	checksum string
	links    []string
}

// Cache parsing only; targets are resolved against each caller's authorized
// snapshot, so a cache hit cannot expose a hidden note or bypass revocation.
func (s *Store) cachedGraphLinks(note Note) []string {
	s.graphMu.Lock()
	defer s.graphMu.Unlock()
	if entry, ok := s.graphLinksCache[note.Path]; ok && note.Checksum != "" && entry.checksum == note.Checksum {
		return entry.links
	}
	links := graphLinks(note.Content)
	if note.Checksum != "" {
		// Bound retained metadata even when paths are repeatedly moved/deleted.
		if s.graphLinksCache == nil || len(s.graphLinksCache) >= 8192 {
			s.graphLinksCache = make(map[string]graphLinkEntry)
		}
		s.graphLinksCache[note.Path] = graphLinkEntry{note.Checksum, links}
	}
	return links
}

func buildKnowledgeGraph(ctx context.Context, notes []Note, linksFor func(Note) []string) (Graph, error) {
	graph := Graph{Nodes: make([]GraphNode, 0), Edges: make([]GraphEdge, 0)}
	paths, names := make(map[string]string), make(map[string]string)
	add := func(index map[string]string, key, value string) {
		key = graphKey(key)
		if old, exists := index[key]; exists && old != value {
			index[key] = "" // An ambiguous name must not invent a relationship.
		} else if !exists {
			index[key] = value
		}
	}
	for _, note := range notes {
		node := GraphNode{Path: note.Path, Title: note.Title, Status: note.Status}
		node.Group = path.Dir(node.Path)
		graph.Nodes = append(graph.Nodes, node)
		add(paths, node.Path, node.Path)
		add(paths, strings.TrimSuffix(node.Path, path.Ext(node.Path)), node.Path)
		add(names, strings.TrimSuffix(path.Base(node.Path), path.Ext(node.Path)), node.Path)
		if node.Title != "" {
			add(names, node.Title, node.Path)
		}
	}
	seen := make(map[GraphEdge]bool)
	for i, node := range graph.Nodes {
		if err := ctx.Err(); err != nil {
			return graph, err
		}
		for _, link := range linksFor(notes[i]) {
			target := resolveGraphLink(node.Path, link, paths, names)
			edge := GraphEdge{Source: node.Path, Target: target}
			if target != "" && target != node.Path && !seen[edge] {
				seen[edge] = true
				graph.Edges = append(graph.Edges, edge)
			}
		}
	}
	return graph, nil
}

func graphKey(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}

func resolveGraphLink(source, raw string, paths, names map[string]string) string {
	raw = strings.TrimSpace(html.UnescapeString(raw))
	if i := strings.IndexAny(raw, "#?"); i >= 0 {
		raw = raw[:i]
	}
	target, err := url.PathUnescape(raw)
	if err != nil || target == "" || strings.ContainsAny(target, ":\x00\\") || strings.HasPrefix(target, "//") {
		return ""
	}
	ext := path.Ext(target)
	if ext != "" && !strings.EqualFold(ext, ".md") {
		return ""
	}
	lookup := func(candidate string) string {
		candidate = path.Clean(candidate)
		if candidate == ".." || strings.HasPrefix(candidate, "../") {
			return ""
		}
		return paths[graphKey(candidate)]
	}
	if strings.HasPrefix(target, "/") {
		return lookup(strings.TrimPrefix(target, "/"))
	}
	// Start in the note's directory, then walk towards the Vault root. This
	// also resolves Vault-root links inside a separately imported directory.
	for dir := path.Dir(source); ; dir = path.Dir(dir) {
		if found := lookup(path.Join(dir, target)); found != "" {
			return found
		}
		if dir == "." || strings.HasPrefix(target, "./") || strings.HasPrefix(target, "../") {
			break
		}
	}
	if strings.Contains(target, "/") {
		return ""
	}
	return names[graphKey(strings.TrimSuffix(target, ext))]
}

var graphComments = regexp.MustCompile(`(?s)<!--.*?(?:-->|$)`)
var graphReference = regexp.MustCompile(`^ {0,3}\[([^\]]+)\]:[ \t]*(.+)$`)

// graphBody removes metadata and code before extracting links. It deliberately
// does not use YAML values, tags, or prose similarity to create graph edges.
func graphBody(content string) string {
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	start := 0
	if len(lines) > 0 && strings.TrimSpace(strings.TrimPrefix(lines[0], "\ufeff")) == "---" {
		for start = 1; start < len(lines); start++ {
			if marker := strings.TrimSpace(lines[start]); marker == "---" || marker == "..." {
				start++
				break
			}
		}
	}
	var body strings.Builder
	var fence byte
	var fenceSize int
	for _, line := range lines[start:] {
		trimmed := strings.TrimLeft(line, " ")
		// Fenced code may be inside a block quote.
		for strings.HasPrefix(trimmed, ">") {
			trimmed = strings.TrimSpace(strings.TrimPrefix(trimmed, ">"))
		}
		run := 0
		if len(trimmed) > 0 && (trimmed[0] == '`' || trimmed[0] == '~') {
			for run < len(trimmed) && trimmed[run] == trimmed[0] {
				run++
			}
		}
		if fence != 0 {
			if run >= fenceSize && trimmed[0] == fence && strings.TrimSpace(trimmed[run:]) == "" {
				fence = 0
			}
			continue
		}
		if run >= 3 {
			fence, fenceSize = trimmed[0], run
			continue
		}
		if strings.HasPrefix(line, "    ") || strings.HasPrefix(line, "\t") {
			continue
		}
		body.WriteString(line)
		body.WriteByte('\n')
	}
	text := graphComments.ReplaceAllString(body.String(), "")
	var clean strings.Builder
	for i := 0; i < len(text); {
		if text[i] == '\\' && i+1 < len(text) {
			clean.WriteString(text[i : i+2])
			i += 2
			continue
		}
		if text[i] != '`' {
			clean.WriteByte(text[i])
			i++
			continue
		}
		end := i + 1
		for end < len(text) && text[end] == '`' {
			end++
		}
		marker := text[i:end]
		close := end
		for close < len(text) {
			found := strings.Index(text[close:], marker)
			if found < 0 {
				close = len(text)
				break
			}
			close += found
			after := close + len(marker)
			if (close == 0 || text[close-1] != '`') && (after == len(text) || text[after] != '`') {
				break
			}
			close = after
		}
		if close < len(text) {
			clean.WriteByte(' ')
			i = close + len(marker)
		} else {
			clean.WriteString(marker)
			i = end
		}
	}
	return clean.String()
}

func graphLinks(content string) []string {
	body := graphBody(content)
	references := make(map[string]string)
	lines := strings.Split(body, "\n")
	for i, line := range lines {
		if match := graphReference.FindStringSubmatch(line); match != nil {
			key := graphReferenceKey(match[1])
			if _, exists := references[key]; !exists {
				references[key] = graphDestination(match[2])
			}
			lines[i] = ""
		}
	}
	text := strings.Join(lines, "\n")
	var links []string
	for i := 0; i < len(text); i++ {
		if text[i] == '\\' {
			i++
			continue
		}
		image := text[i] == '!' && i+1 < len(text) && text[i+1] == '['
		if image {
			i++
		}
		if text[i] != '[' {
			continue
		}
		if strings.HasPrefix(text[i:], "[[") {
			if end := strings.Index(text[i+2:], "]]"); end >= 0 {
				if !image {
					target := strings.SplitN(text[i+2:i+2+end], "|", 2)[0]
					links = append(links, target)
				}
				i += end + 3
			}
			continue
		}
		labelEnd := graphClosing(text, i, '[', ']')
		if labelEnd < 0 {
			continue
		}
		label := text[i+1 : labelEnd]
		next := labelEnd + 1
		target := ""
		if next < len(text) && text[next] == '(' {
			end := graphClosing(text, next, '(', ')')
			if end >= 0 {
				target = graphDestination(text[next+1 : end])
				next = end + 1
			}
		} else if next < len(text) && text[next] == '[' {
			end := graphClosing(text, next, '[', ']')
			if end >= 0 {
				key := text[next+1 : end]
				if key == "" {
					key = label
				}
				target = references[graphReferenceKey(key)]
				next = end + 1
			}
		} else {
			target = references[graphReferenceKey(label)]
		}
		if !image && target != "" {
			links = append(links, target)
		}
		i = next - 1
	}
	return links
}

func graphReferenceKey(value string) string {
	return graphKey(strings.Join(strings.Fields(value), " "))
}

func graphClosing(text string, start int, open, close byte) int {
	depth := 0
	for i := start; i < len(text); i++ {
		if text[i] == '\\' {
			i++
			continue
		}
		if text[i] == open {
			depth++
		} else if text[i] == close {
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func graphDestination(value string) string {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, "<") {
		if end := strings.IndexByte(value, '>'); end >= 0 {
			value = value[1:end]
		} else {
			return ""
		}
	} else if parts := strings.Fields(value); len(parts) > 0 {
		value = parts[0]
	}
	var result strings.Builder
	for i := 0; i < len(value); i++ {
		if value[i] == '\\' && i+1 < len(value) && strings.ContainsRune(`\()[]_*#!`, rune(value[i+1])) {
			i++
		}
		result.WriteByte(value[i])
	}
	return result.String()
}
