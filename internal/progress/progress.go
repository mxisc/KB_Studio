package progress

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"gopkg.in/yaml.v3"
	"kbgo/internal/memory"
	"kbgo/internal/version"
)

const (
	DefaultTokenEnv = "KB_STUDIO_TOKEN"
	TargetDirectory = "NOTES/项目/KB Studio"
)

type Note struct {
	Filename string
	Title    string
	Tags     []string
	Content  string
}

type Result struct {
	Title  string
	Path   string
	Bytes  int
	Status string
}

type Options struct {
	Root     string
	Source   string
	URL      string
	TokenEnv string
	DryRun   bool
	Yes      bool
	Output   io.Writer
	Client   *http.Client
}

type frontmatter struct {
	Title   string   `yaml:"title"`
	Date    string   `yaml:"date"`
	Updated string   `yaml:"updated"`
	Tags    []string `yaml:"tags"`
}

type remoteNote struct {
	Path        string         `json:"path"`
	Content     string         `json:"content"`
	Checksum    string         `json:"checksum"`
	Frontmatter map[string]any `json:"frontmatter"`
}

func Sync(ctx context.Context, opts Options) ([]Result, error) {
	if opts.Root == "" {
		opts.Root = "."
	}
	if opts.Source == "" {
		opts.Source = filepath.Join(opts.Root, "docs", "central")
	}
	if opts.TokenEnv == "" {
		opts.TokenEnv = DefaultTokenEnv
	}
	if opts.Output == nil {
		opts.Output = io.Discard
	}
	notes, err := LoadNotes(opts.Root, opts.Source)
	if err != nil {
		return nil, err
	}
	results := make([]Result, 0, len(notes))
	for _, note := range notes {
		results = append(results, Result{Title: note.Title, Path: TargetDirectory + "/" + note.Filename, Bytes: len(note.Content), Status: "dry-run"})
	}
	if opts.DryRun {
		printResults(opts.Output, results)
		return results, nil
	}
	if !opts.Yes {
		return nil, errors.New("refusing to write central knowledge base without --yes (use --dry-run to preview)")
	}
	opts.URL = strings.TrimSpace(opts.URL)
	if opts.URL == "" {
		return nil, errors.New("central MCP URL is required: pass --url or set KB_CENTRAL_MCP_URL")
	}
	token := strings.TrimSpace(os.Getenv(opts.TokenEnv))
	if token == "" || strings.ContainsAny(token, " \t\r\n") {
		return nil, fmt.Errorf("central MCP token is missing or invalid: environment variable %s must contain a Bearer token value", opts.TokenEnv)
	}
	httpClient := opts.Client
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "KB Studio-progress", Version: version.Version}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: opts.URL, HTTPClient: cloneHTTPClient(httpClient, opts.URL, "Bearer "+token),
		MaxRetries: -1, DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		return nil, fmt.Errorf("connect central MCP: %w", err)
	}
	defer session.Close()
	protocol, err := readTarget(ctx, session, "README.md")
	if err != nil {
		return nil, fmt.Errorf("read central protocol: %w", err)
	}
	if !strings.Contains(protocol.Content, "# KB Studio") ||
		!strings.Contains(protocol.Content, "NOTES") || !strings.Contains(protocol.Content, "AGENTS/GLOBAL") {
		return nil, errors.New("central README.md does not contain the current KB Studio protocol")
	}
	for i, note := range notes {
		if err := callJSON(ctx, session, "search_notes", map[string]any{"query": note.Title, "mode": "keyword", "limit": 10}, nil); err != nil {
			return nil, fmt.Errorf("search existing note %q: %w", note.Title, err)
		}
		target := TargetDirectory + "/" + note.Filename
		existing, readErr := readTarget(ctx, session, target)
		missing := readErr != nil && strings.HasPrefix(readErr.Error(), "404 NOT_FOUND:")
		if readErr != nil && !missing {
			return nil, fmt.Errorf("read current %q: %w", note.Title, readErr)
		}
		content, err := publicationContent(note, existing)
		if err != nil {
			return nil, fmt.Errorf("prepare %q: %w", note.Title, err)
		}
		args := map[string]any{"path": target, "content": content, "wait_ms": 2000}
		if missing {
			args["create"] = true
		} else {
			args["if_match"] = existing.Checksum
		}
		var written remoteNote
		if err := callJSON(ctx, session, "write_note", args, &written); err != nil {
			return nil, fmt.Errorf("write %q: %w", note.Title, err)
		}
		if written.Path != target || written.Content != content || written.Checksum == "" {
			return nil, fmt.Errorf("write %q returned an unexpected note", note.Title)
		}
		got, err := readTarget(ctx, session, target)
		if err != nil {
			return nil, fmt.Errorf("verify %q: %w", note.Title, err)
		}
		if got.Content != content || got.Checksum != written.Checksum {
			return nil, fmt.Errorf("verify %q: current content or version differs", note.Title)
		}
		results[i].Bytes, results[i].Status = len(content), "synced+verified"
	}
	printResults(opts.Output, results)
	return results, nil
}

// Registered knowledge retains its controlled identity. A changed body cannot
// inherit an old verification decision; the service performs source invalidation.
func publicationContent(note Note, existing remoteNote) (string, error) {
	body := note.Content
	end := strings.Index(body[4:], "\n---\n")
	if end < 0 {
		return "", errors.New("unterminated local frontmatter")
	}
	body = body[4+end+5:]
	if _, registered := existing.Frontmatter["record_id"]; registered {
		record, err := memory.ParseRecord([]byte(existing.Content))
		if err != nil {
			return "", err
		}
		if string(record.Body) == body && record.Title == note.Title && equalStringSlice(record.Tags, note.Tags) {
			return existing.Content, nil
		}
		if record.Curation != nil || record.RevisionOf != nil {
			return "", errors.New("publication target must be original knowledge")
		}
		record.Title, record.Tags, record.Body = note.Title, note.Tags, []byte(body)
		record.Updated = memory.Date(time.Now().UTC().Format("2006-01-02"))
		record.Status, record.Verification, record.Claims = memory.NeedsVerification, nil, nil
		content, err := memory.MarshalRecord(record)
		return string(content), err
	}
	// Plain Markdown is not a granted L5 registration or a verified declaration.
	var fields map[string]any
	if err := yaml.Unmarshal([]byte(note.Content[4:4+end]), &fields); err != nil {
		return "", err
	}
	meta, err := parseFrontmatter([]byte(note.Content))
	if err != nil {
		return "", err
	}
	// YAML timestamp scalars must remain calendar dates in current record JSON.
	if meta.Date != "" {
		fields["date"] = meta.Date
	}
	if meta.Updated != "" {
		fields["updated"] = meta.Updated
	}
	fields["status"] = string(memory.NeedsVerification)
	data, err := json.Marshal(fields)
	if err != nil {
		return "", err
	}
	return "---\n" + string(data) + "\n---\n" + body, nil
}

func readTarget(ctx context.Context, session *mcp.ClientSession, target string) (remoteNote, error) {
	var note remoteNote
	if err := callJSON(ctx, session, "read_note", map[string]any{"path": target}, &note); err != nil {
		return note, err
	}
	if note.Path != target || note.Checksum == "" {
		return note, errors.New("read_note returned an unexpected path or missing version")
	}
	return note, nil
}

func callJSON(ctx context.Context, session *mcp.ClientSession, name string, args map[string]any, output any) error {
	result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		return err
	}
	var data []byte
	if len(result.Content) > 0 {
		if text, ok := result.Content[0].(*mcp.TextContent); ok {
			data = []byte(text.Text)
		}
	}
	if result.IsError {
		if len(data) == 0 {
			return errors.New("MCP tool returned an error")
		}
		return errors.New(strings.TrimSpace(string(data)))
	}
	if output == nil {
		return nil
	}
	if result.StructuredContent != nil {
		data, err = json.Marshal(result.StructuredContent)
		if err != nil {
			return err
		}
	}
	return json.Unmarshal(data, output)
}

func LoadNotes(root, source string) ([]Note, error) {
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	sourceAbs, err := filepath.Abs(source)
	if err != nil {
		return nil, err
	}
	if filepath.Clean(sourceAbs) != filepath.Join(rootAbs, "docs", "central") {
		return nil, errors.New("progress source must be exactly docs/central")
	}
	entries, err := os.ReadDir(sourceAbs)
	if err != nil {
		return nil, fmt.Errorf("read progress notes: %w", err)
	}
	var notes []Note
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".md" {
			continue
		}
		content, err := os.ReadFile(filepath.Join(sourceAbs, entry.Name()))
		if err != nil {
			return nil, err
		}
		meta, err := parseFrontmatter(content)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", entry.Name(), err)
		}
		if !strings.Contains(string(content), "# "+meta.Title+"\n") {
			return nil, fmt.Errorf("%s: H1 must equal frontmatter title", entry.Name())
		}
		notes = append(notes, Note{Filename: entry.Name(), Title: meta.Title, Tags: meta.Tags, Content: string(content)})
	}
	sort.Slice(notes, func(i, j int) bool { return notes[i].Filename < notes[j].Filename })
	if len(notes) == 0 {
		return nil, errors.New("no curated progress notes found")
	}
	return notes, nil
}

func parseFrontmatter(content []byte) (frontmatter, error) {
	text := string(content)
	if !strings.HasPrefix(text, "---\n") {
		return frontmatter{}, errors.New("missing YAML frontmatter")
	}
	end := strings.Index(text[4:], "\n---\n")
	if end < 0 {
		return frontmatter{}, errors.New("unterminated YAML frontmatter")
	}
	var meta frontmatter
	if err := yaml.Unmarshal([]byte(text[4:4+end]), &meta); err != nil {
		return frontmatter{}, fmt.Errorf("parse YAML frontmatter: %w", err)
	}
	if strings.TrimSpace(meta.Title) == "" {
		return frontmatter{}, errors.New("frontmatter title is required")
	}
	return meta, nil
}

func printResults(output io.Writer, results []Result) {
	fmt.Fprintln(output, "TITLE\tCENTRAL PATH\tBYTES\tSTATUS")
	for _, result := range results {
		fmt.Fprintf(output, "%s\t%s\t%d\t%s\n", result.Title, result.Path, result.Bytes, result.Status)
	}
}

type authTransport struct {
	base          http.RoundTripper
	scheme        string
	host          string
	authorization string
}

func (t authTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	clone := request.Clone(request.Context())
	clone.Header = request.Header.Clone()
	if request.URL != nil && strings.EqualFold(request.URL.Scheme, t.scheme) && strings.EqualFold(request.URL.Host, t.host) {
		clone.Header.Set("Authorization", t.authorization)
	} else {
		clone.Header.Del("Authorization")
	}
	return t.base.RoundTrip(clone)
}

func cloneHTTPClient(client *http.Client, endpointURL, authorization string) *http.Client {
	clone := *client
	base := client.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	parsed, err := url.Parse(endpointURL)
	var scheme, host string
	if err == nil {
		scheme, host = parsed.Scheme, parsed.Host
	}
	clone.Transport = authTransport{base: base, scheme: scheme, host: host, authorization: authorization}
	prevRedirect := client.CheckRedirect
	clone.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL != nil && (!strings.EqualFold(req.URL.Scheme, scheme) || !strings.EqualFold(req.URL.Host, host)) {
			return errors.New("refusing cross-origin redirect with credentials")
		}
		if prevRedirect != nil {
			return prevRedirect(req, via)
		}
		return nil
	}
	return &clone
}

func equalStringSlice(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
