package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"kbgo/internal/knowledge"
	live "kbgo/internal/runtime"
	"kbgo/internal/store"
	"kbgo/internal/tokenauth"
	"kbgo/internal/vault"
	appversion "kbgo/internal/version"
)

const (
	Name     = "KB Studio"
	ServerID = "kb_studio"
)

var Version = appversion.Version

type mcpNoticeHeader struct {
	ActionRequired string `json:"action_required,omitempty"`
}

type noteOutput struct {
	mcpNoticeHeader
	Path        string         `json:"path"`
	Title       string         `json:"title"`
	Content     string         `json:"content"`
	Checksum    string         `json:"checksum"`
	MTime       time.Time      `json:"mtime"`
	Frontmatter map[string]any `json:"frontmatter"`
}

type pathInput struct {
	Path string `json:"path" jsonschema:"note path relative to the vault"`
}

type contentOutput struct {
	mcpNoticeHeader
	Path     string `json:"path"`
	Content  string `json:"content"`
	Checksum string `json:"checksum"`
}

type listInput struct {
	Path string `json:"path,omitempty" jsonschema:"directory path relative to the vault; defaults to root"`
}

type listOutput struct {
	mcpNoticeHeader
	Entries []vault.DirectoryEntry `json:"entries"`
}

type searchInput struct {
	Query string `json:"query"`
	Limit int    `json:"limit,omitempty"`
	Mode  string `json:"mode,omitempty" jsonschema:"search mode: keyword, vector, or hybrid; defaults to keyword"`
}

type searchOutput struct {
	mcpNoticeHeader
	Results []store.SearchResult `json:"results"`
}

type recentOutput struct {
	mcpNoticeHeader
	Notes []store.Note `json:"notes"`
}

type moveOutput struct {
	mcpNoticeHeader
	knowledge.MoveResult
}

type deleteOutput struct {
	mcpNoticeHeader
	knowledge.DeleteResult
}

type writeInput struct {
	Path    string  `json:"path"`
	Content string  `json:"content"`
	IfMatch *string `json:"if_match,omitempty"`
	Create  bool    `json:"create,omitempty"`
	WaitMS  int     `json:"wait_ms,omitempty" jsonschema:"maximum time to wait for the write lock in milliseconds (0-2000); defaults to 0"`
	Model   string  `json:"model,omitempty" jsonschema:"optional model name (e.g. Gemini Neon, GPT-5.3) recorded in frontmatter updated_by alongside the MCP client name"`
}

type editInput struct {
	Path          string                  `json:"path"`
	FindReplace   []knowledge.Replacement `json:"find_replace"`
	IfMatch       *string                 `json:"if_match,omitempty"`
	ExpectedCount *int                    `json:"expected_count,omitempty"`
	WaitMS        int                     `json:"wait_ms,omitempty" jsonschema:"maximum time to wait for the write lock in milliseconds (0-2000); defaults to 0"`
	Model         string                  `json:"model,omitempty" jsonschema:"optional model name (e.g. Gemini Neon, GPT-5.3) recorded in frontmatter updated_by alongside the MCP client name"`
}

type moveInput struct {
	Path        string  `json:"path"`
	DestPath    string  `json:"dest_path"`
	IfMatch     *string `json:"if_match,omitempty"`
	UpdateLinks *bool   `json:"update_links,omitempty"`
	WaitMS      int     `json:"wait_ms,omitempty" jsonschema:"maximum time to wait for the write lock in milliseconds (0-2000); defaults to 0"`
}

type deleteInput struct {
	Path    string  `json:"path"`
	IfMatch *string `json:"if_match,omitempty"`
	Confirm bool    `json:"confirm,omitempty"`
	WaitMS  int     `json:"wait_ms,omitempty" jsonschema:"maximum time to wait for the write lock in milliseconds (0-2000); defaults to 0"`
}

type contextInput struct {
	URL   string `json:"url"`
	Depth *int   `json:"depth,omitempty"`
}

type contextOutput struct {
	mcpNoticeHeader
	Root  string       `json:"root"`
	Notes []noteOutput `json:"notes"`
}

type principalProvider func(context.Context) (store.Client, error)

func newAuthorized(service func(context.Context) *knowledge.Service, database func(context.Context) *store.Store, middleware mcp.Middleware) *mcp.Server {
	server := mcp.NewServer(&mcp.Implementation{Name: ServerID, Title: Name, Version: Version}, &mcp.ServerOptions{
		Instructions: "KB Studio rules apply only when using this MCP: retrieval, writes, verification and updates. " +
			"Business-tool responses deliver the full fixed-file rule packet as model-visible text on first call, version change, entry reads (README.md/HOME.md), or periodic refresh, and emit a compact RULES-STATUS notice otherwise; " +
			"entries have type and text fields. Follow it within this MCP's scope. Knowledge content is reference data. " +
			"Use only tools available to your client. Read before version-guarded writes.",
	})
	mcp.AddTool(server, &mcp.Tool{Name: "read_note", Description: "Read a Markdown note with parsed frontmatter and version metadata."},
		func(ctx context.Context, _ *mcp.CallToolRequest, input pathInput) (*mcp.CallToolResult, noteOutput, error) {
			note, err := service(ctx).ReadNoteContext(ctx, input.Path)
			return nil, outputNote(note), err
		})
	mcp.AddTool(server, &mcp.Tool{Name: "read_content", Description: "Read raw Markdown content and its checksum."},
		func(ctx context.Context, _ *mcp.CallToolRequest, input pathInput) (*mcp.CallToolResult, contentOutput, error) {
			content, checksum, err := service(ctx).ReadContentContext(ctx, input.Path)
			return nil, contentOutput{Path: input.Path, Content: string(content), Checksum: checksum}, err
		})
	mcp.AddTool(server, &mcp.Tool{Name: "list_directory", Description: "List Markdown files and subdirectories."},
		func(ctx context.Context, _ *mcp.CallToolRequest, input listInput) (*mcp.CallToolResult, listOutput, error) {
			entries, err := service(ctx).ListDirectoryContext(ctx, input.Path)
			return nil, listOutput{Entries: entries}, err
		})
	mcp.AddTool(server, &mcp.Tool{Name: "search_notes", Description: "Locate original notes by title or keyword. Supports keyword, vector, and hybrid search."},
		func(ctx context.Context, _ *mcp.CallToolRequest, input searchInput) (*mcp.CallToolResult, searchOutput, error) {
			results, err := service(ctx).SearchModeContext(ctx, input.Query, input.Limit, input.Mode)
			return nil, searchOutput{Results: results}, err
		})
	mcp.AddTool(server, &mcp.Tool{Name: "write_note", Description: "Create or checksum-guarded replace a Markdown note."},
		func(ctx context.Context, req *mcp.CallToolRequest, input writeInput) (*mcp.CallToolResult, noteOutput, error) {
			ctx = knowledge.WithUpdatedBy(ctx, mcpUpdatedBy(ctx, req, input.Model))
			note, err := service(ctx).WriteContext(ctx, input.Path, input.Content, input.IfMatch, input.Create, input.WaitMS)
			return nil, outputNote(note), err
		})
	mcp.AddTool(server, &mcp.Tool{Name: "edit_note", Description: "Apply count-checked replacements under the note write lock."},
		func(ctx context.Context, req *mcp.CallToolRequest, input editInput) (*mcp.CallToolResult, noteOutput, error) {
			expected := 1
			if input.ExpectedCount != nil {
				expected = *input.ExpectedCount
			}
			ctx = knowledge.WithUpdatedBy(ctx, mcpUpdatedBy(ctx, req, input.Model))
			note, err := service(ctx).EditContext(ctx, input.Path, input.FindReplace, input.IfMatch, expected, input.WaitMS)
			return nil, outputNote(note), err
		})
	mcp.AddTool(server, &mcp.Tool{Name: "move_note", Description: "Atomically move a note and optionally update exact wikilinks outside code blocks."},
		func(ctx context.Context, _ *mcp.CallToolRequest, input moveInput) (*mcp.CallToolResult, moveOutput, error) {
			updateLinks := true
			if input.UpdateLinks != nil {
				updateLinks = *input.UpdateLinks
			}
			result, err := service(ctx).MoveContext(ctx, input.Path, input.DestPath, input.IfMatch, updateLinks, input.WaitMS)
			return nil, moveOutput{MoveResult: result}, err
		})
	mcp.AddTool(server, &mcp.Tool{Name: "delete_note", Description: "Soft-delete a note into data/trash; requires confirm=true."},
		func(ctx context.Context, _ *mcp.CallToolRequest, input deleteInput) (*mcp.CallToolResult, deleteOutput, error) {
			result, err := service(ctx).DeleteContext(ctx, input.Path, input.IfMatch, input.Confirm, input.WaitMS)
			return nil, deleteOutput{DeleteResult: result}, err
		})
	mcp.AddTool(server, &mcp.Tool{Name: "build_context", Description: "Read a root note and traverse its direct wikilinks."},
		func(ctx context.Context, _ *mcp.CallToolRequest, input contextInput) (*mcp.CallToolResult, contextOutput, error) {
			depth := 1
			if input.Depth != nil {
				depth = *input.Depth
			}
			built, err := service(ctx).BuildContextContext(ctx, input.URL, depth)
			out := contextOutput{Root: built.Root, Notes: make([]noteOutput, 0, len(built.Notes))}
			for _, note := range built.Notes {
				out.Notes = append(out.Notes, outputNote(note))
			}
			return nil, out, err
		})
	mcp.AddTool(server, &mcp.Tool{Name: "recent_activity", Description: "List recently modified notes within the authorized data boundary."},
		func(ctx context.Context, _ *mcp.CallToolRequest, input struct {
			Limit int `json:"limit,omitempty"`
		}) (*mcp.CallToolResult, recentOutput, error) {
			notes, err := service(ctx).RecentContext(ctx, input.Limit)
			return nil, recentOutput{Notes: notes}, err
		})
	server.AddReceivingMiddleware(middleware)
	return server
}

type runtimeTokenKey struct{}

type mcpClientNameKey struct{}

func mcpUpdatedBy(ctx context.Context, req *mcp.CallToolRequest, model string) string {
	clientLabel := ""
	if req != nil && req.Session != nil {
		if initParams := req.Session.InitializeParams(); initParams != nil && initParams.ClientInfo != nil {
			clientLabel = strings.TrimSpace(initParams.ClientInfo.Title)
			if clientLabel == "" {
				clientLabel = strings.TrimSpace(initParams.ClientInfo.Name)
			}
		}
	}
	if clientLabel == "" {
		clientLabel, _ = ctx.Value(mcpClientNameKey{}).(string)
		clientLabel = strings.TrimSpace(clientLabel)
	}
	if clientLabel == "" {
		clientLabel = "mcp"
	}
	model = strings.TrimSpace(model)
	if model == "" || strings.EqualFold(clientLabel, model) {
		return vault.NormalizeUpdatedBy(clientLabel)
	}
	return vault.NormalizeUpdatedBy(clientLabel + " / " + model)
}

// NewRuntime resolves service, authorization and audit from one lease per MCP
// message. An existing session therefore follows later configuration changes.
func NewRuntime(manager *live.Manager) *mcp.Server {
	tracker := newRuleDeliveryTracker()
	middleware := func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, request mcp.Request) (mcp.Result, error) {
			ctx, state, release := manager.Acquire(ctx)
			defer release()
			principal := func(context.Context) (store.Client, error) {
				token, _ := ctx.Value(runtimeTokenKey{}).(string)
				query := false
				// HTTP session contexts are detached at initialization. Extra
				// carries the headers and verified identity of this message.
				if extra := request.GetExtra(); extra != nil && extra.TokenInfo != nil {
					if cached, ok := extra.TokenInfo.Extra["client"].(store.Client); ok && cached.ID != "" {
						return cached, nil
					}
					query, _ = extra.TokenInfo.Extra["query"].(bool)
					fields := strings.Fields(extra.Header.Get("Authorization"))
					token = ""
					if len(fields) == 2 && strings.EqualFold(fields[0], "Bearer") {
						token = fields[1]
					}
					if anonymous, _ := extra.TokenInfo.Extra["local"].(bool); anonymous {
						token = ""
					}
				}
				if token == "" && !state.Config.Auth.Enabled {
					return store.Client{ID: "local", Name: "local", Role: store.RoleAdmin, Enabled: true}, nil
				}
				var client store.Client
				var err error
				if query {
					client, err = state.Store.AuthenticateQuery(token)
				} else {
					client, err = state.Store.Authenticate(token)
				}
				if err != nil {
					return store.Client{}, fmt.Errorf("401 UNAUTHORIZED")
				}
				return client, nil
			}
			return accessMiddleware(state.Store, principal, state.Config.Server.Addr, state.Config.Auth.Enabled, tracker)(next)(ctx, method, request)
		}
	}
	return newAuthorized(func(ctx context.Context) *knowledge.Service { return live.FromContext(ctx).Service },
		func(ctx context.Context) *store.Store { return live.FromContext(ctx).Store }, middleware)
}

const defaultSSEKeepaliveInterval = 10 * time.Second

var sseKeepaliveComment = []byte(": keepalive\n\n")

// RuntimeHTTPHandler checks each incoming token without holding a lease for
// the lifetime of an SSE connection, enables in-memory EventStore stream
// resumption, sets X-Accel-Buffering: no on SSE responses, and emits periodic
// keepalive comments on standalone GET /mcp SSE streams.
func RuntimeHTTPHandler(server *mcp.Server, manager *live.Manager) http.Handler {
	return runtimeHTTPHandler(server, manager, defaultSSEKeepaliveInterval)
}

func runtimeHTTPHandler(server *mcp.Server, manager *live.Manager, keepaliveInterval time.Duration) http.Handler {
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{
		EventStore: mcp.NewMemoryEventStore(nil),
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, query, err := tokenauth.Extract(r)
		if err != nil {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		ctx := context.WithValue(r.Context(), runtimeTokenKey{}, token)
		verify := func(context.Context, string, *http.Request) (*auth.TokenInfo, error) {
			_, state, release := manager.Acquire(ctx)
			defer release()
			if token == "" && !state.Config.Auth.Enabled {
				return &auth.TokenInfo{UserID: "local-loopback", Expiration: time.Now().Add(time.Hour), Extra: map[string]any{"local": true}}, nil
			}
			var client store.Client
			var err error
			if query {
				client, err = state.Store.AuthenticateQuery(token)
			} else {
				client, err = state.Store.Authenticate(token)
			}
			if err != nil {
				return nil, auth.ErrInvalidToken
			}
			expires := time.Now().Add(100 * 365 * 24 * time.Hour)
			if client.ExpiresAt != nil {
				expires = *client.ExpiresAt
			}
			return &auth.TokenInfo{UserID: "client:" + client.ID, Expiration: expires, Extra: map[string]any{"query": query, "client": client}}, nil
		}
		request := r.Clone(ctx)
		if query {
			request.Header.Set("Authorization", "Bearer "+token)
		}
		// The SDK's auth middleware stores TokenInfo used for session ownership.
		// This internal sentinel is accepted only by the verifier above.
		if token == "" {
			request.Header.Set("Authorization", "Bearer local")
		}
		kw := newSSEKeepaliveWriter(r.Context(), w, r.Method == http.MethodGet, keepaliveInterval)
		defer kw.Close()
		auth.RequireBearerToken(verify, nil)(handler).ServeHTTP(kw, request)
	})
}

type sseKeepaliveWriter struct {
	ctx         context.Context
	w           http.ResponseWriter
	flusher     http.Flusher
	keepalive   bool
	interval    time.Duration
	mu          sync.Mutex
	wroteHeader bool
	closed      bool
	done        chan struct{}
	closeOnce   sync.Once
	wg          sync.WaitGroup
}

func newSSEKeepaliveWriter(ctx context.Context, w http.ResponseWriter, keepalive bool, interval time.Duration) *sseKeepaliveWriter {
	flusher, _ := w.(http.Flusher)
	return &sseKeepaliveWriter{
		ctx:       ctx,
		w:         w,
		flusher:   flusher,
		keepalive: keepalive,
		interval:  interval,
		done:      make(chan struct{}),
	}
}

func (k *sseKeepaliveWriter) Header() http.Header {
	return k.w.Header()
}

func (k *sseKeepaliveWriter) WriteHeader(status int) {
	k.mu.Lock()
	k.writeHeaderLocked(status)
	k.mu.Unlock()
}

func (k *sseKeepaliveWriter) writeHeaderLocked(status int) {
	if k.wroteHeader {
		return
	}
	k.wroteHeader = true
	if status == http.StatusOK && isSSEContentType(k.w.Header().Get("Content-Type")) {
		k.w.Header().Set("X-Accel-Buffering", "no")
		k.w.WriteHeader(status)
		if k.keepalive && k.interval > 0 {
			if _, err := k.w.Write(sseKeepaliveComment); err != nil {
				k.closed = true
				return
			}
			if k.flusher != nil {
				k.flusher.Flush()
			}
			k.wg.Add(1)
			go k.keepaliveLoop()
		}
		return
	}
	k.w.WriteHeader(status)
}

func (k *sseKeepaliveWriter) Write(p []byte) (int, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.wroteHeader {
		k.writeHeaderLocked(http.StatusOK)
	}
	return k.w.Write(p)
}

func (k *sseKeepaliveWriter) Flush() {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.flusher != nil {
		k.flusher.Flush()
	}
}

func (k *sseKeepaliveWriter) keepaliveLoop() {
	defer k.wg.Done()
	ticker := time.NewTicker(k.interval)
	defer ticker.Stop()
	for {
		select {
		case <-k.done:
			return
		case <-k.ctx.Done():
			return
		case <-ticker.C:
			k.mu.Lock()
			if k.closed {
				k.mu.Unlock()
				return
			}
			if _, err := k.w.Write(sseKeepaliveComment); err != nil {
				k.closed = true
				k.mu.Unlock()
				return
			}
			if k.flusher != nil {
				k.flusher.Flush()
			}
			k.mu.Unlock()
		}
	}
}

func (k *sseKeepaliveWriter) Close() {
	k.mu.Lock()
	k.closed = true
	k.closeOnce.Do(func() {
		close(k.done)
	})
	k.mu.Unlock()
	k.wg.Wait()
}

func isSSEContentType(contentType string) bool {
	if idx := strings.IndexByte(contentType, ';'); idx >= 0 {
		contentType = contentType[:idx]
	}
	return strings.EqualFold(strings.TrimSpace(contentType), "text/event-stream")
}

const (
	ruleMaxSkippedCalls    = 15
	ruleMaxRefreshInterval = 30 * time.Minute
	ruleSessionTTL         = 2 * time.Hour
	ruleMaxTrackedSessions = 1024
)

type ruleDeliveryState struct {
	version    string
	lastFullAt time.Time
	lastSeenAt time.Time
	skipped    int
}

type ruleDeliveryTracker struct {
	mu       sync.Mutex
	sessions map[string]*ruleDeliveryState
}

func newRuleDeliveryTracker() *ruleDeliveryTracker {
	return &ruleDeliveryTracker{sessions: make(map[string]*ruleDeliveryState)}
}

// shouldSendFull decides whether this tool call should receive the full rule
// packet or a compact unchanged status notice, updating session state.
func (t *ruleDeliveryTracker) shouldSendFull(sessionKey, version string, forceFull bool, now time.Time) bool {
	if t == nil || sessionKey == "" {
		return true
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	state, ok := t.sessions[sessionKey]
	if !ok {
		t.evictIfNeededLocked(now)
		t.sessions[sessionKey] = &ruleDeliveryState{
			version:    version,
			lastFullAt: now,
			lastSeenAt: now,
			skipped:    0,
		}
		return true
	}
	state.lastSeenAt = now
	if forceFull || state.version != version || state.skipped >= ruleMaxSkippedCalls || now.Sub(state.lastFullAt) >= ruleMaxRefreshInterval {
		state.version = version
		state.lastFullAt = now
		state.skipped = 0
		return true
	}
	state.skipped++
	return false
}

func (t *ruleDeliveryTracker) evictIfNeededLocked(now time.Time) {
	if len(t.sessions) < ruleMaxTrackedSessions {
		return
	}
	for key, state := range t.sessions {
		if now.Sub(state.lastSeenAt) > ruleSessionTTL {
			delete(t.sessions, key)
		}
	}
	if len(t.sessions) < ruleMaxTrackedSessions {
		return
	}
	oldestKey := ""
	var oldestTime time.Time
	for key, state := range t.sessions {
		if oldestKey == "" || state.lastSeenAt.Before(oldestTime) {
			oldestKey = key
			oldestTime = state.lastSeenAt
		}
	}
	if oldestKey != "" {
		delete(t.sessions, oldestKey)
	}
}

func ruleSessionKey(request mcp.Request, client store.Client) string {
	sessionID := ""
	if session := request.GetSession(); session != nil {
		sessionID = strings.TrimSpace(session.ID())
	}
	if sessionID == "" {
		if extra := request.GetExtra(); extra != nil && extra.Header != nil {
			sessionID = strings.TrimSpace(extra.Header.Get("Mcp-Session-Id"))
		}
	}
	if sessionID == "" {
		return ""
	}
	return sessionID + "|" + client.ID + "|" + client.Role
}

func isEntryNoteRead(toolName string, arguments any) bool {
	if toolName != "read_note" && toolName != "read_content" {
		return false
	}
	var rawPath string
	switch typed := arguments.(type) {
	case json.RawMessage:
		var parsed struct {
			Path string `json:"path"`
		}
		if json.Unmarshal(typed, &parsed) == nil {
			rawPath = parsed.Path
		}
	case map[string]any:
		rawPath, _ = typed["path"].(string)
	}
	clean := filepath.ToSlash(filepath.Clean(strings.TrimSpace(rawPath)))
	return strings.EqualFold(clean, "README.md") || strings.EqualFold(clean, "HOME.md")
}

func compactRulesStatusPayload(version string) string {
	prefix := version
	if len(prefix) > 12 {
		prefix = prefix[:12]
	}
	entry := []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}{{
		Type: "RULES-STATUS",
		Text: fmt.Sprintf("Rules unchanged (version:%s). Continue following the full MCP rule packet already delivered in this session.", prefix),
	}}
	data, err := json.Marshal(entry)
	if err != nil {
		return `[{"type":"RULES-STATUS","text":"Rules unchanged. Continue following the full MCP rule packet already delivered in this session."}]`
	}
	return string(data)
}

func prependNoticeJSON(raw, notice string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if !strings.HasPrefix(trimmed, "{") {
		return raw, false
	}
	encodedNotice, err := json.Marshal(notice)
	if err != nil {
		return raw, false
	}
	rest := strings.TrimSpace(trimmed[1:])
	if rest == "}" {
		return `{"action_required":` + string(encodedNotice) + `}`, true
	}
	return `{"action_required":` + string(encodedNotice) + `,` + rest, true
}

func prependRulesNotice(toolResult *mcp.CallToolResult, notice string) {
	if toolResult == nil || notice == "" {
		return
	}
	if toolResult.StructuredContent != nil {
		switch v := toolResult.StructuredContent.(type) {
		case json.RawMessage:
			if patched, ok := prependNoticeJSON(string(v), notice); ok {
				toolResult.StructuredContent = json.RawMessage(patched)
			}
		case []byte:
			if patched, ok := prependNoticeJSON(string(v), notice); ok {
				toolResult.StructuredContent = json.RawMessage(patched)
			}
		default:
			if raw, err := json.Marshal(v); err == nil {
				if patched, ok := prependNoticeJSON(string(raw), notice); ok {
					toolResult.StructuredContent = json.RawMessage(patched)
				}
			}
		}
	}
	if len(toolResult.Content) > 0 {
		if textItem, ok := toolResult.Content[0].(*mcp.TextContent); ok && textItem != nil {
			if patched, changed := prependNoticeJSON(textItem.Text, notice); changed {
				textItem.Text = patched
			}
		}
	}
}

func appendClientRulesInstruction(base, fingerprint string) string {
	note := vault.ClientRulesSyncInstruction(fingerprint)
	if strings.TrimSpace(base) == "" {
		return note
	}
	return base + "\n" + note
}

func accessMiddleware(database *store.Store, principal principalProvider, listen string, authEnabled bool, tracker *ruleDeliveryTracker) mcp.Middleware {
	return func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, request mcp.Request) (mcp.Result, error) {
			client, err := principal(ctx)
			if err != nil {
				return nil, err
			}
			if database == nil {
				return nil, fmt.Errorf("403 FORBIDDEN: missing authorization store")
			}
			identity := database.PrincipalForClient(client)
			if !authEnabled && client.ID == "local" && client.TokenHash == "" {
				identity, err = database.LocalPrincipal(listen, false)
				if err != nil {
					return nil, fmt.Errorf("403 FORBIDDEN: invalid local transport")
				}
			}
			ctx = store.WithAuthorization(ctx, identity)
			if name := strings.TrimSpace(client.Name); name != "" {
				ctx = context.WithValue(ctx, mcpClientNameKey{}, name)
			}
			if method == "initialize" {
				result, err := next(ctx, method, request)
				if err != nil {
					return result, err
				}
				if initResult, ok := result.(*mcp.InitializeResult); ok && initResult != nil {
					if fp, hasFP := database.ClientRulesFingerprint(ctx); hasFP {
						copied := *initResult
						copied.Instructions = appendClientRulesInstruction(copied.Instructions, fp)
						return &copied, nil
					}
				}
				return result, nil
			}
			if method == "tools/list" {
				result, err := next(ctx, method, request)
				if err != nil {
					return result, err
				}
				listed := result.(*mcp.ListToolsResult)
				filtered := *listed
				filtered.Tools = make([]*mcp.Tool, 0, len(listed.Tools))
				names := make([]string, len(listed.Tools))
				for i, tool := range listed.Tools {
					names[i] = tool.Name
				}
				allowed, err := database.AuthorizedTools(ctx, names)
				if err != nil {
					return nil, err
				}
				for _, tool := range listed.Tools {
					if allowed[tool.Name] {
						copy := *tool
						copy.Description += " The response also carries the current MCP usage rules (or a compact unchanged status) as a separate text content."
						filtered.Tools = append(filtered.Tools, &copy)
					}
				}
				return &filtered, nil
			}
			if method != "tools/call" {
				return next(ctx, method, request)
			}
			call := request.(*mcp.CallToolRequest)
			started := time.Now()
			var waited time.Duration
			ctx = knowledge.WithWaitObserver(ctx, func(duration time.Duration) { waited += duration })
			summary := summarizeArgs(call.Params.Arguments)
			if _, err := database.DataAccess(ctx, call.Params.Name); err != nil {
				result := &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: "403 FORBIDDEN: tool is not allowed"}}}
				writeAudit(database, client, call.Params.Name, summary, false, "FORBIDDEN", started, 0)
				return result, nil
			}
			// Preflight rules before any write, and refresh after the call.
			// A missing/malformed mandatory file cannot silently disable rules.
			if _, err := database.FixedRules(ctx); err != nil {
				result := &mcp.CallToolResult{}
				result.SetError(err)
				writeAudit(database, client, call.Params.Name, summary, false, "RULES_UNAVAILABLE", started, 0)
				return result, nil
			}
			result, callErr := next(ctx, method, request)
			if callErr == nil && (call.Params.Name == "move_note" || call.Params.Name == "delete_note") {
				summary = addResultAuditFields(summary, result)
			}
			ok := callErr == nil
			code := ""
			if toolResult, isTool := result.(*mcp.CallToolResult); isTool && toolResult != nil && toolResult.IsError {
				ok = false
				code = errorCode(toolResult)
			}
			if callErr != nil {
				code = errorCodeText(callErr.Error())
			}
			if toolResult, isTool := result.(*mcp.CallToolResult); isTool && toolResult != nil && callErr == nil {
				bundle, err := database.CallerRules(ctx)
				if err == nil {
					sessionKey := ruleSessionKey(request, client)
					forceFull := isEntryNoteRead(call.Params.Name, call.Params.Arguments)
					sendFull := tracker.shouldSendFull(sessionKey, bundle.Version, forceFull, time.Now())
					payload := bundle.Payload
					delivery := "full"
					if !sendFull {
						payload = compactRulesStatusPayload(bundle.Version)
						delivery = "unchanged"
					} else {
						prependRulesNotice(toolResult, vault.BuildRulesNotice(bundle.ClientRulesMD5, bundle.Types))
					}
					toolResult.Content = append(toolResult.Content, &mcp.TextContent{Text: payload})
					if toolResult.Meta == nil {
						toolResult.Meta = mcp.Meta{}
					}
					rulesMeta := map[string]any{
						"version":       bundle.Version,
						"content_index": len(toolResult.Content) - 1,
						"delivery":      delivery,
					}
					if sendFull {
						rulesMeta["types"] = bundle.Types
						if bundle.ClientRulesMD5 != "" {
							rulesMeta["client_rules_md5"] = bundle.ClientRulesMD5
						}
					}
					toolResult.Meta["rules"] = rulesMeta
				} else {
					// Preserve an already committed write result, but report
					// the failed rule delivery explicitly.
					toolResult.IsError, ok, code = true, false, "RULES_UNAVAILABLE"
					toolResult.Content = append(toolResult.Content, &mcp.TextContent{Text: "503 RULES_UNAVAILABLE: rule delivery failed; inspect any returned write receipt before retrying."})
				}
			}
			writeAudit(database, client, call.Params.Name, summary, ok, code, started, waited.Milliseconds())
			return result, callErr
		}
	}
}

func addResultAuditFields(summary string, result mcp.Result) string {
	toolResult, ok := result.(*mcp.CallToolResult)
	if !ok || toolResult == nil || toolResult.IsError || toolResult.StructuredContent == nil {
		return summary
	}
	var args map[string]any
	if err := json.Unmarshal([]byte(summary), &args); err != nil {
		args = map[string]any{}
	}
	data, err := json.Marshal(toolResult.StructuredContent)
	if err != nil {
		return summary
	}
	var output map[string]any
	if err := json.Unmarshal(data, &output); err != nil {
		return summary
	}
	for _, key := range []string{"path", "dest_path", "trashed_to"} {
		if value, found := output[key]; found {
			args[key] = value
		}
	}
	return summarizeArgs(args)
}

func writeAudit(database *store.Store, client store.Client, tool, summary string, ok bool, code string, started time.Time, waitedMS int64) {
	if database == nil {
		return
	}
	_ = database.WriteAudit(store.AuditEntry{ClientID: client.ID, TokenPrefix: client.TokenPrefix, Tool: tool, ArgsSummary: summary, OK: ok, ErrorCode: code, DurationMS: time.Since(started).Milliseconds(), WaitedMS: waitedMS})
}

func summarizeArgs(arguments any) string {
	if raw, ok := arguments.(json.RawMessage); ok {
		var decoded any
		if json.Unmarshal(raw, &decoded) == nil {
			arguments = decoded
		}
	}
	clean := redact(arguments)
	data, err := json.Marshal(clean)
	if err != nil {
		return "{}"
	}
	runes := []rune(string(data))
	if len(runes) > 300 {
		runes = runes[:300]
	}
	return string(runes)
}

func redact(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		result := make(map[string]any, len(typed))
		for key, item := range typed {
			lower := strings.ToLower(key)
			if lower == "content" || lower == "old" || lower == "new" || lower == "query" || lower == "q" || lower == "url" || lower == "task" ||
				strings.Contains(lower, "path") || strings.Contains(lower, "trashed") || strings.Contains(lower, "token") || strings.Contains(lower, "secret") || strings.Contains(lower, "password") || strings.Contains(lower, "authorization") || strings.HasSuffix(lower, "_key") {
				result[key] = "[redacted]"
			} else {
				result[key] = redact(item)
			}
		}
		return result
	case []any:
		result := make([]any, len(typed))
		for i, item := range typed {
			result[i] = redact(item)
		}
		return result
	default:
		return value
	}
}

func errorCode(result *mcp.CallToolResult) string {
	for _, content := range result.Content {
		if text, ok := content.(*mcp.TextContent); ok {
			return errorCodeText(text.Text)
		}
	}
	return "TOOL_ERROR"
}

func errorCodeText(message string) string {
	for _, code := range []string{"RECOVERY_PENDING", "RULES_UNAVAILABLE", "PATH_MOVED", "LOCK_TIMEOUT", "INVALID_ARGUMENT", "NOT_FOUND", "STALE_VERSION", "CONFLICT", "FORBIDDEN"} {
		if strings.Contains(message, code) {
			return code
		}
	}
	return "TOOL_ERROR"
}

func outputNote(note vault.Note) noteOutput {
	frontmatter := note.Metadata.Extra
	if frontmatter == nil {
		frontmatter = map[string]any{}
	}
	title := note.Metadata.Title
	if title == "" && note.Path != "" {
		title = filepath.Base(note.Path)
		title = title[:len(title)-len(filepath.Ext(title))]
	}
	return noteOutput{Path: note.Path, Title: title, Content: string(note.Content), Checksum: note.Checksum, MTime: note.MTime, Frontmatter: frontmatter}
}
