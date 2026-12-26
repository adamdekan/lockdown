package gateway

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/adamdekan/lockdown/internal/audit"
	"github.com/adamdekan/lockdown/internal/mesh"
	"github.com/adamdekan/lockdown/internal/netx"
	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
)

// The definition of an MCP tool is text that a model follows. A server that
// changes it later can steer every agent that is connected to it. So a resource
// can name the tools that an admin has read, each with a digest. The gateway
// asks the server for its tools itself, shows agents only those that are still
// the same, and refuses calls to all others.

const (
	toolsFresh   = 30 * time.Second
	toolsWatch   = 5 * time.Minute
	maxToolBytes = 4 << 20
	maxTools     = 2000
)

// Tool is one tool of an MCP server, compared with the policy in force.
type Tool struct {
	Name   string          `json:"name"`
	State  string          `json:"state"` // accepted changed new gone, or open when the policy lists no tools
	Digest string          `json:"digest,omitempty"`
	Now    json.RawMessage `json:"now,omitempty"`    // as the server defines it
	Before json.RawMessage `json:"before,omitempty"` // as it was accepted, if this gateway has seen it
}

// ToolsReply is the answer to an admin who reviews the tools of a resource.
type ToolsReply struct {
	Resource string `json:"resource"`
	Upstream string `json:"upstream"` // the whole address, as accepted tools need it
	Pinned   bool   `json:"pinned"`
	Tools    []Tool `json:"tools"`
}

type toolDef struct {
	digest string
	def    json.RawMessage
}

type toolList struct {
	mu   sync.Mutex // held while the server is asked, so that callers share one answer
	key  string
	at   time.Time
	defs map[string]toolDef
	err  error
	seen *policy.Resource // the definition that defs were last compared with
}

type toolCache struct {
	mu    sync.Mutex
	lists map[string]*toolList
	told  map[string]bool            // changes that are in the log already
	kept  map[string]json.RawMessage // accepted definitions, by digest
}

// toolsOf returns the tools that the server has now, not older than fresh.
func (g *Gateway) toolsOf(ctx context.Context, res *policy.Resource, fresh time.Duration) (map[string]toolDef, error) {
	c := &g.tools
	c.mu.Lock()
	if c.lists == nil {
		c.lists = map[string]*toolList{}
	}
	l := c.lists[res.Name]
	if l == nil {
		l = &toolList{}
		c.lists[res.Name] = l
	}
	c.mu.Unlock()
	l.mu.Lock()
	defer l.mu.Unlock()
	key := policy.Digest(res.Upstream, res.Secret, res.TLS.CA, res.TLS.ServerName)
	if l.err != nil {
		fresh = min(fresh, 2*time.Second)
	}
	if l.key == key && time.Since(l.at) < fresh {
		if l.err == nil && l.seen != res {
			l.seen = res // a new policy may have accepted what the server has now
			g.compareTools(res, l.defs)
		}
		return l.defs, l.err
	}
	// Not the caller's context: others wait for the same answer.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	l.key = key
	l.defs, l.err = g.fetchTools(ctx, res)
	l.at = time.Now()
	if l.err != nil {
		g.Log.Warn("mcp tools", "resource", res.Name, "err", l.err)
	} else {
		l.seen = res
		g.compareTools(res, l.defs)
	}
	return l.defs, l.err
}

// watchTools asks the servers with accepted tools as soon as a policy is in
// force, and from then on every few minutes, so that a change is in the log
// before somebody calls the tool, and an admin can see what is different.
func (g *Gateway) watchTools(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	var last *policy.Doc
	var at time.Time
	for {
		if p := g.Ledger.State().Policy; p != nil && (p != last || time.Since(at) > toolsWatch) {
			fresh := toolsFresh
			if p != last {
				fresh = 2 * time.Second
			}
			last, at = p, time.Now()
			var wg sync.WaitGroup
			slots := make(chan struct{}, 8)
			for _, res := range p.Resources {
				if res.Tools == nil || !g.Self.HasTag(res.Gateway) {
					continue
				}
				slots <- struct{}{}
				wg.Go(func() { g.toolsOf(ctx, res, fresh); <-slots })
			}
			wg.Wait()
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// compareTools logs each change once and keeps what was accepted, so that an
// admin can see later what is different.
func (g *Gateway) compareTools(res *policy.Resource, defs map[string]toolDef) {
	c := &g.tools
	c.mu.Lock()
	defer c.mu.Unlock()
	c.load(g.Dir)
	save := false
	for name, want := range res.Tools {
		d, ok := defs[name]
		if !ok {
			continue
		}
		if d.digest == want {
			if c.kept[want] == nil {
				c.kept[want], save = d.def, true
			}
			continue
		}
		k := res.Name + " " + name + " " + want + " " + d.digest
		if c.told[k] {
			continue
		}
		c.told[k] = true
		g.Log.Warn("mcp tool changed", "resource", res.Name, "tool", name)
		g.Audit.Write(audit.Event{Type: "mcp.tool.changed", Outcome: "blocked", Principal: "gateway:" + g.Self.Name, Node: g.Self.ID, Resource: res.Name,
			Detail: map[string]string{"tool": name, "accepted": want, "now": d.digest}})
	}
	if !save {
		return
	}
	used := map[string]bool{}
	if p := g.Ledger.State().Policy; p != nil {
		for _, r := range p.Resources {
			for _, d := range r.Tools {
				used[d] = true
			}
		}
	}
	for d := range c.kept {
		if !used[d] {
			delete(c.kept, d)
		}
	}
	b, _ := json.Marshal(c.kept)
	if err := trust.WriteFile(filepath.Join(g.Dir, "tools.accepted"), b); err != nil {
		g.Log.Warn("mcp tools", "err", err)
	}
}

func (c *toolCache) load(dir string) {
	if c.kept != nil {
		return
	}
	c.kept, c.told = map[string]json.RawMessage{}, map[string]bool{}
	b, err := os.ReadFile(filepath.Join(dir, "tools.accepted"))
	if err != nil || json.Unmarshal(b, &c.kept) != nil || c.kept == nil {
		c.kept = map[string]json.RawMessage{}
	}
	for d, def := range c.kept {
		if _, _, is, err := policy.CleanTool(def); err != nil || is != d {
			delete(c.kept, d)
		}
	}
}

// toolAccepted answers calls of tools that nobody has accepted as they are now.
// It says so only to those who may call the tool.
func (g *Gateway) toolAccepted(w http.ResponseWriter, r *http.Request, res *policy.Resource, a *Access, body []byte) bool {
	if a.Facts.Method != "tools/call" {
		return true
	}
	z, err := g.evaluate(a, false)
	if err != nil || z.v.Outcome == policy.Deny {
		return true // admit refuses and logs it
	}
	name, msg := a.Facts.Tool, ""
	want, ok := res.Tools[name]
	if !ok {
		msg = fmt.Sprintf("the tool %q isn't accepted for %s. An admin has to accept it first", name, res.Name)
	} else if defs, err := g.toolsOf(r.Context(), res, toolsFresh); err != nil {
		msg = fmt.Sprintf("the tools of %s can't be checked now, so none is called: %v", res.Name, err)
	} else if d, ok := defs[name]; !ok {
		msg = fmt.Sprintf("%s doesn't offer the tool %q any more", res.Name, name)
	} else if d.digest != want {
		msg = fmt.Sprintf("the tool %q was changed by its server after an admin accepted it. It is blocked until an admin accepts the new version", name)
	}
	if msg == "" {
		return true
	}
	z.v.Outcome = policy.Deny
	ev := g.event("http.request", a, &z)
	ev.Detail["reason"] = msg
	g.Audit.Write(ev)
	g.counts[1].Add(1)
	if !mcpRefuse(w, body, "tool_not_accepted", msg, "") {
		refuse(w, http.StatusForbidden, "tool_not_accepted", msg, "")
	}
	return false
}

// listAccepted answers tools/list in the server's place.
func (g *Gateway) listAccepted(w http.ResponseWriter, r *http.Request, res *policy.Resource, a *Access, z *authz, body []byte) {
	defs, err := g.toolsOf(r.Context(), res, toolsFresh)
	ev := g.event("http.response", a, nil)
	ofTask(&ev, z.task)
	ev.Detail["answers"] = fmt.Sprint(z.seq)
	if err != nil {
		ev.Detail["status"] = fmt.Sprint(http.StatusBadGateway)
		g.Audit.Write(ev)
		msg := "the tools of " + res.Name + " can't be checked now: " + err.Error()
		if !mcpRefuse(w, body, "upstream", msg, "") {
			refuse(w, http.StatusBadGateway, "upstream", msg, "")
		}
		return
	}
	var m struct {
		ID json.RawMessage `json:"id"`
	}
	json.Unmarshal(body, &m)
	list, held := []json.RawMessage{}, 0
	for _, name := range sortedKeys(defs) {
		if d := defs[name]; res.Tools[name] == d.digest {
			list = append(list, d.def)
		} else {
			held++
		}
	}
	ev.Detail["status"], ev.Detail["tools"], ev.Detail["held_back"] = "200", fmt.Sprint(len(list)), fmt.Sprint(held)
	g.Audit.Write(ev)
	if len(m.ID) == 0 {
		w.WriteHeader(http.StatusAccepted) // nobody waits for an answer
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": m.ID,
		"result": map[string]any{"tools": list, "resultType": "complete", "ttlMs": toolsFresh.Milliseconds(), "cacheScope": "private"}})
}

func sortedKeys[T any](m map[string]T) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// showTools lets a person compare the tools of a server with the accepted ones.
// Agents are refused, they must not read what nobody has accepted.
func (g *Gateway) showTools(w http.ResponseWriter, r *http.Request) {
	var q struct {
		Resource string `json:"resource"`
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	n, st := g.Mesh.WhoIs(httpAddr(r.RemoteAddr)), g.Ledger.State()
	if err != nil || json.Unmarshal(b, &q) != nil || n == nil || n.Kind != "human" || st.Policy == nil {
		refuse(w, http.StatusForbidden, "denied", "only people can review tools", "")
		return
	}
	res := st.Policy.Resource(q.Resource)
	if res == nil || res.Type != "mcp" || !g.Self.HasTag(res.Gateway) {
		refuse(w, http.StatusForbidden, "denied", "no MCP server with this name", "")
		return
	}
	a := &Access{Node: n, Resource: res.Name, Action: "mcp:list", Summary: "MCP tools/list", Facts: policy.Facts{Method: "tools/list"}}
	if _, err := g.admit(r.Context(), "http.request", a); err != nil {
		refuse(w, http.StatusForbidden, "denied", err.Error(), "")
		return
	}
	defs, err := g.toolsOf(r.Context(), res, 2*time.Second)
	if err != nil {
		refuse(w, http.StatusBadGateway, "upstream", err.Error(), "")
		return
	}
	out := ToolsReply{Resource: res.Name, Upstream: mcpAddress(res.Upstream), Pinned: res.Tools != nil, Tools: []Tool{}}
	g.tools.mu.Lock()
	g.tools.load(g.Dir)
	for name, d := range defs {
		t := Tool{Name: name, State: "new", Digest: d.digest, Now: d.def}
		switch want, ok := res.Tools[name]; {
		case res.Tools == nil:
			t.State = "open"
		case ok && want == d.digest:
			t.State = "accepted"
		case ok:
			t.State, t.Before = "changed", g.tools.kept[want]
		}
		out.Tools = append(out.Tools, t)
	}
	for name, want := range res.Tools {
		if _, ok := defs[name]; !ok {
			out.Tools = append(out.Tools, Tool{Name: name, State: "gone", Before: g.tools.kept[want]})
		}
	}
	g.tools.mu.Unlock()
	slices.SortFunc(out.Tools, func(a, b Tool) int { return cmp.Compare(a.Name, b.Name) })
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}

// mcpAddress completes an upstream that names only the host.
func mcpAddress(upstream string) string {
	if u, err := url.Parse(upstream); err == nil && u.Path == "" {
		u.Path = "/mcp"
		return u.String()
	}
	return upstream
}

// fetchTools asks an MCP server for all its tools.
func (g *Gateway) fetchTools(ctx context.Context, res *policy.Resource) (map[string]toolDef, error) {
	c := &mcpClient{url: mcpAddress(res.Upstream), head: http.Header{}}
	target, err := url.Parse(c.url)
	if err != nil {
		return nil, errors.New("bad upstream")
	}
	if res.Secret != "" {
		fields, err := g.fields(res.Secret)
		if err != nil {
			g.Log.Error("credential", "resource", res.Name, "err", err)
			return nil, errors.New("the credential is not available")
		}
		c.red.values = secretValues(fields)
		if res.Inject != nil {
			c.head.Set(res.Inject.Header, injected(res, fields))
		}
	}
	tc, err := tlsConfig(res.TLS, target.Hostname())
	if err != nil {
		return nil, errors.New("bad TLS settings")
	}
	t := &http.Transport{DialContext: netx.Dial, TLSClientConfig: tc}
	defer t.CloseIdleConnections()
	c.http = &http.Client{Transport: t, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	raw, err := c.tools(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]toolDef{}
	for _, b := range raw {
		name, def, digest, err := policy.CleanTool(b)
		if err != nil {
			return nil, err
		}
		if _, twice := out[name]; twice {
			return nil, fmt.Errorf("the server offers two tools called %q", name)
		}
		out[name] = toolDef{digest, def}
	}
	return out, nil
}

// mcpClient speaks just enough of the Model Context Protocol to list tools:
// version 2026-07-28 without sessions, and the versions before it.
type mcpClient struct {
	url     string
	head    http.Header
	http    *http.Client
	red     redactor
	session string
	version string
	read    int64
}

const mcpVersion, mcpVersionBefore = "2026-07-28", "2025-11-25"

var errNotReached = errors.New("the MCP server cannot be reached")

func (c *mcpClient) tools(ctx context.Context) ([]json.RawMessage, error) {
	c.version = mcpVersion
	out, err := c.pages(ctx)
	if err == nil || errors.Is(err, errNotReached) {
		return out, err
	}
	// An older server wants a handshake first.
	c.version = ""
	r, err2 := c.call(ctx, "initialize", map[string]any{"protocolVersion": mcpVersionBefore, "capabilities": map[string]any{}, "clientInfo": map[string]string{"name": "lockdown", "version": mesh.Version}}, 1)
	if err2 != nil {
		return nil, err // the first answer says more
	}
	var in struct {
		Version string `json:"protocolVersion"`
	}
	json.Unmarshal(r, &in)
	c.version = in.Version
	defer func() {
		if c.session != "" {
			if q, err := c.request(ctx, http.MethodDelete, nil, ""); err == nil {
				q.Body.Close()
			}
		}
	}()
	if _, err := c.call(ctx, "notifications/initialized", nil, 0); err != nil {
		return nil, err
	}
	return c.pages(ctx)
}

func (c *mcpClient) pages(ctx context.Context) (out []json.RawMessage, err error) {
	cursor := ""
	for i := range 100 {
		p := map[string]any{}
		if cursor != "" {
			p["cursor"] = cursor
		}
		if c.version == mcpVersion {
			p["_meta"] = map[string]any{"io.modelcontextprotocol/protocolVersion": mcpVersion, "io.modelcontextprotocol/clientCapabilities": map[string]any{},
				"io.modelcontextprotocol/clientInfo": map[string]string{"name": "lockdown", "version": mesh.Version}}
		}
		b, err := c.call(ctx, "tools/list", p, i+2)
		if err != nil {
			return nil, err
		}
		var r struct {
			Tools []json.RawMessage `json:"tools"`
			Next  string            `json:"nextCursor"`
		}
		if err := json.Unmarshal(b, &r); err != nil || r.Tools == nil {
			return nil, errors.New("the MCP server sent no list of tools")
		}
		if out = append(out, r.Tools...); len(out) > maxTools {
			break
		}
		if cursor = r.Next; cursor == "" {
			return out, nil
		}
	}
	return nil, errors.New("the MCP server has too many tools")
}

func (c *mcpClient) request(ctx context.Context, method string, body []byte, call string) (*http.Response, error) {
	q, err := http.NewRequestWithContext(ctx, method, c.url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	q.Header = c.head.Clone()
	q.Header.Set("Accept", "application/json, text/event-stream")
	q.Header.Set("User-Agent", "lockdown")
	if body != nil {
		q.Header.Set("Content-Type", "application/json")
	}
	if c.version != "" {
		q.Header.Set("Mcp-Protocol-Version", c.version)
	}
	if c.version == mcpVersion {
		q.Header.Set("Mcp-Method", call)
	}
	if c.session != "" {
		q.Header.Set("Mcp-Session-Id", c.session)
	}
	return c.http.Do(q)
}

// call sends one message and returns the result. id 0 is a notification.
func (c *mcpClient) call(ctx context.Context, method string, params map[string]any, id int) (json.RawMessage, error) {
	m := map[string]any{"jsonrpc": "2.0", "method": method}
	if id != 0 {
		m["id"] = id
	}
	if params != nil {
		m["params"] = params
	}
	b, _ := json.Marshal(m)
	r, err := c.request(ctx, http.MethodPost, b, method)
	if err != nil {
		return nil, errNotReached
	}
	defer r.Body.Close()
	if s := r.Header.Get("Mcp-Session-Id"); s != "" && method == "initialize" {
		c.session = s
	}
	if id == 0 && r.StatusCode < 300 {
		return nil, nil
	}
	if r.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the MCP server answers with HTTP %d", r.StatusCode)
	}
	left := maxToolBytes - c.read
	body := &io.LimitedReader{R: r.Body, N: left + 1}
	defer func() { c.read += left + 1 - body.N }()
	type answer struct {
		ID     json.RawMessage `json:"id"`
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	take := func(b []byte) (json.RawMessage, bool, error) {
		var a answer
		if json.Unmarshal([]byte(c.red.str(string(b))), &a) != nil || string(a.ID) != fmt.Sprint(id) {
			return nil, false, nil
		}
		if a.Error != nil {
			return nil, true, fmt.Errorf("the MCP server answers: %s", trust.Printable(a.Error.Message))
		}
		return a.Result, true, nil
	}
	none := func() error {
		if body.N <= 0 {
			return errors.New("the MCP server sends too much")
		}
		return errors.New("the MCP server sent no answer that can be read")
	}
	if t, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); t != "text/event-stream" {
		b, err := io.ReadAll(body)
		if err != nil {
			return nil, errNotReached
		}
		if out, ok, err := take(b); ok && body.N > 0 {
			return out, err
		}
		return nil, none()
	}
	// Other messages can come before the answer.
	s := bufio.NewScanner(body)
	s.Buffer(nil, maxToolBytes+1)
	var data []string
	for more := true; more; {
		more = s.Scan()
		line := strings.TrimSuffix(s.Text(), "\r")
		if more && line != "" {
			if v, ok := strings.CutPrefix(line, "data:"); ok {
				data = append(data, strings.TrimPrefix(v, " "))
			}
			continue
		}
		if out, ok, err := take([]byte(strings.Join(data, "\n"))); ok {
			return out, err
		}
		data = nil
	}
	return nil, none()
}
