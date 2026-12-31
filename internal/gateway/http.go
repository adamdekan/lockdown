package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/adamdekan/lockdown/internal/mesh"
	"github.com/adamdekan/lockdown/internal/netx"
	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
)

const maxCall = 2 << 20

const (
	maxBodies = 32 << 20    // of all open calls of one node together
	bodyTime  = time.Minute // to send a call
)

// readBody takes in a whole call. Nothing is decided yet at this point, so the
// sender gets limited time and memory. done is due when the call is over.
func (g *Gateway) readBody(w http.ResponseWriter, r *http.Request, node string) (body []byte, done func(), code int, err error) {
	c := http.NewResponseController(w)
	c.SetReadDeadline(time.Now().Add(bodyTime))
	body, done, err = g.bodies.Read(node, http.MaxBytesReader(w, r.Body, maxCall))
	var big *http.MaxBytesError
	switch {
	case err == nil:
		c.SetReadDeadline(time.Time{}) // the answer may take longer
	case errors.Is(err, netx.ErrShare):
		code = http.StatusTooManyRequests
	case errors.As(err, &big):
		code, err = http.StatusRequestEntityTooLarge, errors.New("request bodies are limited to 2 MiB")
	case err != nil:
		code, err = http.StatusBadRequest, errors.New("the request did not arrive")
	}
	return body, done, code, err
}

type httpAddr string

func (a httpAddr) Network() string { return "tcp" }
func (a httpAddr) String() string  { return string(a) }

func refuse(w http.ResponseWriter, code int, kind, msg, req string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	m := map[string]string{"error": kind, "message": msg}
	if req != "" {
		m["request"] = req
	}
	json.NewEncoder(w).Encode(m)
}

// plainRequest refuses a query that programs read differently, and takes out
// headers that go no further than this connection. A caller can declare any
// header to be one, so this comes before anybody is shown the call.
func plainRequest(r *http.Request) error {
	if _, err := url.ParseQuery(r.URL.RawQuery); err != nil {
		return errors.New("unreadable query")
	}
	for _, v := range r.Header.Values("Connection") {
		for k := range strings.SplitSeq(v, ",") {
			if k = strings.TrimSpace(k); !strings.EqualFold(k, "upgrade") {
				r.Header.Del(k)
			}
		}
	}
	return nil
}

// cleanPath refuses paths that a policy and an upstream could read differently.
func cleanPath(u *url.URL) bool {
	raw := strings.ToLower(u.EscapedPath())
	for _, x := range []string{"%2f", "%5c", "%00", "%2e", "%25", "\\", ";"} {
		if strings.Contains(raw, x) {
			return false
		}
	}
	if strings.ContainsFunc(u.Path, unicode.IsControl) {
		return false
	}
	c := path.Clean(u.Path)
	return u.Path == c || u.Path == c+"/"
}

func (g *Gateway) httpHandler(name string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := g.Mesh.WhoIs(httpAddr(r.RemoteAddr))
		st := g.Ledger.State()
		if n == nil || st.Policy == nil || st.Policy.Resource(name) == nil {
			refuse(w, http.StatusForbidden, "denied", "unknown caller or resource", "")
			return
		}
		res := st.Policy.Resource(name)
		if err := fromPage(r, names(mesh.Domain(st), name), res.VIP4, res.VIP6); err != nil {
			refuse(w, http.StatusForbidden, "denied", err.Error(), "")
			return
		}
		if !cleanPath(r.URL) || r.Method == http.MethodConnect || r.Method == http.MethodTrace || r.Header.Get("Upgrade") != "" {
			refuse(w, http.StatusBadRequest, "bad_request", "ambiguous path, unsupported method or protocol upgrade", "")
			return
		}
		if err := plainRequest(r); err != nil {
			refuse(w, http.StatusBadRequest, "bad_request", err.Error(), "")
			return
		}
		body, done, code, err := g.readBody(w, r, n.ID)
		defer done()
		if err != nil {
			kind := "bad_request"
			switch code {
			case http.StatusRequestEntityTooLarge:
				kind = "too_large"
			case http.StatusTooManyRequests:
				kind = "busy"
			}
			refuse(w, code, kind, err.Error(), "")
			return
		}
		a := &Access{Node: n, Resource: name, Facts: policy.Facts{Method: r.Method, Path: r.URL.Path}}
		if res.Type == "mcp" {
			if err = mcpEndpoint(res.Upstream, r); err == nil {
				body, err = mcpAccess(a, res, r, body)
			}
			if err != nil {
				refuse(w, http.StatusBadRequest, "bad_request", err.Error(), "")
				return
			}
		} else {
			a = httpAccess(n, res, r, body)
		}
		if res.Tools != nil && !g.toolAccepted(w, r, res, a, body) {
			return
		}
		z, err := g.admit(r.Context(), "http.request", a)
		if err != nil {
			var de *DeniedError
			errors.As(err, &de)
			kind := map[policy.Outcome]string{policy.NeedsApproval: "approval_required", policy.NeedsSSO: "sso_required", policy.NeedsTask: "task_required"}[de.Outcome]
			if kind == "" {
				kind = "denied"
			}
			if res.Type != "mcp" || !mcpRefuse(w, body, kind, de.Msg, de.Request) {
				refuse(w, http.StatusForbidden, kind, de.Msg, de.Request)
			}
			return
		}
		if res.Tools != nil && a.Facts.Method == "tools/list" {
			g.listAccepted(w, r, res, a, &z, body)
			return
		}
		g.forward(w, r, body, a, &z, nil)
	})
}

func httpAccess(n *trust.Node, res *policy.Resource, r *http.Request, body []byte) *Access {
	a := &Access{Node: n, Resource: res.Name, Action: "http:write", Facts: policy.Facts{Method: r.Method, Path: r.URL.Path}}
	if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
		a.Action = "http:read"
	}
	inject := ""
	if res.Inject != nil {
		inject = res.Inject.Header
	}
	head := strings.Join(append([]string{r.Method + " " + r.URL.RequestURI()}, callHeaders(r.Header, inject)...), "\n")
	a.exact(head, string(body))
	if len(body) > 0 {
		head += "\n\n" + string(body)
	}
	a.describe(head)
	return a
}

// forward passes an admitted call on. head may set more headers, it gets the
// opened credential.
func (g *Gateway) forward(w http.ResponseWriter, r *http.Request, body []byte, a *Access, z *authz, head func(http.Header, map[string]string)) {
	res := z.res
	target, err := url.Parse(res.Upstream)
	if err != nil {
		refuse(w, http.StatusBadGateway, "upstream", "bad upstream", "")
		return
	}
	var fields map[string]string
	var values []string
	if res.Secret != "" {
		if fields, err = g.fields(res.Secret); err != nil {
			g.Log.Error("credential", "resource", res.Name, "err", err)
			refuse(w, http.StatusBadGateway, "upstream", "the credential is not available", "")
			return
		}
		values = secretValues(fields)
	}
	tc, err := tlsConfig(res.TLS, target.Hostname())
	if err != nil {
		refuse(w, http.StatusBadGateway, "upstream", "bad TLS settings", "")
		return
	}
	red := &redactor{values: values}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	// A call that somebody approved is kept like a session, so that the approval
	// can be compared with it later.
	var s *Session
	if z.grant != nil && res.Approval.PerRequest {
		if s, err = g.begin(ctx, a, z, map[string]any{"type": res.Type, "timestamp": time.Now().Unix()}); err != nil {
			refuse(w, http.StatusForbidden, "denied", err.Error(), "")
			return
		}
		ctx = s.Ctx
		defer s.End("closed") // unless it ended before
		s.Rec.Add("q", a.Summary)
	}
	// The authorization is checked again while a response is streaming.
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for a.Action != kubeDiscovery {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if y, err := g.evaluate(a, false); err != nil || (y.v.Outcome != policy.Allow && !(y.v.Outcome == policy.NeedsApproval && z.grant != nil && res.Approval.PerRequest)) {
					cancel()
				}
			}
		}
	}()
	status := 0
	p := &httputil.ReverseProxy{
		Transport:     g.transport(res.Name+policy.Digest(res.TLS.CA, res.TLS.ServerName, target.Host), &http.Transport{DialContext: netx.Dial, TLSClientConfig: tc, DisableCompression: true, IdleConnTimeout: time.Minute}),
		FlushInterval: -1,
		BufferPool:    buffers{},
		Rewrite: func(p *httputil.ProxyRequest) {
			p.SetURL(target)
			if res.Type == "mcp" && target.Path != "" {
				p.Out.URL.Path, p.Out.URL.RawPath = target.Path, target.RawPath // the policy names the whole address
			}
			p.Out.Host = target.Host
			p.Out.Header.Set("Accept-Encoding", "identity") // compressed output could not be inspected
			p.Out.Header.Del("Range")
			dropHeaders(p.Out.Header)
			p.Out.Header.Set("Lockdown-Principal", g.Ledger.State().Principal(a.Node).String())
			if res.Inject != nil {
				p.Out.Header.Set(res.Inject.Header, injected(res, fields))
			}
			if head != nil {
				head(p.Out.Header, fields)
			}
		},
		ModifyResponse: func(q *http.Response) error {
			status = q.StatusCode
			if e := q.Header.Get("Content-Encoding"); e != "" && e != "identity" && len(values) > 0 {
				return errors.New("upstream sent a compressed response that cannot be inspected")
			}
			for k, vs := range q.Header {
				for i := range vs {
					vs[i] = red.str(vs[i])
				}
				q.Header[k] = vs
			}
			if len(values) > 0 {
				q.Header.Del("Content-Length")
				q.ContentLength = -1
				q.Body = red.wrap(q.Body, q)
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			g.Log.Warn("http upstream", "resource", res.Name, "err", err)
			refuse(w, http.StatusBadGateway, "upstream", "the target cannot be reached", "")
		},
	}
	out := r.Clone(ctx)
	out.Body, out.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
	out.Trailer, out.TransferEncoding = nil, nil // nobody was shown them
	func() {
		defer func() {
			if e := recover(); e != nil && e != http.ErrAbortHandler {
				panic(e)
			}
		}()
		p.ServeHTTP(finalOnly{w}, out)
	}()
	if a.Action == kubeDiscovery {
		return
	}
	ev := g.event("http.response", a, nil)
	ofTask(&ev, z.task)
	ev.Detail["status"], ev.Detail["answers"] = fmt.Sprint(status), fmt.Sprint(z.seq)
	if s != nil {
		ev.Session = s.ID
		s.Rec.Add("r", "HTTP "+fmt.Sprint(status))
		s.Note("status", fmt.Sprint(status))
		s.End("closed")
	}
	if red.hits > 0 {
		ev.Detail["credential_redacted"] = fmt.Sprint(red.hits)
	}
	g.Audit.Write(ev)
}

// buffers are for copying answers.
type buffers struct{}

var spare = sync.Pool{New: func() any { return new([32 << 10]byte) }}

func (buffers) Get() []byte  { return spare.Get().(*[32 << 10]byte)[:] }
func (buffers) Put(b []byte) { spare.Put((*[32 << 10]byte)(b)) }

// injected is the value of the header that carries the credential.
func injected(res *policy.Resource, fields map[string]string) string {
	secret := fields["token"]
	if secret == "" {
		secret = fields["password"]
	}
	return strings.ReplaceAll(strings.ReplaceAll(res.Inject.Format, "{{secret}}", secret), "{{basic}}", basic(fields))
}

// finalOnly drops interim answers (1xx). Their headers can't be checked for the
// credential.
type finalOnly struct{ http.ResponseWriter }

func (w finalOnly) WriteHeader(code int) {
	if code >= 200 {
		w.ResponseWriter.WriteHeader(code)
	}
}

func (w finalOnly) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// mcpRefuse answers in the caller's own protocol. MCP clients show nothing of
// an HTTP error, so an assistant would never learn that it needs a task or an
// approval. A refused tool call is a result that the model gets to read.
func mcpRefuse(w http.ResponseWriter, body []byte, kind, msg, req string) bool {
	var m struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
	}
	if json.Unmarshal(body, &m) != nil || len(m.ID) == 0 || m.Method == "" {
		return false // nobody waits for an answer
	}
	data := map[string]string{"error": kind}
	if req != "" {
		data["request"] = req
		if !strings.Contains(msg, req) {
			msg += " (request " + req + ")"
		}
	}
	a := map[string]any{"jsonrpc": "2.0", "id": m.ID}
	if m.Method == "tools/call" {
		a["result"] = map[string]any{"isError": true, "content": []map[string]string{{"type": "text", "text": msg}}, "_meta": map[string]any{"lockdown/refused": data}}
	} else {
		a["error"] = map[string]any{"code": -32000, "message": msg, "data": data}
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(a)
	return true
}

// mcpEndpoint keeps callers on the address of the MCP server. Other paths of
// the same host would get the credential without any rule that names them.
func mcpEndpoint(upstream string, r *http.Request) error {
	switch r.Method {
	case http.MethodPost, http.MethodGet, http.MethodDelete, http.MethodOptions:
	default:
		return errors.New("MCP uses POST, GET and DELETE only")
	}
	u, err := url.Parse(upstream)
	if err != nil {
		return errors.New("bad upstream")
	}
	ok := []string{"/", "/mcp", "/mcp/"}
	if p := strings.TrimSuffix(u.Path, "/"); p != "" {
		ok = append(ok, p, p+"/")
	} else {
		ok = append(ok, "/sse", "/message", "/messages", "/messages/") // the older transport
	}
	if !slices.Contains(ok, r.URL.Path) {
		return errors.New("not the address of the MCP server")
	}
	return nil
}

// transport keeps one connection pool per upstream definition.
func (g *Gateway) transport(key string, t *http.Transport) *http.Transport {
	transportsMu.Lock()
	defer transportsMu.Unlock()
	if o := transports[key]; o != nil {
		return o
	}
	transports[key] = t
	return t
}

// mcpMore lists what a call holds beside the tool and its arguments and could
// change what it does. Most calls hold nothing.
func mcpMore(params map[string]any, res *policy.Resource, r *http.Request) (more []string) {
	if meta, ok := params["_meta"].(map[string]any); ok && res.Approval.PerRequest {
		// Clients put a new number here on every try, so no approval would ever
		// fit. The server gets only what the protocol itself defines.
		for k := range meta {
			if k != "progressToken" && !strings.HasPrefix(k, "io.modelcontextprotocol/") && !slices.Contains([]string{"traceparent", "tracestate", "baggage"}, k) {
				delete(meta, k)
			}
		}
	}
	rest := maps.Clone(params)
	for _, k := range []string{"name", "arguments", "_meta"} {
		delete(rest, k)
	}
	if len(rest) > 0 {
		b, _ := json.Marshal(rest)
		more = append(more, "\nwith "+string(b))
	}
	if r.URL.RawQuery != "" {
		more = append(more, "\nquery "+r.URL.RawQuery)
	}
	inject := ""
	if res.Inject != nil {
		inject = res.Inject.Header
	}
	for _, h := range callHeaders(r.Header, inject) {
		more = append(more, "\n"+h)
	}
	return more
}

// mcpAccess reads a Model Context Protocol message. The body is re-encoded from
// the parsed form, so duplicate keys cannot show the policy one tool and the
// server another.
func mcpAccess(a *Access, res *policy.Resource, r *http.Request, body []byte) ([]byte, error) {
	a.Action = "mcp:list"
	a.Summary = "MCP " + r.Method
	if r.Method != http.MethodPost {
		return body, nil
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.UseNumber()
	var m map[string]any
	if err := d.Decode(&m); err != nil {
		return nil, errors.New("expected one JSON-RPC message (batches are not supported)")
	}
	if d.More() {
		return nil, errors.New("trailing data after the message")
	}
	method, _ := m["method"].(string)
	params, _ := m["params"].(map[string]any)
	// Some servers match keys without regard to case, so "Name" next to "name"
	// could name a second tool.
	for _, x := range []map[string]any{m, params} {
		for k := range x {
			for _, want := range []string{"method", "params", "name", "arguments", "uri", "id", "jsonrpc"} {
				if k != want && strings.EqualFold(k, want) {
					return nil, fmt.Errorf("ambiguous key %q", k)
				}
			}
		}
	}
	name, _ := params["name"].(string)
	if h := r.Header.Get("Mcp-Method"); h != "" && h != method {
		return nil, errors.New("Mcp-Method header does not match the message")
	}
	a.Facts.Method = method
	for _, want := range []string{"tools/call", "tools/list"} {
		if method != want && strings.EqualFold(strings.TrimSpace(method), want) {
			return nil, fmt.Errorf("ambiguous method %q", method)
		}
	}
	switch method {
	case "tools/call":
		if name == "" {
			return nil, errors.New("tool name is missing")
		}
		if h := r.Header.Get("Mcp-Name"); h != "" && h != name {
			return nil, errors.New("Mcp-Name header does not match the message")
		}
		args, _ := json.Marshal(params["arguments"])
		a.Action, a.Facts.Tool = "mcp:call", name
		parts := append([]string{"mcp", name, string(args)}, mcpMore(params, res, r)...)
		a.exact(parts...)
		a.describe("tool " + strings.Join(parts[1:], " "))
	case "resources/read", "prompts/get", "resources/subscribe", "completion/complete":
		a.Action = "mcp:read"
		a.Summary = "MCP " + method
	case "":
		if m["result"] == nil && m["error"] == nil {
			return nil, errors.New("method is missing")
		}
	case "initialize", "server/discover", "tools/list", "prompts/list", "resources/list", "resources/templates/list", "ping", "subscriptions/listen", "tasks/get", "tasks/update", "tasks/cancel", "logging/setLevel":
	default:
		if !strings.HasPrefix(method, "notifications/") {
			a.Action = "mcp:other"
		}
	}
	b, err := json.Marshal(m)
	return b, err
}
