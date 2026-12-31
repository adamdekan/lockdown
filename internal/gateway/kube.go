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
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/adamdekan/lockdown/internal/mesh"
	"github.com/adamdekan/lockdown/internal/netx"
	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
	"github.com/coder/websocket"
)

// kubeCall is what a request to the Kubernetes API means.
type kubeCall struct {
	action                        string // empty for discovery, which holds no data of the cluster
	verb, namespace, kind, object string
	unread                        bool // the body names the object in a form that isn't JSON
}

var errForm = errors.New("the policy has rules about names of objects, so send this as JSON, where the name can be read")

const kubeDiscovery = "k8s:discovery"

// Reviews about the caller itself. kubectl auth can-i and whoami use them.
var kubeSelf = []string{"selfsubjectaccessreviews", "selfsubjectrulesreviews", "selfsubjectreviews"}

// parseKube reads a request the way the API server does (RequestInfo in
// k8s.io/apiserver). What it can't place for certain is an error.
func parseKube(method string, u *url.URL, body []byte) (kubeCall, error) {
	var k kubeCall
	p := strings.Split(strings.Trim(u.Path, "/"), "/")
	read := method == http.MethodGet || method == http.MethodHead
	rest, group := p, ""
	switch p[0] {
	case "api":
		rest = p[min(2, len(p)):]
	case "apis":
		if len(p) > 1 {
			group = p[1]
		}
		rest = p[min(3, len(p)):]
	case "", "version", "openapi":
		if read {
			return k, nil
		}
		return k, errors.New("unknown request")
	default: // metrics, logs and other endpoints of the server itself
		if !read {
			return k, errors.New("unknown request")
		}
		return kubeCall{action: "k8s:read", verb: "get", kind: "server", object: u.Path}, nil
	}
	if len(rest) == 0 {
		if read {
			return k, nil
		}
		return k, errors.New("unknown request")
	}
	if rest[0] == "watch" || rest[0] == "proxy" {
		return k, errors.New("the old watch and proxy paths are not supported")
	}
	sub := ""
	if rest[0] == "namespaces" && len(rest) > 1 {
		k.namespace = rest[1]
		if len(rest) > 2 && rest[2] != "status" && rest[2] != "finalize" {
			rest = rest[2:]
		}
	}
	k.kind = rest[0]
	if len(rest) > 1 {
		k.object = rest[1]
	}
	if len(rest) > 2 {
		sub = rest[2]
		k.kind += "/" + sub
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return k, errors.New("unreadable query")
	}
	switch method {
	case http.MethodGet, http.MethodHead:
		k.verb = "get"
		if w := q["watch"]; len(w) > 0 && !slices.Contains([]string{"false", "0"}, w[0]) {
			k.verb = "watch"
		} else if k.object == "" {
			k.verb = "list"
		}
	case http.MethodPost:
		k.verb = "create"
	case http.MethodPut:
		k.verb = "update"
	case http.MethodPatch:
		k.verb = "patch"
	case http.MethodDelete:
		k.verb = "delete"
		if k.object == "" {
			k.verb = "deletecollection"
		}
	default:
		return k, errors.New("unsupported method")
	}
	if k.verb == "create" && k.object == "" {
		// The cluster tells capital letters apart in these names, the ordinary
		// way to read JSON in Go doesn't.
		m, ok := fieldsOnce(body)
		if !ok {
			k.unread = len(body) > 0
		} else if x := m["metadata"]; x != nil {
			meta, ok := fieldsOnce(x)
			name := meta["name"]
			// With generateName the cluster makes up the name.
			if !ok || name == nil && meta["generateName"] != nil || name != nil && (name[0] != '"' || json.Unmarshal(name, &k.object) != nil) {
				k.unread = true
			}
		}
	}
	// Changing a secret also returns it, so every call on one counts as reading.
	core := group == "" && p[0] == "api"
	switch {
	case sub == "exec" || sub == "attach":
		k.action = "k8s:exec"
	case sub == "portforward" || sub == "proxy":
		k.action = "k8s:connect"
	case core && rest[0] == "secrets", core && k.kind == "serviceaccounts/token":
		k.action = "k8s:secrets"
	case group == "authorization.k8s.io" && slices.Contains(kubeSelf, k.kind) && k.verb == "create", group == "authentication.k8s.io" && k.kind == "selfsubjectreviews" && k.verb == "create":
		k = kubeCall{}
	case read:
		k.action = "k8s:read"
	default:
		k.action = "k8s:write"
	}
	return k, nil
}

// fieldsOnce reads an object. If a field is there twice, programs differ in
// which one they take or even mix both, so then it can't be read.
func fieldsOnce(b []byte) (map[string]json.RawMessage, bool) {
	d := json.NewDecoder(bytes.NewReader(b))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return nil, false
	}
	m := map[string]json.RawMessage{}
	for d.More() {
		t, err := d.Token()
		k, ok := t.(string)
		if err != nil || !ok || m[k] != nil {
			return nil, false
		}
		var v json.RawMessage
		if d.Decode(&v) != nil {
			return nil, false
		}
		m[k] = v
	}
	if _, err := d.Token(); err != nil {
		return nil, false
	}
	_, err := d.Token()
	return m, err == io.EOF
}

func (k kubeCall) String() string {
	s := k.verb + " " + k.kind
	if k.object != "" {
		s += " " + k.object
	}
	if k.namespace != "" && k.kind != "namespaces" {
		s += " in " + k.namespace
	}
	return s
}

// kubeText says what a call does, with everything that can change it.
func kubeText(k kubeCall, q url.Values, body []byte) string {
	s := []string{k.String()}
	if strings.HasSuffix(k.kind, "/exec") {
		var c []string
		for _, x := range q["command"] {
			if x == "" || strings.ContainsAny(x, " \t\n'\"\\$`;&|<>*?()") {
				x = "'" + strings.ReplaceAll(x, "'", `'\''`) + "'"
			}
			c = append(c, x)
		}
		s = append(s, strings.Join(c, " "))
	}
	for _, n := range slices.Sorted(maps.Keys(q)) {
		if n != "command" && n != "fieldManager" && n != "fieldValidation" {
			s = append(s, n+": "+strings.Join(q[n], ", "))
		}
	}
	if len(body) > 0 {
		s = append(s, string(body))
	}
	return strings.Join(s, "\n")
}

// kubeRefuse answers in the form that kubectl prints.
func kubeRefuse(w http.ResponseWriter, code int, msg string) {
	reason := map[int]string{403: "Forbidden", 400: "BadRequest", 413: "RequestEntityTooLarge"}[code]
	if reason == "" {
		reason = "InternalError"
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]any{"kind": "Status", "apiVersion": "v1", "metadata": map[string]any{}, "status": "Failure", "message": "lockdown: " + msg, "reason": reason, "code": code})
}

// Everyone has the same user name in the cluster. The person or agent is in an
// extra field, which the cluster's audit log shows and which grants nothing. If
// the gateway could choose the user name, whoever steals its token could become
// one of the cluster's own components and read every secret.
const (
	kubeUser  = "lockdown:caller"
	kubeExtra = "lockdown-caller"
)

// kubeIdentity is who the cluster sees. Its own access rules apply to the
// groups, on top of the policy.
func kubeIdentity(st *trust.State, n *trust.Node) (user string, groups []string) {
	p := st.Principal(n)
	if p.Kind == "human" {
		for _, g := range st.GroupsOf(p.User) {
			groups = append(groups, "lockdown:"+g)
		}
	} else {
		groups = []string{"lockdown:" + p.Kind + "s"}
	}
	return p.String(), groups
}

func (g *Gateway) kubeHandler(name string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := g.Mesh.WhoIs(httpAddr(r.RemoteAddr))
		st := g.Ledger.State()
		if n == nil || st.Policy == nil || st.Policy.Resource(name) == nil {
			kubeRefuse(w, 403, "unknown caller or resource")
			return
		}
		if err := fromPage(r, names(mesh.Domain(st), name), st.Policy.Resource(name).VIP4, st.Policy.Resource(name).VIP6); err != nil {
			kubeRefuse(w, 403, err.Error())
			return
		}
		if !cleanPath(r.URL) {
			kubeRefuse(w, 400, "ambiguous path")
			return
		}
		if err := plainRequest(r); err != nil {
			kubeRefuse(w, 400, err.Error())
			return
		}
		for k := range r.Header {
			if strings.HasPrefix(k, "Impersonate-") {
				kubeRefuse(w, 403, "you can't act as somebody else (--as)")
				return
			}
		}
		body, done, code, err := g.readBody(w, r, n.ID)
		defer done()
		if err != nil {
			kubeRefuse(w, code, err.Error())
			return
		}
		k, err := parseKube(r.Method, r.URL, body)
		if err != nil {
			kubeRefuse(w, 400, err.Error())
			return
		}
		if k.unread && st.Policy.NamesObjects() {
			kubeRefuse(w, 400, errForm.Error())
			return
		}
		a := kubeAccess(n, name, k, r, body)
		head := func(h http.Header, f map[string]string) {
			user, groups := kubeIdentity(g.Ledger.State(), n)
			h.Del("Cookie")
			h.Set("Authorization", "Bearer "+f["token"])
			h.Set("Impersonate-User", kubeUser)
			h.Set("Impersonate-Extra-"+kubeExtra, user)
			h["Impersonate-Group"] = groups
		}
		if k.action == "" {
			z, ok := g.kubeAny(a)
			if !ok {
				kubeRefuse(w, 403, "denied by policy: you have no access to "+name)
				return
			}
			a.Action = kubeDiscovery
			g.pass(w, r, body, a, z, head)
			return
		}
		up := strings.ToLower(r.Header.Get("Upgrade"))
		stream := k.action == "k8s:exec" || strings.HasSuffix(k.kind, "/portforward")
		if stream && up != "websocket" {
			// kubectl tries this older protocol after a refusal, so the answer
			// has to carry the reason again.
			if z, err := g.authorize(a); err == nil && z.v.Outcome == policy.Allow {
				g.mu.Lock()
				f := g.streams[n.ID+a.Op]
				g.mu.Unlock()
				if time.Since(f.at) < 10*time.Second {
					kubeRefuse(w, 502, f.why)
					return
				}
				kubeRefuse(w, 400, "this needs kubectl 1.31 or newer, which speaks WebSocket")
				return
			}
		} else if !stream && up != "" {
			kubeRefuse(w, 400, "protocol upgrades are not supported here")
			return
		}
		if stream && up == "websocket" {
			g.kubeStream(w, r, a, k, head)
			return
		}
		z, err := g.admit(r.Context(), "http.request", a)
		if err != nil {
			kubeRefuse(w, 403, err.Error())
			return
		}
		g.forward(w, r, body, a, &z, head)
	})
}

func kubeAccess(n *trust.Node, name string, k kubeCall, r *http.Request, body []byte) *Access {
	a := &Access{Node: n, Resource: name, Action: k.action, Summary: k.String(),
		Facts: policy.Facts{Method: r.Method, Path: r.URL.Path, Namespace: k.namespace, Kind: k.kind, Object: k.object, Verb: k.verb}}
	if k.action != "" {
		parts, text := []string{r.Method, r.URL.RequestURI(), string(body)}, kubeText(k, r.URL.Query(), body)
		if t := r.Header.Get("Content-Type"); r.Method == http.MethodPatch { // it says how the patch is applied
			parts, text = append(parts, t), text+"\nas "+t
		}
		a.exact(parts...)
		a.describe(text)
	}
	return a
}

type streamFail struct {
	at  time.Time
	why string
}

// kubeAny tells whether the caller may do anything at all on the cluster. That
// is enough to read which kinds of objects exist, which kubectl does before
// every command.
func (g *Gateway) kubeAny(a *Access) (*authz, bool) {
	a.Action = "k8s:read"
	z, err := g.evaluate(a, true)
	if err != nil {
		return nil, false
	}
	st := g.Ledger.State()
	f := policy.Facts{SSO: true, Task: z.task != nil}
	for _, x := range []string{"k8s:read", "k8s:write", "k8s:exec", "k8s:connect", "k8s:secrets"} {
		v, _, err := st.Engine.Survey(st.Principal(a.Node), x, st.Engine.TargetFor(z.res), f)
		if err == nil && (v.Outcome == policy.Allow || v.Outcome == policy.NeedsApproval) {
			z.v = v
			return &z, true
		}
	}
	return nil, false
}

// pass forwards a discovery call. It changes nothing and is not a decision
// about data, so it is not logged; its stream is not re-checked either.
func (g *Gateway) pass(w http.ResponseWriter, r *http.Request, body []byte, a *Access, z *authz, head func(http.Header, map[string]string)) {
	if r.Header.Get("Upgrade") != "" || r.URL.Query().Has("watch") {
		kubeRefuse(w, 400, "nothing to watch here")
		return
	}
	g.forward(w, r, body, a, z, head)
}

// The streams that are relayed. Port forwarding wraps its own protocol.
var kubeStreams = []string{"v5.channel.k8s.io", "v4.channel.k8s.io", "SPDY/3.1+portforward.k8s.io"}

// kubeStream carries exec, attach and port-forward. Terminals are recorded.
func (g *Gateway) kubeStream(w http.ResponseWriter, r *http.Request, a *Access, k kubeCall, head func(http.Header, map[string]string)) {
	var protos []string
	for _, p := range strings.Split(strings.Join(r.Header.Values("Sec-WebSocket-Protocol"), ","), ",") {
		if p = strings.TrimSpace(p); slices.Contains(kubeStreams, p) {
			protos = append(protos, p)
		}
	}
	if len(protos) == 0 {
		kubeRefuse(w, 400, "unknown stream protocol, use kubectl 1.31 or newer")
		return
	}
	term := k.action == "k8s:exec"
	s, z, err := g.open(r.Context(), a, map[string]any{"version": 2, "width": 80, "height": 24, "timestamp": time.Now().Unix(), "title": a.Summary, "type": "kubernetes"})
	if err != nil {
		kubeRefuse(w, 403, err.Error())
		return
	}
	defer s.End("closed")
	fail := func(why string) {
		s.End("upstream failed: " + why)
		g.mu.Lock()
		for k, f := range g.streams {
			if time.Since(f.at) > 10*time.Second {
				delete(g.streams, k)
			}
		}
		g.streams[a.Node.ID+a.Op] = streamFail{time.Now(), why}
		g.mu.Unlock()
		kubeRefuse(w, 502, why)
	}
	f, err := g.fields(z.res.Secret)
	if err != nil {
		fail("the credential is not available")
		return
	}
	u, err := url.Parse(z.res.Upstream)
	if err != nil {
		fail("bad upstream")
		return
	}
	tc, err := tlsConfig(z.res.TLS, u.Hostname())
	if err != nil {
		fail("bad TLS settings")
		return
	}
	u.Path, u.RawQuery = r.URL.Path, r.URL.RawQuery
	h := http.Header{}
	head(h, f)
	tr := &http.Transport{DialContext: netx.Dial, TLSClientConfig: tc}
	defer tr.CloseIdleConnections()
	dctx, cancel := context.WithTimeout(s.Ctx, 20*time.Second)
	up, res, err := websocket.Dial(dctx, u.String(), &websocket.DialOptions{HTTPClient: &http.Client{Transport: tr}, HTTPHeader: h, Subprotocols: protos})
	cancel()
	if err != nil {
		why := "the cluster cannot be reached"
		if res != nil {
			b, _ := io.ReadAll(io.LimitReader(res.Body, 1024)) // the library keeps only the start
			var st struct{ Message string }
			why = "the cluster answered " + res.Status
			if json.Unmarshal(b, &st) == nil && st.Message != "" {
				why = st.Message
			}
		}
		g.Log.Warn("kubernetes stream", "resource", z.res.Name, "err", err)
		fail(why)
		return
	}
	defer up.CloseNow()
	cl, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{up.Subprotocol()}, InsecureSkipVerify: true}) // no browser gets here
	if err != nil {
		return
	}
	defer cl.CloseNow()
	up.SetReadLimit(16 << 20)
	cl.SetReadLimit(16 << 20)
	if term {
		s.Rec.Add("x", strings.Join(r.URL.Query()["command"], " "))
	} else {
		s.Rec.Add("q", "port-forward to "+k.object+", the content is not recorded")
	}
	red := &redactor{values: secretValues(f)}
	var in, out int64
	done := make(chan error, 2)
	relay := func(from, to *websocket.Conn, see func([]byte)) {
		done <- func() error {
			for {
				t, b, err := from.Read(s.Ctx)
				if err != nil {
					return err
				}
				see(b)
				if err := to.Write(s.Ctx, t, b); err != nil {
					return err
				}
			}
		}()
	}
	go relay(up, cl, func(b []byte) {
		out += int64(len(b))
		if !term || len(b) < 2 {
			return
		}
		switch b[0] {
		case 1, 2:
			s.Rec.Add("o", red.str(string(b[1:])))
		case 3:
			var st struct{ Status, Message string }
			if json.Unmarshal(b[1:], &st) == nil && st.Status == "Failure" {
				s.Rec.Add("e", st.Message)
			}
		}
	})
	go relay(cl, up, func(b []byte) {
		in += int64(len(b))
		var z struct{ Width, Height int }
		if term && len(b) > 1 && b[0] == 0 {
			s.Rec.Add("i", string(b[1:]))
		}
		if term && len(b) > 1 && b[0] == 4 && json.Unmarshal(b[1:], &z) == nil {
			s.Rec.Add("r", fmt.Sprintf("%dx%d", z.Width, z.Height))
		}
	})
	err = <-done
	why := "closed"
	if s.Ctx.Err() != nil && r.Context().Err() == nil {
		why = s.Reason()
		if term { // tell the person before the connection goes
			c, cancel := context.WithTimeout(context.Background(), time.Second)
			b, _ := json.Marshal(map[string]any{"status": "Failure", "message": "lockdown: session ended: " + why})
			cl.Write(c, websocket.MessageBinary, append([]byte{3}, b...))
			cancel()
		}
	}
	code := websocket.CloseStatus(err)
	if code < 1000 || code == websocket.StatusNoStatusRcvd || code == websocket.StatusAbnormalClosure {
		code = websocket.StatusNormalClosure
	}
	cl.Close(code, "")
	s.Note("bytes_in", strconv.FormatInt(in, 10))
	s.Note("bytes_out", strconv.FormatInt(out, 10))
	s.End(why)
}

// KubeSetup prints what a cluster needs once: an identity for the gateway that
// may act for the groups of this network and nothing else.
func KubeSetup(d *policy.Doc) string {
	groups := []string{"lockdown:agents", "lockdown:services"}
	named := maps.Clone(d.Groups)
	if d.OIDC != nil && named == nil {
		named = map[string][]string{}
	}
	if d.OIDC != nil {
		maps.Copy(named, d.OIDC.Groups)
	}
	for g := range named {
		groups = append(groups, "lockdown:"+g)
	}
	slices.Sort(groups)
	q, _ := json.Marshal(groups)
	var b bytes.Buffer
	fmt.Fprintf(&b, `# The gateway's identity. It has no rights of its own. It may only act as the one
# user and for the groups listed here, so it can't become a cluster admin.
apiVersion: v1
kind: Namespace
metadata: {name: lockdown}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: gateway, namespace: lockdown}
---
apiVersion: v1
kind: Secret
metadata: {name: gateway, namespace: lockdown, annotations: {kubernetes.io/service-account.name: gateway}}
type: kubernetes.io/service-account-token
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: lockdown-gateway}
rules:
- {apiGroups: [""], resources: [users], verbs: [impersonate], resourceNames: ["`+kubeUser+`"]}
- {apiGroups: [authentication.k8s.io], resources: [userextras/`+kubeExtra+`], verbs: [impersonate]}
- {apiGroups: [""], resources: [groups], verbs: [impersonate], resourceNames: %s}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: lockdown-gateway}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: lockdown-gateway}
subjects: [{kind: ServiceAccount, name: gateway, namespace: lockdown}]
`, q)
	for _, g := range groups {
		fmt.Fprintf(&b, `---
# What %s may do at most. The Lockdown policy narrows it further.
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: "%s"}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: %s}
subjects: [{apiGroup: rbac.authorization.k8s.io, kind: Group, name: "%s"}]
`, g, strings.ReplaceAll(g, ":", "-"), map[bool]string{true: "view", false: "edit"}[g == "lockdown:agents" || g == "lockdown:services"], g)
	}
	return b.String()
}
