package gateway

import (
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
)

func TestOtherWebPagesAreRefused(t *testing.T) {
	vip := netip.MustParseAddr("100.127.0.7")
	for _, x := range []struct {
		host string
		head []string
		ok   bool
	}{
		{"api", nil, true},
		{"API.acme.internal:80", nil, true},
		{"api.acme.internal.", nil, true},
		{"100.127.0.7", nil, true},
		{"127.0.0.1:8080", nil, true}, // lockdown forward
		{"localhost:8080", []string{"Origin", "http://localhost:8080"}, true},
		{"[::1]:8080", nil, true},
		{"api.acme.internal", []string{"Origin", "http://api.acme.internal"}, true},
		{"api.acme.internal", []string{"Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "navigate"}, true},
		{"evil.test", nil, false},
		{"other.acme.internal", nil, false},
		{"100.127.0.8", nil, false},
		{"", nil, false},
		{"api.acme.internal", []string{"Origin", "http://evil.test"}, false},
		{"api.acme.internal", []string{"Origin", "null"}, false},
		{"api.acme.internal", []string{"Origin", "http://api.acme.internal:81"}, false},
		{"localhost:8080", []string{"Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "no-cors"}, false},
	} {
		r := httptest.NewRequest("POST", "/", nil)
		r.Host = x.host
		for i := 0; i+1 < len(x.head); i += 2 {
			r.Header.Set(x.head[i], x.head[i+1])
		}
		if err := fromPage(r, names("acme.internal", "api"), vip); (err == nil) != x.ok {
			t.Errorf("%q %v: %v", x.host, x.head, err)
		}
	}
}

func TestHeadersPastThePolicy(t *testing.T) {
	h := http.Header{"X-Http-Method-Override": {"DELETE"}, "X-Original-Url": {"/admin"}, "Lockdown_principal": {"root"}, "Lockdown-Principal": {"root"},
		"X_api_key": {"x"}, "Content-Type": {"text/xml"}, "X-Amz-Target": {"DeleteTable"}, "Cookie": {"session=abc"}, "User-Agent": {"curl"}, "X-Api-Key": {"mine"}}
	got := strings.Join(callHeaders(h, "X-Api-Key"), "\n")
	dropHeaders(h)
	if len(h) != 5 {
		t.Errorf("still there: %v", h)
	}
	if !strings.Contains(got, "X-Amz-Target: DeleteTable") || !strings.Contains(got, "Content-Type: text/xml") || strings.Contains(got, "curl") || strings.Contains(got, "mine") || strings.Contains(got, "session=abc") {
		t.Errorf("the approver sees: %s", got)
	}
}

func TestApproverSeesEverything(t *testing.T) {
	a := &Access{}
	a.describe("POST /x\n" + strings.Repeat("a", 5000) + `{"danger":"wipe"}`)
	if !strings.Contains(a.Summary, "wipe") || a.cut {
		t.Error("the end of a call of 5 KB is missing")
	}
	a.describe("{" + strings.Repeat(" ", 9000) + strings.Repeat(" \n", 3000) + `"danger":"wipe"}`)
	if len(a.Summary) > 200 || !strings.Contains(a.Summary, "wipe") || !strings.Contains(a.Summary, "blanks]") || !strings.Contains(a.Summary, "empty lines]") {
		t.Errorf("a gap pushes the end out of sight: %d %q", len(a.Summary), a.Summary[:min(300, len(a.Summary))])
	}
	a.describe(strings.Repeat("ü", maxShown) + "wipe")
	if !a.cut || !strings.Contains(a.Summary, "more bytes are not shown") {
		t.Error("a cut text isn't marked")
	}
	if _, err := (&Gateway{Ledger: trust.NewLedger("x")}).fileRequest(t.Context(), a, perRequest); err == nil || !strings.Contains(err.Error(), "too long") {
		t.Errorf("an approval for something that can't be shown: %v", err)
	}
	a.describe("a\xff\xfeb")
	if !strings.Contains(a.Summary, "binary data, sha256") {
		t.Error("binary data isn't named")
	}
}

func TestKubeText(t *testing.T) {
	u, _ := url.Parse("/api/v1/namespaces/shop/pods/web/exec?command=sh&command=-c&command=rm+-rf+/&container=db&stdin=true")
	k, err := parseKube("GET", u, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s := kubeText(k, u.Query(), nil); !strings.Contains(s, "sh -c 'rm -rf /'") || !strings.Contains(s, "container: db") {
		t.Error(s)
	}
}

func TestMCPEndpoint(t *testing.T) {
	for _, x := range []struct {
		up, method, path string
		ok               bool
	}{
		{"http://h:1", "POST", "/mcp", true}, {"http://h:1", "POST", "/", true}, {"http://h:1", "GET", "/sse", true},
		{"http://h:1", "GET", "/admin/users", false}, {"http://h:1", "PUT", "/mcp", false},
		{"http://h/api/mcp", "POST", "/", true}, {"http://h/api/mcp", "POST", "/api/mcp", true}, {"http://h/api/mcp", "POST", "/api/users", false}, {"http://h/api/mcp", "GET", "/sse", false},
	} {
		if err := mcpEndpoint(x.up, httptest.NewRequest(x.method, x.path, nil)); (err == nil) != x.ok {
			t.Errorf("%+v: %v", x, err)
		}
	}
}

func TestTrailersAndEarlyHints(t *testing.T) {
	const secret = "s3cr3t-value"
	tr := http.Header{"X-Echo": {"it is " + secret}}
	d := &redactor{values: []string{secret}}
	io.ReadAll(d.wrap(io.NopCloser(strings.NewReader("body")), &http.Response{Trailer: tr}))
	if strings.Contains(tr.Get("X-Echo"), secret) || d.hits != 1 {
		t.Error("the credential leaves in a trailer")
	}
	w := httptest.NewRecorder()
	finalOnly{w}.WriteHeader(103)
	finalOnly{w}.WriteHeader(201)
	if w.Code != 201 {
		t.Error(w.Code)
	}
}

var perRequest = &policy.Resource{Approval: policy.Approval{PerRequest: true}}

type fakeConn struct {
	net.Conn
	closed bool
}

func (c *fakeConn) RemoteAddr() net.Addr { return httpAddr("x") }
func (c *fakeConn) Close() error         { c.closed = true; return nil }

type fakeListener struct {
	net.Listener
	left int
}

func (l *fakeListener) Accept() (net.Conn, error) {
	if l.left--; l.left < 0 {
		return nil, errors.New("end")
	}
	return &fakeConn{}, nil
}

func TestOneNodeCannotTakeAllConnections(t *testing.T) {
	c := connCount{n: map[string]int{}}
	l := &fairListener{Listener: &fakeListener{left: maxConns + 10}, count: &c, who: func(net.Addr) *trust.Node { return &trust.Node{ID: "a"} }}
	var open []net.Conn
	for {
		x, err := l.Accept()
		if err != nil {
			break
		}
		open = append(open, x)
	}
	if len(open) != maxConns {
		t.Fatalf("%d connections", len(open))
	}
	for _, x := range open {
		x.Close()
		x.Close()
	}
	if len(c.n) != 0 {
		t.Errorf("not given back: %v", c.n)
	}
}

func TestSessionRoleNames(t *testing.T) {
	for n, ok := range map[string]bool{"ld_" + trust.NewID(): true, "ld_x' OR true--aaaa": false, "ld_manager": false, "postgres": false} {
		if pgSessionRole.MatchString(n) != ok {
			t.Error(n)
		}
	}
	if s := recordValues([][]byte{[]byte("a'b\n"), nil, make([]byte, 5000)}); !strings.HasPrefix(s, `"a'b\n", NULL, `) || !strings.Contains(s, "3976 more bytes") {
		t.Error(s[:40])
	}
}

// A stolen token of the gateway must not turn into a component of the cluster.
func TestKubeSetupFixesTheUser(t *testing.T) {
	s := KubeSetup(&policy.Doc{})
	if !strings.Contains(s, `resources: [users], verbs: [impersonate], resourceNames: ["`+kubeUser+`"]`) || !strings.Contains(s, "userextras/"+kubeExtra) {
		t.Error(s)
	}
}
