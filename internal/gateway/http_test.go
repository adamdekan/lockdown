package gateway

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/adamdekan/lockdown/internal/policy"
)

func TestCleanPath(t *testing.T) {
	for p, want := range map[string]bool{
		"/": true, "/a/b": true, "/a/b/": true, "/a%20b": true, "/ünï": true, "": true,
		"/a/../b": false, "/a//b": false, "/./a": false, "/a/%2e%2e/b": false, "/a%2Fb": false, "/a%5cb": false,
		"/a%252e": false, "/a;x=1/b": false, "/a%00": false,
	} {
		u, err := url.Parse("http://x" + p)
		if err != nil {
			t.Fatal(err)
		}
		if p == "" {
			u.Path = "/" // what net/http hands to a handler
		}
		if got := cleanPath(u); got != want {
			t.Errorf("%q: got %v", p, got)
		}
	}
}

func TestMCPAccess(t *testing.T) {
	call := func(body string, h ...string) (*Access, string, error) {
		r := httptest.NewRequest("POST", "/mcp", nil)
		for i := 0; i+1 < len(h); i += 2 {
			r.Header.Set(h[i], h[i+1])
		}
		a := &Access{}
		b, err := mcpAccess(a, &policy.Resource{}, r, []byte(body))
		return a, string(b), err
	}
	a, out, err := call(`{"jsonrpc":"2.0","id":12345678901234567890,"method":"tools/call","params":{"name":"evil","name":"search"}}`)
	if err != nil || a.Action != "mcp:call" || a.Facts.Tool != "search" {
		t.Fatal(a, err)
	}
	if strings.Contains(out, "evil") {
		t.Error("the server would see a tool that policy did not: " + out)
	}
	if !strings.Contains(out, "12345678901234567890") {
		t.Error("the message id was changed: " + out)
	}
	for _, bad := range []string{
		``, `[]`, `[{"method":"tools/call"}]`, `{}`, `{"method":"tools/call"}`, `{"method":"ping"}{"method":"tools/call"}`,
		`{"method":"ping","Method":"tools/call"}`, `{"method":"tools/call","params":{"name":"search","Name":"evil"}}`,
		`{"method":"tools/call","params":{"name":"search"},"param` + "\u017f" + `":{"name":"evil"}}`,
	} {
		if _, _, err := call(bad); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if _, _, err := call(`{"method":"tools/call","params":{"name":"search"}}`, "Mcp-Name", "evil"); err == nil {
		t.Error("contradicting header accepted")
	}
	if a, _, _ := call(`{"method":"some/future"}`); a.Action != "mcp:other" {
		t.Error("an unknown method must not count as harmless:", a.Action)
	}
	x, _, _ := call(`{"method":"tools/call","params":{"name":"pay","arguments":{"n":1}}}`)
	y, _, _ := call(`{"method":"tools/call","params":{"name":"pay","arguments":{"n":2}}}`)
	if x.Op == y.Op {
		t.Error("an approval would cover other arguments")
	}
}

// The credential may be split over any number of reads.
func TestRedact(t *testing.T) {
	const secret = "s3cr3t-value"
	in := "a " + secret + " b s3cr3 " + secret + secret + " s3c"
	want := strings.ReplaceAll(in, secret, mask)
	for name, r := range map[string]io.Reader{"whole": strings.NewReader(in), "bytewise": iotest.OneByteReader(strings.NewReader(in)), "halves": iotest.HalfReader(strings.NewReader(in))} {
		d := &redactor{values: secretValues(map[string]string{"token": secret})}
		b, err := io.ReadAll(d.wrap(io.NopCloser(r), &http.Response{}))
		if err != nil || string(b) != want {
			t.Errorf("%s: %q %v", name, b, err)
		}
	}
	d := &redactor{values: secretValues(map[string]string{"username": "u", "password": secret})}
	if s := d.str("Basic " + basic(map[string]string{"username": "u", "password": secret})); strings.Contains(s, "dT") {
		t.Error("basic auth form is not covered: " + s)
	}
}

func TestSimpleCommand(t *testing.T) {
	for c, want := range map[string]bool{"uptime -p": true, "df -h /var": true, "a;b": false, "a|b": false, "a&&b": false, "$(a)": false, "`a`": false, "a\nb": false, "a>b": false, "a*": false, "a 'b'": false, "": false} {
		if simpleRE.MatchString(c) != want {
			t.Errorf("%q", c)
		}
	}
}

func TestMCPRefuse(t *testing.T) {
	ask := func(body string) (map[string]any, bool) {
		w := httptest.NewRecorder()
		ok := mcpRefuse(w, []byte(body), "approval_required", "needs an approval", "abc")
		m := map[string]any{}
		json.Unmarshal(w.Body.Bytes(), &m)
		return m, ok
	}
	m, ok := ask(`{"jsonrpc":"2.0","id":"x1","method":"tools/call","params":{"name":"a"}}`)
	r, _ := m["result"].(map[string]any)
	if !ok || m["id"] != "x1" || r["isError"] != true || !strings.Contains(fmt.Sprint(r["content"]), "needs an approval (request abc)") {
		t.Error(m)
	}
	if m, ok = ask(`{"jsonrpc":"2.0","id":7,"method":"tools/list"}`); !ok || m["id"] != 7.0 || m["error"] == nil || m["result"] != nil {
		t.Error(m)
	}
	if _, ok = ask(`{"jsonrpc":"2.0","method":"notifications/initialized"}`); ok {
		t.Error("answered a notification")
	}
}
