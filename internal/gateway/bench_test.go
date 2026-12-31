package gateway

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/adamdekan/lockdown/internal/policy"
)

// What a gateway does for each call. go test -bench . ./internal/gateway
func benchFixture(b *testing.B, up string) *fix {
	d := &policy.Doc{Cedar: `@id("people") permit(principal is User, action == Action::"http:read", resource is Resource);
@id("bot") permit(principal == Agent::"bot", action == Action::"mcp:call", resource == Resource::"api-7") when { context.task };
@id("never") forbid(principal, action, resource) when { context has path && context.path like "/admin*" };`,
		Secrets: []*policy.Secret{{Name: "tok", Kind: "token", Gateway: "tag:gw"}}}
	for i := range 50 {
		d.Resources = append(d.Resources, &policy.Resource{Name: fmt.Sprint("api-", i), Type: "http", Gateway: "tag:gw", Upstream: up, Port: 80, Secret: "tok", Inject: &policy.Inject{Header: "Authorization", Format: "Bearer {{secret}}"},
			TLS: policy.TLS{Mode: "off"}, Limits: policy.Limits{MaxSession: policy.Duration(time.Hour)}})
	}
	return fixture(b, d, map[string]string{"token": "s3cr3t-value"})
}

func BenchmarkCall(b *testing.B) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, `{"ok":true}`) }))
	defer up.Close()
	f := benchFixture(b, up.URL)
	res := f.g.Ledger.State().Policy.Resource("api-7")
	for b.Loop() {
		r, w := httptest.NewRequest("GET", "http://api-7/v1/items?x=1", nil), httptest.NewRecorder()
		a := httpAccess(f.alice, res, r, nil)
		z, err := f.g.admit(r.Context(), "http.request", a)
		if err != nil {
			b.Fatal(err)
		}
		f.g.forward(w, r, nil, a, &z, nil)
		if w.Body.Len() != 11 {
			b.Fatal(w.Code, w.Body)
		}
	}
}

func BenchmarkAuthorize(b *testing.B) {
	f := benchFixture(b, "http://127.0.0.1:1")
	a := httpAccess(f.alice, f.g.Ledger.State().Policy.Resource("api-7"), httptest.NewRequest("GET", "http://api-7/v1/items?x=1", nil), nil)
	for b.Loop() {
		if z, err := f.g.authorize(a); err != nil || len(z.v.Policies) == 0 {
			b.Fatal(z, err)
		}
	}
}

func BenchmarkRedact(b *testing.B) {
	text := strings.Repeat(`{"id":1,"name":"synthetic","note":"nothing to see here"},`, 20000)
	b.SetBytes(int64(len(text)))
	for b.Loop() {
		r := (&redactor{values: []string{"s3cr3t-value", "czNjcjN0LXZhbHVl", "Bearer s3cr3t-value"}}).wrap(io.NopCloser(strings.NewReader(text)), &http.Response{})
		io.Copy(io.Discard, r)
	}
}

func BenchmarkSQLWords(b *testing.B) {
	q := "SELECT id, name FROM orders WHERE note LIKE '%x%' AND id IN (" + strings.Repeat("1, ", 200) + "2) ORDER BY id"
	b.SetBytes(int64(len(q)))
	for b.Loop() {
		sqlWords(q, false)
	}
}
