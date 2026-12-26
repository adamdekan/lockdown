package workload

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/adamdekan/lockdown/internal/trust"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const here = "https://join.example.test"

func TestRulesThatAreTooWide(t *testing.T) {
	for i, x := range []struct {
		issuer string
		match  map[string]string
		ok     bool
	}{
		{"https://k8s.test", map[string]string{"sub": "system:serviceaccount:ci:agent"}, true},
		{"https://k8s.test", nil, false},
		{"https://k8s.test", map[string]string{"sub": "*"}, false},
		{"https://k8s.test", map[string]string{"sub": ""}, false},
		{github, map[string]string{"repository": "acme/app", "ref": "refs/heads/main"}, true},
		{github, map[string]string{"ref": "refs/heads/main"}, false}, // any repository of the world
		{github, map[string]string{"repository": "acme*"}, false},    // also acme-evil
		{github, map[string]string{"sub": "repo:acme/app:*"}, true},
		{github, map[string]string{"sub": "repo:acme*"}, false},
	} {
		c := Config{URL: here, Cert: "c", Key: "k", Workloads: []Rule{{Issuer: x.issuer, Token: "t", Match: x.match}}}
		if err := c.Check(); (err == nil) != x.ok {
			t.Error(i, x.match, err)
		}
	}
}

func TestWhoMayJoin(t *testing.T) {
	good, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	evil, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f := filepath.Join(t.TempDir(), "keys.json")
	b, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: good.Public(), KeyID: "1", Algorithm: "ES256"}}})
	os.WriteFile(f, b, 0o600)
	jk := trust.NewKey()
	s, err := New(Config{URL: here, Workloads: []Rule{{Issuer: "https://k8s.test", Keys: f, Token: "x", Match: map[string]string{"kubernetes.io/namespace": "ci", "kubernetes.io/serviceaccount/name": "agent"}}}},
		func(string) (Join, error) {
			return Join{Net: "n", Control: []string{"https://c.test#sha256:" + strings.Repeat("a", 64)}, Delegation: "d", Key: jk}, nil
		},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	sign := func(k *ecdsa.PrivateKey, change func(map[string]any)) string {
		c := map[string]any{"iss": "https://k8s.test", "aud": []string{here}, "sub": "system:serviceaccount:ci:agent", "iat": time.Now().Unix(), "exp": time.Now().Add(10 * time.Minute).Unix(),
			"kubernetes.io": map[string]any{"namespace": "ci", "serviceaccount": map[string]any{"name": "agent"}, "pod": map[string]any{"name": "Agent_7", "uid": "u7"}}}
		change(c)
		x, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: k}, (&jose.SignerOptions{}).WithHeader("kid", "1"))
		if err != nil {
			t.Fatal(err)
		}
		raw, err := jwt.Signed(x).Claims(c).Serialize()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	none := func(map[string]any) {}
	_, c, err := s.who(context.Background(), sign(good, none), "node1")
	if err != nil {
		t.Fatal(err)
	}
	if n := name("ci-", c); !strings.HasPrefix(n, "ci-agent-7-") || len(n) != len("ci-agent-7-")+6 {
		t.Error(n)
	}
	if h := holder("i", c); h != "i kubernetes.io/pod/uid u7" {
		t.Error(h)
	}
	bound := func(id string) func(map[string]any) { return func(c map[string]any) { c["aud"] = Bound(here, id) } }
	if _, _, err := s.who(context.Background(), sign(good, bound("node1")), "node1"); err != nil {
		t.Error("a token for this key: ", err)
	}
	for what, raw := range map[string]string{
		"signed by somebody else": sign(evil, none),
		"other audience":          sign(good, func(c map[string]any) { c["aud"] = "https://kubernetes.default.svc" }),
		"for another key":         sign(good, bound("node2")),
		"expired":                 sign(good, func(c map[string]any) { c["exp"] = time.Now().Add(-time.Minute).Unix() }),
		"without an end":          sign(good, func(c map[string]any) { delete(c, "exp") }),
		"other issuer":            sign(good, func(c map[string]any) { c["iss"] = "https://other.test" }),
		"other namespace":         sign(good, func(c map[string]any) { c["kubernetes.io"].(map[string]any)["namespace"] = "ci2" }),
		"no namespace":            sign(good, func(c map[string]any) { delete(c, "kubernetes.io") }),
		"no signature":            "eyJhbGciOiJub25lIn0.eyJpc3MiOiJodHRwczovL2s4cy50ZXN0In0.",
		"nonsense":                "x",
	} {
		if _, _, err := s.who(context.Background(), raw, "node1"); err == nil || !Refused(err) {
			t.Error(what, ": ", err)
		}
	}
}

func TestNames(t *testing.T) {
	long := name("ci-", map[string]string{"kubernetes.io/pod/name": strings.Repeat("very-long-", 20)})
	if len(long) > 63 || !strings.HasPrefix(long, "ci-") {
		t.Error(long)
	}
	if n := name("ci-", map[string]string{"repository": "acme/App", "run_id": "42"}); !strings.HasPrefix(n, "ci-app-42-") {
		t.Error(n)
	}
}

func TestTokenOfGitHub(t *testing.T) {
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer platform" || r.URL.Query().Get("v") != "1" {
			w.WriteHeader(401)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"value": "for " + r.URL.Query().Get("audience")})
	}))
	defer h.Close()
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", h.URL+"/?v=1")
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "platform")
	if got, err := (&Source{URL: here}).token(t.Context(), "node1"); err != nil || got != "for "+here+"/node1" {
		t.Error(got, err)
	}
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "wrong")
	if _, err := (&Source{URL: here}).token(t.Context(), "node1"); err == nil {
		t.Error("no token, but no error")
	}
}
