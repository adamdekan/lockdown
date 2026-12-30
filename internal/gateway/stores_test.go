package gateway

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/adamdekan/lockdown/internal/audit"
	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
)

// fakeStore answers like OpenBao. The real one is part of the end-to-end test.
type fakeStore struct {
	t             *testing.T
	key           *trust.Key
	logins, reads int
	code          int // of the next answers, instead of the real one
	forget        bool
	data          string
	token         string
}

func (f *fakeStore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Vault-Namespace") != "team" {
		http.Error(w, `{"errors":["wrong namespace"]}`, http.StatusForbidden)
		return
	}
	if f.code == 307 {
		http.Redirect(w, r, "https://elsewhere.invalid/v1/x", 307)
		return
	}
	if f.code != 0 {
		w.WriteHeader(f.code)
		io.WriteString(w, `{"errors":["no\nway"]}`)
		return
	}
	if r.URL.Path == "/v1/auth/lockdown/login" {
		var q struct{ Role, JWT string }
		json.NewDecoder(r.Body).Decode(&q)
		p := strings.Split(q.JWT, ".")
		sig, _ := base64.RawURLEncoding.DecodeString(p[2])
		c, _ := base64.RawURLEncoding.DecodeString(p[1])
		m := map[string]any{}
		json.Unmarshal(c, &m)
		if !ed25519.Verify(f.key.Private().Public().(ed25519.PublicKey), []byte(p[0]+"."+p[1]), sig) || m["aud"] != "https://"+r.Host || q.Role != "lockdown" || m["exp"].(float64) > float64(time.Now().Add(2*time.Minute).Unix()) {
			f.t.Error("bad sign-in", m)
		}
		f.logins++
		f.token = "t" + strings.Repeat("x", f.logins)
		json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{"client_token": f.token, "lease_duration": 600}})
		return
	}
	if r.Header.Get("X-Vault-Token") != f.token || f.forget {
		f.forget = false
		w.WriteHeader(403)
		return
	}
	if r.URL.EscapedPath() != "/v1/kv/data/apps/my%20tickets" {
		f.t.Error(r.URL.EscapedPath())
	}
	f.reads++
	io.WriteString(w, `{"data":{"data":`+f.data+`,"metadata":{"version":7}}}`)
}

func TestSecretThatStaysInAStore(t *testing.T) {
	f := &fakeStore{t: t, key: trust.NewKey(), data: `{"value":" one\n"}`}
	s := httptest.NewTLSServer(f)
	defer s.Close()
	lg, err := audit.Open(t.TempDir(), "net", f.key, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	g := &Gateway{Self: &trust.Node{ID: "n", Name: "gw1"}, Key: f.key, Ledger: trust.NewLedger("net"), Log: slog.New(slog.DiscardHandler), Audit: lg}
	st := &policy.Store{Name: "bao", Address: s.URL, Auth: "lockdown", Role: "lockdown", Namespace: "team", TLS: policy.TLS{CA: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}))}}
	d := &policy.Secret{Name: "api", Kind: "token", From: &policy.From{Store: "bao", Mount: "kv", Path: "apps/my tickets", KV: 2, Names: map[string]string{"token": "value"}}}
	c := entry(&g.stores.mu, &g.stores.secrets, "api")
	get := func(want string) {
		t.Helper()
		m, err := g.fromStore(d, st)
		if want == "" && (err == nil || m != nil) || want != "" && (err != nil || m["token"] != want) {
			t.Fatal(m, err)
		}
	}
	older := func(by time.Duration) { c.at, c.failed = c.at.Add(-by), time.Time{} }
	get("one")
	f.data = `{"value":"two"}`
	get("one")
	if f.reads != 1 || f.logins != 1 {
		t.Error("asked too often", f.reads, f.logins)
	}
	older(storeFresh)
	f.forget = true // the token is no longer known, the gateway signs in again
	get("two")
	if f.logins != 2 {
		t.Error("logins", f.logins)
	}
	// No answer: the last value counts for a while, not longer.
	f.code = 503
	older(storeFresh)
	get("two")
	older(storeKeep)
	get("")
	f.code = 0
	c.failed = time.Time{}
	get("two")
	// A refusal counts at once.
	f.code = 403
	older(storeFresh)
	get("")
	if c.fields != nil || strings.Contains(c.err.Error(), "\n") {
		t.Error("still there", c.fields, c.err)
	}
	f.code = 307 // nobody gets the token by sending the gateway elsewhere
	c.failed = time.Time{}
	get("")
	f.code = 0
	for _, x := range []string{`null`, `{}`, `{"value":5}`, `{"token":"other name"}`} {
		f.data = x
		c.failed = time.Time{}
		get("")
	}
	f.data = `{"value":"three"}`
	c.failed = time.Time{}
	get("three")
	older(storeKeep + time.Second)
	if g.stores.sweep(); c.fields != nil {
		t.Error("an old value stays in memory")
	}
	st.TLS.CA = "" // another definition: nothing old counts, and this certificate isn't trusted
	c.failed = time.Time{}
	get("")
}

func TestStoreFields(t *testing.T) {
	in := map[string]any{"username": "u", "password": "p", "pw": "q", "n": 1.0}
	for i, x := range []struct {
		kind string
		from policy.From
		user string
		pass string
	}{
		{"postgres", policy.From{}, "u", "p"},
		{"postgres", policy.From{User: "app", Names: map[string]string{"password": "pw"}}, "app", "q"},
		{"password", policy.From{Names: map[string]string{"username": "none"}}, "", "p"},
		{"mysql", policy.From{Names: map[string]string{"username": "none"}}, "", ""},
		{"mysql", policy.From{Names: map[string]string{"password": "n"}}, "", ""},
	} {
		m, err := storeFields(&policy.Secret{Kind: x.kind, From: &x.from}, in)
		if (err != nil) != (x.pass == "") || m["username"] != x.user || m["password"] != x.pass {
			t.Error(i, m, err)
		}
	}
}
