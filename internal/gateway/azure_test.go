package gateway

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/adamdekan/lockdown/internal/audit"
	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
)

const tenant, client = "11111111-2222-3333-4444-555555555555", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

// fakeAzure is Entra, a key vault and the address of the machine in one.
type fakeAzure struct {
	t      *testing.T
	certs  map[string]*x509.Certificate // registered, by thumbprint
	value  string
	code   int
	token  string
	logins int
}

func (f *fakeAzure) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	bad := func(code int, body string) { w.WriteHeader(code); io.WriteString(w, body) }
	switch {
	case r.URL.Path == "/"+tenant+"/oauth2/v2.0/token":
		p := strings.Split(r.PostFormValue("client_assertion"), ".")
		var h, c map[string]any
		for i, v := range []any{&h, &c} {
			b, _ := base64.RawURLEncoding.DecodeString(p[i])
			json.Unmarshal(b, v)
		}
		crt := f.certs[h["x5t#S256"].(string)]
		if crt == nil {
			bad(401, `{"error":"invalid_client","error_description":"AADSTS700027: The certificate\r\nisn't registered."}`)
			return
		}
		sig, _ := base64.RawURLEncoding.DecodeString(p[2])
		d := sha256.Sum256([]byte(p[0] + "." + p[1]))
		if err := rsa.VerifyPSS(crt.PublicKey.(*rsa.PublicKey), crypto.SHA256, d[:], sig, nil); err != nil || h["alg"] != "PS256" || c["aud"] != "https://"+r.Host+r.URL.Path || c["iss"] != client || c["sub"] != client ||
			r.PostFormValue("scope") != "https://vault.azure.net/.default" || r.PostFormValue("grant_type") != "client_credentials" {
			f.t.Error("bad sign-in", err, h, c, r.PostForm)
		}
		f.logins++
		f.token = fmt.Sprint("t", f.logins)
		fmt.Fprintf(w, `{"token_type":"Bearer","expires_in":3599,"access_token":%q}`, f.token)
	case r.URL.Path == "/metadata/identity/oauth2/token":
		if r.Header.Get("Metadata") != "true" || r.FormValue("client_id") != client || r.FormValue("resource") != "https://vault.azure.net" {
			f.t.Error("bad request to the machine", r.URL, r.Header)
		}
		f.logins++
		f.token = fmt.Sprint("m", f.logins)
		fmt.Fprintf(w, `{"token_type":"Bearer","expires_in":"3599","access_token":%q}`, f.token)
	case r.URL.Path == "/secrets/db-orders" && r.FormValue("api-version") != "":
		if r.Header.Get("Authorization") != "Bearer "+f.token {
			bad(401, `{"error":{"code":"Unauthorized","message":"AKV10032"}}`)
		} else if f.code != 0 {
			bad(f.code, `{"error":{"code":"Forbidden","message":"Caller is not authorized","innererror":{"code":"ForbiddenByRbac"}}}`)
		} else {
			json.NewEncoder(w).Encode(map[string]any{"value": f.value, "id": "https://x/secrets/db-orders/0123abcd"})
		}
	default:
		f.t.Error("unexpected", r.URL)
	}
}

func TestSecretInAnAzureKeyVault(t *testing.T) {
	f := &fakeAzure{t: t, certs: map[string]*x509.Certificate{}, value: "one"}
	s := httptest.NewTLSServer(f)
	defer s.Close()
	key := trust.NewKey()
	lg, err := audit.Open(t.TempDir(), "net", key, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	g := &Gateway{Self: &trust.Node{ID: "n", Name: "gw1"}, Key: key, Dir: t.TempDir(), Ledger: trust.NewLedger("net"), Log: slog.New(slog.DiscardHandler), Audit: lg}
	st := &policy.Store{Name: "kv", Type: "azure", Address: s.URL, Auth: "certificate", Tenant: tenant, Client: client, Authority: s.URL,
		TLS: policy.TLS{CA: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}))}}
	d := &policy.Secret{Name: "db", Kind: "postgres", From: &policy.From{Store: "kv", Path: "db-orders", User: "app"}}
	c := entry(&g.stores.mu, &g.stores.secrets, "db")
	get := func(user, pass string) {
		t.Helper()
		c.key = "" // read it again
		m, err := g.fromStore(d, st)
		if pass == "" && err == nil || pass != "" && (err != nil || m["username"] != user || m["password"] != pass) {
			t.Fatal(m, err)
		}
	}
	register := func(c *x509.Certificate) {
		sum := sha256.Sum256(c.Raw)
		f.certs[base64.RawURLEncoding.EncodeToString(sum[:])] = c
	}
	get("", "") // not registered yet
	if e := c.err.Error(); !strings.Contains(e, "AADSTS700027") || strings.ContainsAny(e, "\r\n") {
		t.Error(e)
	}
	cs, err := g.azureCerts(time.Now())
	if err != nil || len(cs) != 1 {
		t.Fatal(cs, err)
	}
	register(cs[0].crt)
	get("app", "one")
	f.value = "two"
	get("app", "two")
	if f.logins != 1 {
		t.Error("logins", f.logins)
	}
	f.token = "forgotten"
	get("app", "two")
	f.code = 403
	get("", "")
	if !strings.Contains(c.err.Error(), "ForbiddenByRbac") {
		t.Error(c.err)
	}
	f.code = 0

	// Several values in one secret.
	d.From.User, d.From.Names = "", map[string]string{"password": "pw", "username": "user"}
	get("", "")
	if strings.Contains(c.err.Error(), "two") {
		t.Error("the error shows the value", c.err)
	}
	f.value = `{"user":"u","pw":"p"}`
	get("u", "p")

	// The certificate is kept, and renewed before it ends. Until the new one is
	// registered, the old one goes on.
	g.stores.certs = nil
	if again, err := g.azureCerts(time.Now()); err != nil || !again[0].crt.Equal(cs[0].crt) {
		t.Error("another certificate after a restart", err)
	}
	if fi, err := os.Stat(g.azureFile()); err != nil || fi.Mode().Perm() != 0o600 {
		t.Error(fi, err)
	}
	soon := cs[0].crt.NotAfter.Add(-azureRenew + time.Hour)
	two, err := g.azureCerts(soon)
	if err != nil || len(two) != 2 || !two[1].crt.Equal(cs[0].crt) {
		t.Fatal(two, err)
	}
	g.stores.logins = nil
	get("u", "p")
	register(two[0].crt)
	if one, err := g.azureCerts(cs[0].crt.NotAfter); err != nil || len(one) != 1 || !one[0].crt.Equal(two[0].crt) {
		t.Error("the old one stays", err)
	}
	g.stores.logins = nil
	get("u", "p")

	st.Auth, azureMachine = "managed", s.URL
	defer func() { azureMachine = "http://169.254.169.254" }()
	get("u", "p")
	if f.token[0] != 'm' {
		t.Error("not signed in as the machine")
	}
}

func TestAzureSetup(t *testing.T) {
	s := &policy.Store{Name: "kv", Type: "azure", Address: "https://corp.vault.azure.net", Gateway: "tag:gw", Auth: "managed", Client: client}
	st := &trust.State{Policy: &policy.Doc{Stores: []*policy.Store{s}}, Nodes: map[string]*trust.Node{}}
	if _, err := StoreSetup(st, "kv"); err == nil {
		t.Error("commands for no gateway")
	}
}
