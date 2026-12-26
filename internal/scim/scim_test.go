package scim

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/adamdekan/lockdown/internal/audit"
	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
)

const tok = "synthetic-token-synthetic-token-0001"

type rig struct {
	t      *testing.T
	s      *Server
	h      http.Handler
	admin  *trust.Key
	rev    int64
	signed []*trust.Revocation
	events []audit.Event
	fail   error
}

func (r *rig) put(e *trust.Envelope) {
	id, err := trust.ItemID(e)
	if err != nil {
		r.t.Fatal(err)
	}
	r.rev++
	if err := r.s.Ledger.Put(&trust.Item{Kind: e.Kind, ID: id, Rev: r.rev, Env: e}); err != nil {
		r.t.Fatal(err)
	}
}

func setup(t *testing.T, users ...string) *rig {
	r := &rig{t: t, admin: trust.NewKey()}
	g, _ := trust.Sign("", trust.KGenesis, trust.Authority{Name: "t", Threshold: 1, Admins: []trust.Admin{{Name: "root", Key: r.admin.Public()}}, Nonce: trust.NewID()})
	net := trust.NetID(g)
	g.AddSig(net, r.admin)
	tf := filepath.Join(t.TempDir(), "token")
	os.WriteFile(tf, []byte(tok+"\n"), 0o600)
	r.s = &Server{Key: trust.NewKey(), Ledger: trust.NewLedger(net), Log: slog.New(slog.DiscardHandler), Dir: t.TempDir(), TokenFile: tf}
	r.s.Audit = func(e audit.Event) error { r.events = append(r.events, e); return nil }
	r.s.Put = func(_ context.Context, e *trust.Envelope) error {
		if r.fail != nil {
			return r.fail
		}
		if e.Kind != trust.KRevoke {
			t.Errorf("signed a %s", e.Kind)
		}
		var x trust.Revocation
		json.Unmarshal(e.Payload, &x)
		r.signed = append(r.signed, &x)
		return nil
	}
	r.put(g)
	p, _ := trust.Sign(net, trust.KPolicy, &policy.Doc{Epoch: 1, Cedar: "permit(principal, action, resource);", OIDC: &policy.OIDC{Groups: map[string][]string{"sre": {"0000-sre"}}}}, r.admin)
	r.put(p)
	for _, u := range users {
		r.invite(u)
	}
	if err := r.s.load(); err != nil {
		t.Fatal(err)
	}
	r.h = r.s.Handler()
	return r
}

// invite leaves an open invite, which counts as access.
func (r *rig) invite(user string) {
	now := time.Now()
	e, _ := trust.Sign(r.s.Ledger.Net, trust.KDelegation, trust.Delegation{ID: trust.NewID(), Key: trust.NewKey().Public(), Kind: "human", User: user, MaxUses: 1, NodeTTL: time.Hour, NotBefore: now, NotAfter: now.Add(time.Hour)}, r.admin)
	r.put(e)
}

func (r *rig) call(want int, method, path, body string) map[string]any {
	r.t.Helper()
	q := httptest.NewRequest(method, "/scim/v2"+path, bytes.NewBufferString(body))
	q.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()
	r.h.ServeHTTP(w, q)
	if w.Code != want {
		r.t.Fatalf("%s %s: %d %s, want %d", method, path, w.Code, w.Body, want)
	}
	var v map[string]any
	json.Unmarshal(w.Body.Bytes(), &v)
	return v
}

func (r *rig) add(name string) string {
	r.t.Helper()
	return r.call(201, "POST", "/Users", fmt.Sprintf(`{"userName":%q,"active":true}`, name))["id"].(string)
}

func (r *rig) want(s ...string) {
	r.t.Helper()
	var got []string
	for _, x := range r.signed {
		got = append(got, x.Kind+" "+x.Target)
	}
	if strings.Join(got, ",") != strings.Join(s, ",") {
		r.t.Fatalf("signed %q, want %q", got, s)
	}
}

func TestToken(t *testing.T) {
	r := setup(t, "a@x.test")
	for _, h := range []string{"", "Bearer ", "Bearer wrong", "Basic " + tok, tok} {
		q := httptest.NewRequest("GET", "/scim/v2/Users", nil)
		q.Header.Set("Authorization", h)
		w := httptest.NewRecorder()
		r.h.ServeHTTP(w, q)
		if w.Code != 401 {
			t.Errorf("%q: %d", h, w.Code)
		}
	}
	os.WriteFile(r.s.TokenFile, []byte("short"), 0o600)
	if _, err := r.s.token(); err == nil {
		t.Error("a short token is accepted")
	}
}

// The ways in which Entra ID, Okta and others say that somebody has left.
func TestLeavers(t *testing.T) {
	for name, f := range map[string]func(r *rig, id string){
		"entra": func(r *rig, id string) {
			r.call(200, "PATCH", "/Users/"+id, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"Replace","path":"active","value":"False"}]}`)
		},
		"okta": func(r *rig, id string) {
			r.call(200, "PATCH", "/Users/"+id, `{"Operations":[{"op":"replace","value":{"active":false}}]}`)
		},
		"full name": func(r *rig, id string) {
			r.call(200, "PATCH", "/Users/"+id, `{"Operations":[{"op":"replace","path":"urn:ietf:params:scim:schemas:core:2.0:User:active","value":false}]}`)
		},
		"put":    func(r *rig, id string) { r.call(200, "PUT", "/Users/"+id, `{"userName":"Ann@X.test","active":false}`) },
		"delete": func(r *rig, id string) { r.call(204, "DELETE", "/Users/"+id, "") },
	} {
		t.Run(name, func(t *testing.T) {
			r := setup(t, "ann@x.test", "ben@x.test")
			id := r.add("Ann@X.test")
			r.add("ben@x.test")
			r.want()
			f(r, id)
			r.want("user ann@x.test")
		})
	}
}

func TestMailCounts(t *testing.T) {
	r := setup(t, "ann@x.test")
	id := r.call(201, "POST", "/Users", `{"userName":"x\\ann","emails":[{"value":"Ann@x.test","type":"work"}],"active":true}`)["id"].(string)
	r.call(204, "DELETE", "/Users/"+id, "")
	r.want("user ann@x.test")
}

// Nothing that arrives here gives access: nobody is signed in, only out.
func TestNothingIsAdded(t *testing.T) {
	r := setup(t)
	id := r.add("eve@x.test")
	g := r.call(201, "POST", "/Groups", `{"displayName":"sre","externalId":"0000-sre","members":[{"value":"`+id+`"}]}`)["id"].(string)
	r.call(200, "PATCH", "/Groups/"+g, `{"Operations":[{"op":"add","path":"members","value":[{"value":"`+id+`"}]}]}`)
	r.call(200, "PATCH", "/Users/"+id, `{"Operations":[{"op":"replace","value":{"active":false}}]}`)
	r.call(200, "PATCH", "/Users/"+id, `{"Operations":[{"op":"replace","value":{"active":true}}]}`)
	r.want()
}

func TestGroups(t *testing.T) {
	r := setup(t, "ann@x.test", "ben@x.test")
	a, b := r.add("ann@x.test"), r.add("ben@x.test")
	both := `"members":[{"value":"` + a + `"},{"value":"` + b + `"}]`
	g := r.call(201, "POST", "/Groups", `{"displayName":"SRE team","externalId":"0000-sre",`+both+`}`)["id"].(string)
	other := r.call(201, "POST", "/Groups", `{"displayName":"Choir",`+both+`}`)["id"].(string)
	r.call(200, "PATCH", "/Groups/"+other, `{"Operations":[{"op":"remove","path":"members[value eq \"`+a+`\"]"}]}`)
	r.want() // not a group of the policy
	r.call(200, "PATCH", "/Groups/"+g, `{"Operations":[{"op":"Remove","path":"members","value":[{"value":"`+a+`"}]}]}`)
	r.want("login ann@x.test")
	r.call(200, "PUT", "/Groups/"+g, `{"displayName":"SRE team","externalId":"0000-sre","members":[]}`)
	r.want("login ann@x.test", "login ben@x.test")
	if n := len(r.call(200, "GET", "/Groups/"+other, "")["members"].([]any)); n != 1 {
		t.Errorf("%d members", n)
	}
	r.call(204, "DELETE", "/Groups/"+g, "")
	r.call(404, "GET", "/Groups/"+g, "")
}

func TestManyLeavers(t *testing.T) {
	var us, ids []string
	for i := range 5 {
		us = append(us, fmt.Sprintf("u%d@x.test", i))
	}
	r := setup(t, us...)
	r.s.MaxLeavers = 3
	for _, u := range us {
		ids = append(ids, r.add(u))
	}
	for i, id := range ids {
		want := 200
		if i >= 3 {
			want = 429
		}
		r.call(want, "PATCH", "/Users/"+id, `{"Operations":[{"op":"replace","value":{"active":false}}]}`)
	}
	r.want("user u0@x.test", "user u1@x.test", "user u2@x.test")
	if e := r.events[len(r.events)-1]; e.Outcome != "held" || e.User != "u4@x.test" {
		t.Errorf("event %+v", e)
	}
	// An hour later the rest is worked off without the provider.
	for i := range r.s.gone {
		r.s.gone[i] = time.Now().Add(-61 * time.Minute)
	}
	r.s.work(t.Context())
	if len(r.signed) != 5 {
		t.Errorf("%d signed", len(r.signed))
	}
}

// What can't be passed on now is not forgotten, also over a restart.
func TestOutage(t *testing.T) {
	r := setup(t, "ann@x.test")
	id := r.add("ann@x.test")
	r.fail = fmt.Errorf("no server")
	r.call(503, "PATCH", "/Users/"+id, `{"Operations":[{"op":"replace","value":{"active":false}}]}`)
	r.want()
	r.s.d = data{}
	if err := r.s.load(); err != nil {
		t.Fatal(err)
	}
	r.fail = nil
	r.s.work(t.Context())
	r.want("user ann@x.test")
	r.s.work(t.Context())
	r.want("user ann@x.test")
}

func TestFilterAndErrors(t *testing.T) {
	r := setup(t)
	r.add("ann@x.test")
	r.call(409, "POST", "/Users", `{"userName":"ANN@x.test"}`)
	for f, n := range map[string]float64{`userName+eq+"Ann@x.test"`: 1, `userName+eq+"nobody"`: 0, `externalId+eq+""`: 1} {
		if v := r.call(200, "GET", "/Users?filter="+strings.ReplaceAll(f, `"`, "%22"), ""); v["totalResults"] != n {
			t.Errorf("%s: %v", f, v["totalResults"])
		}
	}
	r.call(400, "GET", "/Users?filter=userName+sw+%22a%22", "")
	r.call(400, "POST", "/Users", `{"active":true}`)
	r.call(400, "POST", "/Users", `nonsense`)
	r.call(404, "PATCH", "/Users/none", `{"Operations":[{"op":"replace","value":{"active":false}}]}`)
	for _, p := range []string{"/ServiceProviderConfig", "/Schemas", "/ResourceTypes"} {
		r.call(200, "GET", p, "")
	}
	if v := r.call(200, "GET", "/Users?count=0", ""); v["totalResults"] != 1.0 || len(v["Resources"].([]any)) != 0 {
		t.Errorf("count=0: %v", v)
	}
}
