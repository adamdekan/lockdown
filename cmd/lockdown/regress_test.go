package main

import (
	"encoding/json"
	"log/slog"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/adamdekan/lockdown/internal/control"
	"github.com/adamdekan/lockdown/internal/netx"
	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/store"
	"github.com/adamdekan/lockdown/internal/trust"
)

// What the audits found stays fixed.

func TestResignLeavesNewInvitationsAlone(t *testing.T) {
	ctx := t.Context()
	ka, kb := trust.NewKey(), trust.NewKey()
	e, _ := trust.Sign("", trust.KGenesis, trust.Authority{Name: "t", Threshold: 2, Nonce: trust.NewID(), Admins: []trust.Admin{{Name: "one", Key: ka.Public()}, {Name: "bob", Key: kb.Public()}}})
	net := trust.NetID(e)
	e.AddSig(net, ka)
	e.AddSig(net, kb)
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	b, _ := json.Marshal(e)
	st.Put(ctx, trust.KGenesis, "0", b, true)
	s := control.NewServer(net, st, slog.New(slog.DiscardHandler))
	if err := s.Run(ctx); err != nil {
		t.Fatal(err)
	}
	h := httptest.NewUnstartedServer(s.Handler())
	h.EnableHTTP2 = true
	h.StartTLS()
	defer h.Close()
	admin := func(k *trust.Key, name string) *adminCtx {
		u := []string{h.URL + "#" + netx.Pin(h.Certificate())}
		c, err := control.NewClient(net, k, u)
		if err != nil {
			t.Fatal(err)
		}
		a := &adminCtx{file: adminFile{net, u, name}, key: k, cl: c, led: trust.NewLedger(net)}
		if err := a.refresh(ctx); err != nil {
			t.Fatal(err)
		}
		return a
	}
	one := admin(ka, "one")
	d := &policy.Doc{Cedar: `permit(principal, action, resource);`}
	d.Normalize()
	one.applyPolicy(ctx, d, false)
	_, id, err := one.invite(ctx, "gateway", "", "gw9", []string{"tag:gw"}, 1, time.Hour, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin(kb, "bob").resign(ctx); err != nil {
		t.Fatal(err)
	}
	if one.refresh(ctx); one.st.Delegations[id] != nil {
		t.Error("signing again has let in a gateway that only one admin wanted")
	}
}

func TestRequestsCantHideText(t *testing.T) {
	r := requestRow{}
	r.words(&trust.RequestText{Reason: "a\u202eb", Summary: "DROP\u200b", Title: "x\u2066"}, true)
	if r.Reason != "a\ufffdb" || r.Summary != "DROP\ufffd" || r.Title != "x\ufffd" {
		t.Errorf("%+v", r)
	}
}

// Whoever signs a change sees all of it.
func TestChangesAreShownWhole(t *testing.T) {
	a := &trust.Authority{Name: "net", Threshold: 1, Admins: []trust.Admin{{Name: "one", Key: "k", Recipient: "r"}}}
	was := authorityText(a)
	for name, f := range map[string]func(*trust.Authority){
		"threshold": func(a *trust.Authority) { a.Threshold = 2 },
		"recipient": func(a *trust.Authority) { a.Admins[0].Recipient = "other" },
		"key":       func(a *trust.Authority) { a.Admins[0].SecurityKeys = []policy.SecurityKey{{Name: "usb", Key: "AA"}} },
		"needs":     func(a *trust.Authority) { a.Needs = 5 },
		"policy":    func(a *trust.Authority) { a.PolicyMin = 3 },
	} {
		b := *a
		b.Admins = append([]trust.Admin{}, a.Admins...)
		if f(&b); authorityText(&b) == was {
			t.Error("not shown:", name)
		}
	}
	d := &trust.Delegation{Kind: "agent", User: "bob@x.test", NodeTTL: time.Hour, Key: "k"}
	for _, w := range []string{"bob@x.test", "1h0m0s after", "without limit", "name: any"} {
		if !strings.Contains(delegationText(d), w) {
			t.Errorf("%q isn't in %s", w, delegationText(d))
		}
	}
	p, err := policy.ParseYAML([]byte(`
control: ["https://c:1#x"]
groups: {sre: [a@x.test]}
offline_max: 24h
resources:
  - {name: db, type: postgres, gateway: "tag:gw", upstream: "h:5432", secret: s, tls: {mode: verify}}
secrets:
  - {name: s, kind: postgres, gateway: "tag:gw"}
cedar: permit(principal, action, resource);
`))
	if err != nil {
		t.Fatal(err)
	}
	p.Epoch, p.Created, p.Needs = 4, time.Now(), 3
	if !allShown(p, yamlText(p)) {
		t.Error("a usual policy is said to have hidden parts")
	}
	if text := yamlText(p); allShown(p, strings.Replace(text, "h:5432", "h:5433", 1)) {
		t.Error("a difference isn't noticed")
	}
}

func TestKeyCode(t *testing.T) {
	if c := keyCode("AA"); c != "6e34 0b9c ffb3 7a98 9ca5" {
		t.Error(c)
	}
}

// A name can't look like further lines of what an admin signs.
func TestNamesStayInTheirLine(t *testing.T) {
	d := &trust.Delegation{Kind: "gateway", Name: "gw\ntags: tag:test\nuses: 1", Tags: []string{"tag:prod"}}
	a := &trust.Authority{Name: "x\nsignatures needed: 9", Threshold: 1}
	if s := delegationText(d); strings.Contains(s, "\nuses: 1") || strings.Count(s, "\ntags: ") != 1 {
		t.Error(s)
	}
	if s := authorityText(a); strings.Count(s, "\nsignatures needed: ") != 1 {
		t.Error(s)
	}
}
