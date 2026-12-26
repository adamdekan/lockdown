package control

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/adamdekan/lockdown/internal/audit"
	"github.com/adamdekan/lockdown/internal/backup"
	"github.com/adamdekan/lockdown/internal/netx"
	"github.com/adamdekan/lockdown/internal/store"
	"github.com/adamdekan/lockdown/internal/trust"
)

// serve starts a server the way nodes reach it, with a pinned certificate.
func (x *lab) serve(st *store.Store) (*Server, string) {
	s := NewServer(x.s.Net, st, slog.New(slog.DiscardHandler))
	if err := s.catchUp(x.t.Context()); err != nil {
		x.t.Fatal(err)
	}
	h := httptest.NewTLSServer(s.Handler())
	x.t.Cleanup(h.Close)
	return s, h.URL + "#" + netx.Pin(h.Certificate())
}

func (x *lab) client(k *trust.Key, url string) *Client {
	c, err := NewClient(x.s.Net, k, []string{url})
	if err != nil {
		x.t.Fatal(err)
	}
	return c
}

func (x *lab) events(k *trust.Key, n int) []*trust.Envelope {
	var out []*trust.Envelope
	prev := ""
	for i := range n {
		ev := audit.Event{Emitter: trust.NodeID(k.Public()), Seq: int64(i + 1), Prev: prev, Type: "x"}
		e, _ := trust.Sign(x.s.Net, audit.Kind, ev, k)
		prev = e.Hash()
		out = append(out, e)
	}
	return out
}

func TestBackupAndRestore(t *testing.T) {
	x := newLab(t)
	ctx := t.Context()
	gw, gk := x.node("gateway", "gw")
	old, ok := x.node("human", "old")
	_, url := x.serve(x.st)
	c := x.client(gk, url)
	evs := x.events(gk, 5)
	if err := c.PutAudit(ctx, evs[:3]); err != nil {
		t.Fatal(err)
	}
	before := &trust.Request{ID: trust.NewID(), Node: old.ID, Resource: "db", Action: "read", Created: time.Now().Add(-time.Minute), Window: time.Hour}
	x.put(trust.KRequest, before, ok)

	// The backup, and what happens after it.
	dir := t.TempDir()
	g, _ := json.Marshal(x.s.Ledger.Get(trust.KGenesis, "0").Env)
	os.WriteFile(filepath.Join(dir, "genesis.json"), g, 0o600)
	if _, _, err := netx.ServerCert(dir); err != nil {
		t.Fatal(err)
	}
	id, _ := age.GenerateHybridIdentity()
	var file bytes.Buffer
	if err := backup.Write(ctx, x.st, dir, []string{id.Recipient().String()}, &file); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(file.Bytes(), []byte("PRIVATE")) {
		t.Fatal("the backup is readable")
	}
	_, nk := x.node("human", "new")
	x.put(trust.KRevoke, &trust.Revocation{ID: trust.NewID(), Kind: "node", Target: old.ID, Reason: "left", At: time.Now()}, x.admin)
	if err := c.PutAudit(ctx, evs[3:]); err != nil {
		t.Fatal(err)
	}
	led, err := c.Pull(ctx)
	if err != nil {
		t.Fatal(err)
	}

	// Everything is gone. A cut or changed file is refused as a whole.
	fresh := func() *store.Store {
		st, err := store.Open(ctx, filepath.Join(t.TempDir(), "db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { st.Close() })
		return st
	}
	st := fresh()
	for _, cut := range []int{file.Len() / 2, file.Len() - 1} {
		r, err := backup.NewReader(bytes.NewReader(file.Bytes()[:cut]), id)
		if err == nil {
			err = st.Fill(ctx, r.Next)
		}
		if err == nil {
			t.Fatal("restored from half a file")
		}
	}
	if other, _ := age.GenerateHybridIdentity(); other != nil {
		if _, err := backup.NewReader(bytes.NewReader(file.Bytes()), other); err == nil {
			t.Fatal("anybody can open it")
		}
	}
	r, err := backup.NewReader(bytes.NewReader(file.Bytes()), id)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Fill(ctx, r.Next); err != nil {
		t.Fatal(err)
	}
	if len(r.Problems) > 0 || r.Events != 3 || r.Report.Nodes != 2 {
		t.Fatalf("%+v", r.Report)
	}
	to := filepath.Join(t.TempDir(), "server")
	if err := r.WriteFiles(to); err != nil {
		t.Fatal(err)
	}
	if a, _ := os.ReadFile(filepath.Join(to, "tls.key")); len(a) == 0 {
		t.Fatal("no key")
	}
	if err := st.Fill(ctx, r.Next); !errors.Is(err, store.ErrNotEmpty) {
		t.Fatal("wrote over a database in use:", err)
	}

	// The restored server has forgotten the revocation and the new device.
	s2, url2 := x.serve(st)
	if s2.Ledger.State().LiveNode(old.ID) == nil || s2.Ledger.State().LiveNode(trust.NodeID(nk.Public())) != nil {
		t.Fatal("this test proves nothing")
	}
	c.SetURLs([]string{url2})
	told := ""
	c.OnStore = func(id string) { told = id }
	if _, _, err := c.SyncOnce(ctx, led, 1<<40, 25, nil); err != nil || told == "" {
		t.Fatal("the restore went unnoticed", err)
	}
	if n, err := c.AuditHead(ctx); err != nil || n != 3 {
		t.Fatal(n, err)
	}
	if err := c.PutAudit(ctx, evs[3:]); err != nil {
		t.Fatal(err)
	}
	n, err := c.GiveBack(ctx, led, gw.ID, slog.New(slog.DiscardHandler))
	if err != nil || n != 3 {
		t.Fatal("returned", n, err)
	}
	if s2.Ledger.State().LiveNode(old.ID) != nil || s2.Ledger.State().LiveNode(trust.NodeID(nk.Public())) == nil {
		t.Fatal("the server still lacks what the gateway knows")
	}
	if n, err := c.GiveBack(ctx, led, gw.ID, slog.New(slog.DiscardHandler)); err != nil || n != 0 {
		t.Fatal("no end:", n, err)
	}

	// An approval from before may have been used up.
	if ok, err := c.Claim(ctx, "op/"+before.ID, 0); err != nil || ok {
		t.Fatal("an old one-time approval works again", err)
	}
	after := &trust.Request{ID: trust.NewID(), Node: trust.NodeID(nk.Public()), Resource: "db", Action: "read", Created: time.Now().Add(time.Second), Window: time.Hour}
	e, _ := trust.Sign(x.s.Net, trust.KRequest, after, nk)
	if _, err := x.client(nk, url2).Put(ctx, e); err != nil {
		t.Fatal(err)
	}
	if ok, err := c.Claim(ctx, "op/"+after.ID, 0); err != nil || !ok {
		t.Fatal("a new approval does not work", err)
	}
}

// Statements without the right signature stay out, and a server that was never
// restored takes nothing this way.
func TestGiveBackChecks(t *testing.T) {
	x := newLab(t)
	_, gk := x.node("gateway", "gw")
	e, _ := trust.Sign(x.s.Net, trust.KRevoke, &trust.Revocation{ID: trust.NewID(), Kind: "node", Target: trust.NodeID(gk.Public()), Reason: "x", At: time.Now()}, trust.NewKey())
	b, _ := json.Marshal(e)
	if c := x.call(gk, "POST", "/v1/return", b); c != http.StatusForbidden {
		t.Error("taken without a restore:", c)
	}
	x.st.Restored = time.Now()
	if c := x.call(gk, "POST", "/v1/return", b); c != http.StatusConflict {
		t.Error("taken without a signature that counts:", c)
	}
}

func TestBackupShowsDamage(t *testing.T) {
	x := newLab(t)
	ctx := t.Context()
	_, gk := x.node("gateway", "gw")
	evs := x.events(gk, 4)
	for _, i := range []int{0, 1, 3} {
		b, _ := json.Marshal(evs[i])
		if err := x.st.AppendAudit(ctx, []store.AuditRec{{Emitter: trust.NodeID(gk.Public()), Seq: int64(i + 1), Data: b}}); err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	g, _ := json.Marshal(x.s.Ledger.Get(trust.KGenesis, "0").Env)
	os.WriteFile(filepath.Join(dir, "genesis.json"), g, 0o600)
	netx.ServerCert(dir)
	id, _ := age.GenerateHybridIdentity()
	var file bytes.Buffer
	if err := backup.Write(ctx, x.st, dir, []string{id.Recipient().String()}, &file); err != nil {
		t.Fatal(err)
	}
	r, err := backup.NewReader(io.Reader(&file), id)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Check(); err != nil {
		t.Fatal(err)
	}
	if len(r.Problems) != 1 || !strings.Contains(r.Problems[0], "event 3 is missing") {
		t.Fatal(r.Problems)
	}
}
