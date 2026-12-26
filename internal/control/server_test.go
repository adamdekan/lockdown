package control

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"encoding/hex"

	"github.com/adamdekan/lockdown/internal/netx"
	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/store"
	"github.com/adamdekan/lockdown/internal/trust"
)

type lab struct {
	t     *testing.T
	s     *Server
	st    *store.Store
	url   string
	path  string // of the database
	admin *trust.Key
}

func newLab(t *testing.T) *lab {
	x := &lab{t: t, admin: trust.NewKey(), path: filepath.Join(t.TempDir(), "db")}
	g := trust.Authority{Name: "t", Threshold: 1, Admins: []trust.Admin{{Name: "root", Key: x.admin.Public()}}, Nonce: trust.NewID()}
	e, _ := trust.Sign("", trust.KGenesis, g)
	var err error
	if x.st, err = store.Open(t.Context(), x.path); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { x.st.Close() })
	x.s = NewServer(trust.NetID(e), x.st, slog.New(slog.DiscardHandler))
	x.put(trust.KGenesis, g, x.admin)
	x.put(trust.KPolicy, &policy.Doc{Epoch: 1, Cedar: `permit(principal, action, resource);`}, x.admin)
	h := httptest.NewServer(x.s.Handler())
	t.Cleanup(h.Close)
	x.url = h.URL
	return x
}

// put stores a statement past the server's checks.
func (x *lab) put(kind string, v any, keys ...*trust.Key) *trust.Envelope {
	e, err := trust.Sign(x.s.Net, kind, v, keys...)
	if err != nil {
		x.t.Fatal(err)
	}
	id, _ := trust.ItemID(e)
	b, _ := json.Marshal(e)
	if _, err := x.st.Put(x.t.Context(), kind, id, b, false); err != nil {
		x.t.Fatal(err)
	}
	if err := x.s.catchUp(x.t.Context()); err != nil {
		x.t.Fatal(err)
	}
	return e
}

func (x *lab) node(kind, name string) (*trust.Node, *trust.Key) {
	dk, nk, ak := trust.NewKey(), trust.NewKey(), trust.NewKey()
	now := time.Now()
	d := &trust.Delegation{ID: trust.NewID(), Key: dk.Public(), Kind: kind, User: name + "@x.test", MaxUses: 1, NodeTTL: time.Hour, NotBefore: now, NotAfter: now.Add(time.Hour)}
	if kind == "gateway" {
		d.User = ""
	}
	id := trust.NodeID(nk.Public())
	n := &trust.Node{ID: id, Name: name, Kind: kind, User: d.User, SignKey: nk.Public(), WGKey: base64.RawURLEncoding.EncodeToString(trust.NewKey().Seed()),
		IP4: trust.OldAddrs.Pick(id, 0), IP6: trust.NodeIP6(x.s.Net, id), Delegation: d.ID, NotBefore: now, NotAfter: now.Add(time.Hour)}
	if kind == "human" {
		n.ApproveKey = ak.Public()
	}
	for i := 1; trust.OldAddrs.VIPs.Contains(n.IP4) || n.IP4 == netip.IPv4Unspecified(); i++ {
		n.IP4 = trust.OldAddrs.Pick(id, i)
	}
	x.put(trust.KDelegation, d, x.admin)
	x.put(trust.KNode, n, dk, nk)
	if x.s.Ledger.State().LiveNode(id) == nil {
		x.t.Fatal(x.s.Ledger.State().Problems)
	}
	return n, nk
}

// current is a client of this version. It speaks TLS and HTTP/2 as in real use.
func (x *lab) current(k *trust.Key) *Client {
	h := httptest.NewUnstartedServer(x.s.Handler())
	h.EnableHTTP2 = true
	h.StartTLS()
	x.t.Cleanup(h.Close)
	c, err := NewClient(x.s.Net, k, []string{h.URL + "#" + netx.Pin(h.Certificate())})
	if err != nil {
		x.t.Fatal(err)
	}
	return c
}

// call sends a request as version 0.1.1 does.
func (x *lab) call(k *trust.Key, method, uri string, body []byte) int {
	r, _ := http.NewRequest(method, x.url+uri, bytes.NewReader(body))
	ts, nonce := strconv.FormatInt(time.Now().Unix(), 10), trust.NewID()
	r.Header.Set("Lockdown-Key", k.Public())
	r.Header.Set("Lockdown-Time", ts)
	r.Header.Set("Lockdown-Nonce", nonce)
	r.Header.Set("Lockdown-Signature", hex.EncodeToString(k.SignRaw(x.s.Net, "http", authPayload(method, uri, bodyHash(body), ts, nonce))))
	a, err := http.DefaultClient.Do(r)
	if err != nil {
		x.t.Fatal(err)
	}
	defer a.Body.Close()
	io.Copy(io.Discard, a.Body)
	return a.StatusCode
}

// A stranger gets an answer without the server waiting for the body.
func TestStrangersCannotSend(t *testing.T) {
	x := newLab(t)
	c, err := net.Dial("tcp", x.url[len("http://"):])
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, "POST /v1/put HTTP/1.1\r\nHost: x\r\nLockdown-Key: nobody\r\nContent-Length: 4000000\r\n\r\n")
	b := make([]byte, 12)
	if _, err := io.ReadFull(c, b); err != nil || string(b) != "HTTP/1.1 401" {
		t.Fatalf("%q %v", b, err)
	}
}

// Somebody without access can't lock out others behind the same address.
func TestFailuresOfOthers(t *testing.T) {
	x := newLab(t)
	_, k := x.node("human", "alice")
	limited := false
	for range 60 {
		limited = x.call(trust.NewKey(), "GET", "/v1/seen", nil) == http.StatusTooManyRequests || limited
	}
	if !limited {
		t.Error("strangers may try without end")
	}
	if c := x.call(k, "GET", "/v1/seen", nil); c != 200 {
		t.Error("alice is locked out:", c)
	}
}

func TestOneDeviceCannotFloodTheServer(t *testing.T) {
	x := newLab(t)
	_, bad := x.node("human", "mallory")
	_, good := x.node("human", "alice")
	_, gw := x.node("gateway", "gw")
	junk := make([]byte, 3<<20)
	for range 4 {
		x.call(bad, "POST", "/v1/audit", junk)
	}
	if c := x.call(bad, "POST", "/v1/audit", junk); c != http.StatusTooManyRequests {
		t.Error("15 MB in one go:", c)
	}
	if c := x.call(good, "GET", "/v1/seen", nil); c != 200 {
		t.Error("another device:", c)
	}
	for i := range 5 {
		if c := x.call(gw, "PUT", "/v1/rec/"+trust.NodeID(gw.Public())+"-a/"+strconv.Itoa(i), junk); c != 200 {
			t.Error("a gateway can't store its recording:", c)
		}
	}
}

// Something unusable in the database must not block the statement that belongs there.
func TestJunkDoesNotBlockAPlace(t *testing.T) {
	x := newLab(t)
	n, k := x.node("human", "alice")
	x.st.Put(t.Context(), trust.KPresence, n.ID, []byte(`{"kind":"presence","payload":"e30","sigs":[]}`), false)
	e, _ := trust.Sign(x.s.Net, trust.KPresence, &trust.Presence{Node: n.ID, At: time.Now()}, k)
	b, _ := json.Marshal(e)
	if c := x.call(k, "POST", "/v1/put", b); c != 200 {
		t.Error(c)
	}
	if x.s.Ledger.State().Presence[n.ID] == nil {
		t.Error("not in force")
	}
}

// Every server forgets for itself, not only the one that holds the lease.
func TestEveryServerTidiesUp(t *testing.T) {
	x := newLab(t)
	x.st.Claim(context.Background(), "janitor", "another server", time.Hour)
	x.s.nonces["old"] = time.Now().Add(-time.Hour)
	x.s.janitor(t.Context())
	if len(x.s.nonces) != 0 {
		t.Error("memory grows without end")
	}
}

func TestJobsOfLongAgoAreForgotten(t *testing.T) {
	x := newLab(t)
	bot, bk := x.node("agent", "bot")
	job := func(name string, ago time.Duration, uses int) *trust.Node {
		dk, nk := trust.NewKey(), trust.NewKey()
		at := time.Now().Add(-ago)
		d := &trust.Delegation{ID: trust.NewID(), Key: dk.Public(), Kind: "agent", User: "a@x.test", MaxUses: uses, NodeTTL: time.Hour, NotBefore: at, NotAfter: time.Now().Add(time.Hour)}
		id := trust.NodeID(nk.Public())
		n := &trust.Node{ID: id, Name: name, Kind: "agent", User: d.User, SignKey: nk.Public(), WGKey: base64.RawURLEncoding.EncodeToString(trust.NewKey().Seed()),
			IP4: trust.OldAddrs.Pick(id, 0), IP6: trust.NodeIP6(x.s.Net, id), Delegation: d.ID, NotBefore: at, NotAfter: at.Add(time.Hour)}
		for i := 1; trust.OldAddrs.VIPs.Contains(n.IP4); i++ {
			n.IP4 = trust.OldAddrs.Pick(id, i)
		}
		x.put(trust.KDelegation, d, x.admin)
		x.put(trust.KNode, n, dk, nk)
		x.put(trust.KRevoke, trust.Revocation{ID: trust.NewID(), Kind: "node", Target: id, At: at}, nk)
		return n
	}
	old, recent, invited := job("old", 40*24*time.Hour, 0), job("recent", 5*24*time.Hour, 0), job("invited", 40*24*time.Hour, 1)
	l, err := x.current(bk).Pull(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if s := l.State(); s.Nodes[recent.ID] != nil || s.Nodes[invited.ID] == nil || s.Nodes[bot.ID] == nil {
		t.Error("an agent should get neither jobs that are gone nor miss other devices")
	}
	x.s.janitor(t.Context())
	if err := x.s.catchUp(t.Context()); err != nil {
		t.Fatal(err)
	}
	s := x.s.Ledger.State()
	if s.Nodes[old.ID] != nil || s.Nodes[recent.ID] == nil || s.Nodes[invited.ID] == nil {
		t.Error("forgotten: ", s.Nodes[old.ID] == nil, s.Nodes[recent.ID] == nil, s.Nodes[invited.ID] == nil)
	}
	if n := len(x.s.Ledger.All(trust.KRevoke)); n != 2 {
		t.Error("revocations left: ", n)
	}
}
