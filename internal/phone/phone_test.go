package phone

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
)

const host = "approve.x.test"

// lab is a network with alice who asks, bob who decides on a phone, and carol
// whose phone may decide nothing.
type lab struct {
	t     *testing.T
	l     *trust.Ledger
	admin *trust.Key
	rev   int64
	alice *trust.Node
	key   *trust.Key
	gw    *trust.Key
	s     *Server
}

func (x *lab) put(kind string, v any, keys ...*trust.Key) {
	e, err := trust.Sign(x.l.Net, kind, v, keys...)
	if err != nil {
		x.t.Fatal(err)
	}
	id, _ := trust.ItemID(e)
	x.rev++
	if err := x.l.Put(&trust.Item{Kind: kind, ID: id, Rev: x.rev, Env: e}); err != nil {
		x.t.Fatal(err)
	}
}

func (x *lab) node(kind, name, user string, tags []string) (*trust.Node, *trust.Key, age.Identity) {
	dk, nk, ak := trust.NewKey(), trust.NewKey(), trust.NewKey()
	aid, err := age.GenerateHybridIdentity()
	if err != nil {
		x.t.Fatal(err)
	}
	now := time.Now()
	d := &trust.Delegation{ID: trust.NewID(), Key: dk.Public(), Kind: kind, User: user, Tags: tags, MaxUses: 1, NodeTTL: time.Hour, NotBefore: now, NotAfter: now.Add(time.Hour)}
	id := trust.NodeID(nk.Public())
	n := &trust.Node{ID: id, Name: name, Kind: kind, User: user, Tags: tags, SignKey: nk.Public(), WGKey: b64.EncodeToString(trust.NewKey().Seed()), Recipient: aid.Recipient().String(),
		IP4: trust.OldAddrs.Pick(id, 0), IP6: trust.NodeIP6(x.l.Net, id), Delegation: d.ID, NotBefore: now, NotAfter: now.Add(time.Hour)}
	if kind == "human" {
		n.ApproveKey = ak.Public()
	}
	for i := 1; trust.OldAddrs.VIPs.Contains(n.IP4); i++ {
		n.IP4 = trust.OldAddrs.Pick(id, i)
	}
	x.put(trust.KDelegation, d, x.admin)
	x.put(trust.KNode, n, dk, nk)
	return n, nk, aid
}

func newLab(t *testing.T) *lab {
	x := &lab{t: t, admin: trust.NewKey()}
	g := trust.Authority{Name: "t", Threshold: 1, Admins: []trust.Admin{{Name: "root", Key: x.admin.Public()}}, Nonce: trust.NewID()}
	e, _ := trust.Sign("", trust.KGenesis, g)
	x.l = trust.NewLedger(trust.NetID(e))
	x.put(trust.KGenesis, g, x.admin)
	key := func(user string) policy.SecurityKey {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		der, _ := x509.MarshalPKIXPublicKey(k.Public())
		return policy.SecurityKey{User: user, Name: "phone", ID: b64.EncodeToString([]byte(user)), Key: b64.EncodeToString(der), Phone: host}
	}
	d := &policy.Doc{Epoch: 1, Cedar: `permit(principal, action, resource) when { context.approved };`, Groups: map[string][]string{"leads": {"bob@x.test"}},
		Auditors: []policy.Auditor{{User: "a"}}, Phones: []policy.Phone{{Host: host, Gateway: "tag:gw"}}, SecurityKeys: []policy.SecurityKey{key("bob@x.test"), key("carol@x.test")},
		Resources: []*policy.Resource{{Name: "api", Type: "http", Gateway: "tag:gw", Upstream: "http://a:1", TLS: policy.TLS{Mode: "off"}, Approval: policy.Approval{By: []string{"group:leads"}}}}}
	d.AssignVIPs(nil, trust.OldAddrs.VIPs, func(s string) netip.Addr { return trust.VIP6(x.l.Net, s) })
	x.put(trust.KPolicy, d, x.admin)
	x.alice, x.key, _ = x.node("human", "alice", "alice@x.test", nil)
	x.node("human", "bob", "bob@x.test", nil)
	x.node("human", "carol", "carol@x.test", nil)
	gw, gk, id := x.node("gateway", "gw", "", []string{"tag:gw"})
	if p := x.l.State().Problems; len(p) > 0 {
		t.Fatal(p)
	}
	x.gw = gk
	x.s = &Server{Self: gw, Identity: id, Ledger: x.l, Log: slog.New(slog.DiscardHandler), Dir: t.TempDir()}
	var err error
	if x.s.push, err = newPusher(x.s); err != nil {
		t.Fatal(err)
	}
	return x
}

func (x *lab) request() {
	st := x.l.State()
	r := trust.Request{ID: trust.NewID(), Node: x.alice.ID, Resource: "api", Action: "http:write", Via: x.s.Self.ID, Window: time.Hour, Created: time.Now()}
	if err := st.SealRequest(&r, trust.RequestText{Summary: "POST /\u202e secret"}); err != nil {
		x.t.Fatal(err)
	}
	x.put(trust.KRequest, r, x.gw)
}

// The page shows a request only to those who may decide it, and in clear.
func TestStateIsPersonal(t *testing.T) {
	x := newLab(t)
	x.request()
	for user, want := range map[string]int{"bob@x.test": 1, "carol@x.test": 0} {
		v, err := x.s.state(t.Context(), nil, x.l.State().Policy.PhoneKey(b64.EncodeToString([]byte(user))), nil)
		if err != nil {
			t.Fatal(err)
		}
		rs := v.(map[string]any)["requests"].([]request)
		if len(rs) != want {
			t.Errorf("%s sees %d requests", user, len(rs))
		}
		if want > 0 && (!rs[0].Readable || rs[0].Summary != "POST /\ufffd secret") {
			t.Errorf("text: %+v", rs[0])
		}
	}
}

func TestPush(t *testing.T) {
	x := newLab(t)
	got := make(chan *http.Request, 9)
	gone := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- r
		if gone {
			w.WriteHeader(http.StatusGone)
		}
	}))
	defer srv.Close()
	p := x.s.push
	p.hc = srv.Client()
	p.ok = func(*url.URL) bool { return true }
	for _, u := range []string{"bob@x.test", "carol@x.test"} {
		k := x.l.State().Policy.PhoneKey(b64.EncodeToString([]byte(u)))
		if _, err := x.s.subscribe(t.Context(), nil, k, &call{Endpoint: srv.URL + "/" + u}); err != nil {
			t.Fatal(err)
		}
	}
	x.request()
	due := p.due(time.Now())
	if len(due) != 1 || due[srv.URL+"/bob@x.test"] == "" {
		t.Fatalf("wakes %v", due)
	}
	if again := p.due(time.Now()); len(again) != 0 {
		t.Fatal("told twice")
	}
	send := func() {
		for e, k := range due {
			p.send(context.Background(), e, k)
		}
	}
	send()
	r := <-got
	if r.ContentLength > 0 {
		t.Error("the message carries something")
	}
	auth := strings.TrimPrefix(r.Header.Get("Authorization"), "vapid t=")
	tok, pub, _ := strings.Cut(auth, ", k=")
	part := strings.Split(tok, ".")
	if len(part) != 3 || pub != p.public() {
		t.Fatal(auth)
	}
	raw, _ := b64.DecodeString(pub)
	k, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := b64.DecodeString(part[2])
	h := sha256.Sum256([]byte(part[0] + "." + part[1]))
	if len(sig) != 64 || !ecdsa.Verify(k, h[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Error("bad signature")
	}
	var c struct {
		Aud, Sub string
		Exp      int64
	}
	b, _ := b64.DecodeString(part[1])
	json.Unmarshal(b, &c)
	if c.Aud != srv.URL || c.Sub != "https://"+host || c.Exp < time.Now().Unix() || c.Exp > time.Now().Add(24*time.Hour).Unix() {
		t.Errorf("claims %+v", c)
	}
	// Subscriptions survive a restart, and end when the phone has unsubscribed.
	if q, err := newPusher(x.s); err != nil || q.public() != p.public() || len(q.subs) != 2 {
		t.Error("lost after a restart", err)
	}
	gone = true
	send()
	if q, _ := newPusher(x.s); len(q.subs[b64.EncodeToString([]byte("bob@x.test"))]) != 0 {
		t.Error("still subscribed")
	}
	if st, err := os.Stat(p.file); err != nil || st.Mode().Perm() != 0o600 {
		t.Error("the key file is readable by others", err)
	}
}

// The iPhone app is woken through Apple, with a key that the publisher gave.
func TestAPNs(t *testing.T) {
	x := newLab(t)
	id := b64.EncodeToString([]byte("bob@x.test"))
	k := x.l.State().Policy.PhoneKey(id)
	app := &call{Endpoint: "apns:" + strings.Repeat("ab", 32)}
	if _, err := x.s.subscribe(t.Context(), nil, k, app); err == nil {
		t.Error("taken without access to the service")
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	os.WriteFile(x.s.Dir+"/k.p8", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600)
	x.s.APNs = x.s.Dir + "/apns.json"
	os.WriteFile(x.s.APNs, []byte(`{"key_file":"k.p8","key_id":"KEYID","team_id":"TEAM","bundle_id":"test.app"}`), 0o600)
	p, err := newPusher(x.s)
	if err != nil {
		t.Fatal(err)
	}
	x.s.push = p
	var got *http.Request
	var body []byte
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		body, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusGone)
	}))
	defer srv.Close()
	p.hc, p.apns.host = srv.Client(), srv.URL
	if _, err := x.s.subscribe(t.Context(), nil, k, app); err != nil {
		t.Fatal(err)
	}
	x.request()
	for e, id := range p.due(time.Now()) {
		p.send(t.Context(), e, id)
	}
	if got == nil || got.URL.Path != "/3/device/"+strings.Repeat("ab", 32) || got.Header.Get("Apns-Topic") != "test.app" || got.Header.Get("Apns-Push-Type") != "alert" {
		t.Fatalf("%+v", got)
	}
	if strings.Contains(string(body), "secret") || strings.Contains(string(body), "alice") || !json.Valid(body) {
		t.Errorf("the message says too much: %s", body)
	}
	part := strings.Split(strings.TrimPrefix(got.Header.Get("Authorization"), "bearer "), ".")
	head, _ := b64.DecodeString(part[0])
	sig, _ := b64.DecodeString(part[2])
	h := sha256.Sum256([]byte(part[0] + "." + part[1]))
	if !strings.Contains(string(head), `"kid":"KEYID"`) || !ecdsa.Verify(&key.PublicKey, h[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Error("bad token")
	}
	if len(p.subs[id]) != 0 {
		t.Error("a removed app is still subscribed")
	}
}

// The gateway must not connect to wherever a phone tells it to.
func TestPushService(t *testing.T) {
	for u, want := range map[string]bool{
		"https://web.push.apple.com/abc": true, "https://fcm.googleapis.com/fcm/send/x": true, "https://updates.push.services.mozilla.com/wpush/v2/x": true,
		"http://web.push.apple.com/abc": false, "https://169.254.169.254/latest": false, "https://evil.test/.push.apple.com": false,
		"https://web.push.apple.com.evil.test/": false, "https://web.push.apple.com:8443/": false, "https://a@web.push.apple.com/": false, "https://localhost/": false,
	} {
		p, err := url.Parse(u)
		if err != nil {
			t.Fatal(err)
		}
		if pushService(p) != want {
			t.Errorf("%s: %v", u, !want)
		}
	}
}

// A stranger who floods the page must not lock out people elsewhere.
func TestStrangersDontLockOutOthers(t *testing.T) {
	x := newLab(t)
	h, err := x.s.handler()
	if err != nil {
		t.Skip(err)
	}
	call := func(ip, path, body string) int {
		r := httptest.NewRequest("POST", "https://"+host+path, strings.NewReader(body))
		r.RemoteAddr = ip
		r.Header.Set("Origin", "https://"+host)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	last := 0
	for i := range 200 {
		last = call("[2001:db8::"+strconv.Itoa(i+1)+"]:1", "/api/login/start", "{}")
	}
	if last != http.StatusTooManyRequests {
		t.Error("no limit:", last)
	}
	if c := call("192.0.2.7:1", "/api/login/start", "{}"); c != 200 {
		t.Error("bob is locked out:", c)
	}
	k := x.l.State().Policy.SecurityKeys[0]
	join := func(ip string) int {
		b, _ := json.Marshal(joinCall{trust.NewID() + trust.NewID(), k.ID, k.Key})
		return call(ip, "/api/join", string(b))
	}
	for range 15 {
		last = join("192.0.2.8:1")
	}
	if last != http.StatusTooManyRequests || join("192.0.2.9:1") != 200 {
		t.Error("one address takes all places for new phones")
	}
}

type joinCall struct {
	Join string `json:"join"`
	ID   string `json:"id"`
	Key  string `json:"key"`
}
