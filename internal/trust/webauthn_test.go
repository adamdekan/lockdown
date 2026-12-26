package trust

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"testing"
	"time"

	"github.com/adamdekan/lockdown/internal/policy"
)

// token is a security key in software.
type token struct {
	policy.SecurityKey
	priv crypto.Signer
	rp   string
	kind string
	org  string
	flag byte
}

func newToken(user, name string, priv crypto.Signer) *token {
	der, _ := x509.MarshalPKIXPublicKey(priv.Public())
	return &token{policy.SecurityKey{User: user, Name: name, ID: b64.EncodeToString([]byte("cred-" + name)), Key: b64.EncodeToString(der)},
		priv, "localhost", "webauthn.get", "http://localhost:4711", 5}
}

func (k *token) touch(challenge []byte) *Assertion {
	c, _ := json.Marshal(map[string]any{"type": k.kind, "challenge": b64.EncodeToString(challenge), "origin": k.org, "crossOrigin": false})
	rp := sha256.Sum256([]byte(k.rp))
	auth := append(rp[:], k.flag, 0, 0, 0, 1)
	ch := sha256.Sum256(c)
	msg := append(append([]byte{}, auth...), ch[:]...)
	var sig []byte
	if _, ok := k.priv.(ed25519.PrivateKey); ok {
		sig, _ = k.priv.Sign(rand.Reader, msg, crypto.Hash(0))
	} else {
		h := sha256.Sum256(msg)
		sig, _ = k.priv.Sign(rand.Reader, h[:], crypto.SHA256)
	}
	return &Assertion{AuthData: auth, Client: c, Sig: sig}
}

func TestAssertion(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	rs, _ := rsa.GenerateKey(rand.Reader, 2048)
	ch := []byte("the hash of a statement, 32 byte")
	for name, p := range map[string]crypto.Signer{"ES256": ec, "EdDSA": ed, "RS256": rs} {
		k := newToken("bob@x.test", name, p)
		if err := k.Check(); err != nil {
			t.Fatal(name, err)
		}
		if err := CheckAssertion(&k.SecurityKey, ch, k.touch(ch)); err != nil {
			t.Fatal(name, err)
		}
		if CheckAssertion(&k.SecurityKey, []byte("another statement"), k.touch(ch)) == nil {
			t.Error(name, "accepted for another statement")
		}
	}
	for name, mut := range map[string]func(*token){
		"a page elsewhere":    func(k *token) { k.org = "https://localhost.evil.test" },
		"a foreign rp":        func(k *token) { k.rp = "evil.test" },
		"a registration":      func(k *token) { k.kind = "webauthn.create" },
		"nobody touched it":   func(k *token) { k.flag = 4 },
		"no PIN or finger":    func(k *token) { k.flag = 1 },
		"another private key": func(k *token) { k.priv, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader) },
	} {
		k := newToken("bob@x.test", "k", ec)
		mut(k)
		if CheckAssertion(&k.SecurityKey, ch, k.touch(ch)) == nil {
			t.Error("accepted: " + name)
		}
	}
}

func TestSecurityKeyApprovals(t *testing.T) {
	w := newWorld(t)
	alice := w.node("human", "alice", "alice@x.test", nil, nil)
	bob := w.node("human", "bob", "bob@x.test", nil, nil)
	dora := w.node("human", "dora", "dora@x.test", nil, nil)
	bot := w.node("agent", "bot", "alice@x.test", nil, nil)
	make := func(user, name string) *token {
		p, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		return newToken(user, name, p)
	}
	kb, ka, stray := make("bob@x.test", "b"), make("alice@x.test", "a"), make("bob@x.test", "stray")
	w.keys = []policy.SecurityKey{kb.SecurityKey, ka.SecurityKey}
	w.policy(2)

	decide := func(r *Request, by *tnode, yes bool, add func(*Envelope)) {
		a := &Approval{ID: NewID(), Request: r.ID, RequestHash: w.l.Get(KRequest, r.ID).Env.Hash(), Approve: yes, Node: by.ID, Created: time.Now(), NotAfter: time.Now().Add(time.Hour)}
		e, _ := Sign(w.net, KApproval, a, by.approve)
		if add != nil {
			add(e)
		}
		w.put(e)
	}
	with := func(k *token) func(*Envelope) {
		return func(e *Envelope) { e.AddAssertion(k.ID, k.touch(e.Challenge(w.net))) }
	}
	var old *Assertion
	r := w.request(alice, "db:write", "")
	granted := func() bool { return w.l.State().Granted(alice.Node, "orders", "db:write", "", time.Now()) != nil }
	for name, add := range map[string]func(*Envelope){
		"the approval key alone":       nil,
		"a key not in the policy":      with(stray),
		"someone else's key":           with(ka),
		"a stray key under a good id":  func(e *Envelope) { e.AddAssertion(kb.ID, stray.touch(e.Challenge(w.net))) },
		"a touch for another approval": func(e *Envelope) { e.AddAssertion(kb.ID, kb.touch([]byte("something else"))) },
	} {
		decide(r, bob, true, add)
		if granted() {
			t.Fatal("granted with " + name)
		}
	}
	decide(r, bob, true, func(e *Envelope) { old = kb.touch(e.Challenge(w.net)); e.AddAssertion(kb.ID, old) })
	if !granted() {
		t.Fatal("a touched approval is ignored")
	}
	decide(r, bob, false, nil)
	if granted() {
		t.Fatal("a refusal must not need the key")
	}
	r = w.request(alice, "db:write", "")
	decide(r, bob, true, func(e *Envelope) { e.AddAssertion(kb.ID, old) })
	if granted() {
		t.Fatal("an old touch was used again")
	}

	// Dora has no key: her approval counts until the resource asks for keys.
	decide(r, dora, true, nil)
	if !granted() {
		t.Fatal("a person without a key can't approve")
	}
	w.hw = true
	w.policy(3)
	if granted() {
		t.Fatal("approved without a key where one is required")
	}
	decide(r, bob, true, with(kb))
	if !granted() {
		t.Fatal("approved with a key where one is required")
	}

	task := func(add func(*Envelope)) bool {
		e, _ := Sign(w.net, KTask, &Task{ID: NewID(), Agent: "bot", Node: alice.ID, Purpose: "p", Resources: []string{"orders"}, Created: time.Now(), NotAfter: time.Now().Add(time.Hour)}, alice.approve)
		if add != nil {
			add(e)
		}
		w.put(e)
		return w.l.State().ActiveTask(bot.Node, "orders", time.Now()) != nil
	}
	if task(nil) || task(with(kb)) {
		t.Fatal("a task without the sponsor's own key")
	}
	if !task(with(ka)) {
		t.Fatal("a touched task is ignored")
	}

	// An offer comes from its owner and gives nothing.
	offer := func(user string, k *Key) int {
		x := stray.SecurityKey
		x.User = user
		e, _ := Sign(w.net, KKeyOffer, KeyOffer{ID: NewID(), Node: bob.ID, Key: x, Created: time.Now()}, k)
		w.put(e)
		return len(w.l.State().KeyOffers)
	}
	if offer("alice@x.test", bob.approve) != 0 || offer("bob@x.test", bob.key) != 0 || offer("bob@x.test", bob.approve) != 1 {
		t.Fatal("offers are not bound to their owner")
	}
	decide(w.request(alice, "db:read", ""), bob, true, with(stray))
	if w.l.State().Granted(alice.Node, "orders", "db:read", "", time.Now()) != nil {
		t.Fatal("an offered key works before an admin accepted it")
	}
}

func TestPhoneApprovals(t *testing.T) {
	w := newWorld(t)
	alice := w.node("human", "alice", "alice@x.test", nil, nil)
	bob := w.node("human", "bob", "bob@x.test", nil, nil)
	w.node("agent", "bot", "bob@x.test", nil, nil)
	gw := w.node("gateway", "gw", "", []string{"tag:gw"}, nil)
	const here, elsewhere = "approve.x.test", "approve.y.test"
	phone := func(user, name, host string) *token {
		p, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		k := newToken(user, name, p)
		k.Phone, k.rp, k.org = host, host, "https://"+host
		return k
	}
	pb, pa, far, stray := phone("bob@x.test", "pb", here), phone("alice@x.test", "pa", here), phone("bob@x.test", "far", elsewhere), phone("bob@x.test", "stray", here)
	w.phone = []policy.Phone{{Host: here, Gateway: "tag:gw"}, {Host: elsewhere, Gateway: "tag:other"}}
	w.keys = []policy.SecurityKey{pb.SecurityKey, pa.SecurityKey, far.SecurityKey}
	w.hw = true
	w.policy(2)
	r := w.request(alice, "db:write", "")
	granted := func() bool { return w.l.State().Granted(alice.Node, "orders", "db:write", "", time.Now()) != nil }
	decide := func(k *token, yes bool, mut func(*Approval, *Assertion)) error {
		a := &Approval{ID: NewID(), Request: r.ID, RequestHash: w.l.Get(KRequest, r.ID).Env.Hash(), Approve: yes, Key: k.ID, Created: time.Now(), NotAfter: time.Now().Add(time.Hour)}
		e, _ := Sign(w.net, KApproval, a)
		x := k.touch(e.Challenge(w.net))
		if mut != nil {
			mut(a, x)
			e, _ = Sign(w.net, KApproval, a)
		}
		e.AddAssertion(k.ID, x)
		w.put(e)
		return w.l.Check(e)
	}
	moved := *pb
	moved.rp, moved.org = "approve.evil.test", "https://approve.evil.test"
	port := *pb
	port.org += ":8443"
	for name, f := range map[string]func(){
		"a phone page of another gateway": func() { decide(far, true, nil) },
		"a phone not in the policy":       func() { decide(stray, true, nil) },
		"the requester's own phone":       func() { decide(pa, true, nil) },
		"a page with another name":        func() { decide(&moved, true, nil) },
		"a page on another port":          func() { decide(&port, true, nil) },
		"a touch for a refusal":           func() { decide(pb, false, func(a *Approval, _ *Assertion) { a.Approve = true }) },
		"a gateway without any touch":     func() { decide(pb, true, func(_ *Approval, x *Assertion) { x.Sig = gw.key.Private().Seed() }) },
		"a login touch": func() {
			decide(pb, true, func(a *Approval, x *Assertion) { *x = *pb.touch(PhoneLogin(w.net, []byte("n"))) })
		},
	} {
		f()
		if granted() {
			t.Fatal("granted by " + name)
		}
	}
	if decide(stray, true, nil) == nil {
		t.Error("the server takes statements of an unknown phone")
	}
	if err := decide(pb, true, nil); err != nil || !granted() {
		t.Fatal("a valid approval from the phone is ignored", err)
	}
	decide(pb, false, nil)
	if granted() {
		t.Fatal("a refusal from the phone must win")
	}

	r = w.request(alice, "db:write", "")
	decide(pb, true, nil)
	stop := func(k *token, agent string) error {
		e, _ := Sign(w.net, KRevoke, Revocation{ID: NewID(), Kind: "agent", Target: agent, Key: k.ID, At: time.Now()})
		e.AddAssertion(k.ID, k.touch(e.Challenge(w.net)))
		w.put(e)
		return w.l.Check(e)
	}
	alive := func() bool { return w.l.State().ByName("bot") != nil }
	stop(pa, "bot")
	stop(stray, "bot")
	if !alive() {
		t.Fatal("stopped by someone who doesn't own the agent")
	}
	if err := stop(pb, "bot"); err != nil || alive() {
		t.Fatal("the owner's phone can't stop the agent", err)
	}
	w.keys = nil
	w.policy(3)
	if alive() {
		t.Fatal("the agent came back when the phone left the policy")
	}
	if granted() {
		t.Fatal("an approval outlives its phone")
	}
	w.keys = []policy.SecurityKey{pb.SecurityKey}
	w.policy(4)
	if !granted() {
		t.Fatal("setup")
	}
	e, _ := Sign(w.net, KRevoke, Revocation{ID: NewID(), Kind: "user", Target: "bob@x.test", At: time.Now()}, w.admin)
	w.put(e)
	if granted() {
		t.Fatal("the phone of someone who left still approves")
	}
	_ = bob
}
