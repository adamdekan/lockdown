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
	return &Assertion{auth, c, sig}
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
