package trust

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"testing"
	"time"

	"github.com/adamdekan/lockdown/internal/policy"
)

func adminToken(name string) *token {
	p, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return newToken("root", name, p)
}

func (w *world) authority(add *token, mut func(*Authority)) *Envelope {
	st := w.l.State()
	n := *st.Authority
	n.Epoch, n.Prev, n.Created = n.Epoch+1, st.AuthHash, time.Now()
	n.Admins = append([]Admin{}, n.Admins...)
	mut(&n)
	e, _ := Sign(w.net, KAuthority, n, w.admin)
	if add != nil {
		e.AddAssertion(add.ID, add.touch(e.Challenge(w.net)))
	}
	return e
}

// A stolen admin key without the hardware must change nothing, but still stop.
func TestAdminSecurityKeys(t *testing.T) {
	w := newWorld(t)
	gw := w.node("gateway", "gw", "", []string{"tag:gw"}, nil)
	pc := w.node("human", "alice", "alice@x.test", nil, nil)
	k1, k2, stray := adminToken("one"), adminToken("two"), adminToken("stray")
	with := func(keys ...*token) func(*Authority) {
		return func(a *Authority) {
			a.Needs, a.Admins[0].SecurityKeys = NeedsAdminKeys, nil
			for _, k := range keys {
				a.Admins[0].SecurityKeys = append(a.Admins[0].SecurityKeys, k.SecurityKey)
			}
		}
	}
	for name, mut := range map[string]func(*Authority){
		"a single key":         with(k1),
		"the same key twice":   with(k1, k1),
		"no format given":      func(a *Authority) { with(k1, k2)(a); a.Needs = 0 },
		"a key of a phone":     func(a *Authority) { with(k1, k2)(a); a.Admins[0].SecurityKeys[1].Phone = "p.x.test" },
		"a key without a name": func(a *Authority) { with(k1, k2)(a); a.Admins[0].SecurityKeys[1].Name = "" },
	} {
		n := *w.l.State().Authority
		n.Admins = append([]Admin{}, n.Admins...)
		mut(&n)
		if n.Check() == nil {
			t.Error("accepted: " + name)
		}
	}

	// One touch signs everything again and then the change itself.
	var envs []*Envelope
	for _, kind := range []string{KDelegation, KPolicy} {
		for _, it := range w.l.All(kind) {
			envs = append(envs, it.Env.Clone())
		}
	}
	envs = append(envs, w.authority(nil, with(k1, k2)))
	b := NewBatch(w.net, envs)
	for _, e := range b.Confirm(k1.ID, k1.touch(b.Challenge)) {
		if err := w.put(e); err != nil {
			t.Fatal(err)
		}
	}
	st := w.l.State()
	if st.Authority.Epoch != 1 || len(st.Authority.Admins[0].SecurityKeys) != 2 || st.Policy == nil || st.LiveNode(gw.ID) == nil || st.LiveNode(pc.ID) == nil {
		t.Fatalf("the network didn't survive the change: %v", st.Problems)
	}

	// The thief has the admin key.
	w.policy(2)
	if w.l.State().Policy.Epoch != 1 {
		t.Error("a policy counts with the admin key alone")
	}
	if evil := w.node("gateway", "evil", "", []string{"tag:gw"}, nil); w.l.State().Nodes[evil.ID] != nil {
		t.Error("a gateway joined with the admin key alone")
	}
	if evil := w.node("human", "evil", "alice@x.test", nil, nil); w.l.State().Nodes[evil.ID] != nil {
		t.Error("a device joined with the admin key alone")
	}
	secret := Secret{Name: "pg", Version: 1, State: "active", By: w.admin.Public(), Created: time.Now()}
	se, _ := Sign(w.net, KSecret, secret, w.admin)
	if w.l.Check(se) == nil {
		t.Error("the control server takes a secret with the admin key alone")
	}
	w.put(se)
	if w.l.State().ActiveSecret("pg") != nil {
		t.Error("a secret counts with the admin key alone")
	}
	pe, _ := Sign(w.net, KDelegation, Delegation{ID: NewID(), Key: NewKey().Public(), Kind: "human", User: "x@x.test"}, w.admin)
	for name, e := range map[string]*Envelope{
		"the admin key alone":  pe,
		"a stray key":          touchedBy(w.net, pe, stray.ID, stray, nil),
		"a stray key's answer": touchedBy(w.net, pe, k1.ID, stray, nil),
		"a synced passkey":     touchedBy(w.net, pe, k1.ID, k1, func(k *token) { k.flag |= 8 }),
		"no PIN":               touchedBy(w.net, pe, k1.ID, k1, func(k *token) { k.flag = 1 }),
	} {
		if w.l.Backed(e) || w.l.Check(e) == nil {
			t.Error("counts as signed: " + name)
		}
	}
	if !w.l.Backed(touchedBy(w.net, pe, k2.ID, k2, nil)) {
		t.Error("the spare key doesn't work")
	}
	if err := w.put(w.authority(nil, with())); err != nil {
		t.Log(err)
	}
	if w.l.State().Authority.Epoch != 1 {
		t.Error("the admin key alone removed the security keys")
	}

	// Stopping works without the hardware.
	re, _ := Sign(w.net, KRevoke, Revocation{ID: NewID(), Kind: "node", Target: pc.ID, At: time.Now()}, w.admin)
	if err := w.l.Check(re); err != nil {
		t.Error("the control server refuses a revocation:", err)
	}
	w.put(re)
	if w.l.State().LiveNode(pc.ID) != nil {
		t.Error("the admin key alone can't revoke")
	}

	// The real change replaces what a thief left in its place.
	if err := w.put(w.authority(k2, with())); err != nil {
		t.Fatal(err)
	}
	if st := w.l.State(); st.Authority.Epoch != 2 || len(st.Authority.Admins[0].SecurityKeys) != 0 {
		t.Errorf("the keys can't be removed: %v", st.Problems)
	}
}

func touchedBy(net string, e *Envelope, id string, k *token, mut func(*token)) *Envelope {
	c, x := e.Clone(), *k
	if mut != nil {
		mut(&x)
	}
	c.AddAssertion(id, x.touch(c.Challenge(net)))
	return c
}

func TestBatch(t *testing.T) {
	k := adminToken("k")
	keys := []policy.SecurityKey{k.SecurityKey}
	for n := 1; n <= 9; n++ {
		var envs []*Envelope
		for i := range n {
			e, _ := Sign("net", KDelegation, map[string]string{"id": fmt.Sprint(i)})
			envs = append(envs, e)
		}
		b := NewBatch("net", envs)
		a := k.touch(b.Challenge)
		for i, e := range b.Confirm(k.ID, a) {
			if !e.touchedHard("net", keys) {
				t.Errorf("%d of %d not accepted", i, n)
			}
			if e.touchedHard("other", keys) {
				t.Error("accepted in another network")
			}
			if n > 1 && e.Touched("net", keys) {
				t.Error("a list counts for a person's approval")
			}
		}
		other, _ := Sign("net", KDelegation, map[string]string{"id": "other"})
		for i := range envs {
			x := *a
			x.Path = b.paths[i]
			c := other.Clone()
			c.AddAssertion(k.ID, &x)
			if c.touchedHard("net", keys) {
				t.Error("a statement outside the list is accepted")
			}
		}
	}
}

func TestAuthorityFromTheFuture(t *testing.T) {
	w := newWorld(t)
	w.put(w.authority(nil, func(a *Authority) { a.Needs = policy.Format + 1 }))
	st := w.l.State()
	if st.Unread == "" || st.Authority.Epoch != 0 {
		t.Fatalf("a newer authority is taken as if it was understood: %q", st.Unread)
	}
}
