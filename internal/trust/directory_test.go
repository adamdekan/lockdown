package trust

import (
	"testing"
	"time"
)

func (w *world) revokeBy(k *Key, kind, target string, at time.Time) *Envelope {
	e, err := Sign(w.net, KRevoke, Revocation{ID: NewID(), Kind: kind, Target: target, At: at}, k)
	if err != nil {
		w.t.Fatal(err)
	}
	return e
}

// A directory service can take access away and do nothing else.
func TestDirectory(t *testing.T) {
	w := newWorld(t)
	w.dir = []string{"tag:directory"}
	w.policy(2)
	alice, bob := w.node("human", "laptop", "alice@x.test", nil, nil), w.node("human", "bobs", "bob@x.test", nil, nil)
	scim := w.node("service", "scim", "", []string{"tag:directory"}, nil)
	other := w.node("service", "web", "", []string{"tag:web"}, nil)
	now := time.Now()

	for name, e := range map[string]*Envelope{
		"another service":  w.revokeBy(other.key, "user", "alice@x.test", now),
		"a single node":    w.revokeBy(scim.key, "node", alice.ID, now),
		"dated far ahead":  w.revokeBy(scim.key, "user", "alice@x.test", now.Add(time.Hour)),
		"dated far behind": w.revokeBy(scim.key, "user", "alice@x.test", now.Add(-time.Hour)),
	} {
		if w.l.Check(e) == nil {
			t.Errorf("accepted: %s", name)
		}
	}
	w.put(w.revokeBy(other.key, "user", "alice@x.test", now))
	w.put(w.revokeBy(scim.key, "node", alice.ID, now))
	if w.l.State().LiveNode(alice.ID) == nil {
		t.Fatal("somebody without the right removed a node")
	}

	// It signs what an admin would sign, and nobody believes it.
	mallory := NewKey()
	d := Delegation{ID: NewID(), Key: mallory.Public(), Kind: "human", User: "eve@x.test", MaxUses: 1, NodeTTL: time.Hour, NotBefore: now, NotAfter: now.Add(time.Hour)}
	e, _ := Sign(w.net, KDelegation, d, scim.key)
	if w.l.Check(e) == nil {
		t.Error("an invite of the directory was accepted")
	}
	w.put(e)
	if w.l.State().Delegations[d.ID] != nil {
		t.Error("an invite of the directory counts")
	}
	r := w.request(bob, "read", "")
	w.approve(r, scim, scim.key, true)
	if w.l.State().Granted(bob.Node, "orders", "read", "", time.Now()) != nil {
		t.Error("the directory approved a request")
	}

	// Lost a group: devices stay, logins so far don't count.
	at := time.Now()
	login := w.revokeBy(scim.key, "login", "Bob@x.test", at)
	if err := w.l.Check(login); err != nil {
		t.Fatal(err)
	}
	w.put(login)
	st := w.l.State()
	if st.LiveNode(bob.ID) == nil || !st.SignInAfter["bob@x.test"].Equal(at) || !st.SignInAfter["alice@x.test"].IsZero() {
		t.Errorf("login revocation: %v", st.SignInAfter)
	}

	// Gone: the node dies, and stays dead when the service itself goes.
	gone := w.revokeBy(scim.key, "user", "Alice@x.test", time.Now())
	if err := w.l.Check(gone); err != nil {
		t.Fatal(err)
	}
	w.put(gone)
	if st = w.l.State(); st.LiveNode(alice.ID) != nil || st.LiveNode(bob.ID) == nil {
		t.Fatal("the leaver is not out, or somebody else is")
	}
	w.put(w.revokeBy(w.admin, "node", scim.ID, time.Now()))
	w.dir = nil
	w.policy(3)
	if st = w.l.State(); st.LiveNode(alice.ID) != nil {
		t.Error("who has left is back because the service was replaced")
	}
	if w.l.Check(w.revokeBy(scim.key, "user", "bob@x.test", time.Now())) == nil {
		t.Error("a removed service still revokes")
	}
	// An admin can invite the person again.
	time.Sleep(10 * time.Millisecond)
	back := w.node("human", "laptop2", "alice@x.test", nil, nil)
	if w.l.State().LiveNode(back.ID) == nil {
		t.Error("a new invite after the return doesn't work")
	}
}
