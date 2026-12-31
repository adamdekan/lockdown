package trust

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/adamdekan/lockdown/internal/policy"
)

// What the audits found stays fixed.

// Some letters are equal when capitals don't matter, and still different
// people to everything that compares lower case.
func TestLookalikeUser(t *testing.T) {
	w := newWorld(t)
	sam := w.node("human", "sam1", "sam@x.test", nil, nil)
	capital := w.node("human", "sam2", "sam@x.test", nil, func(_ *Delegation, n *Node) { n.User = "SAM@x.test" })
	other := w.node("human", "sam3", "sam@x.test", nil, func(_ *Delegation, n *Node) { n.User = "\u017fam@x.test" })
	st := w.l.State()
	if st.LiveNode(sam.ID) == nil || st.LiveNode(capital.ID) == nil {
		t.Error("the person is out", st.Problems)
	}
	if st.LiveNode(other.ID) != nil {
		t.Error("one person counts as two")
	}
}

func junk(net string, e *Envelope, n int) *Envelope {
	c := e.Clone()
	for range n {
		c.AddSig(net, NewKey())
	}
	return c
}

func TestJunkSignatures(t *testing.T) {
	w := newWorld(t)
	bot := w.node("agent", "bot", "alice@x.test", nil, nil)
	real, _ := Sign(w.net, KRevoke, Revocation{ID: NewID(), Kind: "agent", Target: "bot", At: time.Now()}, w.admin)
	bare := *real
	bare.Sigs = nil
	w.put(junk(w.net, &bare, maxSigs))
	if w.l.State().LiveNode(bot.ID) == nil {
		t.Fatal("junk revokes")
	}
	w.put(real)
	if w.l.State().LiveNode(bot.ID) != nil {
		t.Error("junk keeps a revocation out")
	}
	// All in one, with the real one last.
	bot = w.node("agent", "bot2", "alice@x.test", nil, nil)
	bare2, _ := Sign(w.net, KRevoke, Revocation{ID: NewID(), Kind: "agent", Target: "bot2", At: time.Now()})
	all := junk(w.net, bare2, 3*maxSigs)
	all.AddSig(w.net, w.admin)
	w.put(all)
	if id, _ := ItemID(all); w.l.State().LiveNode(bot.ID) != nil || len(w.l.Get(KRevoke, id).Env.Sigs) != maxSigs {
		t.Error("the real signature is dropped")
	}
	if !w.l.Matters(all, w.admin.Public()) || w.l.Matters(all, NewKey().Public()) {
		t.Error("Matters")
	}
}

func TestJunkTouches(t *testing.T) {
	st := &State{Authority: &Authority{Admins: []Admin{{SecurityKeys: []policy.SecurityKey{{ID: "k1"}}}}}}
	if len(st.hwKeys("k1")) != 1 || st.hwKeys("k2") != nil {
		t.Error("hwKeys")
	}
	e := &Envelope{}
	for i, id := range []string{"k1", "k1", "k2"} {
		e.Sigs = append(e.Sigs, Sig{Key: hwPrefix + id, Sig: []byte{byte(i)}})
	}
	if sameSig(e.Sigs[0], e.Sigs[1]) || !sameSig(e.Sigs[0], e.Sigs[0]) || !sameSig(Sig{Key: "a", Sig: []byte{1}}, Sig{Key: "a", Sig: []byte{2}}) {
		t.Error("sameSig")
	}
}

func TestAdminTakesRevocationID(t *testing.T) {
	w := newWorld(t)
	bot := w.node("agent", "bot", "alice@x.test", nil, nil)
	m := w.node("human", "m", "mallory@x.test", nil, nil)
	id := NewID()
	f, _ := Sign(w.net, KRevoke, Revocation{ID: id, Kind: "agent", Target: "zzz", At: time.Now()}, m.approve)
	real, _ := Sign(w.net, KRevoke, Revocation{ID: id, Kind: "agent", Target: "bot", At: time.Now()}, w.admin)
	w.put(f)
	if w.put(real); w.l.State().LiveNode(bot.ID) != nil {
		t.Error("a member's statement under the same id keeps an admin's out")
	}
}

// A server chooses the revision of what it sends.
func TestUsedTokenStaysWithItsNode(t *testing.T) {
	w := newWorld(t)
	g := w.node("gateway", "gw", "", []string{"tag:gw"}, nil)
	nk := NewKey()
	n := *g.Node
	n.ID, n.SignKey, n.WGKey = NodeID(nk.Public()), nk.Public(), b64.EncodeToString(NewKey().Seed())
	n.IP4, n.IP6 = OldAddrs.Pick(n.ID, 0), NodeIP6(w.net, n.ID)
	e, _ := Sign(w.net, KNode, n, g.del, nk)
	w.l.Put(&Item{Kind: KNode, ID: n.ID, Rev: 1, Env: e})
	check := func(l *Ledger) {
		t.Helper()
		if st := l.State(); st.LiveNode(g.ID) == nil || st.LiveNode(n.ID) != nil {
			t.Error("a later node takes the token over", st.Problems)
		}
	}
	check(w.l)
	p := t.TempDir() + "/l"
	if err := w.l.Save(p); err != nil {
		t.Fatal(err)
	}
	l := NewLedger(w.net)
	if err := l.Load(p); err != nil {
		t.Fatal(err)
	}
	check(l)
}

func TestNewAdminsKeepThePolicy(t *testing.T) {
	w := newWorld(t)
	b, c := NewKey(), NewKey()
	next := Authority{Name: "t", Epoch: 1, Prev: w.l.State().AuthHash, Threshold: 2, Admins: []Admin{{Name: "a", Key: w.admin.Public()}, {Name: "b", Key: b.Public()}, {Name: "c", Key: c.Public()}}}
	e, _ := Sign(w.net, KAuthority, next, w.admin)
	w.put(e)
	w.policy(5, w.admin, b)
	w.policy(6, b, c)
	st := w.l.State()
	if st.Policy.Epoch != 6 || st.Unread != "" {
		t.Fatal(st.Policy.Epoch, st.Unread)
	}
	next.Epoch, next.Prev, next.Admins, next.PolicyMin = 2, st.AuthHash, next.Admins[:2], 6
	e, _ = Sign(w.net, KAuthority, next, w.admin, b)
	w.put(e) // the signature of a on policy 6 is left out
	if st = w.l.State(); st.Unread == "" {
		t.Errorf("policy %d is back in force", st.Policy.Epoch)
	}
	w.policy(6, w.admin, b, c)
	if st = w.l.State(); st.Unread != "" || st.Policy.Epoch != 6 {
		t.Error("the right policy isn't taken", st.Unread)
	}
}

func TestOldRequests(t *testing.T) {
	w := newWorld(t)
	bot := w.node("agent", "bot", "alice@x.test", nil, nil)
	for _, x := range []struct {
		age, window time.Duration
		ok          bool
	}{{0, time.Hour, true}, {61 * time.Minute, time.Hour, false}, {0, 100000 * time.Hour, false}} {
		e, _ := Sign(w.net, KRequest, Request{ID: NewID(), Node: bot.ID, Resource: "orders", Action: "db:write", Window: x.window, Created: time.Now().Add(-x.age)}, bot.key)
		if err := w.l.Check(e); (err == nil) != x.ok {
			t.Error(x, err)
		}
	}
}

func TestOneSpellingOfAKey(t *testing.T) {
	w := newWorld(t)
	v := w.node("human", "v", "v@x.test", nil, nil)
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	twin := v.WGKey[:42] + string(alphabet[strings.IndexByte(alphabet, v.WGKey[42])^1])
	x, _ := b64.DecodeString(v.WGKey)
	if y, _ := b64.DecodeString(twin); !slices.Equal(x, y) {
		t.Fatal("not the same key")
	}
	m := w.node("human", "m", "m@x.test", nil, func(_ *Delegation, n *Node) { n.WGKey = twin })
	if st := w.l.State(); st.LiveNode(v.ID) == nil || st.LiveNode(m.ID) != nil {
		t.Error("two nodes have the same key", st.Problems)
	}
}

// Nothing stays in memory of what was only looked at.
func TestRefusedLeavesNothing(t *testing.T) {
	w := newWorld(t)
	bot := w.node("agent", "bot", "owner@x.test", nil, nil)
	w.l.State()
	parsed, sigs := len(w.l.parsed), len(w.l.sigOK)
	for range 5 {
		e, _ := Sign(w.net, KRequest, &Request{ID: NewID(), Node: bot.ID, Resource: "r", Action: "a", Created: time.Now().Add(-time.Hour), Window: time.Hour}, bot.key)
		if w.l.Check(e) == nil || !w.l.Backed(e) {
			t.Fatal("a request from an hour ago")
		}
	}
	if len(w.l.parsed) != parsed || len(w.l.sigOK) != sigs {
		t.Error("kept:", len(w.l.parsed)-parsed, len(w.l.sigOK)-sigs)
	}
}
