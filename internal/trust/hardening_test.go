package trust

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/adamdekan/lockdown/internal/policy"
)

// Every test here started as an attack that worked, see docs/security.md.

func (w *world) check(kind string, v any, k ...*Key) error {
	e, err := Sign(w.net, kind, v, k...)
	if err != nil {
		w.t.Fatal(err)
	}
	return w.l.Check(e)
}

func TestNobodySpeaksForAnotherNode(t *testing.T) {
	w := newWorld(t)
	gw := w.node("gateway", "gw", "", []string{"tag:gw"}, nil)
	bot := w.node("agent", "bot", "alice@x.test", nil, nil)
	real := Presence{Node: gw.ID, Disco: "real", At: time.Now()}
	e, _ := Sign(w.net, KPresence, real, gw.key)
	if w.l.Check(e) != nil || w.put(e) != nil {
		t.Fatal("honest presence refused")
	}
	for _, kind := range []string{KPresence, KSSO} {
		fake, _ := Sign(w.net, kind, Presence{Node: gw.ID, Disco: "fake", At: time.Now().AddDate(10, 0, 0)}, bot.key)
		if w.l.Check(fake) == nil {
			t.Errorf("the server accepts a forged %s", kind)
		}
		w.put(fake) // a hostile server delivers it anyway
	}
	if p := w.l.State().Presence[gw.ID]; p == nil || p.Disco != "real" {
		t.Error("an agent pushed the gateway off the network")
	}
	if w.check(KPresence, Presence{Node: gw.ID, At: time.Now().Add(time.Hour)}, gw.key) == nil {
		t.Error("a presence from the future would block all later ones")
	}
}

func TestEachKindHasItsSigner(t *testing.T) {
	w := newWorld(t)
	alice := w.node("human", "alice", "alice@x.test", nil, nil)
	bot := w.node("agent", "bot", "alice@x.test", nil, nil)
	gx := w.node("gateway", "gx", "", []string{"tag:other"}, nil)
	now := time.Now()
	req := w.request(alice, "db:write", "")
	hash := w.l.Get(KRequest, req.ID).Env.Hash()
	for name, x := range map[string]struct {
		kind string
		v    any
		k    *Key
	}{
		"a secret version by an agent":     {KSecret, Secret{Name: "pg", Version: 1, State: "active", By: bot.ID, Created: now}, bot.key},
		"a secret by a gateway elsewhere":  {KSecret, Secret{Name: "pg", Version: 1, State: "active", By: gx.ID, Created: now}, gx.key},
		"a task by the agent itself":       {KTask, Task{ID: NewID(), Agent: "bot", Node: alice.ID, Resources: []string{"orders"}, Created: now, NotAfter: now.Add(time.Hour)}, bot.key},
		"an approval with the device key":  {KApproval, Approval{ID: NewID(), Request: req.ID, RequestHash: hash, Approve: true, Node: alice.ID, Created: now, NotAfter: now.Add(time.Hour)}, alice.key},
		"a request in someone else's name": {KRequest, Request{ID: NewID(), Node: alice.ID, Resource: "orders", Action: "db:write", Created: now}, bot.key},
		"a key offer for someone else":     {KKeyOffer, KeyOffer{ID: NewID(), Node: alice.ID, Created: now}, bot.key},
	} {
		if w.check(x.kind, x.v, x.k) == nil {
			t.Errorf("the server accepts %s", name)
		}
	}
}

// A requester must not be able to have one thing read and another approved.
func TestOnlyTheGatewayDescribesAnOperation(t *testing.T) {
	w := newWorld(t)
	alice := w.node("human", "alice", "alice@x.test", nil, nil)
	bot := w.node("agent", "bot", "alice@x.test", nil, nil)
	gw := w.node("gateway", "gw", "", []string{"tag:gw"}, nil)
	gx := w.node("gateway", "gx", "", []string{"tag:other"}, nil)
	try := func(via string, k *Key) bool {
		r := &Request{ID: NewID(), Node: bot.ID, Resource: "orders", Action: "db:write", Op: "drop-everything", Window: time.Hour, Created: time.Now(), Via: via}
		e, _ := Sign(w.net, KRequest, r, k)
		w.put(e)
		w.approve(r, alice, alice.approve, true)
		return w.l.State().Granted(bot.Node, "orders", "db:write", "drop-everything", time.Now()) != nil
	}
	if try("", bot.key) {
		t.Error("the agent described its own operation")
	}
	if try(gx.ID, gx.key) {
		t.Error("a gateway that doesn't serve the resource described the operation")
	}
	if !try(gw.ID, gw.key) {
		t.Error("the right gateway is refused")
	}
}

func TestAgentHoldsNoApprovalKey(t *testing.T) {
	w := newWorld(t)
	alice := w.node("human", "alice", "alice@x.test", nil, nil)
	bot := w.node("agent", "bot", "alice@x.test", nil, func(_ *Delegation, n *Node) { n.ApproveKey = alice.ApproveKey })
	if w.l.State().LiveNode(bot.ID) != nil {
		t.Fatal("an agent enrolled with an approval key")
	}
	k := NewKey()
	w.node("agent", "bot2", "alice@x.test", nil, func(_ *Delegation, n *Node) { n.ApproveKey = k.Public() })
	e, _ := Sign(w.net, KRevoke, Revocation{ID: NewID(), Kind: "user", Target: "alice@x.test", At: time.Now()}, k)
	w.put(e)
	if w.l.State().LiveNode(alice.ID) == nil {
		t.Error("an agent revoked its own sponsor")
	}
}

func TestCopiedApprovalKeyDoesNotBlockTheKillSwitch(t *testing.T) {
	for range 20 { // the old code depended on map order
		w := newWorld(t)
		alice := w.node("human", "alice", "Alice@x.test", nil, nil)
		for _, n := range []string{"m1", "m2", "m3"} {
			w.node("human", n, "mallory@x.test", nil, func(_ *Delegation, n *Node) { n.ApproveKey = alice.ApproveKey })
		}
		bot := w.node("agent", "bot", "alice@x.test", nil, nil)
		e, _ := Sign(w.net, KRevoke, Revocation{ID: NewID(), Kind: "agent", Target: "bot", At: time.Now()}, alice.approve)
		w.put(e)
		if w.l.State().LiveNode(bot.ID) != nil {
			t.Fatal("the kill switch did nothing")
		}
	}
}

func TestRevokedPersonCannotUseALeftoverToken(t *testing.T) {
	w := newWorld(t)
	past := time.Now().Add(-time.Hour)
	revoked := time.Now().Add(-30 * time.Minute)
	e, _ := Sign(w.net, KRevoke, Revocation{ID: NewID(), Kind: "user", Target: "alice@x.test", At: revoked}, w.admin)
	w.put(e)
	old := func(d *Delegation, _ *Node) { d.NotBefore, d.NodeTTL = past, 3*time.Hour }
	if n := w.node("human", "late", "alice@x.test", nil, old); w.l.State().LiveNode(n.ID) != nil {
		t.Error("a token from before the revocation still works")
	} else if w.l.State().Dead["delegation/"+n.Delegation] == "" {
		t.Error("the token isn't shown as dead")
	}
	if n := w.node("human", "again", "alice@x.test", nil, nil); w.l.State().LiveNode(n.ID) == nil {
		t.Error("a new invitation doesn't work")
	}
	if n := w.node("human", "other", "bob@x.test", nil, old); w.l.State().LiveNode(n.ID) == nil {
		t.Error("someone else was hit")
	}
}

// Whoever delivers statements must not be able to block a real one.
func TestJunkFirstDoesNotBlock(t *testing.T) {
	w := newWorld(t)
	bot := w.node("agent", "bot", "alice@x.test", nil, nil)
	stranger := NewKey()

	r := Revocation{ID: NewID(), Kind: "agent", Target: "bot", At: time.Now()}
	junk := r
	junk.Target = "nobody"
	e, _ := Sign(w.net, KRevoke, junk, stranger)
	w.put(e)
	real, _ := Sign(w.net, KRevoke, r, w.admin)
	if err := w.l.Check(real); err != nil {
		t.Error(err)
	}
	w.put(real)
	if w.l.State().LiveNode(bot.ID) != nil {
		t.Error("a bogus statement under the same id blocked the revocation")
	}
	if w.put(e) == nil {
		t.Error("the bogus one came back")
	}

	// The same statement with a broken signature under the right key.
	bot2 := w.node("agent", "bot2", "alice@x.test", nil, nil)
	real, _ = Sign(w.net, KRevoke, Revocation{ID: NewID(), Kind: "agent", Target: "bot2", At: time.Now()}, w.admin)
	bad := *real
	bad.Sigs = []Sig{{Key: w.admin.Public(), Sig: make([]byte, 64)}}
	w.put(&bad)
	w.put(real)
	if w.l.State().LiveNode(bot2.ID) != nil {
		t.Error("a broken signature blocked the good one")
	}

	// The next policy has a number anyone can guess.
	d := policy.Doc{Epoch: 2, Cedar: "permit(principal, action, resource);"}
	b, _ := json.Marshal(d)
	w.put(&Envelope{Kind: KPolicy, Payload: b})
	w.policy(2)
	if p := w.l.State().Policy; p.Epoch != 2 || p.Cedar != cedarText {
		t.Error("a bogus policy blocked the real one")
	}
}

func TestRequestFlood(t *testing.T) {
	w := newWorld(t)
	bot := w.node("agent", "bot", "alice@x.test", nil, nil)
	r := Request{Node: bot.ID, Resource: "orders", Action: "db:write", Created: time.Now()}
	for i := range MaxOpenRequests + 1 {
		r.ID = NewID()
		e, _ := Sign(w.net, KRequest, r, bot.key)
		if err := w.l.Check(e); (err != nil) != (i == MaxOpenRequests) {
			t.Fatalf("request %d: %v", i, err)
		}
		w.put(e)
	}
}

func TestPrintable(t *testing.T) {
	for _, r := range []rune{0x1b, 0x7f, 0x9b, 0xad, 0x61c, 0x180e, 0x200b, 0x200e, 0x202e, 0x2028, 0x2060, 0x2066, 0x3164, 0xfe0f, 0xfeff, 0xe0041} {
		if s := Printable("a" + string(r) + "b"); s != "a\ufffdb" {
			t.Errorf("%U passes: %q", r, s)
		}
	}
	if s := "DELETE\n  Größe 数量 'x' €"; Printable(s) != s {
		t.Error("changed ordinary text")
	}
}

func TestRevocableTellsTheTruth(t *testing.T) {
	w := newWorld(t)
	a := w.node("human", "alice-pc", "alice@x.test", nil, nil)
	w.node("agent", "bot", "alice@x.test", nil, nil)
	st := w.l.State()
	for _, x := range []struct {
		kind, target, user string
		ok                 bool
	}{
		{"node", a.ID, "", true}, {"node", a.ID, "Alice@x.test", true}, {"node", a.ID, "bob@x.test", false},
		{"agent", "bot", "alice@x.test", true}, {"agent", "bto", "", false}, {"user", "ALICE@x.test", "", true},
		{"user", "alise@x.test", "", false}, {"delegation", a.Delegation, "", true}, {"task", "x", "", false}, {"agent", "alice-pc", "", false},
	} {
		if err := st.Revocable(x.kind, x.target, x.user); (err == nil) != x.ok {
			t.Errorf("%+v: %v", x, err)
		}
	}
}

// What a newer version wrote must never leave the rules before it in force.
func TestUnreadableRulesCloseTheNode(t *testing.T) {
	w := newWorld(t)
	bob := w.node("human", "bob-pc", "bob@x.test", nil, nil)
	allowed := func() policy.Outcome {
		st := w.l.State()
		return st.Engine.Decide(st.Principal(bob.Node), "db:read", st.Engine.TargetFor(st.Policy.Resource("orders")), policy.Facts{Approved: true}).Outcome
	}
	newer := func(epoch int64, k *Key) {
		e, _ := Sign(w.net, KPolicy, map[string]any{"epoch": epoch, "cedar": cedarText, "a_later_restriction": true}, k)
		w.put(e)
	}
	newer(2, NewKey())
	if st := w.l.State(); st.Unread != "" || allowed() != policy.Allow {
		t.Fatal("a policy without a quorum had an effect")
	}
	newer(3, w.admin)
	st := w.l.State()
	if st.Unread == "" || allowed() != policy.Deny {
		t.Fatal("the policy before is still enforced")
	}
	if v, _, err := st.Engine.Survey(st.Principal(bob.Node), "db:read", st.Engine.TargetFor(st.Policy.Resource("orders")), policy.Facts{}); err != nil || v.Outcome != policy.Deny {
		t.Fatal("the overview shows access that isn't there: ", v, err)
	}
	if st.Policy == nil || st.Auditor(bob.Node) {
		t.Fatal("addresses must stay known, the audit log must not stay open")
	}
	path := t.TempDir() + "/ledger"
	if err := w.l.Save(path); err != nil {
		t.Fatal(err)
	}
	again := NewLedger(w.net)
	if err := again.Load(path); err != nil || again.State().Unread == "" {
		t.Fatal("a restart opened it again: ", err)
	}
	w.policy(4)
	if w.l.State().Unread != "" || allowed() != policy.Allow {
		t.Fatal("a readable policy doesn't open it again")
	}
	e, _ := Sign(w.net, KAuthority, map[string]any{"epoch": 1, "threshold": "a new form"}, w.admin)
	w.put(e)
	if w.l.State().Unread == "" || allowed() != policy.Deny {
		t.Fatal("admins may have been removed, but the old ones still count")
	}
}
