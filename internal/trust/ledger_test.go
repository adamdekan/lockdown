package trust

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/adamdekan/lockdown/internal/policy"
)

const cedarText = `
@id("sre-db") permit(principal in Group::"sre", action in Action::"db", resource == Resource::"orders") when { context.approved };
@id("bot-db") permit(principal == Agent::"bot", action == Action::"db:read", resource == Resource::"orders") when { context.task };
@id("bot-sponsor") permit(principal in Group::"sre", action == Action::"db:read", resource == Resource::"orders") when { context.on_behalf };
`

type world struct {
	t     *testing.T
	l     *Ledger
	net   string
	admin *Key
	rev   int64
	count int // approvals needed
	keys  []policy.SecurityKey
	hw    bool // approvals need a security key
	phone []policy.Phone
	dir   []string // tags that may pass on leavers
	gw    *tnode
}

func newWorld(t *testing.T) *world {
	w := &world{t: t, admin: NewKey()}
	g := Authority{Name: "t", Threshold: 1, Admins: []Admin{{Name: "root", Key: w.admin.Public()}}, Nonce: NewID()}
	env, _ := Sign("", KGenesis, g)
	w.net = NetID(env)
	env.AddSig(w.net, w.admin)
	w.l = NewLedger(w.net)
	w.put(env)
	w.policy(1)
	return w
}

func (w *world) put(e *Envelope) error {
	id, err := ItemID(e)
	if err != nil {
		w.t.Fatal(err)
	}
	w.rev++
	return w.l.Put(&Item{Kind: e.Kind, ID: id, Rev: w.rev, Env: e})
}

func (w *world) policy(epoch int64, keys ...*Key) {
	if keys == nil {
		keys = []*Key{w.admin}
	}
	d := &policy.Doc{Epoch: epoch, SecurityKeys: w.keys, Phones: w.phone, Directory: w.dir, Auditors: []policy.Auditor{{User: "a"}}, Cedar: cedarText, Groups: map[string][]string{"sre": {"alice@x.test", "bob@x.test", "dora@x.test"}},
		Resources: []*policy.Resource{{Name: "orders", Type: "postgres", Gateway: "tag:gw", Upstream: "db:5432", Database: "o", Secret: "pg",
			Profiles: map[string]policy.Profile{"read": {}}, TLS: policy.TLS{Mode: "off"}, Approval: policy.Approval{By: []string{"group:sre"}, Count: w.count, SecurityKey: w.hw}}},
		Secrets: []*policy.Secret{{Name: "pg", Kind: "postgres", Gateway: "tag:gw", Resource: "orders"}}}
	d.AssignVIPs(nil, OldAddrs.VIPs, func(s string) netip.Addr { return VIP6(w.net, s) })
	e, err := Sign(w.net, KPolicy, d, keys...)
	if err != nil {
		w.t.Fatal(err)
	}
	w.put(e)
}

type tnode struct {
	*Node
	key, approve, del *Key
}

func (w *world) node(kind, name, user string, tags []string, mut func(*Delegation, *Node)) *tnode {
	dk, nk, ak := NewKey(), NewKey(), NewKey()
	now := time.Now()
	d := &Delegation{ID: NewID(), Key: dk.Public(), Kind: kind, User: user, Tags: tags, MaxUses: 1, NodeTTL: time.Hour, NotBefore: now, NotAfter: now.Add(time.Hour)}
	id := NodeID(nk.Public())
	n := &Node{ID: id, Name: name, Kind: kind, User: user, Tags: tags, SignKey: nk.Public(), WGKey: b64.EncodeToString(NewKey().Seed()),
		IP4: OldAddrs.Pick(id, 0), IP6: NodeIP6(w.net, id), Delegation: d.ID, NotBefore: now, NotAfter: now.Add(time.Hour)}
	if kind == "human" {
		n.ApproveKey = ak.Public()
	}
	for i := 1; OldAddrs.VIPs.Contains(n.IP4); i++ { // as enrollment does
		n.IP4 = OldAddrs.Pick(id, i)
	}
	if mut != nil {
		mut(d, n)
	}
	de, _ := Sign(w.net, KDelegation, d, w.admin)
	w.put(de)
	ne, _ := Sign(w.net, KNode, n, dk, nk)
	w.put(ne)
	return &tnode{n, nk, ak, dk}
}

func TestNodeClaims(t *testing.T) {
	w := newWorld(t)
	ok := w.node("human", "alice-pc", "alice@x.test", nil, nil)
	if w.l.State().LiveNode(ok.ID) == nil {
		t.Fatalf("honest node rejected: %v", w.l.State().Problems)
	}
	cases := map[string]func(*Delegation, *Node){
		"extra tag":       func(d *Delegation, n *Node) { n.Tags = []string{"tag:gw"} },
		"other user":      func(d *Delegation, n *Node) { n.User = "root@x.test" },
		"kind upgrade":    func(d *Delegation, n *Node) { n.Kind = "gateway" },
		"stolen address":  func(d *Delegation, n *Node) { n.IP6 = ok.IP6 },
		"vip address":     func(d *Delegation, n *Node) { n.IP4 = netip.MustParseAddr("100.127.0.1") },
		"longer lifetime": func(d *Delegation, n *Node) { n.NotAfter = n.NotAfter.Add(time.Hour) },
		"name pattern":    func(d *Delegation, n *Node) { d.Name = "pc-*" },
		"wrong id":        func(d *Delegation, n *Node) { n.ID = ok.ID },
		"stolen wg key":   func(d *Delegation, n *Node) { n.WGKey = ok.WGKey },
	}
	for name, mut := range cases {
		b := w.node("human", "mallory", "m@x.test", nil, mut)
		st := w.l.State()
		if n := st.LiveNode(b.ID); n != nil && n.Name == "mallory" {
			t.Errorf("%s: accepted", name)
		}
	}
	if w.l.State().ByWG(ok.WGKey) == nil || w.l.State().ByIP(ok.IP6) == nil {
		t.Error("the attacks took the honest node down")
	}
}

func TestForgedStatements(t *testing.T) {
	w := newWorld(t)
	evil := NewKey()
	h := w.l.State().PolicyHash
	w.policy(2, evil)
	if w.l.State().PolicyHash != h {
		t.Error("policy signed by a stranger took effect")
	}
	// A statement signed for another network must not verify here.
	other := newWorld(t)
	d := Delegation{ID: "x", Key: evil.Public(), Kind: "human", User: "a@x.test"}
	e, _ := Sign(other.net, KDelegation, d, w.admin)
	w.put(e)
	if w.l.State().Delegations["x"] != nil {
		t.Error("cross network replay accepted")
	}
	// Older epochs never replace newer ones.
	w2 := newWorld(t)
	w2.policy(5)
	h = w2.l.State().PolicyHash
	w2.policy(3)
	if w2.l.State().PolicyHash != h {
		t.Error("policy rollback")
	}
}

func TestQuorum(t *testing.T) {
	w := newWorld(t)
	a2, a3 := NewKey(), NewKey()
	st := w.l.State()
	na := Authority{Name: "t", Epoch: 1, Prev: st.AuthHash, Threshold: 2, Admins: []Admin{{Key: w.admin.Public()}, {Key: a2.Public()}, {Key: a3.Public()}}}
	e, _ := Sign(w.net, KAuthority, na, w.admin)
	w.put(e)
	h := w.l.State().PolicyHash
	w.policy(2) // a single signature is no longer enough
	if w.l.State().Policy != nil && w.l.State().Policy.Epoch == 2 {
		t.Fatal("policy accepted without quorum")
	}
	w.policy(3, w.admin, w.admin)
	if s := w.l.State(); s.Policy != nil && s.PolicyHash != h {
		t.Fatal("one admin counted twice")
	}
	w.policy(4, w.admin, a3)
	if s := w.l.State(); s.Policy == nil || s.Policy.Epoch != 4 {
		t.Fatal("quorum policy rejected")
	}
	g := w.node("gateway", "gw", "", []string{"tag:gw"}, nil) // token signed by one admin
	if w.l.State().LiveNode(g.ID) != nil {
		t.Error("gateway enrolled without quorum")
	}
}

func (w *world) request(n *tnode, action, op string) *Request {
	r := &Request{ID: NewID(), Node: n.ID, Resource: "orders", Action: action, Op: op, Window: time.Hour, Created: time.Now()}
	by := n.key
	if op != "" { // only a gateway can say what an operation is
		if w.gw == nil {
			w.gw = w.node("gateway", "gw-ops", "", []string{"tag:gw"}, nil)
		}
		r.Via, by = w.gw.ID, w.gw.key
	}
	e, _ := Sign(w.net, KRequest, r, by)
	w.put(e)
	return r
}

func (w *world) approve(r *Request, by *tnode, key *Key, yes bool) {
	h := w.l.Get(KRequest, r.ID).Env.Hash()
	a := &Approval{ID: NewID(), Request: r.ID, RequestHash: h, Approve: yes, Node: by.ID, Created: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	e, _ := Sign(w.net, KApproval, a, key)
	w.put(e)
}

func TestApprovals(t *testing.T) {
	w := newWorld(t)
	alice := w.node("human", "alice", "alice@x.test", nil, nil)
	bob := w.node("human", "bob", "bob@x.test", nil, nil)
	carol := w.node("human", "carol", "carol@x.test", nil, nil)
	bot := w.node("agent", "bot", "alice@x.test", nil, nil)
	granted := func(n *tnode, action, op string) bool {
		return w.l.State().Granted(n.Node, "orders", action, op, time.Now()) != nil
	}
	r := w.request(alice, "db:write", "")
	w.approve(r, alice, alice.approve, true)
	if granted(alice, "db:write", "") {
		t.Fatal("self approval")
	}
	w.approve(r, carol, carol.approve, true)
	if granted(alice, "db:write", "") {
		t.Fatal("approval by someone outside the approver group")
	}
	w.approve(r, bob, bob.key, true)
	if granted(alice, "db:write", "") {
		t.Fatal("device key alone must not approve")
	}
	w.approve(r, bob, bot.key, true)
	if granted(alice, "db:write", "") {
		t.Fatal("agent forged an approval")
	}
	w.approve(r, bob, bob.approve, true)
	if !granted(alice, "db:write", "") {
		t.Fatal("valid approval ignored")
	}
	if granted(alice, "db:read", "") || granted(alice, "db:write", "other-op") || granted(bot, "db:write", "") {
		t.Fatal("approval leaked to another action, operation or principal")
	}
	r2 := w.request(bot, "db:write", "op1")
	w.approve(r2, alice, alice.approve, true)
	if !granted(bot, "db:write", "op1") {
		t.Fatal("sponsor may approve its agent by default")
	}
	w.approve(r2, bob, bob.approve, false)
	if granted(bot, "db:write", "op1") {
		t.Fatal("an explicit denial must win")
	}
}

func TestSeveralApprovers(t *testing.T) {
	w := newWorld(t)
	w.count = 2
	w.policy(2)
	alice := w.node("human", "alice", "alice@x.test", nil, nil)
	bob := w.node("human", "bob", "bob@x.test", nil, nil)
	bob2 := w.node("human", "bob-phone", "bob@x.test", nil, nil)
	dora := w.node("human", "dora", "dora@x.test", nil, nil)
	r := w.request(alice, "db:write", "")
	granted := func() bool { return w.l.State().Granted(alice.Node, "orders", "db:write", "", time.Now()) != nil }
	w.approve(r, bob, bob.approve, true)
	w.approve(r, bob2, bob2.approve, true)
	if granted() {
		t.Fatal("one person with two devices counted twice")
	}
	w.approve(r, dora, dora.approve, true)
	if !granted() {
		t.Fatal("two people approved")
	}
}

func TestTaskRevocationAndIntersection(t *testing.T) {
	w := newWorld(t)
	alice := w.node("human", "alice", "alice@x.test", nil, nil)
	bob := w.node("human", "bob", "bob@x.test", nil, nil)
	bot := w.node("agent", "bot", "alice@x.test", nil, nil)
	task := func(by *tnode, key *Key) string {
		tk := &Task{ID: NewID(), Agent: "bot", Node: by.ID, Purpose: "p", Resources: []string{"orders"}, Created: time.Now(), NotAfter: time.Now().Add(time.Hour)}
		e, _ := Sign(w.net, KTask, tk, key)
		w.put(e)
		return tk.ID
	}
	active := func() bool { return w.l.State().ActiveTask(bot.Node, "orders", time.Now()) != nil }
	task(bob, bob.approve)
	task(alice, alice.key)
	task(alice, bot.key)
	if active() {
		t.Fatal("task by someone other than the sponsor's approval key")
	}
	id := task(alice, alice.approve)
	if !active() {
		t.Fatal("valid task ignored")
	}
	st := w.l.State()
	tgt := st.Engine.TargetFor(st.Policy.Resource("orders"))
	if v := st.Engine.Decide(st.Principal(bot.Node), "db:read", tgt, policy.Facts{Task: true}); v.Outcome != policy.Allow {
		t.Fatalf("agent with task: %+v", v)
	}
	p := st.Principal(bot.Node)
	p.User = "nobody@x.test"
	if v := st.Engine.Decide(p, "db:read", tgt, policy.Facts{Task: true}); v.Outcome != policy.Deny || !strings.Contains(strings.Join(v.Policies, ","), "sponsor-lacks-access") {
		t.Fatalf("agent exceeded its sponsor: %+v", v)
	}
	revoke := func(kind, target string, k *Key) {
		e, _ := Sign(w.net, KRevoke, Revocation{ID: NewID(), Kind: kind, Target: target, At: time.Now()}, k)
		w.put(e)
	}
	revoke("agent", "bot", bob.approve)
	revoke("node", bot.ID, bot.key)
	if w.l.State().LiveNode(bot.ID) == nil {
		t.Fatal("revoked by someone without the right")
	}
	revoke("task", id, alice.approve)
	if active() {
		t.Fatal("task survived revocation")
	}
	revoke("agent", "bot", alice.approve)
	if w.l.State().LiveNode(bot.ID) != nil {
		t.Fatal("kill switch did not work")
	}
}

func TestSecretAuthorship(t *testing.T) {
	w := newWorld(t)
	alice := w.node("human", "alice", "alice@x.test", nil, nil)
	gw := w.node("gateway", "gw", "", []string{"tag:gw"}, nil)
	gx := w.node("gateway", "gx", "", []string{"tag:other"}, nil)
	put := func(v int64, by string, k *Key) {
		e, _ := Sign(w.net, KSecret, Secret{Name: "pg", Version: v, State: "active", By: by, Created: time.Now()}, k)
		w.put(e)
	}
	put(3, alice.ID, alice.key)
	put(4, gx.ID, gx.key)
	put(5, gw.ID, alice.key)
	if s := w.l.State().ActiveSecret("pg"); s != nil {
		t.Fatalf("secret written by the wrong party: %+v", s)
	}
	put(1, w.admin.Public(), w.admin)
	put(2, gw.ID, gw.key)
	if s := w.l.State().ActiveSecret("pg"); s == nil || s.Version != 2 {
		t.Fatal("rotation by the gateway ignored")
	}
}

func TestEvaluationErrorDenies(t *testing.T) {
	d := &policy.Doc{Cedar: `permit(principal, action, resource); @id("f") forbid(principal, action, resource) when { context.nope == 1 };`}
	en, err := policy.Compile(d)
	if err != nil {
		t.Fatal(err)
	}
	if v := en.Decide(policy.Principal{Kind: "human", User: "a"}, "x", policy.Target{Type: "Resource", Name: "r"}, policy.Facts{}); v.Outcome != policy.Deny {
		t.Fatal("broken forbid failed open")
	}
}

func TestJobsEndTheirOwnIdentityOnly(t *testing.T) {
	w := newWorld(t)
	any := func(d *Delegation, n *Node) { d.MaxUses = 0 }
	a, b, c := w.node("agent", "ci-1", "alice@x.test", nil, any), w.node("agent", "ci-2", "alice@x.test", nil, any), w.node("agent", "bot", "alice@x.test", nil, nil)
	h := w.node("human", "pc", "bob@x.test", nil, func(d *Delegation, n *Node) { d.MaxUses = 0 })
	end := func(target *tnode, k *Key) error {
		e, _ := Sign(w.net, KRevoke, Revocation{ID: NewID(), Kind: "node", Target: target.ID, At: time.Now()}, k)
		err := w.l.Check(e)
		w.put(e)
		return err
	}
	live := func(n *tnode) bool { return w.l.State().LiveNode(n.ID) != nil }
	if end(b, a.key) == nil || end(b, a.del) == nil || end(c, c.key) == nil || end(c, c.del) == nil || end(h, h.key) == nil || end(h, h.del) == nil {
		t.Error("the server takes it from somebody else, or for an identity that isn't short-lived")
	}
	if !live(a) || !live(b) || !live(c) || !live(h) {
		t.Fatal("ended by a key that has no right to")
	}
	if err := end(a, a.key); err != nil || live(a) {
		t.Error("a job can't end its own identity: ", err)
	}
	if err := end(b, b.del); err != nil || live(b) {
		t.Error("the join service can't end it: ", err)
	}
}

func TestServersCannotMakeNodesForget(t *testing.T) {
	w := newWorld(t)
	old := func(d *Delegation, n *Node) {
		d.MaxUses, d.NotBefore = 0, time.Now().Add(-50*time.Hour)
		n.NotBefore, n.NotAfter = d.NotBefore, d.NotBefore.Add(time.Hour)
	}
	gone, now, bot := w.node("agent", "ci-1", "alice@x.test", nil, old), w.node("agent", "ci-2", "alice@x.test", nil, func(d *Delegation, n *Node) { d.MaxUses = 0 }), w.node("agent", "bot", "alice@x.test", nil, nil)
	revs := map[string]string{}
	for _, n := range []*tnode{gone, now, bot} {
		r := Revocation{ID: NewID(), Kind: "node", Target: n.ID, At: time.Now()}
		e, _ := Sign(w.net, KRevoke, r, w.admin)
		w.put(e)
		revs[n.ID] = r.ID
	}
	for _, n := range []*tnode{now, bot, gone} {
		w.l.Put(&Item{Kind: KRevoke, ID: revs[n.ID], Deleted: true})
		w.l.Put(&Item{Kind: KNode, ID: n.ID, Deleted: true})
	}
	s := w.l.State()
	if s.Nodes[gone.ID] != nil {
		t.Error("the job of long ago is still there")
	}
	for _, n := range []*tnode{now, bot} {
		if s.Nodes[n.ID] == nil || s.LiveNode(n.ID) != nil {
			t.Error(n.Name, "was forgotten, or its revocation")
		}
	}
	if n := len(w.l.All(KRevoke)); n != 2 {
		t.Error("revocations: ", n)
	}
}
