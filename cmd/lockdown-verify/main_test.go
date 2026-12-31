package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/adamdekan/lockdown/internal/audit"
	"github.com/adamdekan/lockdown/internal/evidence"
	product "github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
)

// The tests make files with the product's own code. The program under test
// doesn't use any of it.

type member struct {
	*trust.Node
	key, approve *trust.Key
}

type world struct {
	t                     *testing.T
	net                   string
	admin                 *trust.Key
	led                   *trust.Ledger
	gw, alice, bob, agent *member
	task                  trust.Task
	log                   []*trust.Envelope
	recs                  map[string]string
	now                   time.Time
}

func (w *world) put(kind string, v any, keys ...*trust.Key) *trust.Envelope {
	w.t.Helper()
	e, err := trust.Sign(w.net, kind, v, keys...)
	if err != nil {
		w.t.Fatal(err)
	}
	w.add(e)
	return e
}

func (w *world) add(e *trust.Envelope) {
	w.t.Helper()
	id, err := trust.ItemID(e)
	if err == nil {
		err = w.led.Put(&trust.Item{Kind: e.Kind, ID: id, Env: e})
	}
	if err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) node(kind, name, user string, tags ...string) *member {
	dk, m := trust.NewKey(), &member{key: trust.NewKey()}
	id := trust.NodeID(m.key.Public())
	d := trust.Delegation{ID: trust.NewID(), Key: dk.Public(), Kind: kind, User: user, Tags: tags, MaxUses: 1, NodeTTL: 48 * time.Hour, NotBefore: w.now, NotAfter: w.now.Add(time.Hour)}
	n := &trust.Node{ID: id, Name: name, Kind: kind, User: user, Tags: tags, SignKey: m.key.Public(), WGKey: base64.RawURLEncoding.EncodeToString(trust.NewKey().Seed()),
		IP4: trust.OldAddrs.Pick(id, 0), IP6: trust.NodeIP6(w.net, id), Delegation: d.ID, NotBefore: w.now, NotAfter: w.now.Add(24 * time.Hour)}
	for i := 1; !trust.OldAddrs.ForNode(n.IP4); i++ {
		n.IP4 = trust.OldAddrs.Pick(id, i)
	}
	if kind == "human" {
		m.approve = trust.NewKey()
		n.ApproveKey = m.approve.Public()
	}
	m.Node = n
	w.put(trust.KDelegation, d, w.admin)
	w.put(trust.KNode, n, dk, m.key)
	return m
}

func newWorld(t *testing.T) *world {
	w := &world{t: t, admin: trust.NewKey(), recs: map[string]string{}, now: time.Now().Add(-10 * time.Minute)}
	g, _ := trust.Sign("", trust.KGenesis, trust.Authority{Name: "t", Threshold: 1, Admins: []trust.Admin{{Name: "root", Key: w.admin.Public()}}, Nonce: trust.NewID()})
	w.net = trust.NetID(g)
	g.AddSig(w.net, w.admin)
	w.led = trust.NewLedger(w.net)
	w.add(g)
	w.gw, w.alice, w.bob, w.agent = w.node("gateway", "gw1", "", "tag:gw"), w.node("human", "alice-pc", "alice@x.test"), w.node("human", "bob-pc", "bob@x.test"), w.node("agent", "bot", "alice@x.test")
	d := &product.Doc{Epoch: 1, Auditors: []product.Auditor{{User: "bob@x.test"}}, Groups: map[string][]string{"leads": {"bob@x.test"}}, Cedar: `permit(principal, action, resource);`, OfflineMax: product.Duration(time.Hour),
		Resources: []*product.Resource{
			{Name: "db", Type: "postgres", Gateway: "tag:gw", Upstream: "10.0.0.1:1", Port: 1, Approval: product.Approval{By: []string{"group:leads"}, Count: 1, PerRequest: true, NoSponsor: true, MaxWindow: product.Duration(time.Hour)}},
			{Name: "api", Type: "http", Gateway: "tag:gw", Upstream: "http://10.0.0.1:2", Port: 2},
		}}
	d.AssignVIPs(nil, trust.OldAddrs.VIPs, func(s string) netip.Addr { return trust.VIP6(w.net, s) })
	w.put(trust.KPolicy, d, w.admin)
	w.task = trust.Task{ID: "t1", Agent: "bot", Node: w.alice.ID, Purpose: "tidy up", Resources: []string{"db", "api"}, Created: w.now, NotAfter: w.now.Add(time.Hour), Limits: &trust.TaskLimits{Calls: 5}}
	w.put(trust.KTask, w.task, w.alice.approve)
	return w
}

func (w *world) event(e audit.Event) int64 {
	e.Emitter, e.Seq = w.gw.ID, int64(len(w.log)+1)
	if len(w.log) > 0 {
		e.Prev = w.log[len(w.log)-1].Hash()
	}
	if e.Time.IsZero() {
		e.Time = w.now.Add(time.Minute + time.Duration(e.Seq)*time.Second)
	}
	env, _ := trust.Sign(w.net, audit.Kind, e, w.gw.key)
	w.log = append(w.log, env)
	return e.Seq
}

func (w *world) of(typ, res, action string, detail map[string]string) audit.Event {
	detail["policy"] = "1"
	return audit.Event{Type: typ, Outcome: "allow", Principal: "agent:bot", User: w.agent.User, Node: w.agent.ID, Resource: res, Action: action, Task: "t1", Detail: detail}
}

type ask struct {
	req *trust.Envelope
	id  string
	sql string
}

func (w *world) ask(sql string) ask {
	id := trust.NewID()
	e, _ := trust.Sign(w.net, trust.KRequest, trust.Request{ID: id, Node: w.agent.ID, Resource: "db", Action: "db:write", Op: product.Digest("sql", "orders", "write", sql), Window: time.Hour, Created: w.now, Via: w.gw.ID}, w.gw.key)
	return ask{e, id, sql}
}

func (w *world) decide(by *member, yes bool, as ...ask) {
	a := trust.Approval{ID: trust.NewID(), Request: as[0].id, RequestHash: as[0].req.Hash(), Approve: yes, Node: by.ID, Created: w.now.Add(time.Second), NotAfter: w.now.Add(30 * time.Minute)}
	for _, x := range as {
		if len(as) > 1 {
			a.Plan = append(a.Plan, trust.PlanStep{Request: x.id, Hash: x.req.Hash()})
		}
	}
	w.put(trust.KApproval, a, by.approve)
}

// run is what a gateway writes when an approved statement runs. sql is what
// really ran.
func (w *world) run(a ask, sql string, change func(*audit.Event)) string {
	parts, _ := json.Marshal([][]byte{[]byte("sql"), []byte("orders"), []byte("write"), []byte(sql)})
	req, _ := json.Marshal(a.req)
	var text strings.Builder
	fmt.Fprintf(&text, "{\"salt\":%q,\"type\":\"postgres\"}\n", trust.NewID())
	for _, l := range [][2]string{{"request", string(req)}, {"op", string(parts)}, {"q", sql}, {"r", "UPDATE 1"}} {
		b, _ := json.Marshal([]any{0.1, l[0], l[1]})
		text.Write(append(b, '\n'))
	}
	h := sha256.Sum256([]byte(text.String()))
	ev := w.of("session.request", "db", "db:write", map[string]string{"request": a.id, "request_sha256": a.req.Hash(), "approved_by": "bob@x.test", "op_sha256": product.Digest("sql", "orders", "write", sql)})
	if change != nil {
		change(&ev)
	}
	w.event(ev)
	ev.Type, ev.Session, ev.Time = "session.start", w.gw.ID+"-"+trust.NewID(), time.Time{}
	w.event(ev)
	ev.Type, ev.Outcome, ev.Detail = "session.end", "", map[string]string{"reason": "closed", "rows": "0", "recording_chunks": "1", "recording_sha256": "x", "content_sha256": hex.EncodeToString(h[:])}
	w.event(ev)
	w.recs[ev.Session] = text.String()
	return ev.Session
}

func (w *world) file(whole bool) []byte {
	w.t.Helper()
	seal, body, err := evidence.Build(&evidence.Source{Ledger: w.led, Self: w.bob.Node, Logs: map[string][]*trust.Envelope{w.gw.ID: w.log}, Whole: whole,
		Recording: func(s string) ([]byte, error) { return []byte(w.recs[s]), nil }}, "t1")
	if err != nil {
		w.t.Fatal(err)
	}
	return w.seal(seal, body)
}

// seal signs as the person who makes the file.
func (w *world) seal(s *evidence.Seal, body []byte) []byte {
	h := sha256.Sum256(body)
	s.SHA256 = hex.EncodeToString(h[:])
	e, _ := trust.Sign(w.net, evidence.Kind, s, w.bob.key)
	b, _ := json.Marshal(e)
	return append(append(b, '\n'), body...)
}

// usual has a call, somebody else's event, an approved statement and a refusal.
func (w *world) usual() {
	w.event(audit.Event{Type: "flow", Outcome: "allow", Principal: "carol@x.test"})
	n := w.event(w.of("http.request", "api", "http:read", map[string]string{"call": "GET /orders"}))
	r := w.of("http.response", "api", "http:read", map[string]string{"status": "200", "answers": fmt.Sprint(n)})
	r.Outcome = ""
	w.event(r)
	w.event(audit.Event{Type: "flow", Outcome: "allow", Principal: "dave@x.test"})
	a := w.ask("update orders set x = 1")
	w.decide(w.bob, true, a)
	w.run(a, a.sql, nil)
	d := w.of("session.request", "db", "db:write", map[string]string{})
	d.Outcome = "deny"
	w.event(d)
}

func print(r *Report) string {
	var b bytes.Buffer
	r.Print(&b, true)
	return b.String()
}

func TestGoodFile(t *testing.T) {
	w := newWorld(t)
	w.usual()
	for _, whole := range []bool{false, true} {
		f := w.file(whole)
		r := Verify(f, w.net, -1)
		out := print(r)
		if len(r.Bad) > 0 {
			t.Fatal(out)
		}
		for _, want := range []string{"VALID\n", "alice@x.test gave it to agent bot", "GET /orders", "HTTP 200", "approved by bob@x.test", "update orders set x = 1", "REFUSED", "2 calls allowed within the task, 1 of them after an approval"} {
			if !strings.Contains(out, want) {
				t.Errorf("%q is missing in\n%s", want, out)
			}
		}
		if strings.Contains(out, "is complete from") != whole {
			t.Error("completeness", whole, out)
		}
		if strings.Contains(out, "dave") {
			t.Error("other people's events are shown")
		}
	}
	if r := Verify(w.file(false), "other", -1); len(r.Bad) == 0 {
		t.Error("another network passes")
	}
	if r := Verify(w.file(false), "", -1); len(r.Bad) > 0 || !strings.Contains(print(r), "made up a whole network") {
		t.Error("no warning without the network's identity")
	}
}

func TestEveryChangedByte(t *testing.T) {
	w := newWorld(t)
	w.usual()
	f := w.file(true)
	step := 1
	if testing.Short() {
		step = 97
	}
	first := bytes.IndexByte(f, '\n')
	for i := 0; i < len(f); i += step {
		if i > first+2000 && i%37 != 0 { // one hash covers all of these
			continue
		}
		g := slices.Clone(f)
		g[i] ^= 1
		if r := Verify(g, w.net, -1); len(r.Bad) == 0 {
			t.Fatalf("byte %d of %d changed from %q to %q and nobody noticed", i, len(f), f[i], g[i])
		}
	}
	for _, g := range [][]byte{f[:len(f)-1], append(slices.Clone(f), '\n'), nil, []byte("{}\n"), f[first+1:]} {
		if r := Verify(g, w.net, -1); len(r.Bad) == 0 {
			t.Error("a longer or shorter file passes")
		}
	}
}

// Whoever makes the file can sign it again after a change. The other signatures
// have to show it.
func TestDishonestMaker(t *testing.T) {
	w := newWorld(t)
	w.usual()
	f := w.file(true)
	first, body, _ := bytes.Cut(f, []byte("\n"))
	var top trust.Envelope
	json.Unmarshal(first, &top)
	seal := func() *evidence.Seal { s, _ := trust.Decode[evidence.Seal](&top); return s }
	if r := Verify(w.seal(seal(), body), w.net, -1); len(r.Bad) > 0 {
		t.Fatal(r.Bad)
	}
	lines := bytes.SplitAfter(bytes.TrimSuffix(body, []byte("\n")), []byte("\n"))
	for i := range lines {
		var l evidence.Line
		if json.Unmarshal(lines[i], &l) != nil {
			t.Fatal(i)
		}
		less := bytes.Join(slices.Delete(slices.Clone(lines), i, i+1), nil)
		if r := Verify(w.seal(seal(), less), w.net, -1); len(r.Bad) == 0 && l.Type != "recording" && l.Env.Kind != trust.KRequest {
			t.Errorf("line %d (%s) left out and nobody noticed: %.150s", i, l.Type, lines[i])
		}
		if l.Type == "recording" {
			l.Content = strings.Replace(l.Content, "x = 1", "x = 2", 1)
		} else {
			l.Env.Payload = bytes.Replace(l.Env.Payload, []byte(`"`), []byte(` "`), 1) // means the same
		}
		b, _ := json.Marshal(&l)
		more := slices.Clone(lines)
		more[i] = append(b, '\n')
		if r := Verify(w.seal(seal(), bytes.Join(more, nil)), w.net, -1); len(r.Bad) == 0 {
			t.Errorf("line %d (%s) changed and nobody noticed", i, l.Type)
		}
	}
}

// Even a gateway that writes what it likes can't name an approval that nobody gave.
func TestWhatTheLogClaims(t *testing.T) {
	later := func(d time.Duration) func(*world) func(*audit.Event) {
		return func(w *world) func(*audit.Event) { return func(e *audit.Event) { e.Time = w.now.Add(d) } }
	}
	for name, x := range map[string]struct {
		do   func(w *world)
		want string // empty: valid
	}{
		"a plan in order": {func(w *world) {
			a, b := w.ask("one"), w.ask("two")
			w.decide(w.bob, true, a, b)
			w.run(a, "one", nil)
			w.run(b, "two", nil)
		}, ""},
		"a plan out of order": {func(w *world) {
			a, b := w.ask("one"), w.ask("two")
			w.decide(w.bob, true, a, b)
			w.run(b, "two", nil)
		}, "step 2 of the plan ran before step 1"},
		"another statement": {func(w *world) {
			a := w.ask("one")
			w.decide(w.bob, true, a)
			w.run(a, "other", nil)
		}, "isn't the one that was approved"},
		"another statement under the approved hash": {func(w *world) {
			a := w.ask("one")
			w.decide(w.bob, true, a)
			w.run(a, "other", func(e *audit.Event) { e.Detail["op_sha256"] = product.Digest("sql", "orders", "write", "one") })
		}, "recorded call isn't the one"},
		"nobody approved": {func(w *world) { a := w.ask("one"); w.run(a, "one", nil) }, "no valid approval"},
		"refused": {func(w *world) {
			a := w.ask("one")
			w.decide(w.bob, false, a)
			w.run(a, "one", later(5*time.Minute)(w))
		}, "had refused it"},
		"the sponsor approved": {func(w *world) {
			a := w.ask("one")
			w.decide(w.alice, true, a)
			w.run(a, "one", func(e *audit.Event) { e.Detail["approved_by"] = "alice@x.test" })
		}, "approved it too"},
		"twice": {func(w *world) {
			a := w.ask("one")
			w.decide(w.bob, true, a)
			w.run(a, "one", nil)
			w.run(a, "one", nil)
		}, "used twice"},
		"after the approval ended": {func(w *world) {
			a := w.ask("one")
			w.decide(w.bob, true, a)
			w.run(a, "one", later(40*time.Minute)(w))
		}, "no valid approval"},
		"after the task": {func(w *world) {
			e := w.of("http.request", "api", "http:read", map[string]string{})
			e.Time = w.now.Add(2 * time.Hour)
			w.event(e)
		}, "outside the time of the task"},
		"a resource that the task doesn't name": {func(w *world) { w.event(w.of("http.request", "hr", "http:read", map[string]string{})) }, "doesn't name"},
		"more calls than allowed": {func(w *world) {
			for range 6 {
				w.event(w.of("http.request", "api", "http:read", map[string]string{}))
			}
		}, "limit of 5"},
		"another agent": {func(w *world) {
			e := w.of("http.request", "api", "http:read", map[string]string{})
			e.Node = w.bob.ID
			w.event(e)
		}, "somebody else"},
		"after the stop": {func(w *world) {
			w.put(trust.KRevoke, trust.Revocation{ID: "r", Kind: "task", Target: "t1", Reason: "enough", At: w.now.Add(-2 * time.Hour)}, w.alice.approve)
			w.event(w.of("http.request", "api", "http:read", map[string]string{}))
		}, "had been withdrawn"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			x.do(w)
			r := Verify(w.file(true), w.net, -1)
			if got := strings.Join(r.Bad, "; "); (x.want == "") != (got == "") || !strings.Contains(got, x.want) {
				t.Errorf("want %q, got %q", x.want, got)
			}
		})
	}
}
