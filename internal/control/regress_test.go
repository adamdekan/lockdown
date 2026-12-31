package control

import (
	"bytes"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
)

// What the audits found stays fixed.

func (x *lab) three() (b, c *trust.Key) {
	b, c = trust.NewKey(), trust.NewKey()
	x.put(trust.KAuthority, trust.Authority{Name: "t", Epoch: 1, Prev: x.s.Ledger.State().AuthHash, Threshold: 2,
		Admins: []trust.Admin{{Name: "a", Key: x.admin.Public()}, {Name: "b", Key: b.Public()}, {Name: "c", Key: c.Public()}}}, x.admin)
	return b, c
}

func (x *lab) post(k *trust.Key, e *trust.Envelope) int {
	b, _ := json.Marshal(e)
	return x.call(k, "POST", "/v1/put", b)
}

func (x *lab) propose(epoch int64) *trust.Envelope {
	p, _ := trust.Sign(x.s.Net, trust.KPolicy, &policy.Doc{Epoch: epoch, Cedar: `forbid(principal, action, resource);`}, x.admin)
	if c := x.post(x.admin, p); c != 200 {
		x.t.Fatal(c)
	}
	return p
}

func TestJunkDoesNotBlockASecondAdmin(t *testing.T) {
	x := newLab(t)
	_, agent := x.node("agent", "bot")
	b, _ := x.three()
	p := x.propose(2)
	j := p.Clone()
	for range 80 {
		j.AddSig(x.s.Net, trust.NewKey())
	}
	x.post(agent, j)
	if n := len(x.s.Ledger.Get(trust.KPolicy, "0000000002").Env.Sigs); n != 1 {
		t.Error("the server stores signatures of nobody:", n)
	}
	q := p.Clone()
	q.AddSig(x.s.Net, b)
	if c := x.post(b, q); c != 200 {
		t.Fatal(c)
	}
	if st := x.s.Ledger.State(); st.Policy == nil || st.Policy.Epoch != 2 {
		t.Error("the policy that two admins signed isn't in force")
	}
}

func TestTwoAdminsSignAtOnce(t *testing.T) {
	x := newLab(t)
	b, c := x.three()
	for i := range 15 {
		p := x.propose(int64(2 + i))
		var wg sync.WaitGroup
		for _, k := range []*trust.Key{b, c} {
			wg.Go(func() {
				q := p.Clone()
				q.AddSig(x.s.Net, k)
				if r := x.post(k, q); r != 200 {
					t.Error(r)
				}
			})
		}
		wg.Wait()
		id, _ := trust.ItemID(p)
		if n := len(x.s.Ledger.Get(trust.KPolicy, id).Env.Sigs); n != 3 {
			t.Fatal("a signature is lost:", n)
		}
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// fresh stands for waiting until a caller may send as much again.
func (x *lab) fresh() {
	x.s.mu.Lock()
	clear(x.s.budgets)
	x.s.mu.Unlock()
}

// Large statements of one member can't make the answer to others too large.
func TestLargeStatementsDontStopOthers(t *testing.T) {
	x := newLab(t)
	a, ak := x.node("agent", "bot")
	_, gk := x.node("gateway", "gw")
	req := func(n int) error {
		x.fresh()
		_, err := x.current(ak).Put(t.Context(), must(trust.Sign(x.s.Net, trust.KRequest, &trust.Request{ID: trust.NewID(), Node: a.ID, Resource: "r", Action: "a", Created: time.Now(), Window: time.Hour, Sealed: bytes.Repeat([]byte{7}, n)}, ak)))
		return err
	}
	if req(1<<20) == nil {
		t.Error("a request of more than a megabyte is accepted")
	}
	for range 25 {
		if err := req(350 << 10); err != nil {
			t.Fatal(err)
		}
	}
	x.put(trust.KRevoke, trust.Revocation{ID: trust.NewID(), Kind: "node", Target: a.ID, Reason: "stolen", At: time.Now()}, x.admin)
	if recs, more, err := x.st.Since(t.Context(), 0, 500); err != nil || !more || len(recs) == 0 {
		t.Error("everything at once:", len(recs), more, err)
	}
	l := trust.NewLedger(x.s.Net)
	if _, _, err := x.current(gk).SyncOnce(t.Context(), l, 0, 0, nil); err != nil || l.State().LiveNode(a.ID) != nil || len(l.All(trust.KRequest)) != 25 {
		t.Error("the gateway did not learn of the revocation:", err, len(l.All(trust.KRequest)))
	}
}

// Whoever adds a signature can't bloat a statement or keep the database busy.
func TestManySignatures(t *testing.T) {
	x := newLab(t)
	_, ak := x.node("agent", "bot")
	pol := x.s.Ledger.All(trust.KPolicy)[0].Env
	good := pol.Clone()
	good.AddSig(x.s.Net, ak)
	junk := func(n int) *trust.Envelope {
		e := pol.Clone()
		e.Sigs = nil
		for i := range n {
			b := bytes.Repeat([]byte{1}, 64)
			b[0], b[1] = byte(i), byte(i>>8)
			e.Sigs = append(e.Sigs, trust.Sig{Key: ak.Public(), Sig: b})
		}
		e.Sigs = append(e.Sigs, good.Sigs[len(good.Sigs)-1])
		return e
	}
	if _, err := x.current(ak).Put(t.Context(), junk(trust.MaxSent)); err == nil {
		t.Error("any number of signatures is accepted")
	}
	x.s.keep(t.Context(), junk(100), must(trust.ItemID(pol)), false)
	recs, _, _ := x.st.Since(t.Context(), 0, 500)
	for _, r := range recs {
		e := &trust.Envelope{}
		if r.Kind == trust.KPolicy && (json.Unmarshal(r.Data, e) != nil || len(e.Sigs) != 2) {
			t.Error("stored signatures:", len(e.Sigs))
		}
	}
}
