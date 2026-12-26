package gateway

import (
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
)

// A policy may use something that only a newer version knows. Whatever it
// restricts must not be missed: the gateway refuses until it can read it.
func TestPolicyOfANewerVersionClosesTheGateway(t *testing.T) {
	admin := trust.NewKey()
	env, _ := trust.Sign("", trust.KGenesis, trust.Authority{Name: "t", Threshold: 1, Admins: []trust.Admin{{Name: "root", Key: admin.Public()}}, Nonce: trust.NewID()})
	net := trust.NetID(env)
	env.AddSig(net, admin)
	l := trust.NewLedger(net)
	put := func(kind string, v any, keys ...*trust.Key) {
		t.Helper()
		e := env
		if kind != trust.KGenesis {
			var err error
			if e, err = trust.Sign(net, kind, v, keys...); err != nil {
				t.Fatal(err)
			}
		}
		id, err := trust.ItemID(e)
		if err == nil {
			err = l.Put(&trust.Item{Kind: kind, ID: id, Env: e})
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	put(trust.KGenesis, nil)
	node := func(kind, name, user string, tags ...string) *trust.Node {
		dk, nk, wg := trust.NewKey(), trust.NewKey(), trust.NewKey()
		now := time.Now()
		id := trust.NodeID(nk.Public())
		d := trust.Delegation{ID: trust.NewID(), Key: dk.Public(), Kind: kind, User: user, Tags: tags, MaxUses: 1, NodeTTL: time.Hour, NotBefore: now, NotAfter: now.Add(time.Hour)}
		n := &trust.Node{ID: id, Name: name, Kind: kind, User: user, Tags: tags, SignKey: nk.Public(), WGKey: base64.RawURLEncoding.EncodeToString(wg.Seed()), IP4: trust.OldAddrs.Pick(id, 0), IP6: trust.NodeIP6(net, id),
			Delegation: d.ID, NotBefore: now, NotAfter: now.Add(time.Hour)}
		for i := 1; trust.OldAddrs.VIPs.Contains(n.IP4) || n.IP4 == trust.OldAddrs.DNS; i++ {
			n.IP4 = trust.OldAddrs.Pick(id, i)
		}
		put(trust.KDelegation, d, admin)
		put(trust.KNode, n, dk, nk)
		return n
	}
	self, alice := node("gateway", "gw1", "", "tag:gw"), node("human", "alice-pc", "alice@x.test")
	doc := func(epoch int64, more map[string]any) map[string]any {
		d := &policy.Doc{Epoch: epoch, Auditors: []policy.Auditor{{User: "alice@x.test"}}, Cedar: `permit(principal, action, resource);`,
			Resources: []*policy.Resource{{Name: "api", Type: "tcp", Gateway: "tag:gw", Upstream: "10.0.0.1:1", Port: 1}}}
		d.AssignVIPs(nil, trust.OldAddrs.VIPs, func(s string) netip.Addr { return trust.VIP6(net, s) })
		b, _ := json.Marshal(d)
		m := map[string]any{}
		json.Unmarshal(b, &m)
		for k, v := range more {
			m[k] = v
		}
		return m
	}
	g := &Gateway{Self: self, Ledger: l}
	g.Linked()
	try := func() error {
		z, err := g.authorize(&Access{Node: alice, Resource: "api", Action: "tcp:connect"})
		if err == nil && z.v.Outcome != policy.Allow {
			t.Fatal("neither allowed nor refused: ", z.v)
		}
		return err
	}
	put(trust.KPolicy, doc(1, nil), admin)
	if err := try(); err != nil {
		t.Fatal(err)
	}
	put(trust.KPolicy, doc(2, map[string]any{"quarantine": []string{"alice@x.test"}}), trust.NewKey())
	if err := try(); err != nil {
		t.Fatal("somebody without rights closed the gateway: ", err)
	}
	put(trust.KPolicy, doc(3, map[string]any{"quarantine": []string{"alice@x.test"}}), admin)
	if err := try(); err == nil || !strings.Contains(err.Error(), "updated") {
		t.Fatal("still open on the policy before: ", err)
	}
	if !g.mayEnd(l.State(), alice, &Access{Node: alice, Resource: "api"}) {
		t.Error("ending one's own session must stay possible")
	}
	put(trust.KPolicy, doc(4, nil), admin)
	if err := try(); err != nil {
		t.Fatal("a policy it can read opens it again: ", err)
	}
}
