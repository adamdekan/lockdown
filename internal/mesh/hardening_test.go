package mesh

import (
	"net/netip"
	"testing"
	"time"

	"github.com/adamdekan/lockdown/internal/trust"
	"github.com/miekg/dns"
)

// An exit node or router must not be able to send as another node of the mesh,
// nor get the traffic for one that is offline.
func TestRoutersDontSpeakForNodes(t *testing.T) {
	six := trust.Prefix6("net")
	in := func(ps []netip.Prefix, a string) (n int) {
		for _, p := range ps {
			if p != p.Masked() {
				t.Errorf("%s has host bits", p)
			}
			if p.Contains(netip.MustParseAddr(a)) {
				n++
			}
		}
		return n
	}
	all4 := without(netip.MustParsePrefix("0.0.0.0/0"), trust.OldAddrs.Range, six)
	for a, want := range map[string]int{"8.8.8.8": 1, "100.63.255.255": 1, "100.128.0.0": 1, "0.0.0.0": 1, "255.255.255.255": 1, "100.64.0.0": 0, "100.127.255.255": 0, "100.100.1.2": 0} {
		if got := in(all4, a); got != want {
			t.Errorf("%s is in %d routes", a, got)
		}
	}
	all6 := without(netip.MustParsePrefix("::/0"), trust.OldAddrs.Range, six)
	if in(all6, six.Addr().Next().String()) != 0 || in(all6, "2001:db8::1") != 1 || in(all6, "fd00::1") != 1 {
		t.Error("the mesh prefix is part of the default route")
	}
	if len(without(netip.MustParsePrefix("100.100.0.0/16"), trust.OldAddrs.Range, six)) != 0 {
		t.Error("a route inside the mesh range")
	}
	if p := netip.MustParsePrefix("10.0.0.0/8"); len(without(p, trust.OldAddrs.Range, six)) != 1 || without(p, trust.OldAddrs.Range, six)[0] != p {
		t.Error("an ordinary route changed")
	}
}

func TestOutsideNamesDontPointInside(t *testing.T) {
	for s, want := range map[string]bool{
		"a.test. A 100.127.0.7": true, "a.test. A 100.64.1.1": true, "a.test. A 10.0.0.1": false, "a.test. A 1.1.1.1": false,
		"a.test. AAAA " + trust.VIP6("net", "x").String(): true, "a.test. AAAA ::ffff:100.127.0.7": true, "a.test. AAAA 2001:db8::1": false, "a.test. CNAME b.test.": false,
	} {
		r, err := dns.NewRR(s)
		if err != nil {
			t.Fatal(err)
		}
		if inMesh(trust.OldAddrs.Range, "net", r) != want {
			t.Error(s)
		}
	}
}

func TestOnePeerCannotFillTheFlowTable(t *testing.T) {
	const me, bad, good = "100.64.0.1", "100.64.0.2", "100.64.0.3"
	f := NewFilter(nil, func(_, _ netip.Addr, _ uint8, port uint16) bool { return port != 23 })
	f.inbound(ip4(good, me, pTCP, fSYN, 1000, 22))
	f.outbound(ip4(me, bad, pTCP, fSYN, 1000, 443))
	begin := time.Now()
	for i := range 300000 {
		f.inbound(ip4(bad, me, pTCP, fSYN, uint16(i), uint16(23+i>>16)))
	}
	n, counted := 0, 0
	for i := range f.shards {
		n += len(f.shards[i].m)
		for _, c := range f.shards[i].in {
			counted += c
		}
	}
	if n > 64*maxFlows+2 || counted != n-1 {
		t.Errorf("%d flows, %d counted", n, counted)
	}
	if !f.inbound(ip4(good, me, pTCP, fACK, 1000, 22)) || !f.inbound(ip4(bad, me, pTCP, fACK, 443, 1000)) {
		t.Error("the flood took down other connections")
	}
	t.Log(n, "flows in", time.Since(begin))
	f.now.Store(time.Now().Unix() + 3*3600)
	for i := range f.shards {
		s := &f.shards[i]
		for k := range s.m {
			s.remove(k)
		}
		if len(s.in) != 0 {
			t.Fatal("count is off")
		}
	}
}
