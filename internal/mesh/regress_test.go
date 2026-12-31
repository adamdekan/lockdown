package mesh

import (
	"encoding/binary"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/adamdekan/lockdown/internal/relay"
	"github.com/adamdekan/lockdown/internal/trust"
)

// What the audits found stays fixed.

func testKey(n byte) (k relay.Key) { k[0], k[31] = n, n; return k }

func TestSTUNAnswersOnlyFromWhomWeAsked(t *testing.T) {
	b := NewBind(testKey(1), slog.New(slog.DiscardHandler))
	if _, _, err := b.Open(0); err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	server, other := netip.MustParseAddrPort("127.0.0.1:3478"), netip.MustParseAddrPort("127.0.0.2:3478")
	b.ask(server)
	var id [12]byte
	for k := range b.asked {
		id = k
	}
	if b.wasAsked([12]byte{9}, server) || b.wasAsked(id, other) {
		t.Error("an answer nobody asked for counts")
	}
	if !b.wasAsked(id, server) || b.wasAsked(id, server) {
		t.Error("the answer doesn't count exactly once")
	}
}

func TestDiscoIsBounded(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	victim, good, bad := NewBind(testKey(1), log), NewBind(testKey(2), log), NewBind(testKey(3), log)
	if _, _, err := victim.Open(0); err != nil {
		t.Fatal(err)
	}
	defer victim.Close()
	victim.SetPeer(testKey(2), *good.DiscoPub, nil, "", false)
	victim.SetPeer(testKey(3), *bad.DiscoPub, nil, "", false)
	toVictim := func(b *Bind) *Peer { p, _ := b.SetPeer(testKey(1), *victim.DiscoPub, nil, "", false); return p }
	g, m := toVictim(good), toVictim(bad)
	at := netip.MustParseAddrPort("127.0.0.9:7777")
	id := func(n int) []byte { return binary.BigEndian.AppendUint32(make([]byte, 8), uint32(n)) }

	victim.disco(bad.seal(m, mPing, id(1)), at, nil)
	if victim.byAddr[at] != nil {
		t.Error("a ping alone opens the way to WireGuard, it can come from anywhere")
	}
	// The good peer answers our own ping from there.
	victim.disco(good.seal(g, mPing, id(1)), at, nil)
	p := victim.peer(testKey(2))
	for k, s := range p.pings {
		if s.addr == at {
			victim.disco(good.seal(g, mPong, append(k[:], "x"...)), at, nil)
		}
	}
	if victim.byAddr[at] != p || p.direct() == nil {
		t.Error("a path that both sides have checked isn't used")
	}
	// One recorded ping, sent again from many addresses, and many real ones.
	x := bad.seal(m, mPing, id(2))
	q := victim.peer(testKey(3))
	for i := range 500 {
		victim.disco(x, netip.AddrPortFrom(netip.MustParseAddr("127.0.1.1"), uint16(2000+i)), nil)
	}
	if len(q.pings) > 2 {
		t.Error("a copied ping makes us ping:", len(q.pings))
	}
	for i := range 500 {
		victim.disco(bad.seal(m, mPing, id(100+i)), netip.AddrPortFrom(netip.MustParseAddr("127.0.1.1"), uint16(2000+i)), nil)
	}
	if len(q.pings) > maxPings {
		t.Error("one peer makes us remember", len(q.pings))
	}
	for i := range 500 {
		victim.learn(netip.AddrPortFrom(netip.MustParseAddr("127.0.1.1"), uint16(2000+i)), q)
	}
	if n := len(victim.byAddr); n > maxAddrs+1 || victim.byAddr[at] != p {
		t.Error("one peer holds", n, "addresses")
	}
}

func TestICMPErrorsBelongToAFlow(t *testing.T) {
	f := NewFilter(nil, func(_, _ netip.Addr, _ uint8, port uint16) bool { return port == 443 })
	f.outbound(ip4("100.64.0.1", "100.64.0.2", pUDP, 0, 5000, 53))
	quote := func(inner []byte, src, dst string) []byte {
		p := ip4(src, dst, pICMP, 0, 0, 0)
		p = append(p[:20], 3, 4, 0, 0, 0, 0, 0, 0)
		return append(p, inner[:28]...)
	}
	if !f.inbound(quote(ip4("100.64.0.1", "100.64.0.2", pUDP, 0, 5000, 53), "100.64.0.2", "100.64.0.1")) {
		t.Error("an error about our own packet is lost, large packets would get stuck")
	}
	for _, b := range [][]byte{
		quote(ip4("100.64.0.1", "100.64.0.2", pUDP, 0, 5001, 53), "100.64.0.2", "100.64.0.1"),
		quote(ip4("10.0.0.5", "100.64.0.2", pUDP, 0, 5000, 53), "100.64.0.2", "10.0.0.5"),
		quote(ip4("100.64.0.1", "100.64.0.2", pUDP, 0, 5000, 53), "100.64.0.2", "10.0.0.5"),
		ip4("100.64.0.2", "100.64.0.1", pICMP, 0, 1, 1)[:28],
	} {
		b[20] = 3
		if f.inbound(b) {
			t.Error("an error about nothing passes")
		}
	}
}

func TestFragmentsFollowTheFirst(t *testing.T) {
	f := NewFilter(nil, func(_, _ netip.Addr, _ uint8, port uint16) bool { return port == 443 })
	part := func(id uint16, off uint16, more bool, port uint16) []byte {
		b := ip4("100.64.0.2", "100.64.0.1", pUDP, 0, 1000, port)
		binary.BigEndian.PutUint16(b[4:], id)
		if more {
			off |= 0x2000
		}
		binary.BigEndian.PutUint16(b[6:], off)
		return b
	}
	if f.inbound(part(1, 100, false, 443)) {
		t.Error("the end of a packet passes without its start")
	}
	if !f.inbound(part(1, 0, true, 443)) || !f.inbound(part(1, 100, false, 443)) || f.inbound(part(2, 100, false, 443)) {
		t.Error("the parts of an allowed packet")
	}
	if f.inbound(part(3, 0, true, 80)) || f.inbound(part(3, 100, false, 80)) {
		t.Error("the parts of a refused packet pass")
	}
}

func TestTaskEndsItsFlows(t *testing.T) {
	now := time.Now()
	st := &trust.State{Tasks: map[string]*trust.Task{"a": {Created: now, NotAfter: now.Add(time.Hour)}, "b": {Created: now, NotAfter: now.Add(time.Minute)}}}
	if n := len(running(st, now)); n != 2 {
		t.Error(n)
	}
	if ids := running(st, now.Add(2*time.Minute)); len(ids) != 1 || ids[0] != "a" {
		t.Error("the end of a task isn't noticed", ids)
	}
}

// A UDP flow that the policy closed stays closed while the program here still
// sends, also when the other side floods.
func TestClosedUDPStaysClosed(t *testing.T) {
	const me, peer = "100.64.0.1", "100.64.0.2"
	allow := true
	f := NewFilter(nil, func(_, _ netip.Addr, _ uint8, port uint16) bool { return allow && port == 5000 })
	in := func(sport, dport uint16) bool { return f.inbound(ip4(peer, me, pUDP, 0, sport, dport)) }
	out := func() bool { return f.outbound(ip4(me, peer, pUDP, 0, 5000, 1000)) }
	if !in(1000, 5000) || !out() {
		t.Fatal("closed from the start")
	}
	allow = false
	f.Invalidate()
	in(1000, 5000)
	for range 5 {
		if out() {
			t.Fatal("it opened again")
		}
		f.now.Add(blockFor - 1)
	}
	for i := range 200000 {
		in(uint16(2000+i%60000), uint16(6000+i/60000))
		if i%200 == 0 && out() {
			t.Fatal("a flood opened it again")
		}
	}
	// Once the program is quiet the other side may have a new start.
	f.now.Add(2 * blockFor)
	if allow = true; !in(1000, 5000) || !out() {
		t.Error("it can't be opened any more")
	}
}
