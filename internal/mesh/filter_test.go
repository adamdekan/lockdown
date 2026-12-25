package mesh

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

const (
	fSYN = 0x02
	fACK = 0x10
)

func ip4(src, dst string, proto, flags byte, sport, dport uint16) []byte {
	b := make([]byte, 40)
	b[0], b[9] = 0x45, proto
	s, d := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	copy(b[12:], s[:])
	copy(b[16:], d[:])
	binary.BigEndian.PutUint16(b[20:], sport)
	binary.BigEndian.PutUint16(b[22:], dport)
	b[33] = flags
	return b
}

func TestFilter(t *testing.T) {
	const me, peer = "100.64.0.1", "100.64.0.2"
	allow := true
	f := NewFilter(nil, func(_, _ netip.Addr, _ uint8, port uint16) bool { return allow && port == 22 })
	in := func(flags byte, sport, dport uint16) bool { return f.inbound(ip4(peer, me, pTCP, flags, sport, dport)) }
	out := func(flags byte, sport, dport uint16) bool {
		return f.outbound(ip4(me, peer, pTCP, flags, sport, dport))
	}
	step := func(name string, got, want bool) {
		t.Helper()
		if got != want {
			t.Errorf("%s: passed=%v", name, got)
		}
	}
	step("connect to an allowed port", in(fSYN, 1000, 22), true)
	step("and more packets", in(fACK, 1000, 22), true)
	step("reply", out(fSYN|fACK, 22, 1000), true)
	step("connect to another port", in(fSYN, 1001, 23), false)
	step("reply on a refused flow", out(fSYN|fACK, 23, 1001), false)
	step("the refused flow stays refused", in(fACK, 1001, 23), false)
	step("data without a connection", in(fACK, 1002, 23), false)
	step("own connection out", out(fSYN, 2000, 443), true)
	step("its reply", in(fSYN|fACK, 443, 2000), true)
	step("a new connection from there on the same ports", in(fSYN, 443, 2000), false)

	allow = false
	f.Invalidate()
	step("established flow after policy changed", in(fACK, 1000, 22), false)
	step("a late reply must not reopen it", out(fACK, 22, 1000), false)
	step("still closed", in(fACK, 1000, 22), false)
	step("own connections go on", in(fACK, 443, 2000), true)

	tiny := ip4(peer, me, pTCP, fSYN, 1000, 22)
	binary.BigEndian.PutUint16(tiny[6:], 1)
	step("overlapping fragment", f.inbound(tiny), false)
	step("protocol that is not TCP, UDP or ICMP", f.inbound(ip4(peer, me, 47, 0, 1, 1)), false)
	step("truncated", f.inbound(ip4(peer, me, pTCP, fSYN, 1, 22)[:30]), false)
}

func FuzzParse(f *testing.F) {
	f.Add(ip4("100.64.0.1", "100.64.0.2", pTCP, fSYN, 1, 2))
	f.Fuzz(func(t *testing.T, b []byte) { parse(b) })
}
