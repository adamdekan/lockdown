package mesh

import (
	"net/netip"
	"testing"
)

// Each packet passes here. go test -bench Filter ./internal/mesh
func BenchmarkFilter(b *testing.B) {
	const me, peer = "100.64.0.1", "100.64.0.2"
	f := NewFilter(nil, func(_, _ netip.Addr, _ uint8, port uint16) bool { return port == 22 })
	f.inbound(ip4(peer, me, pTCP, fSYN, 1000, 22))
	in, out := ip4(peer, me, pTCP, fACK, 1000, 22), ip4(me, peer, pTCP, fACK, 22, 1000)
	for b.Loop() {
		if !f.inbound(in) || !f.outbound(out) {
			b.Fatal("dropped")
		}
	}
}
