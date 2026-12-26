package trust

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net/netip"
)

// Addrs are the IPv4 addresses of a network. The first admin chooses the range
// when the network is made, and the network's id covers it.
type Addrs struct {
	Range netip.Prefix
	VIPs  netip.Prefix // for brokered resources, no node ever has one of these
	DNS   netip.Addr
}

// OldAddrs belong to networks from before there was a choice. Tailscale uses
// the same range, and drops what comes from it on other interfaces.
var OldAddrs = Addrs{netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("100.127.0.0/16"), netip.MustParseAddr("100.100.100.53")}

// DefaultRange is set aside for tests of network equipment (RFC 2544), so
// neither companies nor providers nor other VPNs use it.
const DefaultRange = "198.18.0.0/15"

// ParseRange splits a range: the last sixteenth is for resources.
func ParseRange(s string) (Addrs, error) {
	if s == "" || s == OldAddrs.Range.String() {
		return OldAddrs, nil
	}
	p, err := netip.ParsePrefix(s)
	switch {
	case err != nil:
		return Addrs{}, err
	case !p.Addr().Is4() || p != p.Masked():
		return Addrs{}, fmt.Errorf("%s is not an IPv4 network", s)
	case p.Bits() < 8 || p.Bits() > 20:
		return Addrs{}, fmt.Errorf("%s: the range must be a /8 to /20", s)
	case p.Overlaps(netip.MustParsePrefix("0.0.0.0/8")) || p.Overlaps(netip.MustParsePrefix("127.0.0.0/8")) || p.Overlaps(netip.MustParsePrefix("169.254.0.0/16")) || p.Overlaps(netip.MustParsePrefix("224.0.0.0/3")):
		return Addrs{}, fmt.Errorf("%s has another meaning on every computer", s)
	}
	at := u32(p.Addr())
	a := Addrs{Range: p, DNS: ip4(at + 53)}
	a.VIPs = netip.PrefixFrom(ip4(at+15<<(32-p.Bits()-4)), p.Bits()+4)
	return a, nil
}

func u32(a netip.Addr) uint32 { b := a.As4(); return binary.BigEndian.Uint32(b[:]) }

func ip4(n uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], n)
	return netip.AddrFrom4(b)
}

// Pick proposes an address for a node, salt lets a joiner avoid collisions.
// The result still has to pass ForNode.
func (a Addrs) Pick(nodeID string, salt int) netip.Addr {
	h := sha256.Sum256(fmt.Appendf(nil, "ip4 %s %d", nodeID, salt))
	return ip4(u32(a.Range.Addr()) | (uint32(h[0])<<16|uint32(h[1])<<8|uint32(h[2]))&(1<<(32-a.Range.Bits())-1))
}

// ForNode reports whether a node may have this address.
func (a Addrs) ForNode(ip netip.Addr) bool {
	return a.Range.Contains(ip) && !a.VIPs.Contains(ip) && ip != a.DNS
}

// Addrs of the network, as its first admin signed them.
func (s *State) Addrs() Addrs {
	if s.addrs.Range.IsValid() {
		return s.addrs
	}
	return OldAddrs
}
