package trust

import (
	"net/netip"
	"testing"
)

func TestRanges(t *testing.T) {
	for in, want := range map[string]Addrs{
		"":              OldAddrs,
		"100.64.0.0/10": OldAddrs,
		"198.18.0.0/15": {netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.19.224.0/19"), netip.MustParseAddr("198.18.0.53")},
		"10.0.0.0/8":    {netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("10.240.0.0/12"), netip.MustParseAddr("10.0.0.53")},
		"10.9.16.0/20":  {netip.MustParsePrefix("10.9.16.0/20"), netip.MustParsePrefix("10.9.31.0/24"), netip.MustParseAddr("10.9.16.53")},
	} {
		a, err := ParseRange(in)
		if err != nil || a != want {
			t.Errorf("%q: %v %v", in, a, err)
		}
		for i := range 2000 {
			if ip := a.Pick("node", i); !a.Range.Contains(ip) {
				t.Fatalf("%v outside %v", ip, a.Range)
			}
		}
		if a.ForNode(a.DNS) || a.ForNode(a.VIPs.Addr()) || a.ForNode(netip.MustParseAddr("8.8.8.8")) {
			t.Errorf("%q: a node gets a reserved address", in)
		}
	}
	for _, bad := range []string{"x", "10.0.0.1/8", "10.0.0.0/21", "0.0.0.0/8", "127.0.0.0/8", "224.0.0.0/8", "169.254.0.0/16", "fd00::/16", "96.0.0.0/3"} {
		if a, err := ParseRange(bad); err == nil {
			t.Errorf("%s accepted: %v", bad, a)
		}
	}
}
