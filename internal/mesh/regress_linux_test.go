package mesh

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/adamdekan/lockdown/internal/trust"
)

func TestDialStaysInTheMesh(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	e := &Engine{cfg: Config{Stack: &kernelStack{has6: true}, Addrs: trust.OldAddrs}, ledger: trust.NewLedger("x"), net: "x", routes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}}
	if c, err := e.Dial(context.Background(), "tcp", ln.Addr().String()); err == nil {
		c.Close()
		t.Error("a program without the network reaches services of this computer")
	}
	e.routes = []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}
	for a, want := range map[string]bool{"10.1.2.3": true, "10.2.0.1": false, "100.64.0.9": true, "169.254.169.254": false, "::1": false} {
		if got := e.reaches(netip.MustParseAddr(a)); got != want {
			t.Error(a, got)
		}
	}
}
