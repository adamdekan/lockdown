package mesh

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

// Two user space stacks connected back to back. A node that also holds service
// addresses must still speak from its own one, or its peers drop the packets.
func TestNetstackSource(t *testing.T) {
	a, b := pair(t)
	self, peer := netip.MustParseAddr("100.64.0.1"), netip.MustParseAddr("100.110.0.2") // closer to the service address
	for _, x := range []netip.Addr{self, netip.MustParseAddr("100.100.100.53"), netip.MustParseAddr("100.127.0.1")} {
		if err := a.AddAddr(x); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.AddAddr(peer); err != nil {
		t.Fatal(err)
	}
	ln, err := b.ListenTCP(netip.AddrPortFrom(peer, 80))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := a.Dial(ctx, "tcp", netip.AddrPortFrom(peer, 80))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if got := netip.MustParseAddrPort(s.RemoteAddr().String()).Addr(); got != self {
		t.Fatalf("connection comes from %s, want %s", got, self)
	}
}

// A failed dial must be a nil connection, callers check for that.
func TestNetstackDialFailure(t *testing.T) {
	a, _ := pair(t)
	a.AddAddr(netip.MustParseAddr("100.64.0.1"))
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if c, err := a.Dial(ctx, "tcp", netip.MustParseAddrPort("100.64.0.9:1")); err == nil || c != nil {
		t.Fatalf("got %v, %v", c, err)
	}
}

func pair(t *testing.T) (Stack, Stack) {
	a, err := NewNetstack()
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewNetstack()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close(); b.Close() })
	link := func(from, to Stack) {
		buf, sizes := [][]byte{make([]byte, 2048)}, []int{0}
		for {
			n, err := from.Read(buf, sizes, 0)
			if err != nil {
				return
			}
			if n > 0 {
				to.Write([][]byte{buf[0][:sizes[0]]}, 0)
			}
		}
	}
	go link(a, b)
	go link(b, a)
	return a, b
}
