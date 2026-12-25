package mesh

import (
	"context"
	"net"
	"net/netip"

	"golang.zx2c4.com/wireguard/tun"
)

const MTU = 1280

// Stack is the IP stack behind the mesh: the kernel through a TUN interface, or
// a complete user space stack that needs no privileges.
type Stack interface {
	tun.Device
	AddAddr(netip.Addr) error
	DelAddr(netip.Addr) error
	SetRoutes(routes []netip.Prefix, exit bool) error
	ListenTCP(netip.AddrPort) (net.Listener, error)
	ListenUDP(netip.AddrPort) (net.PacketConn, error)
	Dial(ctx context.Context, network string, to netip.AddrPort) (net.Conn, error)
	Kernel() bool
	Has6() bool // false when the host has IPv6 switched off
}
