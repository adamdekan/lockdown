package mesh

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"

	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// netStack runs gVisor's TCP/IP stack in this process.
type netStack struct {
	ep     *channel.Endpoint
	st     *stack.Stack
	events chan tun.Event
	ctx    context.Context
	cancel context.CancelFunc
	once   sync.Once
	self   map[bool]*atomic.Bool // the own address per family (true is IPv4) is set
}

func NewNetstack() (Stack, error) {
	ctx, cancel := context.WithCancel(context.Background())
	n := &netStack{ep: channel.New(4096, MTU, ""), events: make(chan tun.Event, 4), ctx: ctx, cancel: cancel,
		self: map[bool]*atomic.Bool{false: {}, true: {}},
		st: stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4, icmp.NewProtocol6},
			HandleLocal:        true,
		})}
	sack := tcpip.TCPSACKEnabled(true)
	n.st.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	rcv := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4 << 10, Default: 1 << 20, Max: 8 << 20}
	n.st.SetTransportProtocolOption(tcp.ProtocolNumber, &rcv)
	snd := tcpip.TCPSendBufferSizeRangeOption{Min: 4 << 10, Default: 1 << 20, Max: 8 << 20}
	n.st.SetTransportProtocolOption(tcp.ProtocolNumber, &snd)
	if err := n.st.CreateNIC(1, n.ep); err != nil {
		return nil, fmt.Errorf("create interface: %v", err)
	}
	n.st.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: 1})
	n.st.AddRoute(tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: 1})
	n.events <- tun.EventUp
	return n, nil
}

func proto(a netip.Addr) tcpip.NetworkProtocolNumber {
	if a.Is4() {
		return ipv4.ProtocolNumber
	}
	return ipv6.ProtocolNumber
}

func full(a netip.AddrPort) tcpip.FullAddress {
	f := tcpip.FullAddress{NIC: 1, Port: a.Port()}
	if a.Addr().IsValid() {
		f.Addr = tcpip.AddrFromSlice(a.Addr().AsSlice())
	}
	return f
}

// AddAddr adds an address. The first one per family is the node's own and the
// source of every outgoing connection. Service addresses never are: gVisor would
// otherwise pick whichever looks closest to the destination, and the other end
// drops packets that don't come from the address of this node.
func (n *netStack) AddAddr(a netip.Addr) error {
	var props stack.AddressProperties
	if self := n.self[a.Is4()].Swap(true); self {
		props.PEB = stack.NeverPrimaryEndpoint
	}
	err := n.st.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: proto(a), AddressWithPrefix: tcpip.AddrFromSlice(a.AsSlice()).WithPrefix()}, props)
	if err != nil {
		if _, dup := err.(*tcpip.ErrDuplicateAddress); !dup {
			return fmt.Errorf("add address %s: %v", a, err)
		}
	}
	return nil
}

func (n *netStack) DelAddr(a netip.Addr) error {
	n.st.RemoveAddress(1, tcpip.AddrFromSlice(a.AsSlice()))
	return nil
}

func (n *netStack) SetRoutes([]netip.Prefix, bool) error { return nil }
func (n *netStack) Kernel() bool                         { return false }
func (n *netStack) Has6() bool                           { return true }

func (n *netStack) ListenTCP(a netip.AddrPort) (net.Listener, error) {
	return gonet.ListenTCP(n.st, full(a), proto(a.Addr()))
}

func (n *netStack) ListenUDP(a netip.AddrPort) (net.PacketConn, error) {
	f := full(a)
	return gonet.DialUDP(n.st, &f, nil, proto(a.Addr()))
}

func (n *netStack) Dial(ctx context.Context, network string, to netip.AddrPort) (net.Conn, error) {
	if network == "udp" {
		f := full(to)
		c, err := gonet.DialUDP(n.st, nil, &f, proto(to.Addr()))
		if err != nil {
			return nil, err
		}
		return c, nil
	}
	c, err := gonet.DialContextTCP(ctx, n.st, full(to), proto(to.Addr()))
	if err != nil {
		return nil, err // not a nil *TCPConn in a non-nil interface
	}
	return c, nil
}

func (n *netStack) File() *os.File           { return nil }
func (n *netStack) Name() (string, error)    { return "netstack", nil }
func (n *netStack) MTU() (int, error)        { return MTU, nil }
func (n *netStack) Events() <-chan tun.Event { return n.events }
func (n *netStack) BatchSize() int           { return 128 }

func (n *netStack) Read(bufs [][]byte, sizes []int, off int) (int, error) {
	p := n.ep.ReadContext(n.ctx)
	if p == nil {
		return 0, os.ErrClosed
	}
	i := 0
	for p != nil {
		v := p.ToView()
		sizes[i] = copy(bufs[i][off:], v.AsSlice())
		v.Release()
		p.DecRef()
		if i++; i == len(bufs) {
			break
		}
		p = n.ep.Read()
	}
	return i, nil
}

func (n *netStack) Write(bufs [][]byte, off int) (int, error) {
	for _, b := range bufs {
		b = b[off:]
		if len(b) == 0 {
			continue
		}
		p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
		if b[0]>>4 == 4 {
			n.ep.InjectInbound(ipv4.ProtocolNumber, p)
		} else {
			n.ep.InjectInbound(ipv6.ProtocolNumber, p)
		}
		p.DecRef()
	}
	return len(bufs), nil
}

func (n *netStack) Close() error {
	n.once.Do(func() {
		n.cancel()
		n.st.RemoveNIC(1)
		n.ep.Close()
		close(n.events)
	})
	return nil
}
