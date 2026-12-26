package mesh

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/adamdekan/lockdown/internal/netx"
	"github.com/adamdekan/lockdown/internal/trust"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"
)

const exitTable = 0x4c44

type kernelStack struct {
	tun.Device
	link   netlink.Link
	routes map[netip.Prefix]bool
	exit   bool
	has6   bool
}

// NewKernelStack creates a TUN interface. It needs CAP_NET_ADMIN.
func NewKernelStack(name string, net6 netip.Prefix) (Stack, error) {
	d, err := tun.CreateTUN(name, MTU)
	// After a crash the kernel needs a moment to let go of the old interface.
	for i := 0; i < 30 && errors.Is(err, unix.EBUSY); i++ {
		time.Sleep(100 * time.Millisecond)
		d, err = tun.CreateTUN(name, MTU)
	}
	if err != nil {
		return nil, err
	}
	l, err := netlink.LinkByName(name)
	if err == nil {
		err = netlink.LinkSetUp(l)
	}
	if err != nil {
		d.Close()
		return nil, err
	}
	netx.EnableMark()
	k := &kernelStack{Device: d, link: l, routes: map[netip.Prefix]bool{}}
	if _, err := os.Stat("/proc/sys/net/ipv6"); err == nil {
		b, _ := os.ReadFile("/proc/sys/net/ipv6/conf/" + name + "/disable_ipv6")
		k.has6 = strings.TrimSpace(string(b)) != "1"
	}
	for _, p := range []netip.Prefix{trust.Range4, net6} {
		if p.Addr().Is6() && !k.has6 {
			continue
		}
		if err := k.route(p, true); err != nil {
			d.Close()
			return nil, fmt.Errorf("route %s: %w", p, err)
		}
	}
	return k, nil
}

func ipnet(p netip.Prefix) *net.IPNet {
	return &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}
}

func (k *kernelStack) route(p netip.Prefix, add bool) error {
	r := &netlink.Route{LinkIndex: k.link.Attrs().Index, Dst: ipnet(p), Scope: netlink.SCOPE_LINK}
	if add {
		return netlink.RouteReplace(r)
	}
	return netlink.RouteDel(r)
}

func (k *kernelStack) AddAddr(a netip.Addr) error {
	ad := &netlink.Addr{IPNet: ipnet(netip.PrefixFrom(a, a.BitLen()))}
	if a.Is6() {
		ad.Flags = unix.IFA_F_NODAD
	}
	return netlink.AddrReplace(k.link, ad)
}

func (k *kernelStack) DelAddr(a netip.Addr) error {
	return netlink.AddrDel(k.link, &netlink.Addr{IPNet: ipnet(netip.PrefixFrom(a, a.BitLen()))})
}

func (k *kernelStack) SetRoutes(rs []netip.Prefix, exit bool) error {
	want := map[netip.Prefix]bool{}
	var errs []error
	for _, p := range rs {
		if p.Bits() == 0 || (p.Addr().Is6() && !k.has6) {
			continue
		}
		want[p] = true
		if !k.routes[p] {
			errs = append(errs, k.route(p, true))
		}
	}
	for p := range k.routes {
		if !want[p] {
			errs = append(errs, k.route(p, false))
		}
	}
	k.routes = want
	if exit != k.exit {
		errs = append(errs, k.setExit(exit))
		k.exit = exit
	}
	return errors.Join(errs...)
}

// setExit sends all traffic without our own mark into the mesh, while more
// specific local routes keep working.
func (k *kernelStack) setExit(on bool) error {
	var errs []error
	for _, fam := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		if fam == netlink.FAMILY_V6 && !k.has6 {
			continue
		}
		def := netip.MustParsePrefix("0.0.0.0/0")
		if fam == netlink.FAMILY_V6 {
			def = netip.MustParsePrefix("::/0")
		}
		r := &netlink.Route{LinkIndex: k.link.Attrs().Index, Dst: ipnet(def), Table: exitTable, Scope: netlink.SCOPE_LINK}
		a := netlink.NewRule()
		a.Family, a.Table, a.Mark, a.Invert, a.Priority = fam, exitTable, netx.Mark, true, 5210
		b := netlink.NewRule()
		b.Family, b.Table, b.SuppressPrefixlen, b.Priority = fam, unix.RT_TABLE_MAIN, 0, 5200
		if on {
			errs = append(errs, netlink.RouteReplace(r), netlink.RuleAdd(b), netlink.RuleAdd(a))
		} else {
			netlink.RuleDel(a)
			netlink.RuleDel(b)
			netlink.RouteDel(r)
		}
	}
	return errors.Join(errs...)
}

func (k *kernelStack) Close() error {
	if k.exit {
		k.setExit(false)
	}
	return k.Device.Close()
}

func (k *kernelStack) Kernel() bool { return true }
func (k *kernelStack) Has6() bool   { return k.has6 }

func (k *kernelStack) ListenTCP(a netip.AddrPort) (net.Listener, error) {
	return net.ListenTCP("tcp", net.TCPAddrFromAddrPort(a))
}

func (k *kernelStack) ListenUDP(a netip.AddrPort) (net.PacketConn, error) {
	return net.ListenUDP("udp", net.UDPAddrFromAddrPort(a))
}

func (k *kernelStack) Dial(ctx context.Context, network string, to netip.AddrPort) (net.Conn, error) {
	d := net.Dialer{Timeout: 10 * time.Second}
	return d.DialContext(ctx, network, to.String())
}

// enableForwarding turns this host into a subnet router or exit node.
func enableForwarding(ifname string) error {
	for _, f := range []string{"/proc/sys/net/ipv4/ip_forward", "/proc/sys/net/ipv6/conf/all/forwarding"} {
		if b, err := os.ReadFile(f); err == nil && strings.TrimSpace(string(b)) == "1" {
			continue
		}
		if err := os.WriteFile(f, []byte("1"), 0o644); err != nil && strings.Contains(f, "ipv4") {
			return fmt.Errorf("enable forwarding: %w", err)
		}
	}
	// Only connections that came out of the mesh may be forwarded; the packet
	// filter has already checked them against policy.
	rules := fmt.Sprintf(`table inet lockdown
delete table inet lockdown
table inet lockdown {
  chain forward { type filter hook forward priority 0; policy accept;
    oifname "%[1]s" ct state established,related accept
    oifname "%[1]s" drop
  }
  chain postrouting { type nat hook postrouting priority 100;
    iifname "%[1]s" oifname != "%[1]s" masquerade
  }
}
`, ifname)
	c := exec.Command("nft", "-f", "-")
	c.Stdin = strings.NewReader(rules)
	var out bytes.Buffer
	c.Stderr = &out
	if err := c.Run(); err != nil {
		return fmt.Errorf("nft: %w: %s", err, out.String())
	}
	return nil
}
