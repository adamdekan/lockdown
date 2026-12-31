// Package mesh is the data plane: WireGuard with post-quantum pre-shared keys,
// NAT traversal, relay fallback, a policy packet filter and DNS.
package mesh

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/adamdekan/lockdown/internal/netx"
	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/relay"
	"github.com/adamdekan/lockdown/internal/trust"
	"github.com/miekg/dns"
	"golang.zx2c4.com/wireguard/device"
)

var Version = "dev"

// GatewayPort is where gateways serve their own API to mesh members.
const GatewayPort = 8200

type Config struct {
	Addrs        trust.Addrs
	Self         *trust.Node
	SignKey      *trust.Key
	WGPriv       []byte
	Port         uint16
	Stack        Stack
	DNSUpstreams []string
	ExitNode     string // name of the exit node to use
	AcceptRoutes bool
	// OnFlow is told about new connection decisions, for the audit log.
	OnFlow func(src *trust.Node, dst netip.Addr, proto string, port uint16, allowed bool, why []string)
	// Publish sends this node's signed presence to the control server.
	Publish func(*trust.Envelope) error
}

type Engine struct {
	cfg    Config
	net    string
	ledger *trust.Ledger
	log    *slog.Logger
	bind   *Bind
	dev    *device.Device
	filter *Filter
	kem    kemKeys
	conns  sync.Map // open connections made with Dial

	mu       sync.Mutex
	certs    [][]byte
	certSum  [32]byte
	peers    map[string]*Peer // by node id
	allowed  map[string][]netip.Prefix
	active   map[string]string // tag -> chosen gateway or router
	applied  map[string]string
	policy   string
	mapped   map[netip.AddrPort]time.Time
	relays   map[string]*relay.Client
	relayCtx map[string]context.CancelFunc
	home     string
	lastPres string
	lastPub  time.Time
	forward  bool
	routes   []netip.Prefix // of others, in use here
	kick     chan struct{}
	ctx      context.Context
}

func New(ctx context.Context, cfg Config, l *trust.Ledger, log *slog.Logger) (*Engine, error) {
	self, err := relay.ParseKey(cfg.Self.WGKey)
	if err != nil {
		return nil, err
	}
	e := &Engine{cfg: cfg, net: l.Net, ledger: l, log: log, bind: NewBind(self, log), peers: map[string]*Peer{},
		allowed: map[string][]netip.Prefix{}, active: map[string]string{}, applied: map[string]string{},
		mapped: map[netip.AddrPort]time.Time{}, relays: map[string]*relay.Client{}, relayCtx: map[string]context.CancelFunc{},
		kick: make(chan struct{}, 1), ctx: ctx}
	e.bind.onPQ = e.onPQ
	e.bind.onSTUN = func(a netip.AddrPort) {
		e.mu.Lock()
		_, known := e.mapped[a]
		if known || len(e.mapped) < 16 {
			e.mapped[a] = time.Now()
		}
		e.mu.Unlock()
		if !known {
			e.Kick()
		}
	}
	e.bind.localEP = e.endpoints
	e.filter = NewFilter(cfg.Stack, e.decide)
	for _, a := range Usable(cfg.Stack, cfg.Self.IP6, cfg.Self.IP4) {
		if err := cfg.Stack.AddAddr(a); err != nil {
			return nil, err
		}
	}
	e.dev = device.NewDevice(e.filter, e.bind, &device.Logger{
		Verbosef: func(f string, a ...any) {},
		Errorf:   func(f string, a ...any) { log.Debug("wireguard: " + fmt.Sprintf(f, a...)) },
	})
	conf := fmt.Sprintf("private_key=%s\nlisten_port=%d\n", hex.EncodeToString(cfg.WGPriv), cfg.Port)
	if cfg.Stack.Kernel() {
		conf += fmt.Sprintf("fwmark=%d\n", netx.Mark)
	}
	if err := e.dev.IpcSet(conf); err != nil {
		return nil, err
	}
	if err := e.dev.Up(); err != nil {
		return nil, err
	}
	if err := e.startDNS(); err != nil {
		log.Warn("mesh DNS is unavailable", "err", err)
	}
	return e, nil
}

func (e *Engine) startDNS() error {
	st := e.cfg.Stack
	if err := st.AddAddr(e.cfg.Addrs.DNS); err != nil {
		return err
	}
	at := netip.AddrPortFrom(e.cfg.Addrs.DNS, 53)
	pc, err := st.ListenUDP(at)
	if err != nil {
		return err
	}
	ln, err := st.ListenTCP(at)
	if err != nil {
		return err
	}
	h := dns.HandlerFunc(e.serveDNS)
	go (&dns.Server{PacketConn: pc, Handler: h}).ActivateAndServe()
	go (&dns.Server{Listener: ln, Handler: h}).ActivateAndServe()
	return nil
}

// Kick asks for a refresh, for example after the ledger changed.
func (e *Engine) Kick() {
	select {
	case e.kick <- struct{}{}:
	default:
	}
}

// Run drives the engine until the context ends.
func (e *Engine) Run() {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	n := 0
	e.apply()
	for {
		select {
		case <-e.ctx.Done():
			e.dev.Close()
			return
		case <-e.kick:
			e.apply()
		case <-t.C:
			e.filter.Sweep()
			e.bind.Tick()
			if n%15 == 0 {
				e.stun()
			}
			e.apply()
			n++
		}
	}
}

func (e *Engine) stun() {
	st := e.ledger.State()
	if st.Policy == nil {
		return
	}
	for _, r := range st.Policy.Relays {
		if r.STUN == "" {
			continue
		}
		go func() {
			a, err := net.DefaultResolver.LookupHost(e.ctx, hostOf(r.STUN))
			if err != nil {
				return
			}
			_, port, _ := net.SplitHostPort(r.STUN)
			for _, h := range a {
				if ap, err := netip.ParseAddrPort(net.JoinHostPort(h, port)); err == nil {
					e.bind.ask(ap)
				}
			}
		}()
	}
}

func hostOf(hp string) string { h, _, _ := net.SplitHostPort(hp); return h }

// endpoints lists the addresses at which this node may be reachable.
func (e *Engine) endpoints() []netip.AddrPort {
	e.bind.mu.RLock()
	port := e.bind.port
	e.bind.mu.RUnlock()
	var out []netip.AddrPort
	mesh6 := trust.Prefix6(e.net)
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		p, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, _ := netip.AddrFromSlice(p.IP)
		ip = ip.Unmap()
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() || e.cfg.Addrs.Range.Contains(ip) || mesh6.Contains(ip) ||
			trust.OldAddrs.Range.Contains(ip) { // Tailscale's or a provider's, a tunnel in a tunnel helps nobody
			continue
		}
		out = append(out, netip.AddrPortFrom(ip, port))
	}
	slices.SortFunc(out, netip.AddrPort.Compare)
	var seen []netip.AddrPort // by others
	e.mu.Lock()
	for a, t := range e.mapped {
		if time.Since(t) > time.Minute {
			delete(e.mapped, a)
		} else if !slices.Contains(out, a) {
			seen = append(seen, a)
		}
	}
	e.mu.Unlock()
	slices.SortFunc(seen, netip.AddrPort.Compare)
	out = append(out[:min(len(out), 20)], seen...)
	if len(out) > 24 {
		out = out[:24]
	}
	return out
}

// Republish tells where this node is once more, to a server that forgot it.
func (e *Engine) Republish() {
	e.mu.Lock()
	e.lastPres = ""
	e.mu.Unlock()
	e.Kick()
}

// SetCerts says which certificates of this gateway others should see.
func (e *Engine) SetCerts(certs [][]byte) {
	sum := sha256.Sum256(slices.Concat(certs...))
	e.mu.Lock()
	same := e.certSum == sum || len(certs) == 0 && len(e.certs) == 0
	e.certs, e.certSum = certs, sum
	e.mu.Unlock()
	if !same {
		e.Kick()
	}
}

func (e *Engine) publish() {
	eps := e.endpoints()
	kem := e.kem.public()
	e.mu.Lock()
	home := e.home
	behind := e.ledger.State().Unread != ""
	certs := e.certs
	sig := fmt.Sprint(eps, home, kem[:16], behind, e.certSum)
	due := sig != e.lastPres && time.Since(e.lastPub) > 300*time.Millisecond
	if due {
		e.lastPres, e.lastPub = sig, time.Now()
	}
	e.mu.Unlock()
	if !due {
		return
	}
	env, err := trust.Sign(e.net, trust.KPresence, &trust.Presence{Node: e.cfg.Self.ID, Endpoints: eps, Relay: home,
		Disco: base64.RawURLEncoding.EncodeToString(e.bind.DiscoPub[:]), KEM: kem, OS: runtime.GOOS, Version: Version, Reads: policy.Format, Behind: behind, Certs: certs, At: time.Now()}, e.cfg.SignKey)
	if err != nil {
		return
	}
	go func() {
		if err := e.cfg.Publish(env); err != nil {
			e.log.Debug("presence not published", "err", err)
			e.mu.Lock()
			e.lastPres = ""
			e.lastPub = time.Now().Add(2 * time.Second)
			e.mu.Unlock()
		}
	}()
}

func (e *Engine) syncRelays(st *trust.State) {
	want := map[string]bool{}
	if st.Policy != nil {
		for _, r := range st.Policy.Relays {
			want[r.URL] = true
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for u := range want {
		if e.relays[u] == nil {
			ctx, cancel := context.WithCancel(e.ctx)
			c := &relay.Client{URL: u, Net: e.net, Key: e.cfg.SignKey, Log: e.log, Recv: e.bind.FromRelay, Gone: func(relay.Key) {}}
			e.relays[u], e.relayCtx[u] = c, cancel
			go c.Run(ctx)
		}
	}
	for u, c := range e.relayCtx {
		if !want[u] {
			c()
			delete(e.relays, u)
			delete(e.relayCtx, u)
		}
	}
	// Home is the closest working relay, with some stickiness.
	best := e.home
	if c := e.relays[best]; c == nil || !c.Up() {
		best = ""
	}
	for u, c := range e.relays {
		if c.Up() && (best == "" || c.RTT() < e.relays[best].RTT()/2-5*time.Millisecond) {
			best = u
		}
	}
	e.home = best
	m := make(map[string]*relay.Client, len(e.relays))
	for k, v := range e.relays {
		m[k] = v
	}
	e.bind.SetRelays(m, best)
}

// pick chooses one live node for a tag and stays with it while it answers.
func (e *Engine) pick(key string, cands []*trust.Node) *trust.Node {
	if len(cands) == 0 {
		delete(e.active, key)
		return nil
	}
	// One that can't read the policy refuses everything. It is only used while
	// no other one answers, so that people learn the reason.
	st := e.ledger.State()
	ready := slices.DeleteFunc(slices.Clone(cands), func(n *trust.Node) bool { p := st.Presence[n.ID]; return p != nil && p.Behind })
	if slices.ContainsFunc(ready, func(n *trust.Node) bool { return e.peers[n.ID] != nil && e.peers[n.ID].Alive() }) {
		cands = ready
	}
	var cur, alive *trust.Node
	for _, n := range cands {
		p := e.peers[n.ID]
		if n.ID == e.active[key] {
			cur = n
		}
		if alive == nil && p != nil && p.Alive() {
			alive = n
		}
	}
	if cur != nil && (alive == nil || e.peers[cur.ID] != nil && e.peers[cur.ID].Alive()) {
		return cur
	}
	if alive == nil {
		alive = cands[0]
	}
	if cur != nil && cur != alive {
		e.log.Warn("failing over", "for", key, "from", cur.Name, "to", alive.Name)
	}
	e.active[key] = alive.ID
	return alive
}

func rendezvous(self string, ns []*trust.Node) []*trust.Node {
	ns = slices.Clone(ns)
	sort.Slice(ns, func(i, j int) bool { return policy.Digest(self, ns[i].ID) < policy.Digest(self, ns[j].ID) })
	return ns
}

// running lists the tasks in force. When one ends, so does what it allowed.
func running(st *trust.State, now time.Time) (ids []string) {
	for id, t := range st.Tasks {
		if now.Before(t.NotAfter) && !now.Before(t.Created.Add(-2*time.Minute)) {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids
}

// apply brings WireGuard, routes and relays in line with the verified state.
func (e *Engine) apply() {
	st := e.ledger.State()
	now := time.Now()
	self := st.Nodes[e.cfg.Self.ID]
	e.mu.Lock()
	if now := st.PolicyHash + fmt.Sprint(len(st.Dead), len(st.Nodes), st.Unread, st.Groups, running(st, now)); now != e.policy {
		e.policy = now
		e.filter.Invalidate()
	}
	e.mu.Unlock()
	if self == nil || st.Live(self, now) != nil {
		e.mu.Lock()
		if len(e.peers) > 0 {
			e.log.Error("this node was revoked or has expired, all connections are closed")
		}
		for id, p := range e.peers {
			e.drop(id, p)
		}
		e.mu.Unlock()
		// The other end can't say goodbye any more, so programs would hang.
		e.conns.Range(func(c, _ any) bool { c.(net.Conn).Close(); return true })
		return
	}
	e.syncRelays(st)
	e.publish()

	e.mu.Lock()
	defer e.mu.Unlock()
	before, moved := maps.Clone(e.active), map[netip.Addr]bool{}
	watch := map[string]bool{}
	var routes []netip.Prefix
	exit := false
	allowed := map[string][]netip.Prefix{}
	host := func(id string, a netip.Addr) {
		allowed[id] = append(allowed[id], netip.PrefixFrom(a, a.BitLen()))
	}
	if st.Policy != nil {
		for _, r := range st.Policy.Resources {
			if self.Kind == "gateway" && self.HasTag(r.Gateway) {
				continue // served here
			}
			gws := rendezvous(self.ID, st.Gateways(r.Gateway))
			for _, g := range gws {
				watch[g.ID] = true
			}
			if g := e.pick("gateway "+r.Gateway, gws); g != nil {
				if p := before["gateway "+r.Gateway]; p != "" && p != g.ID {
					moved[r.VIP4], moved[r.VIP6] = true, true
				}
				host(g.ID, r.VIP6)
				host(g.ID, r.VIP4)
			}
		}
		for _, r := range st.Policy.Routes {
			if self.HasTag(r.Via) {
				if !e.forward && e.cfg.Stack.Kernel() {
					name, _ := e.cfg.Stack.Name()
					if err := enableForwarding(name); err != nil {
						e.log.Error("cannot route", "err", err)
					}
					e.forward = true
				}
				continue
			}
			var via []*trust.Node
			for _, n := range st.Nodes {
				if n.HasTag(r.Via) && st.Live(n, now) == nil && (!r.Exit() || n.Name == e.cfg.ExitNode) {
					via = append(via, n)
				}
			}
			if (r.Exit() && e.cfg.ExitNode == "") || (!r.Exit() && !e.cfg.AcceptRoutes) {
				continue
			}
			for _, n := range via {
				watch[n.ID] = true
			}
			if n := e.pick("route "+r.Name, rendezvous(self.ID, via)); n != nil {
				// Mesh addresses prove who sends. A router must never speak for
				// one, nor receive what is meant for a node that is offline.
				allowed[n.ID] = append(allowed[n.ID], without(r.CIDR, e.cfg.Addrs.Range, trust.Prefix6(e.net))...)
				routes = append(routes, r.CIDR)
				exit = exit || r.Exit()
			}
		}
	}
	if len(moved) > 0 {
		// The new gateway knows nothing of connections to the old one. Close them,
		// or a pooled one would swallow the next request until it times out.
		go func() {
			e.mu.Lock() // until the routes are in place
			e.mu.Unlock()
			e.conns.Range(func(c, _ any) bool {
				if a, err := netip.ParseAddrPort(c.(net.Conn).RemoteAddr().String()); err == nil && moved[a.Addr().Unmap()] {
					c.(net.Conn).Close()
				}
				return true
			})
		}()
	}
	seen := map[string]bool{}
	for id, n := range st.Nodes {
		if id == self.ID || n.Kind == "relay" || st.Live(n, now) != nil || st.ByWG(n.WGKey) != n {
			continue
		}
		pr := st.Presence[id]
		if pr == nil {
			continue
		}
		db, err := base64.RawURLEncoding.DecodeString(pr.Disco)
		k, err2 := relay.ParseKey(n.WGKey)
		if err != nil || err2 != nil || len(db) != 32 {
			continue
		}
		seen[id] = true
		p, restarted := e.bind.SetPeer(k, [32]byte(db), pr.Endpoints, pr.Relay, watch[id])
		if restarted {
			// The peer lost its WireGuard sessions. Drop ours as well, otherwise
			// WireGuard would keep using a dead one for another 15 seconds.
			e.dev.IpcSet("public_key=" + hex.EncodeToString(p.Key[:]) + "\nremove=true\n")
			delete(e.applied, id)
		}
		e.peers[id] = p
		host(id, n.IP6)
		if st.UsableIP4(n) {
			host(id, n.IP4)
		}
		e.allowed[id] = allowed[id]
		e.pqTick(p, pr.KEM)
		e.configure(id, p)
	}
	for id, p := range e.peers {
		if !seen[id] {
			e.drop(id, p)
		}
	}
	e.routes = routes
	if err := e.cfg.Stack.SetRoutes(routes, exit); err != nil {
		e.log.Warn("routes", "err", err)
	}
}

// without returns the parts of p that lie outside of the holes.
func without(p netip.Prefix, holes ...netip.Prefix) []netip.Prefix {
	for _, h := range holes {
		if !p.Overlaps(h) {
			continue
		}
		if p.Bits() >= h.Bits() {
			return nil
		}
		low := netip.PrefixFrom(p.Addr(), p.Bits()+1)
		b := p.Addr().AsSlice()
		b[p.Bits()/8] |= 0x80 >> (p.Bits() % 8)
		a, _ := netip.AddrFromSlice(b)
		return append(without(low, holes...), without(netip.PrefixFrom(a, p.Bits()+1), holes...)...)
	}
	return []netip.Prefix{p}
}

func (e *Engine) drop(id string, p *Peer) {
	e.dev.IpcSet("public_key=" + hex.EncodeToString(p.Key[:]) + "\nremove=true\n")
	e.bind.RemovePeer(p.Key)
	delete(e.peers, id)
	delete(e.applied, id)
	delete(e.allowed, id)
	e.log.Info("peer removed", "id", id)
}

// configurePeer is called when a post-quantum key was agreed.
func (e *Engine) configurePeer(p *Peer) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for id, x := range e.peers {
		if x == p {
			e.configure(id, p)
		}
	}
}

func (e *Engine) configure(id string, p *Peer) {
	p.mu.Lock()
	ready, psk := p.pq.ready, p.pq.psk
	p.mu.Unlock()
	if !ready {
		return // never talk to a peer without post-quantum protection
	}
	var b strings.Builder
	fmt.Fprintf(&b, "public_key=%s\npreshared_key=%s\nendpoint=%s\nreplace_allowed_ips=true\n", hex.EncodeToString(p.Key[:]), hex.EncodeToString(psk[:]), p.Key)
	for _, a := range e.allowed[id] {
		fmt.Fprintf(&b, "allowed_ip=%s\n", a)
	}
	conf := b.String()
	if e.applied[id] == conf {
		return
	}
	if err := e.dev.IpcSet(conf); err != nil {
		e.log.Error("configure peer", "id", id, "err", err)
		return
	}
	e.applied[id] = conf
}

// decide is the packet filter's policy question for a new inbound connection.
func (e *Engine) decide(src, dst netip.Addr, proto uint8, port uint16) bool {
	st := e.ledger.State()
	n := st.ByIP(src)
	name := map[uint8]string{pTCP: "tcp", pUDP: "udp", pICMP: "icmp", pICMPv6: "icmp"}[proto]
	if name == "icmp" {
		port = 0
	}
	ok, why := e.allowConn(st, n, dst, name, port)
	if e.cfg.OnFlow != nil {
		e.cfg.OnFlow(n, dst, name, port, ok, why)
	}
	return ok
}

func (e *Engine) allowConn(st *trust.State, n *trust.Node, dst netip.Addr, proto string, port uint16) (bool, []string) {
	self := st.LiveNode(e.cfg.Self.ID)
	if n == nil || self == nil || st.Policy == nil || dst == e.cfg.Addrs.DNS {
		return false, nil
	}
	var t policy.Target
	switch {
	case dst == self.IP4 || dst == self.IP6:
		if self.Kind == "gateway" && proto == "tcp" && port == GatewayPort {
			return true, []string{"gateway-api"} // authorizes each call itself
		}
		t = policy.Target{Type: "Host", Name: self.Name, Kind: self.Kind, Tags: self.Tags}
	default:
		if self.Kind == "gateway" {
			for _, r := range st.Policy.Resources {
				if dst == r.VIP4 || dst == r.VIP6 {
					// The gateway authorizes and records the session itself.
					return self.HasTag(r.Gateway) && proto == "tcp" && int(port) == r.Port, []string{"gateway"}
				}
			}
		}
		var best *policy.Route
		for _, r := range st.Policy.Routes {
			if self.HasTag(r.Via) && r.CIDR.Contains(dst) && (best == nil || r.CIDR.Bits() > best.CIDR.Bits()) {
				best = r
			}
		}
		if best == nil || e.cfg.Addrs.Range.Contains(dst) || trust.Prefix6(e.net).Contains(dst) {
			return false, nil
		}
		t = policy.Target{Type: "Route", Name: best.Name, Tags: best.Tags}
	}
	f := policy.Facts{Port: int(port), Proto: proto}
	if n.Kind == "agent" {
		tk := st.ActiveTask(n, t.Name, time.Now())
		f.Task = tk != nil
	}
	v := st.Engine.Decide(st.Principal(n), "connect", t, f)
	return v.Outcome == policy.Allow, v.Policies
}

// WhoIs maps a mesh address to the node that provably owns it.
func (e *Engine) WhoIs(a net.Addr) *trust.Node {
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return nil
	}
	return e.ledger.State().ByIP(ap.Addr())
}

// reaches tells whether packets to this address travel through the mesh. Others
// would leave this computer the ordinary way, without any protection.
func (e *Engine) reaches(ip netip.Addr) bool {
	if e.cfg.Addrs.Range.Contains(ip) || trust.Prefix6(e.net).Contains(ip) {
		return true
	}
	if !ip.IsGlobalUnicast() {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.ContainsFunc(e.routes, func(p netip.Prefix) bool { return p.Contains(ip) })
}

// Dial connects to a mesh name or address.
func (e *Engine) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	st := e.ledger.State()
	ips := Usable(e.cfg.Stack, Resolve(st, host)...)
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip = ip.Unmap(); !e.reaches(ip) {
			return nil, fmt.Errorf("%s is not an address on this network", host)
		}
		ips = []netip.Addr{ip}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("%s is not a name on this network", host)
	}
	pn, err := net.LookupPort(network, port)
	if err != nil {
		return nil, err
	}
	// Race the address families with a small head start for the first: the other
	// end may run on a host where one of them is switched off.
	ctx, cancel := context.WithCancel(ctx)
	type result struct {
		c   net.Conn
		err error
	}
	ch := make(chan result, len(ips))
	for i, ip := range ips {
		go func() {
			select {
			case <-time.After(time.Duration(i) * 200 * time.Millisecond):
			case <-ctx.Done():
				ch <- result{nil, ctx.Err()}
				return
			}
			c, err := e.cfg.Stack.Dial(ctx, network, netip.AddrPortFrom(ip, uint16(pn)))
			ch <- result{c, err}
		}()
	}
	var last error
	for i := range ips {
		r := <-ch
		if r.err == nil {
			cancel()
			go func() {
				for range len(ips) - i - 1 {
					if x := <-ch; x.c != nil {
						x.c.Close()
					}
				}
			}()
			t := &tracked{r.c, &e.conns}
			e.conns.Store(t, nil)
			return t, nil
		}
		last = r.err
	}
	cancel()
	return nil, last
}

type tracked struct {
	net.Conn
	in *sync.Map
}

func (t *tracked) Close() error { t.in.Delete(t); return t.Conn.Close() }
func (t *tracked) CloseWrite() error {
	if c, ok := t.Conn.(interface{ CloseWrite() error }); ok {
		return c.CloseWrite()
	}
	return t.Close()
}

type PeerStatus struct {
	Name, Kind, User string
	IP4, IP6         netip.Addr
	Path             string // direct, relay or none
	Addr             string
	RTT              string
	Alive            bool
	PQ               bool
	Handshake        time.Time
	Tx, Rx           int64
}

type Status struct {
	Self      *trust.Node
	Domain    string
	Home      string
	Endpoints []netip.AddrPort
	Peers     []PeerStatus
	Dropped   int64
	DirectTx  int64
	RelayTx   int64
	Active    map[string]string
}

func (e *Engine) Status() Status {
	st := e.ledger.State()
	hs := map[string]time.Time{}
	if s, err := e.dev.IpcGet(); err == nil {
		k := ""
		for _, l := range strings.Split(s, "\n") {
			a, v, _ := strings.Cut(l, "=")
			var n int64
			fmt.Sscan(v, &n)
			switch a {
			case "public_key":
				k = v
			case "last_handshake_time_sec":
				if n > 0 {
					hs[k] = time.Unix(n, 0)
				}
			}
		}
	}
	s := Status{Self: e.cfg.Self, Domain: Domain(st), Endpoints: e.endpoints(), Dropped: e.filter.Dropped.Load(),
		DirectTx: e.bind.DirectTx.Load(), RelayTx: e.bind.RelayTx.Load(), Active: map[string]string{}}
	e.mu.Lock()
	defer e.mu.Unlock()
	s.Home = e.home
	for k, id := range e.active {
		if n := st.Nodes[id]; n != nil {
			s.Active[k] = n.Name
		}
	}
	for id, p := range e.peers {
		n := st.Nodes[id]
		if n == nil {
			continue
		}
		ps := PeerStatus{Name: n.Name, Kind: n.Kind, User: n.User, IP4: n.IP4, IP6: n.IP6, Path: "none", Alive: p.Alive(),
			Tx: p.tx.Load(), Rx: p.rx.Load(), Handshake: hs[hex.EncodeToString(p.Key[:])]}
		p.mu.Lock()
		ps.PQ = p.pq.ready
		p.mu.Unlock()
		if d := p.direct(); d != nil {
			ps.Path, ps.Addr, ps.RTT = "direct", d.addr.String(), d.rtt.Round(10*time.Microsecond).String()
		} else if !ps.Handshake.IsZero() || ps.Alive {
			ps.Path = "relay"
		}
		s.Peers = append(s.Peers, ps)
	}
	sort.Slice(s.Peers, func(i, j int) bool { return s.Peers[i].Name < s.Peers[j].Name })
	return s
}
