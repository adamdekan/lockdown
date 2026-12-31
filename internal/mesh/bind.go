package mesh

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/adamdekan/lockdown/internal/relay"
	"golang.org/x/crypto/nacl/box"
	"golang.zx2c4.com/wireguard/conn"
)

// Disco packets find and check direct paths. They share the UDP socket and the
// relay with WireGuard and are sealed with NaCl box between per boot keys that
// each node publishes under its signature.
var discoMagic = [4]byte{'L', 'D', 0xd1, 0x5c}

const (
	discoHdr  = 4 + 32 + 24
	mPing     = 1 // txid
	mPong     = 2 // txid, observed address
	mCallMe   = 3 // endpoints, asks the peer to ping them
	mPQInit   = 4 // see pq.go
	mPQAck    = 5
	pathTTL   = 6500 * time.Millisecond
	pingEvery = time.Second
	aliveFor  = 4 * time.Second
	idleAfter = 90 * time.Second

	// What one peer can make this node remember, and do.
	maxPings  = 64
	maxAddrs  = 32
	callEvery = time.Second
)

type path struct {
	addr  netip.AddrPort
	ep    conn.Endpoint
	until time.Time
	rtt   time.Duration
}

// Peer is one remote node. It is WireGuard's view of the endpoint: how packets
// actually travel (which address, or a relay) is decided underneath.
type Peer struct {
	Key    relay.Key
	fakeIP netip.Addr // stable per peer, feeds WireGuard's handshake rate limiter

	best     atomic.Pointer[path]
	lastSend atomic.Int64
	lastPong atomic.Int64
	tx, rx   atomic.Int64

	mu       sync.Mutex
	discoPub [32]byte
	shared   *[32]byte
	eps      []netip.AddrPort
	home     string
	pings    map[[12]byte]sentPing
	lastTry  time.Time
	lastPing time.Time
	lastCall time.Time
	heard    [maxPings][12]byte // the last pings answered, one that comes again is a copy
	nextID   int
	addrs    []netip.AddrPort // where it has answered, oldest first; guarded by Bind.mu
	watch    bool             // keep probing even when idle (gateways and routers)
	pq       pqState
}

type sentPing struct {
	at   time.Time
	addr netip.AddrPort // zero for relay
}

func (p *Peer) ClearSrc()           {}
func (p *Peer) SrcToString() string { return "" }
func (p *Peer) SrcIP() netip.Addr   { return netip.Addr{} }
func (p *Peer) DstToString() string { return p.Key.String() }
func (p *Peer) DstToBytes() []byte  { return p.Key[:] }
func (p *Peer) DstIP() netip.Addr   { return p.fakeIP }

// Alive reports whether the peer answered recently on any path.
func (p *Peer) Alive() bool { return time.Since(time.Unix(0, p.lastPong.Load())) < aliveFor }

func (p *Peer) direct() *path {
	b := p.best.Load()
	if b == nil || time.Now().After(b.until) {
		return nil
	}
	return b
}

type stunAsk struct {
	of netip.AddrPort
	at time.Time
}

type relayPkt struct {
	from *Peer
	b    []byte
}

// Bind is a conn.Bind that sends over the best direct path or a relay.
type Bind struct {
	std       conn.Bind
	log       *slog.Logger
	self      relay.Key
	discoPriv *[32]byte
	DiscoPub  *[32]byte
	onPQ      func(p *Peer, t byte, b []byte)
	onSTUN    func(netip.AddrPort)

	mu     sync.RWMutex
	peers  map[relay.Key]*Peer
	byAddr map[netip.AddrPort]*Peer
	relays map[string]*relay.Client
	home   string
	asked  map[[12]byte]stunAsk

	relayIn chan relayPkt
	closed  chan struct{}
	port    uint16
	localEP func() []netip.AddrPort

	RelayTx, DirectTx atomic.Int64
}

func NewBind(self relay.Key, log *slog.Logger) *Bind {
	pub, priv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return &Bind{std: conn.NewDefaultBind(), log: log, self: self, discoPriv: priv, DiscoPub: pub,
		peers: map[relay.Key]*Peer{}, byAddr: map[netip.AddrPort]*Peer{}, relays: map[string]*relay.Client{}, asked: map[[12]byte]stunAsk{},
		relayIn: make(chan relayPkt, 2048)}
}

func (b *Bind) peer(k relay.Key) *Peer {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.peers[k]
}

// SetPeer adds or updates a peer from its signed presence. It reports whether a
// known peer has restarted, in which case the post-quantum exchange starts over.
func (b *Bind) SetPeer(k relay.Key, disco [32]byte, eps []netip.AddrPort, home string, watch bool) (_ *Peer, restarted bool) {
	b.mu.Lock()
	p := b.peers[k]
	if p == nil {
		var a [16]byte
		copy(a[:], k[:16])
		a[0] = 0xfc
		p = &Peer{Key: k, fakeIP: netip.AddrFrom16(a), pings: map[[12]byte]sentPing{}}
		b.peers[k] = p
	}
	b.mu.Unlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.shared == nil || p.discoPub != disco {
		restarted = p.shared != nil
		p.pq = pqState{}
		p.discoPub = disco
		p.shared = new([32]byte)
		box.Precompute(p.shared, &disco, b.discoPriv)
		p.best.Store(nil) // the peer restarted
	}
	if len(eps) > 24 {
		eps = eps[:24]
	}
	p.eps, p.home, p.watch = eps, home, watch
	return p, restarted
}

func (b *Bind) RemovePeer(k relay.Key) {
	b.mu.Lock()
	defer b.mu.Unlock()
	p := b.peers[k]
	delete(b.peers, k)
	for a, x := range b.byAddr {
		if x == p {
			delete(b.byAddr, a)
		}
	}
}

func (b *Bind) SetRelays(m map[string]*relay.Client, home string) {
	b.mu.Lock()
	b.relays, b.home = m, home
	b.mu.Unlock()
}

func (b *Bind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actual, err := b.std.Open(port)
	// Without IPv6 on the computer it opens the port and reports 0, and then
	// others in the same network could not be told where to reach us directly.
	for i := 0; err == nil && actual == 0; i++ {
		if port != 0 {
			actual = port
			break
		}
		b.std.Close()
		var c *net.UDPConn
		if c, err = net.ListenUDP("udp4", nil); err != nil {
			break
		}
		free := uint16(c.LocalAddr().(*net.UDPAddr).Port)
		c.Close()
		if fns, _, err = b.std.Open(free); err == nil {
			actual = free
		} else if i < 10 {
			err = nil // somebody else was faster, take another one
		}
	}
	if err != nil {
		return nil, 0, err
	}
	closed := make(chan struct{})
	b.mu.Lock()
	b.closed, b.port = closed, actual
	b.mu.Unlock()
	out := []conn.ReceiveFunc{func(pkts [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		select {
		case <-closed:
			return 0, net.ErrClosed
		case r := <-b.relayIn:
			n := 0
			for {
				sizes[n] = copy(pkts[n], r.b)
				eps[n] = r.from
				n++
				if n == len(pkts) {
					return n, nil
				}
				select {
				case r = <-b.relayIn:
				default:
					return n, nil
				}
			}
		}
	}}
	for _, fn := range fns {
		out = append(out, b.wrap(fn))
	}
	return out, actual, nil
}

func (b *Bind) wrap(fn conn.ReceiveFunc) conn.ReceiveFunc {
	var lastAddr netip.AddrPort
	var lastPeer *Peer
	return func(pkts [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, err := fn(pkts, sizes, eps)
		for i := range n {
			if sizes[i] == 0 {
				continue
			}
			p := pkts[i][:sizes[i]]
			var from netip.AddrPort
			if e, ok := eps[i].(*conn.StdNetEndpoint); ok {
				from = netip.AddrPortFrom(e.Addr().Unmap(), e.Port())
			}
			if len(p) >= discoHdr && [4]byte(p[:4]) == discoMagic {
				b.disco(p, from, nil)
				sizes[i] = 0
				continue
			}
			if len(p) >= 20 && binary.BigEndian.Uint32(p[4:]) == 0x2112A442 && p[0] == 1 {
				if a, ok := relay.STUNReply(p); ok && b.onSTUN != nil && b.wasAsked([12]byte(p[8:20]), from) {
					b.onSTUN(a)
				}
				sizes[i] = 0
				continue
			}
			if from != lastAddr || lastPeer == nil {
				b.mu.RLock()
				lastPeer = b.byAddr[from]
				b.mu.RUnlock()
				lastAddr = from
			}
			if lastPeer == nil {
				sizes[i] = 0 // only addresses proven by disco may talk to WireGuard
				continue
			}
			lastPeer.rx.Add(int64(len(p)))
			eps[i] = lastPeer
		}
		return n, err
	}
}

// FromRelay is called for each packet a relay delivers.
func (b *Bind) FromRelay(from relay.Key, pkt []byte) {
	p := b.peer(from)
	if p == nil {
		return
	}
	if len(pkt) >= discoHdr && [4]byte(pkt[:4]) == discoMagic {
		b.disco(pkt, netip.AddrPort{}, p)
		return
	}
	p.rx.Add(int64(len(pkt)))
	select {
	case b.relayIn <- relayPkt{p, append([]byte(nil), pkt...)}:
	default: // WireGuard is behind, behave like a full socket buffer
	}
}

func (b *Bind) Close() error {
	b.mu.Lock()
	if b.closed != nil {
		close(b.closed)
		b.closed = nil
	}
	b.mu.Unlock()
	return b.std.Close()
}

func (b *Bind) SetMark(m uint32) error { return b.std.SetMark(m) }
func (b *Bind) BatchSize() int         { return b.std.BatchSize() }

func (b *Bind) ParseEndpoint(s string) (conn.Endpoint, error) {
	k, err := relay.ParseKey(s)
	if err != nil {
		return nil, err
	}
	if p := b.peer(k); p != nil {
		return p, nil
	}
	return nil, conn.ErrWrongEndpointType
}

func (b *Bind) Send(bufs [][]byte, ep conn.Endpoint) error {
	p, ok := ep.(*Peer)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	p.lastSend.Store(time.Now().UnixNano())
	var n int64
	for _, x := range bufs {
		n += int64(len(x))
	}
	p.tx.Add(n)
	if d := p.direct(); d != nil {
		if b.std.Send(bufs, d.ep) == nil {
			b.DirectTx.Add(n)
			return nil
		}
		p.best.CompareAndSwap(d, nil)
	}
	b.discover(p)
	b.RelayTx.Add(n)
	for _, x := range bufs {
		b.viaRelay(p, x)
	}
	return nil
}

func (b *Bind) viaRelay(p *Peer, x []byte) bool {
	p.mu.Lock()
	home := p.home
	p.mu.Unlock()
	b.mu.RLock()
	defer b.mu.RUnlock()
	if c := b.relays[home]; c != nil && c.Send(p.Key, x) {
		return true
	}
	if c := b.relays[b.home]; b.home != home && c != nil && c.Send(p.Key, x) {
		return true
	}
	for u, c := range b.relays {
		if u != home && u != b.home && c.Send(p.Key, x) {
			return true
		}
	}
	return false
}

// ask sends a STUN request.
func (b *Bind) ask(server netip.AddrPort) {
	x := relay.STUNRequest()
	b.mu.Lock()
	for k, q := range b.asked {
		if time.Since(q.at) > 10*time.Second {
			delete(b.asked, k)
		}
	}
	b.asked[[12]byte(x[8:20])] = stunAsk{netip.AddrPortFrom(server.Addr().Unmap(), server.Port()), time.Now()}
	b.mu.Unlock()
	b.sendTo(server, x)
}

// wasAsked tells whether this is the answer to a question of ours, from whom we
// asked. Anybody can send a packet that looks like one.
func (b *Bind) wasAsked(id [12]byte, from netip.AddrPort) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	q, ok := b.asked[id]
	if !ok || q.of != from || time.Since(q.at) > 10*time.Second {
		return false
	}
	delete(b.asked, id)
	return true
}

func (b *Bind) sendTo(addr netip.AddrPort, x []byte) error {
	ep, err := b.std.ParseEndpoint(addr.String())
	if err != nil {
		return err
	}
	return b.std.Send([][]byte{x}, ep)
}

func (b *Bind) seal(p *Peer, t byte, body []byte) []byte {
	p.mu.Lock()
	sh := p.shared
	p.mu.Unlock()
	if sh == nil {
		return nil
	}
	out := make([]byte, 0, discoHdr+1+len(body)+box.Overhead)
	out = append(out, discoMagic[:]...)
	out = append(out, b.self[:]...)
	var nonce [24]byte
	rand.Read(nonce[:])
	out = append(out, nonce[:]...)
	return box.SealAfterPrecomputation(out, append([]byte{t}, body...), &nonce, sh)
}

// sendDisco sends over the direct path if there is one, otherwise by relay.
func (b *Bind) sendDisco(p *Peer, t byte, body []byte) {
	x := b.seal(p, t, body)
	if x == nil {
		return
	}
	if d := p.direct(); d != nil && b.std.Send([][]byte{x}, d.ep) == nil {
		return
	}
	b.viaRelay(p, x)
}

func (b *Bind) ping(p *Peer, addr netip.AddrPort) {
	var id [12]byte
	rand.Read(id[:])
	p.mu.Lock()
	for k, v := range p.pings {
		if time.Since(v.at) > 5*time.Second {
			delete(p.pings, k)
		}
	}
	// The path in use is always checked.
	if d := p.direct(); len(p.pings) >= maxPings && (d == nil || d.addr != addr) {
		p.mu.Unlock()
		return
	}
	p.pings[id] = sentPing{time.Now(), addr}
	p.mu.Unlock()
	x := b.seal(p, mPing, id[:])
	if x == nil {
		return
	}
	if addr.IsValid() {
		b.sendTo(addr, x)
	} else {
		b.viaRelay(p, x)
	}
}

// discover tries every known address and asks the peer to do the same, which
// opens the NAT mappings on both sides.
func (b *Bind) discover(p *Peer) {
	p.mu.Lock()
	if time.Since(p.lastTry) < 3*time.Second || p.shared == nil {
		p.mu.Unlock()
		return
	}
	p.lastTry = time.Now()
	eps := p.eps
	p.mu.Unlock()
	go func() {
		if b.localEP != nil {
			j, _ := json.Marshal(b.localEP())
			if x := b.seal(p, mCallMe, j); x != nil {
				b.viaRelay(p, x)
			}
		}
		b.ping(p, netip.AddrPort{})
		for _, a := range eps {
			b.ping(p, a)
		}
	}()
}

func (b *Bind) disco(pkt []byte, from netip.AddrPort, via *Peer) {
	var k relay.Key
	copy(k[:], pkt[4:])
	p := b.peer(k)
	if p == nil || (via != nil && via != p) {
		return
	}
	p.mu.Lock()
	sh := p.shared
	p.mu.Unlock()
	if sh == nil {
		return
	}
	var nonce [24]byte
	copy(nonce[:], pkt[36:])
	m, ok := box.OpenAfterPrecomputation(nil, pkt[discoHdr:], &nonce, sh)
	if !ok || len(m) < 1 {
		return
	}
	body := m[1:]
	switch m[0] {
	case mPing:
		if len(body) != 12 {
			return
		}
		p.mu.Lock()
		again := slices.Contains(p.heard[:], [12]byte(body))
		if !again {
			p.heard[p.nextID%maxPings] = [12]byte(body)
			p.nextID++
		}
		p.mu.Unlock()
		if again {
			return
		}
		x := b.seal(p, mPong, append(append([]byte{}, body...), from.String()...))
		if from.IsValid() {
			// The peer says it is here, so check that. This goes first: the peer
			// uses the path once it has the answer below, and until its own
			// answer to this has arrived, nothing from there is let in.
			if d := p.direct(); d == nil || d.addr != from {
				p.mu.Lock()
				known := false
				for _, s := range p.pings {
					known = known || (s.addr == from && time.Since(s.at) < time.Second)
				}
				p.mu.Unlock()
				if !known {
					b.ping(p, from)
				}
			}
			b.sendTo(from, x)
		} else {
			b.viaRelay(p, x)
		}
	case mPong:
		if len(body) < 12 {
			return
		}
		var id [12]byte
		copy(id[:], body)
		p.mu.Lock()
		s, ok := p.pings[id]
		delete(p.pings, id)
		p.mu.Unlock()
		if !ok {
			return
		}
		p.lastPong.Store(time.Now().UnixNano())
		if !s.addr.IsValid() || !from.IsValid() || s.addr != from {
			return
		}
		b.learn(from, p)
		rtt := time.Since(s.at)
		cur := p.direct()
		if cur == nil || cur.addr == from || rtt < cur.rtt*3/4 {
			ep, err := b.std.ParseEndpoint(from.String())
			if err != nil {
				return
			}
			if cur == nil {
				b.log.Debug("direct path", "peer", p.Key.String()[:8], "addr", from, "rtt", rtt.Round(time.Microsecond))
			} else if cur.addr == from {
				ep = cur.ep
			}
			p.best.Store(&path{from, ep, time.Now().Add(pathTTL), rtt})
		}
	case mCallMe:
		var eps []netip.AddrPort
		if json.Unmarshal(body, &eps) != nil || len(eps) > 24 {
			return
		}
		p.mu.Lock()
		soon := time.Since(p.lastCall) < callEvery
		if !soon {
			p.lastTry, p.lastCall = time.Now(), time.Now()
		}
		p.mu.Unlock()
		if soon {
			return
		}
		for _, a := range eps {
			b.ping(p, a)
		}
	case mPQInit, mPQAck:
		if b.onPQ != nil {
			b.onPQ(p, m[0], body)
		}
	}
}

// learn lets packets from an address through to WireGuard. It must have
// answered a ping, a ping alone could come from anywhere.
func (b *Bind) learn(a netip.AddrPort, p *Peer) {
	b.mu.RLock()
	same := b.byAddr[a] == p
	b.mu.RUnlock()
	if same {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.peers[p.Key] == p {
		if len(p.addrs) >= maxAddrs {
			if b.byAddr[p.addrs[0]] == p {
				delete(b.byAddr, p.addrs[0])
			}
			p.addrs = p.addrs[1:]
		}
		b.byAddr[a], p.addrs = p, append(p.addrs, a)
	}
}

// Tick keeps active paths fresh. It runs about once a second.
func (b *Bind) Tick() {
	b.mu.RLock()
	ps := make([]*Peer, 0, len(b.peers))
	for _, p := range b.peers {
		ps = append(ps, p)
	}
	b.mu.RUnlock()
	for _, p := range ps {
		p.mu.Lock()
		active := p.watch || time.Since(time.Unix(0, p.lastSend.Load())) < idleAfter
		due := active && time.Since(p.lastPing) >= pingEvery-100*time.Millisecond
		if due {
			p.lastPing = time.Now()
		}
		p.mu.Unlock()
		if !due {
			continue
		}
		if d := p.direct(); d != nil {
			b.ping(p, d.addr)
		} else {
			b.discover(p)
			b.ping(p, netip.AddrPort{})
		}
	}
}
