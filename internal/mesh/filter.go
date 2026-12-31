package mesh

import (
	"encoding/binary"
	"hash/maphash"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/tun"
)

const (
	pTCP    = 6
	pUDP    = 17
	pICMP   = 1
	pICMPv6 = 58
)

type flowKey struct {
	local, remote netip.AddrPort
	proto         uint8
}

type flow struct {
	out     bool // started by this side
	blocked bool // refused; replies must not turn it into an outbound flow
	gen     uint64
	seen    int64 // unix seconds
}

const (
	blockFor = 30  // seconds
	maxFlows = 512 // that one peer can start, per shard
	udpStays = 60  // seconds
)

type shard struct {
	sync.Mutex
	m  map[flowKey]*flow
	in map[netip.Addr]int // flows started from there
}

func (s *shard) remove(k flowKey) {
	if fl := s.m[k]; fl != nil && !fl.out {
		if s.in[k.remote.Addr()]--; s.in[k.remote.Addr()] <= 0 {
			delete(s.in, k.remote.Addr())
		}
	}
	delete(s.m, k)
}

// add stores a flow. A peer with too many loses an old one of its own, which
// only means that its next packet goes through the policy again. That isn't so
// for UDP while the program here still sends: its next packet would look like
// the start of a new flow from this side. So those stay, and add says no.
func (s *shard) add(k flowKey, fl *flow) bool {
	s.remove(k)
	if a := k.remote.Addr(); !fl.out {
		if s.in[a] >= maxFlows {
			var old flowKey
			n, seen := 0, int64(0)
			for x, y := range s.m {
				if y.out || x.remote.Addr() != a || x.proto == pUDP && fl.seen-y.seen < min(udpStays, y.ttl(pUDP)) {
					continue
				}
				if n == 0 || y.seen < seen {
					old, seen = x, y.seen
				}
				if n++; n == 8 {
					break
				}
			}
			if n == 0 {
				return false
			}
			s.remove(old)
		}
		s.in[a]++
	}
	s.m[k] = fl
	return true
}

// Decider answers whether a peer may open a connection to this node.
type Decider func(src, dst netip.Addr, proto uint8, port uint16) bool

// Filter is a stateful default-deny packet filter in front of the TUN device.
// WireGuard has already proven that src belongs to the sending peer.
type Filter struct {
	tun.Device
	decide  Decider
	gen     atomic.Uint64
	seed    maphash.Seed
	shards  [64]shard
	Dropped atomic.Int64
	now     atomic.Int64

	fragMu sync.Mutex
	frags  map[fragKey]int64 // packets whose first fragment was let in, and when
}

type fragKey struct {
	src, dst netip.Addr
	proto    uint8
	id       uint32
}

func NewFilter(d tun.Device, decide Decider) *Filter {
	f := &Filter{Device: d, decide: decide, seed: maphash.MakeSeed(), frags: map[fragKey]int64{}}
	for i := range f.shards {
		f.shards[i].m, f.shards[i].in = map[flowKey]*flow{}, map[netip.Addr]int{}
	}
	f.now.Store(time.Now().Unix())
	return f
}

// Invalidate forces every established flow through the policy again.
func (f *Filter) Invalidate() { f.gen.Add(1) }

func (f *Filter) shard(k flowKey) *shard {
	return &f.shards[maphash.Comparable(f.seed, k)%uint64(len(f.shards))]
}

type pkt struct {
	src, dst     netip.Addr
	proto        uint8
	sport, dport uint16
	syn          bool // TCP connection attempt
	echoReq      bool
	icmpErr      bool
	fragment     bool // not the first fragment
	more         bool // the first one of several
	id           uint32
}

func parse(b []byte) (p pkt, ok bool) {
	if len(b) < 20 {
		return p, false
	}
	var l4 []byte
	switch b[0] >> 4 {
	case 4:
		ihl := int(b[0]&15) * 4
		if ihl < 20 || len(b) < ihl {
			return p, false
		}
		p.src, p.dst, p.proto = netip.AddrFrom4([4]byte(b[12:16])), netip.AddrFrom4([4]byte(b[16:20])), b[9]
		frag := binary.BigEndian.Uint16(b[6:])
		p.id, p.more = uint32(binary.BigEndian.Uint16(b[4:])), frag&0x2000 != 0
		if off := frag & 0x1fff; off != 0 {
			// A tiny offset could overwrite the header that was checked.
			p.fragment = true
			return p, off >= 8
		}
		l4 = b[ihl:]
	case 6:
		if len(b) < 40 {
			return p, false
		}
		p.src, p.dst, p.proto = netip.AddrFrom16([16]byte(b[8:24])), netip.AddrFrom16([16]byte(b[24:40])), b[6]
		l4 = b[40:]
		if p.proto == 44 { // fragment header
			if len(l4) < 8 {
				return p, false
			}
			p.proto = l4[0]
			p.id, p.more = binary.BigEndian.Uint32(l4[4:]), l4[3]&1 != 0
			if off := binary.BigEndian.Uint16(l4[2:]) >> 3; off != 0 {
				p.fragment = true
				return p, off >= 8
			}
			l4 = l4[8:]
		}
	default:
		return p, false
	}
	switch p.proto {
	case pTCP:
		if len(l4) < 20 {
			return p, false
		}
		p.sport, p.dport = binary.BigEndian.Uint16(l4), binary.BigEndian.Uint16(l4[2:])
		p.syn = l4[13]&0x12 == 0x02
	case pUDP:
		if len(l4) < 8 {
			return p, false
		}
		p.sport, p.dport = binary.BigEndian.Uint16(l4), binary.BigEndian.Uint16(l4[2:])
	case pICMP, pICMPv6:
		if len(l4) < 8 {
			return p, false
		}
		t := l4[0]
		id := binary.BigEndian.Uint16(l4[4:])
		if p.proto == pICMP {
			p.echoReq, p.icmpErr = t == 8, t == 3 || t == 11
			if t != 0 && !p.echoReq && !p.icmpErr {
				return p, false
			}
		} else {
			p.echoReq, p.icmpErr = t == 128, t >= 1 && t <= 3
			if t != 129 && !p.echoReq && !p.icmpErr {
				return p, false
			}
		}
		p.sport, p.dport = id, id
	default:
		return p, false // only TCP, UDP and ICMP exist on the mesh
	}
	return p, true
}

func ttl(proto uint8) int64 {
	switch proto {
	case pTCP:
		return 2 * 3600
	case pUDP:
		return 180
	}
	return 30
}

func (fl *flow) ttl(proto uint8) int64 {
	if fl.blocked {
		return blockFor
	}
	return ttl(proto)
}

func (f *Filter) outbound(b []byte) bool {
	p, ok := parse(b)
	if !ok {
		return false
	}
	if p.fragment || p.icmpErr {
		return true
	}
	k := flowKey{netip.AddrPortFrom(p.src, p.sport), netip.AddrPortFrom(p.dst, p.dport), p.proto}
	s, now := f.shard(k), f.now.Load()
	s.Lock()
	defer s.Unlock()
	if fl := s.m[k]; fl != nil && now-fl.seen < fl.ttl(p.proto) {
		// A blocked flow stays blocked for as long as the program here sends.
		fl.seen = now
		return !fl.blocked
	}
	// Only a connection attempt may open a TCP flow. Otherwise a late reply on
	// a connection that policy just closed would open it again.
	if p.proto != pTCP || p.syn {
		s.add(k, &flow{out: true, seen: now})
	}
	return true
}

func (f *Filter) inbound(b []byte) bool {
	p, ok := parse(b)
	if !ok {
		return false
	}
	if p.fragment {
		f.fragMu.Lock()
		defer f.fragMu.Unlock()
		at, ok := f.frags[fragKey{p.src, p.dst, p.proto, p.id}]
		return ok && f.now.Load()-at < fragFor
	}
	if p.icmpErr {
		return f.about(b, p)
	}
	if !f.passes(p) {
		return false
	}
	if p.more {
		f.fragMu.Lock()
		if len(f.frags) >= 4096 {
			clear(f.frags)
		}
		f.frags[fragKey{p.src, p.dst, p.proto, p.id}] = f.now.Load()
		f.fragMu.Unlock()
	}
	return true
}

const fragFor = 30 // seconds, as long as others wait for the rest of a packet

// about lets an ICMP error in when it belongs to something that is open. It
// carries the start of the packet that it is about.
func (f *Filter) about(b []byte, p pkt) bool {
	in := b[min(len(b), 48):]
	if p.proto == pICMP {
		in = b[min(len(b), int(b[0]&15)*4+8):]
	}
	var k flowKey
	var l4 []byte
	switch {
	case p.proto == pICMP && len(in) >= 20 && in[0]>>4 == 4 && binary.BigEndian.Uint16(in[6:])&0x1fff == 0:
		k.proto, l4 = in[9], in[min(len(in), int(in[0]&15)*4):]
		k.local, k.remote = netip.AddrPortFrom(netip.AddrFrom4([4]byte(in[12:16])), 0), netip.AddrPortFrom(netip.AddrFrom4([4]byte(in[16:20])), 0)
	case p.proto == pICMPv6 && len(in) >= 40 && in[0]>>4 == 6:
		k.proto, l4 = in[6], in[40:]
		k.local, k.remote = netip.AddrPortFrom(netip.AddrFrom16([16]byte(in[8:24])), 0), netip.AddrPortFrom(netip.AddrFrom16([16]byte(in[24:40])), 0)
	}
	if len(l4) < 8 || k.local.Addr() != p.dst {
		return false
	}
	from, to := binary.BigEndian.Uint16(l4), binary.BigEndian.Uint16(l4[2:])
	if k.proto == pICMP || k.proto == pICMPv6 {
		from = binary.BigEndian.Uint16(l4[4:])
		to = from
	}
	k.local, k.remote = netip.AddrPortFrom(k.local.Addr(), from), netip.AddrPortFrom(k.remote.Addr(), to)
	s := f.shard(k)
	s.Lock()
	defer s.Unlock()
	fl := s.m[k]
	return fl != nil && !fl.blocked && f.now.Load()-fl.seen < fl.ttl(k.proto)
}

func (f *Filter) passes(p pkt) bool {
	k := flowKey{netip.AddrPortFrom(p.dst, p.dport), netip.AddrPortFrom(p.src, p.sport), p.proto}
	s, now, gen := f.shard(k), f.now.Load(), f.gen.Load()
	s.Lock()
	fl := s.m[k]
	if fl != nil && now-fl.seen >= fl.ttl(p.proto) {
		s.remove(k)
		fl = nil
	}
	if fl != nil && fl.blocked && fl.gen == gen {
		s.Unlock()
		return false
	}
	if fl != nil && !fl.blocked && (fl.out || fl.gen == gen) && !(p.syn && fl.out) {
		fl.seen = now
		s.Unlock()
		return true
	}
	s.Unlock()
	if (p.proto == pICMP || p.proto == pICMPv6) && !p.echoReq {
		return false // unsolicited reply
	}
	if !f.decide(p.src, p.dst, p.proto, p.dport) {
		s.Lock()
		if x := s.m[k]; x == nil || !x.out {
			s.add(k, &flow{blocked: true, gen: gen, seen: now})
		}
		s.Unlock()
		return false
	}
	s.Lock()
	defer s.Unlock()
	return s.add(k, &flow{gen: gen, seen: now})
}

// Sweep drops idle flows. It runs about once a second and also drives the clock.
func (f *Filter) Sweep() {
	now := time.Now().Unix()
	f.now.Store(now)
	f.fragMu.Lock()
	for k, at := range f.frags {
		if now-at >= fragFor {
			delete(f.frags, k)
		}
	}
	f.fragMu.Unlock()
	s := &f.shards[now%int64(len(f.shards))]
	s.Lock()
	defer s.Unlock()
	for k, fl := range s.m {
		if now-fl.seen >= fl.ttl(k.proto) {
			s.remove(k)
		}
	}
}

func (f *Filter) Read(bufs [][]byte, sizes []int, off int) (int, error) {
	n, err := f.Device.Read(bufs, sizes, off)
	for i := range n {
		if sizes[i] > 0 && !f.outbound(bufs[i][off:off+sizes[i]]) {
			sizes[i] = 0
			f.Dropped.Add(1)
		}
	}
	return n, err
}

func (f *Filter) Write(bufs [][]byte, off int) (int, error) {
	var pass [][]byte
	for i, b := range bufs {
		if f.inbound(b[off:]) {
			if pass != nil {
				pass = append(pass, b)
			}
			continue
		}
		f.Dropped.Add(1)
		if pass == nil {
			pass = append(make([][]byte, 0, len(bufs)), bufs[:i]...)
		}
	}
	if pass == nil {
		return f.Device.Write(bufs, off)
	}
	if len(pass) > 0 {
		if _, err := f.Device.Write(pass, off); err != nil {
			return 0, err
		}
	}
	return len(bufs), nil
}
