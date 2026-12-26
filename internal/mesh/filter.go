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
// only means that its next packet goes through the policy again.
func (s *shard) add(k flowKey, fl *flow) {
	s.remove(k)
	if a := k.remote.Addr(); !fl.out {
		if s.in[a] >= maxFlows {
			var old flowKey
			n, seen := 0, int64(0)
			for x, y := range s.m {
				if y.out || x.remote.Addr() != a {
					continue
				}
				if n == 0 || y.seen < seen {
					old, seen = x, y.seen
				}
				if n++; n == 8 {
					break
				}
			}
			s.remove(old)
		}
		s.in[a]++
	}
	s.m[k] = fl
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
}

func NewFilter(d tun.Device, decide Decider) *Filter {
	f := &Filter{Device: d, decide: decide, seed: maphash.MakeSeed()}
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
		if fl.blocked {
			return false
		}
		fl.seen = now
		return true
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
		return true // useless without the first fragment, which is checked
	}
	if p.icmpErr {
		return true
	}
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
	s.add(k, &flow{gen: gen, seen: now})
	s.Unlock()
	return true
}

// Sweep drops idle flows. It runs about once a second and also drives the clock.
func (f *Filter) Sweep() {
	now := time.Now().Unix()
	f.now.Store(now)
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
