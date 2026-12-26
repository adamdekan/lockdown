package netx

import (
	"errors"
	"io"
	"net/netip"
	"sync"
)

var (
	ErrShare = errors.New("too much at once from here, try again in a moment")
	ErrFull  = errors.New("the server is busy, try again in a moment")
)

// Budget bounds the memory for request bodies that are still on their way.
// Only bytes that have arrived count, so a mere announcement takes nothing.
type Budget struct {
	Total int64 // for everybody together, 0 for no limit
	Share int64 // for one holder

	mu   sync.Mutex
	used int64
	by   map[string]int64
}

func (b *Budget) take(who string, n int64) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.by[who]+n > b.Share {
		return ErrShare
	}
	if b.Total > 0 && b.used+n > b.Total {
		return ErrFull
	}
	if b.by == nil {
		b.by = map[string]int64{}
	}
	b.used += n
	b.by[who] += n
	return nil
}

func (b *Budget) give(who string, n int64) {
	if n == 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.used -= n
	if b.by[who] -= n; b.by[who] <= 0 {
		delete(b.by, who)
	}
}

// Read reads r to its end on the account of who. The caller calls done when it
// no longer needs the bytes.
func (b *Budget) Read(who string, r io.Reader) (body []byte, done func(), err error) {
	m := &metered{r: r, b: b, who: who}
	done = sync.OnceFunc(func() { b.give(who, m.n) })
	if body, err = io.ReadAll(m); err != nil {
		done()
		return nil, func() {}, err
	}
	return body, done, nil
}

type metered struct {
	r   io.Reader
	b   *Budget
	who string
	n   int64
}

func (m *metered) Read(p []byte) (int, error) {
	n, err := m.r.Read(p)
	if n > 0 {
		if e := m.b.take(m.who, int64(n)); e != nil {
			return 0, e
		}
		m.n += int64(n)
	}
	return n, err
}

// Network names the network an address belongs to, for limits per source. A
// home has a whole /64 of IPv6.
func Network(addr string) string {
	a, err := netip.ParseAddrPort(addr)
	if err != nil {
		return ""
	}
	ip := a.Addr().Unmap()
	if ip.Is6() {
		p, _ := ip.WithZone("").Prefix(64)
		return p.String()
	}
	return ip.String()
}
