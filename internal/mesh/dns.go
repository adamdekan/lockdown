package mesh

import (
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/adamdekan/lockdown/internal/trust"
	"github.com/miekg/dns"
)

// Domain is the network's DNS zone. ".internal" is reserved for private use.
func Domain(st *trust.State) string {
	if st.Authority == nil {
		return "internal"
	}
	return st.Authority.Name + ".internal"
}

// Resolve maps a name to addresses, all taken from signed statements.
func Resolve(st *trust.State, name string) []netip.Addr {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	name = strings.TrimSuffix(name, "."+Domain(st))
	if strings.Contains(name, ".") {
		return nil
	}
	if st.Policy != nil {
		if r := st.Policy.Resource(name); r != nil {
			return []netip.Addr{r.VIP6, r.VIP4}
		}
	}
	if n := st.ByName(name); n != nil {
		out := []netip.Addr{n.IP6}
		if st.UsableIP4(n) {
			out = append(out, n.IP4)
		}
		return out
	}
	return nil
}

// Usable drops IPv6 addresses on hosts without IPv6.
func Usable(s Stack, ips ...netip.Addr) []netip.Addr {
	var out []netip.Addr
	for _, ip := range ips {
		if ip.Is4() || s.Has6() {
			out = append(out, ip)
		}
	}
	return out
}

// inMesh reports whether a record points into the mesh. Only signed statements
// may name such an address. Otherwise any web page could give its own name to a
// machine in here and talk to it through the visitor's browser.
func inMesh(range4 netip.Prefix, net string, r dns.RR) bool {
	var ip netip.Addr
	switch x := r.(type) {
	case *dns.A:
		ip, _ = netip.AddrFromSlice(x.A)
	case *dns.AAAA:
		ip, _ = netip.AddrFromSlice(x.AAAA)
	}
	ip = ip.Unmap()
	return ip.IsValid() && (range4.Contains(ip) || trust.Prefix6(net).Contains(ip))
}

func (e *Engine) serveDNS(w dns.ResponseWriter, q *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(q)
	if len(q.Question) != 1 {
		m.Rcode = dns.RcodeFormatError
		w.WriteMsg(m)
		return
	}
	st := e.ledger.State()
	qn := q.Question[0]
	name := strings.ToLower(qn.Name)
	zone := Domain(st) + "."
	if dns.IsSubDomain(zone, name) {
		m.Authoritative = true
		all := Resolve(st, name)
		ips := Usable(e.cfg.Stack, all...)
		if all == nil && name != zone {
			m.Rcode = dns.RcodeNameError
		}
		for _, ip := range ips {
			h := dns.RR_Header{Name: qn.Name, Class: dns.ClassINET, Ttl: 5}
			if ip.Is4() && (qn.Qtype == dns.TypeA || qn.Qtype == dns.TypeANY) {
				h.Rrtype = dns.TypeA
				m.Answer = append(m.Answer, &dns.A{Hdr: h, A: ip.AsSlice()})
			} else if ip.Is6() && (qn.Qtype == dns.TypeAAAA || qn.Qtype == dns.TypeANY) {
				h.Rrtype = dns.TypeAAAA
				m.Answer = append(m.Answer, &dns.AAAA{Hdr: h, AAAA: ip.AsSlice()})
			}
		}
		w.WriteMsg(m)
		return
	}
	var ups []string
	if st.Policy != nil {
		ups = st.Policy.DNS.Upstreams
		for z, u := range st.Policy.DNS.Split {
			if dns.IsSubDomain(dns.Fqdn(z), name) {
				ups = []string{u}
			}
		}
	}
	if len(ups) == 0 {
		ups = e.cfg.DNSUpstreams
	}
	c := &dns.Client{Net: w.LocalAddr().Network(), Timeout: 2 * time.Second}
	for _, u := range ups {
		if _, _, err := net.SplitHostPort(u); err != nil {
			u = net.JoinHostPort(u, "53")
		}
		if r, _, err := c.Exchange(q, u); err == nil {
			r.Answer = slices.DeleteFunc(r.Answer, func(x dns.RR) bool { return inMesh(e.cfg.Addrs.Range, st.Net, x) })
			w.WriteMsg(r)
			return
		}
	}
	m.Rcode = dns.RcodeServerFailure
	w.WriteMsg(m)
}
