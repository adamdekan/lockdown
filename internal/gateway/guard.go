package gateway

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
)

// A gateway knows its callers by their address in the mesh, so anything that
// runs on a device can use that device's access. A web page from the internet
// must not: it could send calls to a predictable address (request forgery), or
// point its own name there and read the answers (DNS rebinding).
//
// fromPage tells whether a request comes from a page that doesn't belong here.
func fromPage(r *http.Request, names []string, addrs ...netip.Addr) error {
	host := hostOnly(r.Host)
	ip, err := netip.ParseAddr(host)
	local := host == "localhost" || err == nil && ip.IsLoopback() // a forwarded port
	if !local && !slices.Contains(names, host) && !(err == nil && slices.Contains(addrs, ip.Unmap())) {
		return fmt.Errorf("this service isn't called %q", trust.Printable(r.Host))
	}
	for _, o := range r.Header.Values("Origin") {
		if u, err := url.Parse(o); err != nil || u.Host == "" || !strings.EqualFold(u.Host, r.Host) {
			return errors.New("calls from other web pages are refused")
		}
	}
	if s := r.Header.Get("Sec-Fetch-Site"); (s == "cross-site" || s == "same-site") && r.Header.Get("Sec-Fetch-Mode") != "navigate" {
		return errors.New("calls from other web pages are refused")
	}
	return nil
}

func hostOnly(h string) string {
	if x, _, err := net.SplitHostPort(h); err == nil {
		h = x
	}
	return strings.ToLower(strings.TrimSuffix(strings.Trim(h, "[]"), "."))
}

func names(domain, name string) []string {
	return []string{strings.ToLower(name), strings.ToLower(name + "." + domain)}
}

// dropHeaders removes what a policy didn't see but a target may act on:
// other methods and paths, who a proxy in front has signed in, and names with an underscore, which many servers
// read as a dash, so that they could stand in for a header set here.
func dropHeaders(h http.Header) {
	for k := range h {
		switch {
		case strings.Contains(k, "_"), strings.HasPrefix(k, "Lockdown-"), strings.HasPrefix(k, "X-Forwarded-"):
			delete(h, k)
		}
	}
	for _, k := range []string{"X-Http-Method-Override", "X-Http-Method", "X-Method-Override", "X-Original-Url", "X-Original-Uri", "X-Rewrite-Url", "X-Real-Ip", "Forwarded"} {
		h.Del(k)
	}
}

// Headers that say nothing about what a call does, or differ on every try.
var plainHeaders = regexp.MustCompile(`^(?i)(accept(-.*)?|user-agent|host|connection|content-length|cache-control|pragma|origin|referer|priority|dnt|te|keep-alive|expect|range|if-(none-match|modified-since)|upgrade-insecure-requests|sec-.*|proxy-.*|via|x-request-id|x-correlation-id|x-amzn-trace-id|idempotency-key|traceparent|tracestate|baggage|mcp-(session-id|protocol-version))$`)

// callHeaders lists the headers that can change what a call does, for the
// approver and for the digest of the operation. inject is set by the gateway.
func callHeaders(h http.Header, inject string) (out []string) {
	h = h.Clone()
	dropHeaders(h)
	for k, vs := range h {
		if plainHeaders.MatchString(k) || strings.EqualFold(k, inject) {
			continue
		}
		for _, v := range vs {
			if k == "Cookie" || k == "Authorization" { // the caller's own, not for an approver's eyes
				v = "sent by the caller, sha256 " + policy.Digest(v)[:16]
			}
			out = append(out, k+": "+v)
		}
	}
	slices.Sort(out)
	return out
}

const blanks = `\t\v\f\r\x{85}\p{Zs}\x{115f}\x{1160}\x{2800}\x{3164}\x{ffa0}`

// maxShown is how much of a call an approver is asked to read.
const maxShown = 16 << 10

var (
	// Also those that aren't blanks by name and look like one.
	manyBlanks = regexp.MustCompile(`[` + blanks + `]{40,}`)
	lineEnds   = regexp.MustCompile(`[\n\x{2028}\x{2029}]`)
	manyLines  = regexp.MustCompile(`(?:[` + blanks + `]*[\n\x{2028}\x{2029}]){5,}`)
)

// describe sets the text for approvers. Nothing may be hidden from them: long
// gaps are named, and what doesn't fit makes an approval impossible.
func (a *Access) describe(text string) {
	if !utf8.ValidString(text) {
		text = "[binary data, sha256 " + policy.Digest(text) + "]\n" + strings.ToValidUTF8(text, "\ufffd")
	}
	text = manyBlanks.ReplaceAllStringFunc(text, func(s string) string { return fmt.Sprintf(" [%d blanks] ", utf8.RuneCountInString(s)) })
	text = manyLines.ReplaceAllStringFunc(text, func(s string) string {
		return fmt.Sprintf("\n[%d empty lines]\n", len(lineEnds.FindAllString(s, -1))-1)
	})
	a.cut = len(text) > maxShown
	if a.cut {
		n := maxShown
		for !utf8.RuneStart(text[n]) {
			n--
		}
		text = fmt.Sprintf("%s\n[%d more bytes are not shown]", text[:n], len(text)-n)
	}
	a.Summary = text
}

// maxConns bounds the open connections of one node to one gateway.
const maxConns = 256

type connCount struct {
	mu sync.Mutex
	n  map[string]int
}

func (c *connCount) add(id string, limit int) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.n == nil {
		c.n = map[string]int{}
	}
	if c.n[id] >= limit {
		return false
	}
	c.n[id]++
	return true
}

func (c *connCount) done(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.n[id]--; c.n[id] <= 0 {
		delete(c.n, id)
	}
}

// fairListener keeps one node from using up the gateway.
type fairListener struct {
	net.Listener
	who   func(net.Addr) *trust.Node
	count *connCount
}

func (l *fairListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		n := l.who(c.RemoteAddr())
		if n == nil {
			c.Close()
			continue
		}
		if !l.count.add(n.ID, maxConns) {
			c.Close()
			continue
		}
		return &fairConn{Conn: c, done: sync.OnceFunc(func() { l.count.done(n.ID) })}, nil
	}
}

type fairConn struct {
	net.Conn
	done func()
}

func (c *fairConn) Close() error { c.done(); return c.Conn.Close() }

func (c *fairConn) CloseWrite() error {
	if w, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return nil
}
