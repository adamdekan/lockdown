package node

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/adamdekan/lockdown/internal/trust"
)

// serveProxy gives programs without mesh support access through one local port
// that speaks both SOCKS5 and HTTP proxy. It carries this node's identity, so
// it requires a password that only the node's own user can read.
func (n *Node) serveProxy(ctx context.Context) error {
	cred := filepath.Join(n.Opt.Dir, "proxy.cred")
	b, err := os.ReadFile(cred)
	if err != nil {
		b = []byte(trust.NewID())
		if err := trust.WriteFile(cred, b); err != nil {
			return err
		}
	}
	ln, err := net.Listen("tcp", n.Opt.Proxy)
	if err != nil {
		return err
	}
	context.AfterFunc(ctx, func() { ln.Close() })
	pass := string(b)
	hs := &http.Server{ReadHeaderTimeout: 10 * time.Second}
	tr := &http.Transport{DialContext: n.Mesh.Dial, DisableCompression: true}
	hs.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := parseBasic(r.Header.Get("Proxy-Authorization"))
		if !ok || u != "lockdown" || subtle.ConstantTimeCompare([]byte(p), []byte(pass)) != 1 {
			w.Header().Set("Proxy-Authenticate", `Basic realm="lockdown"`)
			http.Error(w, "proxy password required", http.StatusProxyAuthRequired)
			return
		}
		if r.Method == http.MethodConnect {
			c, err := n.Mesh.Dial(r.Context(), "tcp", r.Host)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			lc, _, err := http.NewResponseController(w).Hijack()
			if err != nil {
				c.Close()
				return
			}
			io.WriteString(lc, "HTTP/1.1 200 Connected\r\n\r\n")
			Pipe(lc, c)
			return
		}
		if r.URL.Host == "" {
			http.Error(w, "this is a proxy", http.StatusBadRequest)
			return
		}
		out := r.Clone(r.Context())
		out.RequestURI = ""
		out.Header.Del("Proxy-Authorization")
		out.Header.Del("Proxy-Connection")
		res, err := tr.RoundTrip(out)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer res.Body.Close()
		for k, v := range res.Header {
			w.Header()[k] = v
		}
		w.WriteHeader(res.StatusCode)
		io.Copy(w, res.Body)
	})
	cl := &chanListener{ch: make(chan net.Conn), done: ctx.Done(), addr: ln.Addr()}
	go hs.Serve(cl)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				br := bufio.NewReader(c)
				c.SetReadDeadline(time.Now().Add(10 * time.Second))
				h, err := br.Peek(1)
				if err != nil {
					c.Close()
					return
				}
				bc := &bufConn{c, br}
				if h[0] == 5 {
					n.socks(ctx, bc, pass)
					return
				}
				c.SetReadDeadline(time.Time{})
				select {
				case cl.ch <- bc:
				case <-ctx.Done():
					c.Close()
				}
			}()
		}
	}()
	return nil
}

func parseBasic(h string) (u, p string, ok bool) {
	s, ok := strings.CutPrefix(h, "Basic ")
	b, err := base64.StdEncoding.DecodeString(s)
	if !ok || err != nil {
		return "", "", false
	}
	return strings.Cut(string(b), ":")
}

func (n *Node) socks(ctx context.Context, c *bufConn, pass string) {
	defer c.Close()
	b := make([]byte, 512)
	rd := func(k int) bool { _, err := io.ReadFull(c, b[:k]); return err == nil }
	if !rd(2) || !rd(int(b[1])) {
		return
	}
	c.Write([]byte{5, 2}) // password required
	if !rd(2) || !rd(int(b[1])) || !rd(1) {
		return
	}
	k := int(b[0])
	if !rd(k) || subtle.ConstantTimeCompare(b[:k], []byte(pass)) != 1 {
		c.Write([]byte{1, 1})
		return
	}
	c.Write([]byte{1, 0})
	if !rd(4) || b[1] != 1 {
		c.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	host := ""
	switch b[3] {
	case 1:
		if !rd(4) {
			return
		}
		host = netip.AddrFrom4([4]byte(b[:4])).String()
	case 4:
		if !rd(16) {
			return
		}
		host = netip.AddrFrom16([16]byte(b[:16])).String()
	case 3:
		if !rd(1) {
			return
		}
		k := int(b[0])
		if !rd(k) {
			return
		}
		host = string(b[:k])
	default:
		return
	}
	if !rd(2) {
		return
	}
	dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	up, err := n.Mesh.Dial(dctx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(b)))))
	cancel()
	if err != nil {
		c.Write([]byte{5, 4, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	c.SetReadDeadline(time.Time{})
	c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	Pipe(c, up)
}

type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufConn) Read(p []byte) (int, error) { return b.r.Read(p) }
func (b *bufConn) CloseWrite() error {
	if t, ok := b.Conn.(closeWriter); ok {
		return t.CloseWrite()
	}
	return nil
}

type chanListener struct {
	ch   chan net.Conn
	done <-chan struct{}
	addr net.Addr
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *chanListener) Close() error   { return nil }
func (l *chanListener) Addr() net.Addr { return l.addr }
