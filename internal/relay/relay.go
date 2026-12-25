// Package relay forwards already encrypted WireGuard packets between nodes
// that cannot reach each other directly, over a single TLS connection. It also
// answers STUN so nodes learn their public address.
package relay

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"crypto/tls"

	"github.com/adamdekan/lockdown/internal/netx"
	"github.com/adamdekan/lockdown/internal/trust"
	"github.com/pion/stun/v3"
)

const (
	proto     = "lockdown-relay/1"
	hdrLen    = 35 // type, length, peer key
	MaxPacket = 2048
	tData     = 1
	tPing     = 2
	tPong     = 3
	tGone     = 4 // peer is not connected here
)

// Key is a raw WireGuard public key, used as the address on a relay.
type Key [32]byte

func ParseKey(s string) (k Key, err error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) != 32 {
		return k, errors.New("bad key")
	}
	copy(k[:], b)
	return k, nil
}

func (k Key) String() string { return base64.RawURLEncoding.EncodeToString(k[:]) }

type hello struct {
	Key string `json:"key"`
	Sig []byte `json:"sig"`
}

// Server relays between members. Lookup must return only live nodes.
type Server struct {
	Net     string
	Lookup  func(signKey string) *trust.Node
	Log     *slog.Logger
	mu      sync.RWMutex
	clients map[Key]*session
	Packets atomic.Int64
	Bytes   atomic.Int64
	Drops   atomic.Int64
}

type session struct {
	key  Key
	sign string
	conn net.Conn
	out  chan []byte
	done chan struct{}
	once sync.Once
}

func (c *session) close() {
	c.once.Do(func() { close(c.done); c.conn.Close() })
}

func frame(t byte, k Key, p []byte) []byte {
	b := make([]byte, hdrLen+len(p))
	b[0] = t
	binary.BigEndian.PutUint16(b[1:], uint16(len(p)))
	copy(b[3:], k[:])
	copy(b[hdrLen:], p)
	return b
}

func readFrame(r *bufio.Reader, hdr, buf []byte) (byte, Key, []byte, error) {
	var k Key
	if _, err := io.ReadFull(r, hdr[:hdrLen]); err != nil {
		return 0, k, nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[1:]))
	if n > len(buf) {
		return 0, k, nil, errors.New("frame too large")
	}
	copy(k[:], hdr[3:])
	_, err := io.ReadFull(r, buf[:n])
	return hdr[0], k, buf[:n], err
}

// ServeHTTP upgrades GET /relay. The client proves its node key by signing the
// TLS exporter value, which ties the login to this very connection.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Upgrade") != proto || r.TLS == nil {
		http.Error(w, "relay endpoint", http.StatusUpgradeRequired)
		return
	}
	ekm, err := r.TLS.ExportKeyingMaterial("EXPORTER-lockdown-relay", nil, 32)
	var h hello
	if err != nil || json.Unmarshal([]byte(r.Header.Get("Lockdown-Hello")), &h) != nil ||
		!trust.VerifyRaw(h.Key, s.Net, "relay", ekm, h.Sig) {
		http.Error(w, "bad credentials", http.StatusUnauthorized)
		return
	}
	n := s.Lookup(h.Key)
	if n == nil {
		http.Error(w, "unknown, expired or revoked node", http.StatusForbidden)
		return
	}
	k, err := ParseKey(n.WGKey)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	conn, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		http.Error(w, "HTTP/1.1 required", http.StatusHTTPVersionNotSupported)
		return
	}
	conn.SetDeadline(time.Time{})
	io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: "+proto+"\r\n\r\n")
	c := &session{key: k, sign: h.Key, conn: conn, out: make(chan []byte, 512), done: make(chan struct{})}
	s.mu.Lock()
	if s.clients == nil {
		s.clients = map[Key]*session{}
	}
	old := s.clients[k]
	s.clients[k] = c
	s.mu.Unlock()
	if old != nil {
		old.close()
	}
	s.Log.Info("relay client connected", "node", n.Name, "from", r.RemoteAddr)
	go c.writer()
	s.reader(c, rw.Reader)
	c.close()
	s.mu.Lock()
	if s.clients[k] == c {
		delete(s.clients, k)
	}
	s.mu.Unlock()
}

func (c *session) writer() {
	defer c.close()
	w := bufio.NewWriterSize(c.conn, 64<<10)
	for {
		select {
		case <-c.done:
			return
		case b := <-c.out:
			c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			w.Write(b)
			for len(c.out) > 0 {
				w.Write(<-c.out)
			}
			if w.Flush() != nil {
				return
			}
		}
	}
}

func (s *Server) reader(c *session, r *bufio.Reader) {
	hdr, buf := make([]byte, hdrLen), make([]byte, MaxPacket)
	for {
		c.conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		t, dst, p, err := readFrame(r, hdr, buf)
		if err != nil {
			return
		}
		switch t {
		case tPing:
			c.send(frame(tPong, dst, nil))
		case tData:
			s.mu.RLock()
			d := s.clients[dst]
			s.mu.RUnlock()
			if d == nil {
				c.send(frame(tGone, dst, nil))
				continue
			}
			s.Packets.Add(1)
			s.Bytes.Add(int64(len(p)))
			if !d.send(frame(tData, c.key, p)) {
				s.Drops.Add(1)
			}
		}
	}
}

func (c *session) send(b []byte) bool {
	select {
	case c.out <- b:
		return true
	default:
		return false
	}
}

// Recheck disconnects clients that are no longer live members.
func (s *Server) Recheck() {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, c := range s.clients {
		if s.Lookup(c.sign) == nil {
			c.close()
		}
	}
}

func (s *Server) Clients() int { s.mu.RLock(); defer s.mu.RUnlock(); return len(s.clients) }

// ServeSTUN answers binding requests until the socket closes.
func ServeSTUN(pc net.PacketConn) error {
	buf := make([]byte, 1500)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return err
		}
		if !stun.IsMessage(buf[:n]) {
			continue
		}
		m := &stun.Message{Raw: append([]byte(nil), buf[:n]...)}
		if m.Decode() != nil || m.Type != stun.BindingRequest {
			continue
		}
		ua, ok := from.(*net.UDPAddr)
		if !ok {
			continue
		}
		res, err := stun.Build(stun.NewTransactionIDSetter(m.TransactionID), stun.BindingSuccess,
			&stun.XORMappedAddress{IP: ua.IP, Port: ua.Port}, stun.Fingerprint)
		if err == nil {
			pc.WriteTo(res.Raw, from)
		}
	}
}

// STUNRequest builds a binding request.
func STUNRequest() []byte {
	return stun.MustBuild(stun.TransactionID, stun.BindingRequest).Raw
}

// STUNReply extracts the mapped address from a binding response.
func STUNReply(b []byte) (netip.AddrPort, bool) {
	if !stun.IsMessage(b) {
		return netip.AddrPort{}, false
	}
	m := &stun.Message{Raw: append([]byte(nil), b...)}
	var x stun.XORMappedAddress
	if m.Decode() != nil || m.Type != stun.BindingSuccess || x.GetFrom(m) != nil {
		return netip.AddrPort{}, false
	}
	a, ok := netip.AddrFromSlice(x.IP)
	return netip.AddrPortFrom(a.Unmap(), uint16(x.Port)), ok
}

// Client is one node's connection to one relay. It reconnects until ctx ends.
type Client struct {
	URL    string
	Net    string
	Key    *trust.Key
	Recv   func(from Key, p []byte)
	Gone   func(peer Key)
	Log    *slog.Logger
	mu     sync.Mutex
	conn   net.Conn
	out    chan []byte
	up     atomic.Bool
	rtt    atomic.Int64
	pinged atomic.Int64
}

func (c *Client) Up() bool           { return c.up.Load() }
func (c *Client) RTT() time.Duration { return time.Duration(c.rtt.Load()) }

func (c *Client) Send(to Key, p []byte) bool {
	if !c.up.Load() || len(p) > MaxPacket {
		return false
	}
	select {
	case c.out <- frame(tData, to, p):
		return true
	default:
		return false
	}
}

func (c *Client) Run(ctx context.Context) {
	c.out = make(chan []byte, 1024)
	backoff := 250 * time.Millisecond
	for ctx.Err() == nil {
		start := time.Now()
		err := c.session(ctx)
		c.up.Store(false)
		if ctx.Err() != nil {
			return
		}
		c.Log.Debug("relay link down", "url", c.URL, "err", err)
		if time.Since(start) > 10*time.Second {
			backoff = 250 * time.Millisecond
		}
		select {
		case <-ctx.Done():
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, 5*time.Second)
	}
}

func (c *Client) session(ctx context.Context) error {
	ep, err := netx.ParseEndpoint(c.URL)
	if err != nil {
		return err
	}
	raw, err := netx.Dial(ctx, "tcp", ep.Host)
	if err != nil {
		return err
	}
	cfg := ep.TLS()
	cfg.NextProtos = []string{"http/1.1"}
	conn := tls.Client(raw, cfg)
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	conn.SetDeadline(time.Now().Add(8 * time.Second))
	if err := conn.HandshakeContext(ctx); err != nil {
		return err
	}
	cs := conn.ConnectionState()
	ekm, err := cs.ExportKeyingMaterial("EXPORTER-lockdown-relay", nil, 32)
	if err != nil {
		return err
	}
	h, _ := json.Marshal(hello{c.Key.Public(), c.Key.SignRaw(c.Net, "relay", ekm)})
	fmt.Fprintf(conn, "GET /relay HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: %s\r\nLockdown-Hello: %s\r\n\r\n", ep.Host, proto, h)
	r := bufio.NewReaderSize(conn, 64<<10)
	res, err := http.ReadResponse(r, nil)
	if err != nil {
		return err
	}
	if res.StatusCode != http.StatusSwitchingProtocols {
		b, _ := io.ReadAll(io.LimitReader(res.Body, 200))
		return fmt.Errorf("relay refused: %s", b)
	}
	conn.SetDeadline(time.Time{})
	done := make(chan struct{})
	defer close(done)
	c.up.Store(true)
	go func() {
		defer conn.Close()
		w := bufio.NewWriterSize(conn, 64<<10)
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		ping := func() {
			c.pinged.Store(time.Now().UnixNano())
			w.Write(frame(tPing, Key{}, nil))
		}
		ping()
		w.Flush()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				ping()
			case b := <-c.out:
				w.Write(b)
				for i := 0; i < 256 && len(c.out) > 0; i++ {
					w.Write(<-c.out)
				}
			}
			conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if w.Flush() != nil {
				return
			}
		}
	}()
	hdr, buf := make([]byte, hdrLen), make([]byte, MaxPacket)
	for {
		conn.SetReadDeadline(time.Now().Add(12 * time.Second)) // pongs arrive every 5s
		t, k, p, err := readFrame(r, hdr, buf)
		if err != nil {
			return err
		}
		switch t {
		case tData:
			c.Recv(k, p)
		case tPong:
			c.rtt.Store(time.Now().UnixNano() - c.pinged.Load())
		case tGone:
			c.Gone(k)
		}
	}
}
