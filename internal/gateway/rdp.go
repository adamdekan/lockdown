package gateway

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/adamdekan/lockdown/internal/netx"
	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
)

// The RDP broker (MS-RDPBCGR). It signs in to the server with the stored
// account, puts that account into the one message where the client would name
// its own, and then passes packets on in both directions. Everything that could
// carry something else than screen and input is off unless the policy allows
// it: drives, clipboard, printers, USB, cameras and unknown channels.

const (
	rdpTLS = 1
	rdpNLA = 2
)

// readRDP returns one whole packet, slow path (TPKT) or fast path.
func readRDP(r *bufio.Reader) ([]byte, error) {
	h, err := r.Peek(2)
	if err != nil {
		return nil, err
	}
	n, least := 0, 2
	if h[0] == 3 {
		if h, err = r.Peek(4); err != nil {
			return nil, err
		}
		n, least = int(binary.BigEndian.Uint16(h[2:])), 7
	} else if n = int(h[1]); n&0x80 != 0 {
		if h, err = r.Peek(3); err != nil {
			return nil, err
		}
		n, least = (n&0x7f)<<8|int(h[2]), 3
	}
	if n < least {
		return nil, errors.New("bad RDP packet")
	}
	b := make([]byte, n)
	_, err = io.ReadFull(r, b)
	return b, err
}

// firstRDP reads the packet before TLS starts, and nothing beyond it.
func firstRDP(c io.Reader) ([]byte, error) {
	b := make([]byte, 4, 512)
	if _, err := io.ReadFull(c, b); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(b[2:]))
	if b[0] != 3 || n < 11 || n > cap(b) {
		return nil, errors.New("this is not RDP")
	}
	b = b[:n]
	_, err := io.ReadFull(c, b[4:])
	return b, err
}

// tpkt frames an X.224 data unit.
func tpkt(body []byte) []byte {
	b := []byte{3, 0, 0, 0, 2, 0xf0, 0x80}
	b = append(b, body...)
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	return b
}

// rdpHello is the client's first packet: the cookie line, if any, and the
// security protocols it offers.
func rdpHello(b []byte) (cookie string, protocols uint32, err error) {
	if len(b) < 11 || b[0] != 3 || b[5] != 0xe0 {
		return "", 0, errors.New("not an RDP client")
	}
	rest := b[11:]
	if i := bytes.Index(rest, []byte("\r\n")); i >= 0 && bytes.HasPrefix(rest, []byte("Cookie: ")) {
		cookie, rest = string(rest[8:i]), rest[i+2:]
	}
	if len(rest) >= 8 && rest[0] == 1 {
		protocols = binary.LittleEndian.Uint32(rest[4:])
	}
	return cookie, protocols, nil
}

// RDPHello writes a first packet.
func RDPHello(cookie string, protocols uint32) []byte {
	b := []byte{3, 0, 0, 0, 0, 0xe0, 0, 0, 0, 0, 0}
	if cookie != "" {
		b = append(b, "Cookie: "+cookie+"\r\n"...)
	}
	b = binary.LittleEndian.AppendUint32(append(b, 1, 0, 8, 0), protocols)
	b[4] = byte(len(b) - 5)
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	return b
}

// RDPAnswer is the server's side of it. Code is the chosen protocol, or the
// reason when it fails.
func RDPAnswer(ok bool, code uint32) []byte {
	b := []byte{3, 0, 0, 19, 14, 0xd0, 0, 0, 0x12, 0x34, 0, 2, 1, 8, 0}
	if !ok {
		b[11], b[12] = 3, 0
	}
	return binary.LittleEndian.AppendUint32(b, code)
}

func rdpAnswer(b []byte) (uint32, error) {
	if len(b) < 11 || b[0] != 3 || b[5] != 0xd0 {
		return 0, errors.New("the server doesn't speak RDP")
	}
	if len(b) < 19 {
		return 0, errors.New("the server offers only the old RDP encryption, turn on TLS or Network Level Authentication")
	}
	code := binary.LittleEndian.Uint32(b[15:])
	if b[11] == 3 {
		return 0, fmt.Errorf("the server refused the connection (reason %d)", code)
	}
	if code != rdpTLS && code != rdpNLA {
		return 0, errors.New("the server offers only the old RDP encryption, turn on TLS or Network Level Authentication")
	}
	return code, nil
}

// rdpLogin connects and signs in with NLA when the server wants it.
func rdpLogin(ctx context.Context, res *policy.Resource, f map[string]string) (*tls.Conn, uint32, error) {
	tc, err := deskTLS(res)
	if err != nil {
		return nil, 0, err
	}
	c, err := netx.Dial(ctx, "tcp", res.Upstream)
	if err != nil {
		return nil, 0, err
	}
	c.SetDeadline(time.Now().Add(20 * time.Second))
	defer context.AfterFunc(ctx, func() { c.Close() })()
	up, proto, err := rdpLoginOver(c, tc, f)
	if err != nil {
		c.Close()
		return nil, 0, err
	}
	c.SetDeadline(time.Time{})
	return up, proto, nil
}

func rdpLoginOver(c net.Conn, tc *tls.Config, f map[string]string) (*tls.Conn, uint32, error) {
	if _, err := c.Write(RDPHello("", rdpTLS|rdpNLA)); err != nil {
		return nil, 0, err
	}
	b, err := firstRDP(c)
	if err != nil {
		return nil, 0, err
	}
	proto, err := rdpAnswer(b)
	if err != nil {
		return nil, 0, err
	}
	up := tls.Client(c, tc)
	if err := up.Handshake(); err != nil {
		return nil, 0, err
	}
	if proto == rdpNLA {
		domain, user, pass := account(f)
		if err := credSSP(up, user, domain, pass); err != nil {
			return nil, 0, err
		}
	}
	return up, proto, nil
}

// DeskCert is what native RDP clients see. The mesh has already proven who the
// gateway is, so it needs no issuer.
var DeskCert = sync.OnceValues(func() (tls.Certificate, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	t := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "lockdown gateway"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &k.PublicKey, k)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, err
})

func (g *Gateway) serveRDP(ctx context.Context, c net.Conn, n *trust.Node, name string) {
	c.SetDeadline(time.Now().Add(30 * time.Second))
	first, err := firstRDP(c)
	if err != nil {
		return
	}
	cookie, offered, err := rdpHello(first)
	if err != nil {
		return
	}
	mode, ours := strings.CutPrefix(cookie, "lockdown=")
	refuse := func(msg string) {
		if ours {
			io.WriteString(c, DeskGreeting+msg)
			return
		}
		c.Write(RDPAnswer(false, 1))
	}
	if offered&rdpTLS == 0 {
		refuse("this RDP client is too old, it doesn't offer TLS")
		return
	}
	if mode != "" {
		mode = deskMode(mode == "view")
	}
	d, z, err := g.openDesk(ctx, n, name, "rdp", mode)
	if err != nil {
		refuse(err.Error())
		return
	}
	s := d.s
	defer s.End("closed")
	fail := func(what string, err error) {
		g.Log.Warn("rdp upstream", "resource", name, "err", err)
		refuse(what)
		s.End("upstream failed: " + err.Error())
	}
	f, err := g.fields(z.res.Secret)
	if err != nil {
		fail("the credential isn't available on the gateway", err)
		return
	}
	up, proto, err := rdpLogin(s.Ctx, z.res, f)
	if err != nil {
		fail("the desktop server can't be reached or refused the gateway", err)
		return
	}
	defer up.Close()
	s.Note("sign_in", map[uint32]string{rdpTLS: "TLS", rdpNLA: "NLA"}[proto])
	if _, err := c.Write(RDPAnswer(true, rdpTLS)); err != nil {
		return
	}
	cert, err := DeskCert()
	if err != nil {
		return
	}
	cl := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err := cl.HandshakeContext(s.Ctx); err != nil {
		return
	}
	c.SetDeadline(time.Time{})
	defer context.AfterFunc(s.Ctx, func() {
		// Say goodbye, so that the client doesn't try to connect again.
		cl.SetWriteDeadline(time.Now().Add(time.Second))
		cl.Write(tpkt([]byte{0x21, 0x80})) // MCS disconnect ultimatum, by the provider
		c.Close()
		up.Close()
	})()
	r := &rdpRelay{d: d, cl: cl, up: up, proto: proto, offered: offered, acct: f, channels: map[uint16]string{}, open: map[string]bool{}}
	why := r.run()
	if s.Ctx.Err() == nil {
		s.End(why)
	}
}

type rdpRelay struct {
	d       *desk
	cl, up  net.Conn
	proto   uint32
	offered uint32
	acct    map[string]string

	mu       sync.Mutex
	names    []string          // channels the client asked for, by position
	io       uint16            // the channel of screen and input
	channels map[uint16]string // the others
	open     map[string]bool   // a clipboard message is on its way that may pass, per direction
	signedIn bool
	active   bool
}

// Channels that a policy action opens. Sound is part of looking at a desktop.
var rdpChannels = map[string]string{"rdpsnd": "", "cliprdr": "desktop:clipboard", "rdpdr": "desktop:files"}

func (r *rdpRelay) allowed(channel string) bool {
	a, known := rdpChannels[channel]
	return known && (a == "" || r.d.may(a))
}

func (r *rdpRelay) run() string {
	res := make(chan string, 2)
	pump := func(dst net.Conn, src net.Conn, check func([]byte) ([]byte, error), end string) string {
		br := bufio.NewReaderSize(src, 64<<10)
		for {
			b, err := readRDP(br)
			if err != nil {
				return end
			}
			if b, err = check(b); err != nil {
				return err.Error()
			}
			if b == nil {
				continue
			}
			if _, err := dst.Write(b); err != nil {
				return "closed"
			}
		}
	}
	go r.d.guard(res, func() string { return pump(r.up, r.cl, r.fromClient, "closed") })
	go r.d.guard(res, func() string { return pump(r.cl, r.up, r.fromServer, "the desktop server ended the session") })
	return <-res
}

var errRDP = errors.New("the RDP client or server sent something that the gateway can't check")

// blocks walks the settings blocks after an MCS connect message's marker.
func blocks(b []byte, marker string, f func(typ uint16, body []byte) error) error {
	// Exactly one marker, and nothing behind its blocks, so that nobody can show
	// the gateway one set of settings and the server another.
	if bytes.Count(b, []byte(marker)) != 1 {
		return errRDP
	}
	i := bytes.Index(b, []byte(marker)) + len(marker)
	if i+1 >= len(b) {
		return errRDP
	}
	n := int(b[i])
	i++
	if n&0x80 != 0 {
		n = (n&0x7f)<<8 | int(b[i])
		i++
	}
	if i+n != len(b) {
		return errRDP
	}
	seen := map[uint16]bool{}
	for b = b[i : i+n]; len(b) >= 4; {
		l := int(binary.LittleEndian.Uint16(b[2:]))
		if l < 4 || l > len(b) {
			return errRDP
		}
		typ := binary.LittleEndian.Uint16(b)
		if seen[typ] {
			return errRDP
		}
		seen[typ] = true
		if err := f(typ, b[4:l]); err != nil {
			return err
		}
		b = b[l:]
	}
	return nil
}

func (r *rdpRelay) clientSettings(b []byte) error {
	core := false
	err := blocks(b, "Duca", func(typ uint16, p []byte) error {
		switch typ {
		case 0xc001: // core
			if len(p) < 212 {
				return errors.New("this RDP client is too old")
			}
			core = true
			// No dynamic channels means no graphics pipeline, network probes or heartbeat.
			early := binary.LittleEndian.Uint16(p[140:])
			binary.LittleEndian.PutUint16(p[140:], early&^(0x0080|0x0100|0x0400))
			binary.LittleEndian.PutUint32(p[208:], r.proto)
		case 0xc003: // channels
			if len(p) < 4 {
				return errRDP
			}
			n := int(binary.LittleEndian.Uint32(p))
			if n > 31 || len(p) < 4+12*n {
				return errRDP
			}
			for i := range n {
				e := p[4+12*i : 16+12*i]
				name := strings.ToLower(string(bytes.TrimRight(e[:8], "\x00")))
				if !r.allowed(name) {
					// The server has nothing behind this name.
					copy(e, fmt.Sprintf("off%d\x00\x00\x00\x00\x00", i)[:8])
					clear(e[8:])
					name = ""
				}
				r.names = append(r.names, name)
			}
		case 0xc006, 0xc00a: // message channel, UDP
			clear(p)
		}
		return nil
	})
	if err == nil && !core {
		err = errRDP
	}
	return err
}

func (r *rdpRelay) serverSettings(b []byte) error {
	return blocks(b, "McDn", func(typ uint16, p []byte) error {
		switch typ {
		case 0x0c01:
			if len(p) >= 8 {
				binary.LittleEndian.PutUint32(p[4:], r.offered)
			}
		case 0x0c02:
			if len(p) >= 4 && binary.LittleEndian.Uint32(p) != 0 {
				return errors.New("the server wants the old RDP encryption inside TLS")
			}
		case 0x0c03:
			if len(p) < 4 {
				return errRDP
			}
			r.io = binary.LittleEndian.Uint16(p)
			n := int(binary.LittleEndian.Uint16(p[2:]))
			if len(p) < 4+2*n || n > len(r.names) {
				return errRDP
			}
			for i := range n {
				r.channels[binary.LittleEndian.Uint16(p[4+2*i:])] = r.names[i]
			}
		}
		return nil
	})
}

// perData unpacks a send data message: channel and content, which shares
// memory with b.
func perData(b []byte) (ch uint16, data []byte, err error) {
	if len(b) < 15 {
		return 0, nil, errRDP
	}
	ch = binary.BigEndian.Uint16(b[10:])
	n, at := int(b[13]), 14
	if n&0x80 != 0 {
		n, at = (n&0x7f)<<8|int(b[14]), 15
	}
	if n&0x4000 != 0 || at+n != len(b) {
		return 0, nil, errRDP
	}
	return ch, b[at:], nil
}

func sendData(kind byte, initiator, ch uint16, data []byte) []byte {
	b := []byte{kind}
	b = binary.BigEndian.AppendUint16(b, initiator-1001)
	b = binary.BigEndian.AppendUint16(b, ch)
	b = append(b, 0x70)
	b = binary.BigEndian.AppendUint16(b, uint16(len(data))|0x8000)
	return tpkt(append(b, data...))
}

func (r *rdpRelay) fromClient(b []byte) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if b[0] != 3 { // fast path input
		if !r.active || !r.d.may("desktop:control") {
			return nil, nil
		}
		return b, nil
	}
	if len(b) < 8 || b[5] != 0xf0 {
		return nil, errRDP
	}
	if b[7] == 0x7f { // connect initial
		if r.names != nil {
			return nil, errRDP
		}
		r.names = []string{}
		return b, r.clientSettings(b)
	}
	switch b[7] >> 2 {
	case 1, 8, 10, 14: // erect domain, disconnect, attach user, join
		return b, nil
	case 25: // data
	default:
		return nil, errRDP
	}
	ch, p, err := perData(b)
	if err != nil {
		return nil, err
	}
	if ch != r.io {
		return r.channel("client", ch, b, p)
	}
	if !r.signedIn {
		if len(p) < 4 || binary.LittleEndian.Uint16(p)&0x40 == 0 {
			return nil, errRDP
		}
		r.signedIn = true
		info, err := signInInfo(p, r.acct)
		if err != nil {
			return nil, err
		}
		return sendData(0x64, binary.BigEndian.Uint16(b[8:])+1001, ch, info), nil
	}
	if le := binary.LittleEndian; !r.active && len(p) >= 4 && le.Uint16(p)&0x80 != 0 && le.Uint16(p[2:]) == 0 {
		return b, nil // about licences
	}
	// One packet can hold several messages, the server reads them all.
	kept := make([]byte, 0, len(p))
	for q := p; len(q) > 0; {
		m, rest := rdpMessage(q)
		if m == nil {
			return nil, errRDP
		}
		q = rest
		switch m[2] & 0xf {
		case 3:
			r.active = true
			if err := plainCaps(m); err != nil {
				return nil, err
			}
		case 7:
			if len(m) < 15 {
				return nil, errRDP
			}
			if m[14] == 0x1c && !r.d.may("desktop:control") {
				continue
			}
		}
		kept = append(kept, m...)
	}
	return repack(b, p, kept), nil
}

// rdpMessage cuts the first message off a packet, or returns nil when the
// length it names can't be right.
func rdpMessage(p []byte) (m, rest []byte) {
	if len(p) < 6 {
		return nil, p
	}
	n := int(binary.LittleEndian.Uint16(p))
	if n < 6 || n > len(p) {
		return nil, p
	}
	return p[:n], p[n:]
}

// repack is the packet b, which held p, with only the messages in kept.
func repack(b, p, kept []byte) []byte {
	switch len(kept) {
	case 0:
		return nil
	case len(p):
		return b
	}
	return sendData(b[7], binary.BigEndian.Uint16(b[8:])+1001, binary.BigEndian.Uint16(b[10:]), kept)
}

// signInInfo replaces the account, the start program and the compression that
// the client named.
func signInInfo(p []byte, f map[string]string) ([]byte, error) {
	if len(p) < 22 {
		return nil, errRDP
	}
	h := bytes.Clone(p[:4])
	page, flags := p[4:8], binary.LittleEndian.Uint32(p[8:])
	unicode := flags&0x10 != 0
	term := 1
	if unicode {
		term = 2
	}
	rest := p[22:]
	for i := range 5 {
		n := int(binary.LittleEndian.Uint16(p[12+2*i:])) + term
		if n > len(rest) {
			return nil, errRDP
		}
		rest = rest[n:]
	}
	if !unicode {
		rest = nil // address and time zone come in another form then
	}
	flags = flags&^(0x80|0x1e00|0x8000) | 0x10 | 0x8 | 0x1
	out := binary.LittleEndian.AppendUint32(append(h, page...), flags)
	domain, user, pass := account(f)
	var text []byte
	for _, s := range []string{domain, user, pass, "", ""} {
		u := utf16le(s)
		out = binary.LittleEndian.AppendUint16(out, uint16(len(u)))
		text = append(append(text, u...), 0, 0)
	}
	return append(append(out, text...), rest...), nil
}

// The codec that every client and the replay understand: RemoteFX, as number 3.
var remoteFX = []byte{0x12, 0x2f, 0x77, 0x76, 0x72, 0xbd, 0x63, 0x44, 0xaf, 0xb3, 0xb7, 0x3c, 0x9c, 0x6f, 0x78, 0x86}

// plainCaps takes drawing orders and private codecs out of what the client
// says it can do, so that every recording can be replayed by one player.
func plainCaps(p []byte) error {
	if len(p) < 16 {
		return errRDP
	}
	src := int(binary.LittleEndian.Uint16(p[12:]))
	at := 16 + src
	if at+4 > len(p) {
		return errRDP
	}
	n := int(binary.LittleEndian.Uint16(p[at:]))
	p = p[at+4:]
	for range n {
		if len(p) < 4 {
			return errRDP
		}
		l := int(binary.LittleEndian.Uint16(p[2:]))
		if l < 4 || l > len(p) {
			return errRDP
		}
		c := p[4:l]
		zero := func(from, to int) {
			if to <= len(c) {
				clear(c[from:to])
			}
		}
		switch binary.LittleEndian.Uint16(p) {
		case 3: // orders
			zero(32, 64)
			if len(c) >= 32 {
				c[30] &^= 0x80
			}
		case 0x10: // glyph cache
			zero(44, 46)
		case 0x11, 0x15, 0x16: // offscreen, nine grid, GDI+
			zero(0, 4)
		case 0x1d:
			for e := c[min(1, len(c)):]; len(e) >= 19; {
				k := 19 + int(binary.LittleEndian.Uint16(e[17:]))
				if k > len(e) {
					return errRDP
				}
				if !bytes.Equal(e[:16], remoteFX) || e[16] != 3 {
					clear(e[:16])
				}
				e = e[k:]
			}
		}
		p = p[l:]
	}
	return nil
}

func (r *rdpRelay) fromServer(b []byte) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if b[0] != 3 {
		r.d.screen(b)
		return b, nil
	}
	if len(b) < 8 {
		return nil, errRDP
	}
	if b[7] == 0x7f {
		return b, r.serverSettings(b)
	}
	if b[7]>>2 != 26 {
		return b, nil
	}
	ch, p, err := perData(b)
	if err != nil {
		return nil, err
	}
	if ch != r.io {
		return r.channel("server", ch, b, p)
	}
	if len(p) >= 4 {
		// Until the desktop starts, packets carry security flags instead.
		if binary.LittleEndian.Uint32(p) == 0x400 || int(binary.LittleEndian.Uint16(p)) == len(p) && p[2]&0xf == 10 {
			return nil, errors.New("the server sends its users on to another server, which the gateway doesn't follow")
		}
		kept, screen := make([]byte, 0, len(p)), false
		for q := p; len(q) > 0; {
			m, rest := rdpMessage(q)
			if m == nil { // licences, and older servers are loose here
				kept = append(kept, q...)
				break
			}
			q = rest
			if m[2] == 0x17 && len(m) >= 15 && m[14] == 0x26 {
				continue // names the account and lets the client come back without a check
			}
			screen = screen || slices.Contains([]byte{1, 6, 7}, m[2]&0xf) && m[2]&0xf0 == 0x10
			kept = append(kept, m...)
		}
		if b = repack(b, p, kept); b != nil && screen {
			r.d.screen(b)
		}
	}
	return b, nil
}

// channel checks a virtual channel packet.
func (r *rdpRelay) channel(side string, id uint16, b, p []byte) ([]byte, error) {
	name := r.channels[id]
	if name == "" || !r.allowed(name) {
		return nil, nil
	}
	if name != "cliprdr" || r.d.may("desktop:files") {
		return b, nil
	}
	// The clipboard can carry files as well, those need their own permission.
	// What this can't read for sure doesn't pass.
	if len(p) < 8 {
		return nil, nil
	}
	flags := binary.LittleEndian.Uint32(p[4:])
	if flags&1 != 0 {
		r.open[side] = clipboardText(p[8:])
		if !r.open[side] {
			r.d.s.Note("files_blocked", "true")
		}
	}
	if !r.open[side] || flags&0x200000 != 0 { // compressed
		return nil, nil
	}
	r.open[side] = flags&2 == 0
	return b, nil
}

// clipboardText reads the start of a clipboard message. It takes files out of
// what a side says it can do, and tells whether the message may pass.
func clipboardText(m []byte) bool {
	le := binary.LittleEndian
	if len(m) < 8 {
		return false
	}
	switch le.Uint16(m) {
	case 8, 9: // file contents
		return false
	case 7: // what the clipboard can do
		if len(m) < 12 {
			return false
		}
		sets := m[12:]
		for range le.Uint16(m[8:]) {
			if len(sets) < 4 {
				return false
			}
			n := int(le.Uint16(sets[2:]))
			if n < 4 || n > len(sets) {
				return false
			}
			if le.Uint16(sets) == 1 {
				if n < 12 {
					return false
				}
				sets[8] &^= 0x04 | 0x08 | 0x10
			}
			sets = sets[n:]
		}
	}
	return true
}

// RDPOffer is the set of security protocols in a client's first packet.
func RDPOffer(b []byte) uint32 {
	_, p, err := rdpHello(b)
	if err != nil {
		return 0
	}
	return p
}

// RDPStage plays an RDP server up to the point where recordings begin, so that
// an ordinary client can show them.
func RDPStage(c io.ReadWriter, offered uint32) error {
	const io_, user = 1003, 1002
	r := bufio.NewReaderSize(c, 64<<10)
	for {
		b, err := readRDP(r)
		if err != nil {
			return err
		}
		if b[0] != 3 || len(b) < 8 {
			return errRDP
		}
		var out []byte
		switch {
		case b[7] == 0x7f:
			n := 0
			if err := blocks(b, "Duca", func(typ uint16, p []byte) error {
				if typ == 0xc003 && len(p) >= 4 {
					n = int(min(binary.LittleEndian.Uint32(p), 31))
				}
				return nil
			}); err != nil {
				return err
			}
			le := binary.LittleEndian
			s := le.AppendUint32(le.AppendUint32([]byte{1, 12, 12, 0}, 0x00080004), offered)
			s = append(s, 2, 12, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0)
			s = le.AppendUint16(append(s, 3, 12), uint16(8+2*(n+n%2)))
			s = le.AppendUint16(le.AppendUint16(s, io_), uint16(n))
			for i := range n + n%2 {
				if i == n {
					s = append(s, 0, 0)
				} else {
					s = le.AppendUint16(s, uint16(io_+1+i))
				}
			}
			per := func(n int) []byte { return binary.BigEndian.AppendUint16(nil, uint16(n)|0x8000) }
			ber := func(n int) []byte { return binary.BigEndian.AppendUint16([]byte{0x82}, uint16(n)) }
			g := append([]byte{0x14, 0x76, 0x0a, 1, 1, 0, 1, 0xc0, 0, 'M', 'c', 'D', 'n'}, append(per(len(s)), s...)...)
			g = append([]byte{0, 5, 0, 0x14, 0x7c, 0, 1}, append(per(len(g)), g...)...)
			m := []byte{0x0a, 1, 0, 2, 1, 0, 0x30, 0x1a, 2, 1, 34, 2, 1, 3, 2, 1, 0, 2, 1, 1, 2, 1, 0, 2, 1, 1, 2, 3, 0, 0xff, 0xf8, 2, 1, 2}
			m = append(append(append(m, 4), ber(len(g))...), g...)
			out = append(append([]byte{0x7f, 0x66}, ber(len(m))...), m...)
		case b[7]>>2 == 1:
			continue
		case b[7]>>2 == 10:
			out = []byte{0x2e, 0, 0, user - 1001}
		case b[7]>>2 == 14 && len(b) >= 12:
			out = append([]byte{0x3e, 0, 0, user - 1001}, b[10], b[11], b[10], b[11])
		case b[7]>>2 == 25:
			// The account. No licence is needed.
			lic := []byte{0x80, 0, 0, 0, 0xff, 3, 16, 0, 7, 0, 0, 0, 2, 0, 0, 0, 4, 0, 0, 0}
			_, err := c.Write(sendData(0x68, user, io_, lic))
			return err
		default:
			return errRDP
		}
		if _, err := c.Write(tpkt(out)); err != nil {
			return err
		}
	}
}

// RDPReplay readdresses a recorded packet to the channel of RDPStage.
func RDPReplay(b []byte) []byte {
	if len(b) < 12 || b[0] != 3 {
		return b
	}
	b = bytes.Clone(b)
	binary.BigEndian.PutUint16(b[8:], 1)
	binary.BigEndian.PutUint16(b[10:], 1003)
	return b
}

// RDPStarted reports the packet that completes the start of a desktop.
func RDPStarted(b []byte) bool {
	if b[0] != 3 {
		return false
	}
	_, p, err := perData(b)
	return err == nil && len(p) > 14 && p[2]&0xf == 7 && p[14] == 0x28
}
