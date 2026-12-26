package gateway

import (
	"bufio"
	"bytes"
	"context"
	"crypto/des"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/adamdekan/lockdown/internal/netx"
	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
)

// The VNC broker (RFC 6143 and the extensions that common servers use). It
// signs in with the stored password and then checks every message in both
// directions. It understands each encoding it lets through, so it always knows
// where a message ends.

// VNCWatch replaces the version line of a client that only wants to look.
const VNCWatch = "LDV 003.008\n"

const vncVersion = "RFB 003.008\n"

func vncReason(r io.Reader) error {
	var n uint32
	if binary.Read(r, binary.BigEndian, &n) != nil || n > 4096 {
		return errors.New("the server refused the connection")
	}
	b := make([]byte, n)
	io.ReadFull(r, b)
	return fmt.Errorf("the server refused the connection: %s", printable(string(b)))
}

func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return ' '
		}
		return r
	}, s)
}

// vncKey is DES as VNC uses it: eight bytes with their bits reversed.
func vncResponse(pass string, challenge []byte) []byte {
	var k [8]byte
	copy(k[:], pass)
	for i := range k {
		k[i] = bits.Reverse8(k[i])
	}
	c, _ := des.NewCipher(k[:])
	out := make([]byte, 16)
	c.Encrypt(out, challenge[:8])
	c.Encrypt(out[8:], challenge[8:])
	return out
}

// vncLogin connects and signs in. With tls.mode "verify" it accepts nothing
// but VeNCrypt with a certificate that it can check.
func vncLogin(ctx context.Context, res *policy.Resource, f map[string]string) (net.Conn, error) {
	c, err := netx.Dial(ctx, "tcp", res.Upstream)
	if err != nil {
		return nil, err
	}
	c.SetDeadline(time.Now().Add(20 * time.Second))
	defer context.AfterFunc(ctx, func() { c.Close() })()
	up, err := vncLoginOver(c, res, f)
	if err != nil {
		c.Close()
		return nil, err
	}
	c.SetDeadline(time.Time{})
	return up, nil
}

func vncLoginOver(c net.Conn, res *policy.Resource, f map[string]string) (net.Conn, error) {
	var v [12]byte
	if _, err := io.ReadFull(c, v[:]); err != nil {
		return nil, err
	}
	var major, minor int
	if n, _ := fmt.Sscanf(string(v[:]), "RFB %03d.%03d\n", &major, &minor); n != 2 || major != 3 {
		return nil, errors.New("the server doesn't speak VNC")
	}
	if minor < 7 {
		return nil, errors.New("the server speaks a VNC version from before 2003")
	}
	if minor > 8 {
		minor = 8
	}
	fmt.Fprintf(c, "RFB 003.%03d\n", minor)
	one := func() (byte, error) {
		var b [1]byte
		_, err := io.ReadFull(c, b[:])
		return b[0], err
	}
	n, err := one()
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, vncReason(c)
	}
	types := make([]byte, n)
	if _, err := io.ReadFull(c, types); err != nil {
		return nil, err
	}
	plain := res.TLS.Mode == "off"
	domain, user, pass := account(f)
	if domain != "" {
		user = domain + `\` + user
	}
	method := 0
	switch {
	case slices.Contains(types, 19):
		c.Write([]byte{19})
		var h [4]byte
		if _, err := io.ReadFull(c, h[:2]); err != nil {
			return nil, err
		}
		if h[0] != 0 || h[1] < 2 {
			return nil, errors.New("the server's VeNCrypt version is too old")
		}
		c.Write([]byte{0, 2})
		if _, err := io.ReadFull(c, h[:2]); err != nil {
			return nil, err
		}
		if h[0] != 0 || h[1] == 0 {
			return nil, errors.New("the server offers no usable encryption")
		}
		subs := make([]uint32, h[1])
		if err := binary.Read(c, binary.BigEndian, subs); err != nil {
			return nil, err
		}
		pick := uint32(0)
		order := []uint32{262, 261, 260} // certificate with account, with password, alone
		if user == "" {
			order = []uint32{261, 260}
		}
		for _, w := range order {
			if slices.Contains(subs, w) {
				pick = w
				break
			}
		}
		if pick == 0 {
			if !plain {
				return nil, errors.New("the server offers no encryption with a certificate (X509Vnc or X509Plain)")
			}
			// VeNCrypt can't be left again on this connection.
			for _, w := range []uint32{2, 1} {
				if slices.Contains(subs, w) {
					pick = w
					break
				}
			}
			if pick == 0 {
				return nil, errors.New("the server offers no sign-in that the gateway knows")
			}
			binary.Write(c, binary.BigEndian, pick)
			method = int(pick)
			break
		}
		binary.Write(c, binary.BigEndian, pick)
		if ok, err := one(); err != nil || ok != 1 {
			return nil, errors.New("the server refused the encryption that it offered")
		}
		var tc *tls.Config
		if plain && res.HostKey == "" && res.TLS.CA == "" {
			// The policy says that this path needs no protection. Encryption
			// without a check is still better than none.
			tc = &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}
		} else if tc, err = deskTLS(res); err != nil {
			return nil, err
		}
		t := tls.Client(c, tc)
		if err := t.Handshake(); err != nil {
			return nil, err
		}
		c = t
		switch pick {
		case 262:
			b := binary.BigEndian.AppendUint32(nil, uint32(len(user)))
			b = binary.BigEndian.AppendUint32(b, uint32(len(pass)))
			c.Write(append(append(b, user...), pass...))
		case 261:
			method = 2
		case 260:
			method = 1
		}
	case !plain:
		return nil, errors.New("the server offers no encryption with a certificate (VeNCrypt)")
	case slices.Contains(types, 2) && pass != "":
		method = 2
		c.Write([]byte{2})
	case slices.Contains(types, 1):
		method = 1
		c.Write([]byte{1})
	default:
		return nil, errors.New("the server offers no sign-in that the gateway knows")
	}
	if method == 2 {
		ch := make([]byte, 16)
		if _, err := io.ReadFull(c, ch); err != nil {
			return nil, err
		}
		c.Write(vncResponse(pass, ch))
	}
	if method == 1 && minor < 8 {
		return c, nil
	}
	var ok uint32
	if err := binary.Read(c, binary.BigEndian, &ok); err != nil {
		return nil, err
	}
	if ok != 0 {
		if minor < 8 {
			return nil, errors.New("the server refused the password")
		}
		return nil, vncReason(c)
	}
	return c, nil
}

// vncFormat is the one pixel layout that recordings use: 32 bits, true colour.
// The two common byte orders are accepted, a replay swaps red and blue.
func vncFormat(b []byte) (swapped, ok bool) {
	if b[0] != 32 || b[1] != 24 || b[2] != 0 || b[3] == 0 || !bytes.Equal(b[4:10], []byte{0, 255, 0, 255, 0, 255}) {
		return false, false
	}
	return b[10] == 16, bytes.Equal(b[10:13], []byte{0, 8, 16}) || bytes.Equal(b[10:13], []byte{16, 8, 0})
}

func (g *Gateway) serveVNC(ctx context.Context, c net.Conn, n *trust.Node, name string) {
	c.SetDeadline(time.Now().Add(30 * time.Second))
	io.WriteString(c, vncVersion)
	br := bufio.NewReaderSize(c, 64<<10)
	v := make([]byte, 12)
	if _, err := io.ReadFull(br, v); err != nil {
		return
	}
	mode, old := "", false
	switch string(v) {
	case vncVersion:
	case VNCWatch:
		mode = "desktop:view"
	case "RFB 003.007\n":
		old = true
	default:
		binary.Write(c, binary.BigEndian, uint32(0))
		vncSay(c, "this VNC viewer is too old")
		return
	}
	refuse := func(msg string) {
		c.Write([]byte{0})
		vncSay(c, DeskGreeting+msg)
		// Some viewers close at once when they see the end, before they show the text.
		c.SetReadDeadline(time.Now().Add(time.Second))
		io.Copy(io.Discard, br)
	}
	d, z, err := g.openDesk(ctx, n, name, "vnc", mode)
	if err != nil {
		refuse(err.Error())
		return
	}
	s := d.s
	defer s.End("closed")
	fail := func(what string, err error) {
		g.Log.Warn("vnc upstream", "resource", name, "err", err)
		refuse(what)
		s.End("upstream failed: " + err.Error())
	}
	f := map[string]string{}
	if z.res.Secret != "" {
		if f, err = g.fields(z.res.Secret); err != nil {
			fail("the credential isn't available on the gateway", err)
			return
		}
	}
	up, err := vncLogin(s.Ctx, z.res, f)
	if err != nil {
		fail("the desktop server can't be reached or refused the gateway", err)
		return
	}
	defer up.Close()
	c.Write([]byte{1, 1})
	if b, err := br.ReadByte(); err != nil || b != 1 {
		return
	}
	if !old {
		c.Write([]byte{0, 0, 0, 0})
	}
	c.SetDeadline(time.Time{})
	defer context.AfterFunc(s.Ctx, func() { c.Close(); up.Close() })()
	r := &vncRelay{d: d, cl: c, up: up, cr: br, ur: bufio.NewReaderSize(up, 64<<10)}
	why := r.run()
	if s.Ctx.Err() == nil {
		s.End(why)
	}
}

func vncSay(w io.Writer, msg string) {
	binary.Write(w, binary.BigEndian, uint32(len(msg)))
	io.WriteString(w, msg)
}

type vncRelay struct {
	d      *desk
	cl, up net.Conn
	cr, ur *bufio.Reader

	mu      sync.Mutex
	swapped bool
}

func (r *vncRelay) run() string {
	shared, err := r.cr.ReadByte()
	if err != nil {
		return "closed"
	}
	r.up.Write([]byte{shared})
	init := make([]byte, 24)
	if _, err := io.ReadFull(r.ur, init); err != nil {
		return "the desktop server ended the session"
	}
	n := binary.BigEndian.Uint32(init[20:])
	if n > 4096 {
		return errVNC.Error()
	}
	name := make([]byte, n)
	if _, err := io.ReadFull(r.ur, name); err != nil {
		return "the desktop server ended the session"
	}
	init = append(init, name...)
	// Start in the recording's layout, whatever the server prefers.
	copy(init[4:20], []byte{32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 0, 8, 16, 0, 0, 0})
	r.up.Write(append([]byte{0, 0, 0, 0}, init[4:20]...))
	r.d.s.Rec.Add("i", base64.StdEncoding.EncodeToString(init))
	if _, err := r.cl.Write(init); err != nil {
		return "closed"
	}
	res := make(chan string, 2)
	go r.d.guard(res, func() string {
		if err := r.fromClient(); errors.Is(err, errVNC) || errors.Is(err, errPixels) {
			return err.Error()
		}
		return "closed"
	})
	go r.d.guard(res, func() string {
		if err := r.fromServer(); errors.Is(err, errVNC) {
			return err.Error()
		}
		return "the desktop server ended the session"
	})
	return <-res
}

var errVNC = errors.New("the VNC client or server sent something that the gateway can't check")
var errPixels = errors.New("the viewer asked for fewer colours, set it to full colour")

// Encodings that the gateway can follow, and extensions that carry no content.
var vncEncodings = []int32{0, 1, 7, 16, 21, -223, -224, -239, -307, -308, -312, -313, -258}

func (r *vncRelay) fromClient() error {
	b := make([]byte, 0, 1<<10)
	take := func(n int) error {
		at := len(b)
		b = append(b, make([]byte, n)...)
		_, err := io.ReadFull(r.cr, b[at:])
		return err
	}
	for {
		b = b[:0]
		if err := take(1); err != nil {
			return err
		}
		pass := true
		control := func() { pass = r.d.may("desktop:control") }
		var err error
		switch b[0] {
		case 0:
			if err = take(19); err != nil {
				return err
			}
			sw, ok := vncFormat(b[4:20])
			if !ok {
				return errPixels
			}
			r.mu.Lock()
			changed := r.swapped != sw
			r.swapped = sw
			r.mu.Unlock()
			if changed {
				r.d.s.Rec.Add("p", map[bool]string{true: "bgr", false: "rgb"}[sw])
			}
		case 2:
			if err = take(3); err != nil {
				return err
			}
			n := int(binary.BigEndian.Uint16(b[2:]))
			if err = take(4 * n); err != nil {
				return err
			}
			r.mu.Lock()
			sw := r.swapped
			r.mu.Unlock()
			out := b[:4:4]
			for i := range n {
				e := int32(binary.BigEndian.Uint32(b[4+4*i:]))
				// Tight and JPEG have an order of their own, which a replay must not swap.
				if slices.Contains(vncEncodings, e) && !(sw && (e == 7 || e == 21)) || !sw && e >= -32 && e <= -23 || e >= -256 && e <= -247 {
					out = binary.BigEndian.AppendUint32(out, uint32(e))
				}
			}
			binary.BigEndian.PutUint16(out[2:], uint16((len(out)-4)/4))
			b = append(b[:0], out...)
		case 3:
			err = take(9)
		case 4:
			err = take(7)
			control()
		case 5:
			err = take(5)
			control()
		case 6:
			if err = take(7); err != nil {
				return err
			}
			n := int32(binary.BigEndian.Uint32(b[4:]))
			if n < 0 || n > 1<<20 {
				return errVNC
			}
			err = take(int(n))
			pass = r.d.may("desktop:clipboard")
		case 150:
			err = take(9)
		case 248:
			if err = take(8); err == nil {
				err = take(int(b[8]))
			}
		case 251:
			if err = take(7); err == nil {
				err = take(16 * int(b[6]))
			}
			control()
		case 255:
			if err = take(1); err == nil && b[1] != 0 {
				return errVNC
			}
			if err == nil {
				err = take(10)
			}
			control()
		default:
			return errVNC
		}
		if err != nil {
			return err
		}
		if pass {
			if _, err := r.up.Write(b); err != nil {
				return err
			}
		}
	}
}

func (r *vncRelay) fromServer() error {
	var b []byte
	take := func(n int) ([]byte, error) {
		if n < 0 || len(b)+n > 128<<20 {
			return nil, errVNC
		}
		at := len(b)
		b = append(b, make([]byte, n)...)
		_, err := io.ReadFull(r.ur, b[at:])
		return b[at:], err
	}
	// Large updates go on in pieces, but only after they have been recorded.
	flush := func() error {
		for p := b; len(p) > 0; {
			k := min(len(p), 128<<10)
			r.d.screen(p[:k])
			p = p[k:]
		}
		_, err := r.cl.Write(b)
		b = b[:0]
		return err
	}
	for {
		if cap(b) > 4<<20 {
			b = nil
		}
		t, err := take(1)
		if err != nil {
			return err
		}
		switch t[0] {
		case 0:
			h, err := take(3)
			if err != nil {
				return err
			}
			n := int(binary.BigEndian.Uint16(h[1:]))
			for i := 0; i < n || n == 0xffff; i++ {
				last, err := vncRect(take)
				if err != nil {
					return err
				}
				if last {
					break
				}
				if len(b) > 256<<10 {
					if err := flush(); err != nil {
						return err
					}
				}
			}
		case 2: // bell
		case 3:
			h, err := take(7)
			if err != nil {
				return err
			}
			n := int32(binary.BigEndian.Uint32(h[3:]))
			if n < 0 || n > 16<<20 {
				return errVNC
			}
			if _, err := take(int(n)); err != nil {
				return err
			}
			// Never recorded, it may be a password.
			if r.d.may("desktop:clipboard") {
				if _, err := r.cl.Write(b); err != nil {
					return err
				}
			}
			b = b[:0]
			continue
		case 150:
		case 248:
			h, err := take(8)
			if err != nil {
				return err
			}
			if _, err := take(int(h[7])); err != nil {
				return err
			}
			// Part of the flow control between these two ends only.
			if _, err := r.cl.Write(b); err != nil {
				return err
			}
			b = b[:0]
			continue
		default:
			return errVNC
		}
		if err := flush(); err != nil {
			return err
		}
	}
}

// vncRect reads one rectangle and reports whether it says that it is the last.
func vncRect(take func(int) ([]byte, error)) (last bool, err error) {
	h, err := take(12)
	if err != nil {
		return false, err
	}
	w, ht := int(binary.BigEndian.Uint16(h[4:])), int(binary.BigEndian.Uint16(h[6:]))
	sized := func() error {
		p, err := take(4)
		if err != nil {
			return err
		}
		n := binary.BigEndian.Uint32(p)
		if n > 64<<20 {
			return errVNC
		}
		_, err = take(int(n))
		return err
	}
	switch int32(binary.BigEndian.Uint32(h[8:])) {
	case 0:
		_, err = take(4 * w * ht)
	case 1:
		_, err = take(4)
	case 16, -307:
		err = sized()
	case 7:
		err = vncTight(take, w, ht)
	case 21:
		err = vncJPEG(take)
	case -223, -258:
	case -224:
		last = true
	case -239:
		_, err = take(4*w*ht + (w+7)/8*ht)
	case -308:
		p, e := take(4)
		if e != nil {
			return false, e
		}
		_, err = take(16 * int(p[0]))
	default:
		err = errVNC
	}
	return last, err
}

func vncTight(take func(int) ([]byte, error), w, h int) error {
	compact := func() error {
		n := 0
		for i := range 3 {
			p, err := take(1)
			if err != nil {
				return err
			}
			if i == 2 {
				n |= int(p[0]) << 14
				break
			}
			n |= int(p[0]&0x7f) << (7 * i)
			if p[0]&0x80 == 0 {
				break
			}
		}
		_, err := take(n)
		return err
	}
	p, err := take(1)
	if err != nil {
		return err
	}
	ctl := p[0] >> 4
	switch {
	case ctl == 8:
		_, err = take(3)
		return err
	case ctl == 9:
		return compact()
	case ctl > 9:
		return errVNC
	}
	row := 3 * w
	if ctl&4 != 0 {
		f, err := take(1)
		if err != nil {
			return err
		}
		switch f[0] {
		case 0, 2:
		case 1:
			k, err := take(1)
			if err != nil {
				return err
			}
			n := int(k[0]) + 1
			if _, err := take(3 * n); err != nil {
				return err
			}
			if row = w; n <= 2 {
				row = (w + 7) / 8
			}
		default:
			return errVNC
		}
	}
	if row*h < 12 {
		_, err = take(row * h)
		return err
	}
	return compact()
}

// vncJPEG follows a JPEG picture to its end, because encoding 21 has no length.
func vncJPEG(take func(int) ([]byte, error)) error {
	for {
		p, err := take(2)
		if err != nil {
			return err
		}
		if p[0] != 0xff {
			return errVNC
		}
		switch t := p[1]; {
		case t == 0xd8:
		case t == 0xd9:
			return nil
		default:
			if p, err = take(2); err != nil {
				return err
			}
			if _, err = take(int(binary.BigEndian.Uint16(p)) - 2); err != nil {
				return err
			}
			if t != 0xda {
				continue
			}
			for prev := byte(0); ; {
				b, err := take(1)
				if err != nil {
					return err
				}
				if prev == 0xff && b[0] != 0 && !(b[0] >= 0xd0 && b[0] <= 0xd7) && b[0] != 0xff {
					if b[0] != 0xd9 {
						return errVNC // progressive pictures aren't used in VNC
					}
					return nil
				}
				prev = b[0]
			}
		}
	}
}
