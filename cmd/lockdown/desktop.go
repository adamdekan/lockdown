package main

import (
	"context"
	"crypto/tls"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/adamdekan/lockdown/internal/gateway"
	"github.com/adamdekan/lockdown/internal/node"
	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
	"github.com/coder/websocket"
)

func desktopResource(st *trust.State, name string) (*policy.Resource, error) {
	if st.Policy != nil {
		if r := st.Policy.Resource(name); r != nil && (r.Type == "rdp" || r.Type == "vnc") {
			return r, nil
		}
	}
	return nil, errors.New("no such desktop")
}

// dialRDP opens a desktop on the gateway and returns the connection after the
// first exchange, with the gateway's answer. A refusal comes back in words.
func dialRDP(ctx context.Context, l *node.Local, r *policy.Resource, view bool, protocols uint32) (net.Conn, []byte, error) {
	c, err := l.Dial(ctx, fmt.Sprintf("%s:%d", r.Name, r.Port))
	if err != nil {
		return nil, nil, err
	}
	mode := "control"
	if view {
		mode = "view"
	}
	if _, err = c.Write(gateway.RDPHello("lockdown="+mode, protocols)); err == nil {
		b := make([]byte, 19)
		if _, err = io.ReadFull(c, b[:10]); err == nil && string(b[:10]) == gateway.DeskGreeting {
			msg, _ := io.ReadAll(io.LimitReader(c, 2048))
			err = errors.New(trust.Printable(string(msg)))
		} else if err == nil {
			if _, err = io.ReadFull(c, b[10:]); err == nil {
				return c, b, nil
			}
		}
	}
	c.Close()
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		err = errors.New("the gateway closed the connection")
	}
	return nil, nil, err
}

// cmdDesktop starts the usual client on a local port that leads to the gateway.
// It never gets a credential, the gateway signs in.
func cmdDesktop(typ string) func(context.Context, []string) error {
	return func(ctx context.Context, args []string) error {
		f := newFlags(typ)
		dir := f.dir()
		view := f.Bool("view", false, "only watch, without mouse and keyboard")
		listen := f.String("listen", "127.0.0.1:0", "local address")
		bare := f.Bool("no-client", false, "only open the port, for a client of your choice")
		if err := f.parse(args); err != nil {
			return err
		}
		l := node.NewLocal(*dir)
		led, _, err := l.Ledger(ctx)
		if err != nil {
			return err
		}
		r, err := desktopResource(led.State(), f.arg(0))
		if err != nil || r.Type != typ {
			return fmt.Errorf("usage: lockdown %s RESOURCE [--view] [-- OPTIONS OF THE CLIENT], for a %s resource", typ, typ)
		}
		ln, err := net.Listen("tcp", *listen)
		if err != nil {
			return err
		}
		fctx, cancel := context.WithCancel(ctx)
		defer cancel()
		context.AfterFunc(fctx, func() { ln.Close() })
		serve := func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					if err := deskPipe(fctx, l, r, *view, c); err != nil {
						fmt.Fprintln(os.Stderr, "lockdown:", err)
					}
				}()
			}
		}
		addr := ln.Addr().String()
		if *bare {
			fmt.Println("listening on", addr)
			serve()
			return nil
		}
		go serve()
		name, a := deskClient(typ, addr)
		if name == "" {
			return fmt.Errorf("no %s client found on this computer, use --no-client and point one to the port, or use lockdown console", strings.ToUpper(typ))
		}
		if strings.HasSuffix(name, ".rdp") {
			tmp, err := os.MkdirTemp("", "lockdown-rdp-")
			if err != nil {
				return err
			}
			defer os.RemoveAll(tmp)
			file := filepath.Join(tmp, r.Name+".rdp")
			txt := "full address:s:" + addr + "\r\nauthentication level:i:0\r\nenablecredsspsupport:i:0\r\nprompt for credentials:i:0\r\nusername:s:lockdown\r\n"
			if err := os.WriteFile(file, []byte(txt), 0o600); err != nil {
				return err
			}
			if runtime.GOOS == "windows" {
				name, a = "mstsc", []string{file}
			} else {
				name, a = "open", []string{"-W", file}
			}
		}
		return runChild(exec.CommandContext(ctx, name, append(a, f.pos[1:]...)...))
	}
}

func deskClient(typ, addr string) (string, []string) {
	if typ == "rdp" {
		if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
			return "file.rdp", nil
		}
		for _, n := range []string{"xfreerdp3", "wlfreerdp3", "xfreerdp"} {
			if p, err := exec.LookPath(n); err == nil {
				// The mesh has proven the gateway already, and it asks for no account.
				return p, []string{"/v:" + addr, "/cert:ignore", "/sec:tls", "/u:lockdown", "/p:"}
			}
		}
		return "", nil
	}
	host, port, _ := net.SplitHostPort(addr)
	for _, n := range []string{"vncviewer", "xtigervncviewer", "tvnviewer"} {
		if p, err := exec.LookPath(n); err == nil {
			return p, []string{host + "::" + port}
		}
	}
	if runtime.GOOS == "darwin" {
		return "open", []string{"-W", "vnc://" + addr}
	}
	return "", nil
}

// deskPipe connects one client. It changes only the first line, which tells the
// gateway what is wanted.
func deskPipe(ctx context.Context, l *node.Local, r *policy.Resource, view bool, c net.Conn) error {
	defer c.Close()
	if r.Type == "vnc" {
		up, err := l.Dial(ctx, fmt.Sprintf("%s:%d", r.Name, r.Port))
		if err != nil {
			return err
		}
		if view {
			b := make([]byte, 12)
			if _, err := io.CopyN(c, up, 12); err != nil {
				up.Close()
				return err
			}
			if _, err := io.ReadFull(c, b); err != nil {
				up.Close()
				return nil
			}
			io.WriteString(up, gateway.VNCWatch)
		}
		node.Pipe(c, up)
		return nil
	}
	h := make([]byte, 4)
	if _, err := io.ReadFull(c, h); err != nil {
		return nil
	}
	n := int(binary.BigEndian.Uint16(h[2:]))
	if h[0] != 3 || n < 11 || n > 4096 {
		return errors.New("the client doesn't speak RDP")
	}
	b := append(h, make([]byte, n-4)...)
	if _, err := io.ReadFull(c, b[4:]); err != nil {
		return nil
	}
	up, ans, err := dialRDP(ctx, l, r, view, gateway.RDPOffer(b))
	if err != nil {
		c.Write(gateway.RDPAnswer(false, 5))
		return err
	}
	if _, err := c.Write(ans); err != nil {
		up.Close()
		return nil
	}
	node.Pipe(c, up)
	return nil
}

// The page's RDP client doesn't open connections by itself. It hands over its
// first packet in this form and expects a byte stream afterwards (RDCleanPath).
type cleanPath struct {
	Version   int      `asn1:"explicit,tag:0"`
	Dest      string   `asn1:"utf8,explicit,optional,omitempty,tag:2"`
	ProxyAuth string   `asn1:"utf8,explicit,optional,omitempty,tag:3"`
	Server    string   `asn1:"utf8,explicit,optional,omitempty,tag:4"`
	Blob      string   `asn1:"utf8,explicit,optional,omitempty,tag:5"`
	X224      []byte   `asn1:"explicit,optional,omitempty,tag:6"`
	Chain     [][]byte `asn1:"explicit,optional,omitempty,tag:7"`
	Addr      string   `asn1:"utf8,explicit,optional,omitempty,tag:9"`
}

type cleanPathError struct {
	Version int `asn1:"explicit,tag:0"`
	Error   struct {
		Code int `asn1:"explicit,tag:0"`
	} `asn1:"explicit,tag:1"`
}

func readCleanPath(ctx context.Context, ws *websocket.Conn) (uint32, error) {
	var b []byte
	for len(b) < 1<<16 {
		_, m, err := ws.Read(ctx)
		if err != nil {
			return 0, err
		}
		b = append(b, m...)
		var q cleanPath
		if _, err := asn1.Unmarshal(b, &q); err == nil {
			return gateway.RDPOffer(q.X224), nil
		}
	}
	return 0, errors.New("bad request")
}

func writeCleanPath(ctx context.Context, ws *websocket.Conn, x224, cert []byte) error {
	b, err := asn1.Marshal(cleanPath{Version: 3390, X224: x224, Chain: [][]byte{cert}, Addr: "127.0.0.1"})
	if err != nil {
		return err
	}
	return ws.Write(ctx, websocket.MessageBinary, b)
}

func refuseCleanPath(ctx context.Context, ws *websocket.Conn) {
	e := cleanPathError{Version: 3390}
	e.Error.Code = 103
	b, _ := asn1.Marshal(e)
	ws.Write(ctx, websocket.MessageBinary, b)
}

// desktop is a desktop in the browser.
func (c *console) desktop(w http.ResponseWriter, r *http.Request) {
	ws := c.socket(w, r)
	if ws == nil {
		return
	}
	defer ws.CloseNow()
	ws.SetReadLimit(4 << 20)
	ctx, cancel := context.WithCancel(c.ctx)
	defer cancel()
	q := r.URL.Query()
	view, id := q.Get("mode") == "view", q.Get("id")
	fail := func(err error) {
		c.deskMu.Lock()
		if len(c.deskWhy) > 100 {
			clear(c.deskWhy)
		}
		c.deskWhy[id] = err.Error()
		c.deskMu.Unlock()
	}
	st, _, err := c.ledger(ctx)
	if err != nil {
		fail(err)
		return
	}
	res, err := desktopResource(st, q.Get("resource"))
	if err != nil {
		fail(err)
		return
	}
	page := websocket.NetConn(ctx, ws, websocket.MessageBinary)
	if res.Type == "vnc" {
		if err := deskPipe(ctx, c.l, res, view, page); err != nil {
			fail(err)
		}
		return
	}
	offer, err := readCleanPath(ctx, ws)
	if err != nil {
		return
	}
	up, ans, err := dialRDP(ctx, c.l, res, view, offer)
	if err != nil {
		fail(err)
		refuseCleanPath(ctx, ws)
		ws.Close(websocket.StatusNormalClosure, "")
		return
	}
	defer up.Close()
	// Which gateway this is has been proven by the mesh, below this TLS.
	t := tls.Client(up, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
	if err := t.HandshakeContext(ctx); err != nil {
		fail(err)
		refuseCleanPath(ctx, ws)
		return
	}
	if err := writeCleanPath(ctx, ws, ans, t.ConnectionState().PeerCertificates[0].Raw); err != nil {
		return
	}
	node.Pipe(page, t)
}

func (c *console) desktopWhy(_ context.Context, q *consoleCall) (any, error) {
	c.deskMu.Lock()
	defer c.deskMu.Unlock()
	id := strings.Join(q.query["id"], "")
	why := c.deskWhy[id]
	delete(c.deskWhy, id)
	return map[string]string{"why": why}, nil
}

// film is a decrypted desktop recording: what the server sent, and when.
type film struct {
	typ  string
	init []byte // VNC's description of the screen
	at   []float64
	data [][]byte
	bgr  bool
	head int // so many packets belong to the start and don't wait for the clock
}

func newFilm(typ string, lines [][]byte) (*film, []float64, error) {
	f := &film{typ: typ}
	for _, line := range lines {
		var ev []json.RawMessage
		var at float64
		var kind, text string
		if json.Unmarshal(line, &ev) != nil || len(ev) != 3 || json.Unmarshal(ev[0], &at) != nil || json.Unmarshal(ev[1], &kind) != nil || json.Unmarshal(ev[2], &text) != nil {
			continue
		}
		switch kind {
		case "p":
			f.bgr = text == "bgr"
		case "i", "d":
			b, err := base64.StdEncoding.DecodeString(text)
			if err != nil {
				return nil, nil, err
			}
			if kind == "i" {
				f.init = b
				continue
			}
			f.at, f.data = append(f.at, at), append(f.data, b)
			if f.head == 0 && typ == "rdp" && gateway.RDPStarted(b) {
				f.head = len(f.data)
			}
		}
	}
	if len(f.data) == 0 {
		return nil, nil, errors.New("nothing was shown in this session")
	}
	return f, f.at, nil
}

func (c *console) dropFilms() {
	c.deskMu.Lock()
	defer c.deskMu.Unlock()
	clear(c.films)
}

// deskPlayer feeds a film to the page. The page holds the clock and says up to
// which second it wants to see.
type deskPlayer struct {
	mu   sync.Mutex
	to   float64
	wake chan struct{}
}

func (c *console) player(id string) *deskPlayer {
	c.deskMu.Lock()
	defer c.deskMu.Unlock()
	p := c.players[id]
	if p == nil {
		p = &deskPlayer{wake: make(chan struct{}, 1)}
		c.players[id] = p
	}
	return p
}

func (c *console) desktopClock(w http.ResponseWriter, r *http.Request) {
	ws := c.socket(w, r)
	if ws == nil {
		return
	}
	defer ws.CloseNow()
	id := r.URL.Query().Get("id")
	p := c.player(id)
	defer func() {
		c.deskMu.Lock()
		delete(c.players, id)
		c.deskMu.Unlock()
	}()
	for {
		_, b, err := ws.Read(c.ctx)
		var to float64
		if err != nil || json.Unmarshal(b, &to) != nil {
			return
		}
		p.mu.Lock()
		p.to = max(p.to, to)
		p.mu.Unlock()
		select {
		case p.wake <- struct{}{}:
		default:
		}
	}
}

// desktopReplay plays the server's part of a recorded session. The page runs
// the same client as in a live session, and everything it sends is ignored.
func (c *console) desktopReplay(w http.ResponseWriter, r *http.Request) {
	ws := c.socket(w, r)
	if ws == nil {
		return
	}
	defer ws.CloseNow()
	ws.SetReadLimit(4 << 20)
	ctx, cancel := context.WithCancel(c.ctx)
	defer cancel()
	id := r.URL.Query().Get("session")
	get := func() *film {
		c.deskMu.Lock()
		defer c.deskMu.Unlock()
		return c.films[id]
	}
	f := get()
	if f == nil {
		return
	}
	p := c.player(r.URL.Query().Get("id"))
	page := websocket.NetConn(ctx, ws, websocket.MessageBinary)
	var err error
	if f.typ == "vnc" {
		err = vncStage(page, f.init)
	} else {
		var offer uint32
		if offer, err = readCleanPath(ctx, ws); err != nil {
			return
		}
		cert, cerr := gateway.DeskCert()
		if cerr != nil {
			return
		}
		if err = writeCleanPath(ctx, ws, gateway.RDPAnswer(true, 1), cert.Certificate[0]); err == nil {
			err = gateway.RDPStage(page, offer)
		}
	}
	if err != nil {
		return
	}
	go func() {
		io.Copy(io.Discard, page)
		cancel()
	}()
	for i := 0; ; {
		p.mu.Lock()
		to := p.to
		p.mu.Unlock()
		if f = get(); f == nil {
			return // the key was locked
		}
		var b []byte
		for ; i < len(f.at) && (i < f.head || f.at[i] <= to); i++ {
			d := f.data[i]
			if f.typ == "rdp" {
				d = gateway.RDPReplay(d)
			}
			if b = append(b, d...); len(b) > 1<<20 {
				if _, err := page.Write(b); err != nil {
					return
				}
				b = nil
			}
		}
		if len(b) > 0 {
			if _, err := page.Write(b); err != nil {
				return
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-p.wake:
		}
	}
}

// vncStage is a VNC server's greeting without a password.
func vncStage(c io.ReadWriter, init []byte) error {
	b := make([]byte, 12)
	for _, s := range []struct {
		say  []byte
		hear int
	}{{[]byte("RFB 003.008\n"), 12}, {[]byte{1, 1}, 1}, {[]byte{0, 0, 0, 0}, 1}, {init, 0}} {
		if _, err := c.Write(s.say); err != nil {
			return err
		}
		if _, err := io.ReadFull(c, b[:s.hear]); err != nil {
			return err
		}
	}
	return nil
}
