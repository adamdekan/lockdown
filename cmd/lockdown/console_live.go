package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/adamdekan/lockdown/internal/gateway"
	"github.com/adamdekan/lockdown/internal/node"
	"github.com/adamdekan/lockdown/internal/trust"
	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"
)

// socket accepts a WebSocket of our own page. The browser can't send headers
// with it, so the token comes as a subprotocol, which isn't logged.
func (c *console) socket(w http.ResponseWriter, r *http.Request) *websocket.Conn {
	ps := strings.Split(r.Header.Get("Sec-WebSocket-Protocol"), ",")
	if r.Header.Get("Origin") != "http://"+c.host || !slices.ContainsFunc(ps, func(p string) bool {
		t, found := strings.CutPrefix(strings.TrimSpace(p), "token.")
		return found && c.authorized(t)
	}) {
		http.Error(w, "not allowed", http.StatusUnauthorized)
		return nil
	}
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{"lockdown"}})
	if err != nil {
		return nil
	}
	return ws
}

// terminal is a shell in the browser, on a server or in a pod.
func (c *console) terminal(w http.ResponseWriter, r *http.Request) {
	ws := c.socket(w, r)
	if ws == nil {
		return
	}
	defer ws.CloseNow()
	ws.SetReadLimit(1 << 20)
	ctx, cancel := context.WithCancel(c.ctx)
	defer cancel()
	q := r.URL.Query()
	fail := func(err error) {
		b, _ := json.Marshal(map[string]string{"error": err.Error()})
		ws.Write(ctx, websocket.MessageText, b)
		ws.Close(websocket.StatusNormalClosure, "")
	}
	type size struct{ Cols, Rows int }
	var sz size
	if _, b, err := ws.Read(ctx); err != nil || json.Unmarshal(b, &sz) != nil {
		return
	}
	fit := func(z size) size { return size{min(max(z.Cols, 10), 500), min(max(z.Rows, 3), 300)} }
	sz = fit(sz)
	out := &wsWriter{ctx: ctx, ws: ws}
	var in io.Writer
	var resize func(size)
	var wait func() (int, error)
	if q.Get("pod") != "" {
		p, err := podTerminal(ctx, c.l, q, sz.Cols, sz.Rows, out)
		if err != nil {
			fail(err)
			return
		}
		defer p.ws.CloseNow()
		in, resize, wait = p, func(z size) { p.size(z.Cols, z.Rows) }, p.wait
	} else {
		cl, s, stdin, err := shell(ctx, c.l, q.Get("resource"), q.Get("login"), sz.Cols, sz.Rows, out)
		if err != nil {
			fail(err)
			return
		}
		defer cl.Close()
		in, resize, wait = stdin, func(z size) { s.WindowChange(z.Rows, z.Cols) }, func() (int, error) {
			err := s.Wait()
			var ee *ssh.ExitError
			if errors.As(err, &ee) {
				return ee.ExitStatus(), nil
			}
			return 0, nil
		}
		context.AfterFunc(ctx, func() { cl.Close() })
	}
	go func() {
		defer cancel() // the page is gone, so the session ends
		for {
			t, b, err := ws.Read(ctx)
			if err != nil {
				return
			}
			if t == websocket.MessageText {
				var z size
				if json.Unmarshal(b, &z) == nil {
					resize(fit(z))
				}
			} else if _, err := in.Write(b); err != nil {
				return
			}
		}
	}()
	code, err := wait()
	if err != nil {
		fail(err)
		return
	}
	b, _ := json.Marshal(map[string]int{"exit": code})
	ws.Write(ctx, websocket.MessageText, b)
	ws.Close(websocket.StatusNormalClosure, "")
}

func shell(ctx context.Context, l *node.Local, res, login string, cols, rows int, out io.Writer) (*ssh.Client, *ssh.Session, io.Writer, error) {
	cl, err := sshClient(ctx, l, res, login)
	if err != nil {
		return nil, nil, nil, err
	}
	s, err := cl.NewSession()
	if err != nil {
		cl.Close()
		return nil, nil, nil, err
	}
	in, err := s.StdinPipe()
	if err == nil {
		s.Stdout, s.Stderr = out, out
		if err = s.RequestPty("xterm-256color", rows, cols, ssh.TerminalModes{}); err == nil {
			err = s.Shell()
		}
	}
	if err != nil {
		cl.Close()
	}
	return cl, s, in, err
}

type wsWriter struct {
	ctx context.Context
	ws  *websocket.Conn
	mu  sync.Mutex
}

func (w *wsWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(p), w.ws.Write(w.ctx, websocket.MessageBinary, p)
}

type forward struct {
	uiForward
	stop context.CancelFunc
}

type uiForward struct {
	ID       string    `json:"id"`
	Resource string    `json:"resource"`
	Type     string    `json:"type"`
	Listen   string    `json:"listen"`
	Since    time.Time `json:"since"`
}

func (c *console) forwardList() []uiForward {
	c.fwdMu.Lock()
	defer c.fwdMu.Unlock()
	out := []uiForward{}
	for _, f := range c.forwards {
		out = append(out, f.uiForward)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Since.Before(out[j].Since) })
	return out
}

// forward opens a port on this computer for programs without mesh support.
func (c *console) forward(ctx context.Context, q *consoleCall) (any, error) {
	st, _, err := c.ledger(ctx)
	if err != nil {
		return nil, err
	}
	if st.Policy == nil || st.Policy.Resource(q.Resource) == nil {
		return nil, errors.New("no such resource")
	}
	if q.Port < 0 || q.Port > 65535 {
		return nil, errors.New("the port must be between 0 and 65535")
	}
	r := st.Policy.Resource(q.Resource)
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", q.Port))
	if err != nil {
		return nil, err
	}
	fctx, stop := context.WithCancel(c.ctx)
	f := &forward{uiForward{trust.NewID(), r.Name, r.Type, ln.Addr().String(), time.Now()}, stop}
	c.fwdMu.Lock()
	c.forwards[f.ID] = f
	c.fwdMu.Unlock()
	go forwardTo(fctx, c.l, ln, fmt.Sprintf("%s:%d", r.Name, r.Port))
	return f.uiForward, nil
}

func (c *console) stopForward(_ context.Context, q *consoleCall) (any, error) {
	c.fwdMu.Lock()
	f := c.forwards[q.ID]
	delete(c.forwards, q.ID)
	c.fwdMu.Unlock()
	if f == nil {
		return nil, errors.New("this forward is not open")
	}
	f.stop()
	return nil, nil
}

// liveSessions asks every gateway what is open now. Each one answers only with
// what this person may see.
func (c *console) liveSessions(ctx context.Context) ([]gateway.LiveSession, []string, error) {
	st, self, err := c.ledger(ctx)
	if err != nil {
		return nil, nil, err
	}
	out, silent := []gateway.LiveSession{}, []string{}
	if self == nil {
		return out, silent, nil
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, n := range st.Nodes {
		if n.Kind != "gateway" || st.LiveNode(n.ID) == nil {
			continue
		}
		wg.Go(func() {
			cc, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			var ls []gateway.LiveSession
			b, err := gatewayCall(cc, c.l, st, n, "GET", "/v1/sessions", "")
			if err == nil {
				err = json.Unmarshal(b, &ls)
			}
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				silent = append(silent, n.Name)
				return
			}
			out = append(out, ls...)
		})
	}
	wg.Wait()
	slices.Sort(silent)
	sort.Slice(out, func(i, j int) bool { return out[i].Started.After(out[j].Started) })
	return out, silent, nil
}

func (c *console) endSession(ctx context.Context, q *consoleCall) (any, error) {
	st, _, err := c.ledger(ctx)
	if err != nil {
		return nil, err
	}
	id, _, _ := strings.Cut(q.ID, "-")
	g := st.LiveNode(id)
	if g == nil || g.Kind != "gateway" {
		return nil, errors.New("the gateway of this session is gone")
	}
	b, _ := json.Marshal(map[string]string{"id": q.ID, "reason": q.Reason})
	_, err = gatewayCall(ctx, c.l, st, g, "POST", "/v1/session/end", string(b))
	return nil, err
}
