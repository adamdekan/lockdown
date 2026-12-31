package node

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/adamdekan/lockdown/internal/audit"
	"github.com/adamdekan/lockdown/internal/evidence"
	"github.com/adamdekan/lockdown/internal/mesh"
	"github.com/adamdekan/lockdown/internal/netx"
	"github.com/adamdekan/lockdown/internal/trust"
)

// SocketPath is where the daemon listens for its own user's commands.
func SocketPath(dir string) string { return filepath.Join(dir, "lockdown.sock") }

type LinkStatus struct {
	OK    bool      `json:"ok"`
	Error string    `json:"error,omitempty"`
	At    time.Time `json:"at"`
}

type StatusReply struct {
	Net      string
	Mesh     mesh.Status
	Link     LinkStatus
	Policy   int64
	Problems []string
	Dead     string `json:",omitempty"` // why this node is no longer in the network
	Sessions int
	Audit    int64
	Groups   map[string][]string `json:",omitempty"` // see trust.Ledger.SetGroups
}

func (n *Node) serveLocal(ctx context.Context) error {
	p := SocketPath(n.Opt.Dir)
	os.Remove(p)
	ln, err := net.Listen("unix", p)
	if err != nil {
		return err
	}
	if err := os.Chmod(p, 0o600); err != nil {
		return err
	}
	m := http.NewServeMux()
	reply := func(w http.ResponseWriter, v any, err error) {
		w.Header().Set("Content-Type", "application/json")
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		json.NewEncoder(w).Encode(v)
	}
	m.HandleFunc("GET /status", func(w http.ResponseWriter, r *http.Request) {
		st := n.Ledger.State()
		s := StatusReply{Net: n.ID.Net, Mesh: n.Mesh.Status(), Problems: st.Problems, Groups: st.Groups}
		if st.Policy != nil {
			s.Policy = st.Policy.Epoch
		}
		if me := st.Nodes[n.ID.Node.ID]; me == nil {
			s.Dead = "unknown"
		} else if err := st.Live(me, time.Now()); err != nil {
			s.Dead = err.Error()
		}
		n.mu.Lock()
		s.Link = LinkStatus{OK: n.linkErr == nil && !n.linkAt.IsZero(), At: n.linkAt}
		if n.linkErr != nil {
			s.Link.Error = n.linkErr.Error()
		}
		n.mu.Unlock()
		if n.GW != nil {
			s.Sessions = n.GW.SessionCount()
		}
		s.Audit, _ = n.Audit.Head()
		reply(w, s, nil)
	})
	// The raw statements let the CLI verify and evaluate everything itself.
	m.HandleFunc("GET /ledger", func(w http.ResponseWriter, r *http.Request) {
		var all []*trust.Item
		for _, k := range []string{trust.KGenesis, trust.KAuthority, trust.KPolicy, trust.KDelegation, trust.KNode, trust.KRevoke,
			trust.KRequest, trust.KApproval, trust.KTask, trust.KPresence, trust.KSSO, trust.KKeyOffer} {
			all = append(all, n.Ledger.All(k)...)
		}
		reply(w, all, nil)
	})
	m.HandleFunc("GET /self", func(w http.ResponseWriter, r *http.Request) { reply(w, n.ID.Node, nil) })
	m.HandleFunc("POST /put", func(w http.ResponseWriter, r *http.Request) {
		e := &trust.Envelope{}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(e); err != nil {
			reply(w, nil, err)
			return
		}
		_, err := n.Ctl.Put(r.Context(), e)
		reply(w, map[string]bool{"ok": true}, err)
	})
	// Signs requests and login proofs with the device key. Nothing that grants
	// access can be signed here, those need the approval key.
	m.HandleFunc("POST /sign/{kind}", func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			reply(w, nil, err)
			return
		}
		var v any
		switch r.PathValue("kind") {
		case trust.KRequest:
			var q struct {
				trust.Request
				trust.RequestText
				Readers []string `json:"readers"`
			}
			if err = json.Unmarshal(b, &q); err == nil {
				q.Request.ID, q.Request.Node, q.Request.Via, q.Request.Op, q.Request.Created = trust.NewID(), n.ID.Node.ID, "", "", time.Now()
				q.Request.Plan, q.Request.Step, q.Request.Of = "", 0, 0
				st := n.Ledger.State()
				if st.Policy == nil {
					err = errors.New("no policy yet")
				} else {
					err = st.SealRequest(&q.Request, q.RequestText, q.Readers...)
				}
				v = q.Request
			}
		case trust.KSSO:
			var q trust.SSO
			err = json.Unmarshal(b, &q)
			q.Node, q.At = n.ID.Node.ID, time.Now()
			v = q
		case evidence.Kind:
			var q evidence.Seal
			err = json.Unmarshal(b, &q)
			q.Net, q.Node = n.ID.Net, n.ID.Node.ID
			e, err2 := trust.Sign(n.ID.Net, evidence.Kind, q, n.Key)
			reply(w, e, cmp.Or(err, err2))
			return
		default:
			err = errors.New("not allowed")
		}
		if err != nil {
			reply(w, nil, err)
			return
		}
		e, err := trust.Sign(n.ID.Net, r.PathValue("kind"), v, n.Key)
		if err == nil {
			_, err = n.Ctl.Put(r.Context(), e)
		}
		id, _ := trust.ItemID(e)
		reply(w, map[string]string{"id": id}, err)
	})
	m.HandleFunc("POST /open", func(w http.ResponseWriter, r *http.Request) { // decrypt a sealed request text
		b, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err == nil {
			b, err = trust.Open(b, n.Age)
		}
		if err != nil {
			reply(w, nil, errors.New("not addressed to this device"))
			return
		}
		w.Write(b)
	})
	// What the walls around an agent notice. They stand outside of it, and
	// the agent inside can't reach this path.
	m.HandleFunc("POST /audit/agent", func(w http.ResponseWriter, r *http.Request) {
		var e audit.Event
		err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&e)
		if err == nil && (n.ID.Node.Kind != "agent" || !strings.HasPrefix(e.Type, "agent.")) {
			err = errors.New("only about an agent of this node")
		}
		if err == nil {
			self := n.ID.Node
			err = n.Audit.Append(&audit.Event{Type: e.Type, Outcome: e.Outcome, Action: e.Action, Session: e.Session, Detail: e.Detail, Principal: "agent:" + self.Name, User: self.User, Node: self.ID})
		}
		reply(w, map[string]bool{"ok": true}, err)
	})
	m.HandleFunc("GET /seen", func(w http.ResponseWriter, r *http.Request) {
		v, err := n.Ctl.Seen(r.Context())
		reply(w, v, err)
	})
	m.HandleFunc("GET /control/", func(w http.ResponseWriter, r *http.Request) { // audit and recordings
		uri := strings.TrimPrefix(r.URL.RequestURI(), "/control")
		if !strings.HasPrefix(uri, "/v1/audit") && !strings.HasPrefix(uri, "/v1/rec/") && !strings.HasPrefix(uri, "/v1/rec?") {
			reply(w, nil, errors.New("not allowed"))
			return
		}
		b, err := n.Ctl.Do(r.Context(), "GET", uri, nil)
		if err != nil {
			reply(w, nil, err)
			return
		}
		w.Write(b)
	})
	m.HandleFunc("GET /dial", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), dialTime)
		c, err := n.Mesh.Dial(ctx, "tcp", r.URL.Query().Get("addr"))
		cancel()
		if err != nil {
			reply(w, nil, err)
			return
		}
		lc, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			c.Close()
			return
		}
		lc.SetDeadline(time.Time{})
		io.WriteString(lc, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
		Pipe(lc, c)
	})
	s := netx.LocalServer(m)
	context.AfterFunc(ctx, func() { s.Close(); os.Remove(p) })
	go s.Serve(ln)
	return nil
}

type closeWriter interface{ CloseWrite() error }

// Pipe connects two streams until both directions are done.
func Pipe(a, b net.Conn) {
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		io.Copy(dst, src)
		if c, ok := dst.(closeWriter); ok {
			c.CloseWrite()
		} else {
			dst.Close()
		}
		done <- struct{}{}
	}
	go cp(a, b)
	go cp(b, a)
	<-done
	<-done
	a.Close()
	b.Close()
}

// Local is a client for a running daemon.
type Local struct {
	Dir string
	hc  *http.Client
}

func NewLocal(dir string) *Local {
	return &Local{Dir: dir, hc: &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", SocketPath(dir))
	}, IdleConnTimeout: 30 * time.Second}}}
}

func (l *Local) Raw(ctx context.Context, method, uri string, body []byte) ([]byte, error) {
	q, err := http.NewRequestWithContext(ctx, method, "http://local"+uri, strings.NewReader(string(body)))
	if err != nil {
		return nil, err
	}
	r, err := l.hc.Do(q)
	if err != nil {
		return nil, fmt.Errorf("the lockdown daemon is not running for %s: %w", l.Dir, err)
	}
	defer r.Body.Close()
	b, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	if r.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		json.Unmarshal(b, &e)
		return nil, errors.New(e.Error)
	}
	return b, nil
}

func (l *Local) Call(ctx context.Context, method, uri string, in, out any) error {
	var body []byte
	if in != nil {
		body, _ = json.Marshal(in)
	}
	b, err := l.Raw(ctx, method, uri, body)
	if err != nil || out == nil {
		return err
	}
	return json.Unmarshal(b, out)
}

// Ledger fetches and re-verifies the daemon's state.
func (l *Local) Ledger(ctx context.Context) (*trust.Ledger, *trust.Node, error) {
	var self trust.Node
	if err := l.Call(ctx, "GET", "/self", nil, &self); err != nil {
		return nil, nil, err
	}
	var items []*trust.Item
	if err := l.Call(ctx, "GET", "/ledger", nil, &items); err != nil {
		return nil, nil, err
	}
	var s StatusReply
	if err := l.Call(ctx, "GET", "/status", nil, &s); err != nil {
		return nil, nil, err
	}
	led := trust.NewLedger(s.Net)
	for _, it := range items {
		led.Put(it)
	}
	led.SetGroups(s.Groups)
	return led, &self, nil
}

// Dial opens a mesh connection through the daemon.
func (l *Local) Dial(ctx context.Context, addr string) (net.Conn, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", SocketPath(l.Dir))
	if err != nil {
		return nil, fmt.Errorf("the lockdown daemon is not running for %s: %w", l.Dir, err)
	}
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	fmt.Fprintf(c, "GET /dial?addr=%s HTTP/1.1\r\nHost: local\r\n\r\n", url.QueryEscape(addr))
	// Read the header byte by byte, what follows belongs to the stream.
	var h []byte
	one := make([]byte, 1)
	for !strings.HasSuffix(string(h), "\r\n\r\n") && len(h) < 4096 {
		if _, err := c.Read(one); err != nil {
			c.Close()
			return nil, err
		}
		h = append(h, one[0])
	}
	if !strings.HasPrefix(string(h), "HTTP/1.1 101") {
		b := make([]byte, 1024)
		k, _ := c.Read(b)
		c.Close()
		var e struct {
			Error string `json:"error"`
		}
		json.Unmarshal(b[:k], &e)
		if e.Error == "" {
			e.Error = "connection failed"
		}
		return nil, errors.New(e.Error)
	}
	return c, nil
}
