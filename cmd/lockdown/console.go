package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/adamdekan/lockdown/internal/audit"
	"github.com/adamdekan/lockdown/internal/node"
	"github.com/adamdekan/lockdown/internal/trust"
)

//go:embed web
var web embed.FS

type consoleNode struct {
	Name     string    `json:"name"`
	Kind     string    `json:"kind"`
	User     string    `json:"user,omitempty"`
	Tags     []string  `json:"tags,omitempty"`
	Address  string    `json:"address"`
	Path     string    `json:"path"`
	RTT      string    `json:"rtt,omitempty"`
	Alive    bool      `json:"alive"`
	Self     bool      `json:"self"`
	Mine     bool      `json:"mine"`
	NotAfter time.Time `json:"not_after"`
	Dead     string    `json:"dead,omitempty"`
}

type consoleState struct {
	Self      string        `json:"self"`
	Device    string        `json:"device"`
	Net       string        `json:"net"`
	Policy    int64         `json:"policy"`
	Admins    int           `json:"admins"`
	Threshold int           `json:"threshold"`
	Online    bool          `json:"online"`
	Auditor   bool          `json:"auditor"`
	Problems  []string      `json:"problems"`
	Access    []accessRow   `json:"access"`
	Requests  []requestRow  `json:"requests"`
	Nodes     []consoleNode `json:"nodes"`
	Tasks     []*trust.Task `json:"tasks"`
}

// cmdConsole serves a web page on the loopback interface. It works like the
// other commands: everything comes from this device's own verified state, and
// decisions are signed here with the person's approval key. The control server
// hosts no page, so taking it over does not let anyone show a false one.
func cmdConsole(ctx context.Context, args []string) error {
	f := newFlags("console")
	dir := f.dir()
	addr := f.String("listen", "127.0.0.1:0", "loopback address")
	idf := f.String("identity", "", "auditor key file, to replay recordings")
	if err := f.parse(args); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		return err
	}
	if !ln.Addr().(*net.TCPAddr).IP.IsLoopback() {
		ln.Close()
		return errors.New("the console only listens on a loopback address")
	}
	b := make([]byte, 24)
	rand.Read(b)
	token := base64.RawURLEncoding.EncodeToString(b)
	c := &console{l: node.NewLocal(*dir), dir: *dir, identity: *idf, host: ln.Addr().String(), token: token}
	s := &http.Server{Handler: c.handler(), ReadHeaderTimeout: 10 * time.Second}
	context.AfterFunc(ctx, func() { s.Close() })
	// The token is in the fragment, which browsers don't send or log.
	fmt.Printf("http://%s/#%s\n", ln.Addr(), token)
	if err := s.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

type console struct {
	l                          *node.Local
	dir, identity, host, token string
}

func (c *console) handler() http.Handler {
	m := http.NewServeMux()
	files, _ := fs.Sub(web, "web")
	m.Handle("GET /", http.FileServerFS(files))
	api := func(pattern string, f func(ctx context.Context, q *consoleCall) (any, error)) {
		m.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			t, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			if subtle.ConstantTimeCompare([]byte(t), []byte(c.token)) != 1 {
				w.WriteHeader(http.StatusUnauthorized)
				json.NewEncoder(w).Encode(map[string]string{"error": "open the address that lockdown console printed"})
				return
			}
			var q consoleCall
			if r.Method == "POST" {
				if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&q); err != nil {
					w.WriteHeader(http.StatusBadRequest)
					json.NewEncoder(w).Encode(map[string]string{"error": "bad request"})
					return
				}
			}
			out, err := f(r.Context(), &q)
			if err != nil {
				w.WriteHeader(http.StatusUnprocessableEntity)
				out = map[string]string{"error": err.Error()}
			}
			json.NewEncoder(w).Encode(out)
		})
	}
	api("GET /api/state", c.state)
	api("GET /api/audit", c.audit)
	api("POST /api/replay", c.replay)
	api("POST /api/decide", func(ctx context.Context, q *consoleCall) (any, error) {
		return nil, decideRequest(ctx, c.l, q.ID, q.Approve, q.Reason, c.key(q))
	})
	api("POST /api/request", func(ctx context.Context, q *consoleCall) (any, error) {
		if q.Reason == "" {
			return nil, errors.New("say why you need it")
		}
		return fileRequest(ctx, c.l, q.Resource, q.Action, q.Reason, time.Hour)
	})
	api("POST /api/task", func(ctx context.Context, q *consoleCall) (any, error) {
		if q.Reason == "" || len(q.Resources) == 0 || q.Minutes < 1 || q.Minutes > 24*60 {
			return nil, errors.New("a task needs a purpose, at least one resource and a duration of up to 24 hours")
		}
		return giveTask(ctx, c.l, q.Agent, q.Reason, q.Resources, time.Duration(q.Minutes)*time.Minute, c.key(q))
	})
	api("POST /api/kill", func(ctx context.Context, q *consoleCall) (any, error) {
		return nil, revoke(ctx, c.l, "agent", q.Agent, q.Reason, c.key(q))
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A page on another site can point its own name at 127.0.0.1.
		if r.Host != c.host {
			http.Error(w, "wrong host", http.StatusMisdirectedRequest)
			return
		}
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		m.ServeHTTP(w, r)
	})
}

type consoleCall struct {
	ID, Agent, Resource, Action, Reason, Session, Passphrase string
	Resources                                                []string
	Minutes                                                  int
	Approve                                                  bool
}

func (c *console) key(q *consoleCall) func() (*trust.Key, error) {
	return func() (*trust.Key, error) {
		b, err := trust.UnlockFile(filepath.Join(c.dir, "approve.key"), q.Passphrase)
		if err != nil {
			return nil, errors.New("the passphrase does not open your approval key")
		}
		return trust.KeyFromSeed(b)
	}
}

func (c *console) state(ctx context.Context, _ *consoleCall) (any, error) {
	led, self, err := c.l.Ledger(ctx)
	if err != nil {
		return nil, err
	}
	var s node.StatusReply
	if err := c.l.Call(ctx, "GET", "/status", nil, &s); err != nil {
		return nil, err
	}
	st, now := led.State(), time.Now()
	out := consoleState{Self: st.Principal(self).String(), Device: self.Name, Net: s.Mesh.Domain, Policy: s.Policy, Online: s.Link.OK, Problems: s.Problems,
		Admins: len(st.Authority.Admins), Threshold: st.Authority.Threshold, Auditor: st.Policy != nil && st.Policy.IsAuditor(self.User),
		Access: access(st, self), Requests: requestRows(ctx, c.l, st, self), Nodes: []consoleNode{}, Tasks: []*trust.Task{}}
	peers := map[string]int{}
	for i, p := range s.Mesh.Peers {
		peers[p.Name] = i
	}
	for _, n := range st.Nodes {
		x := consoleNode{Name: n.Name, Kind: n.Kind, User: n.User, Tags: n.Tags, Address: n.IP4.String(), Self: n.ID == self.ID, NotAfter: n.NotAfter,
			Mine: n.Kind == "agent" && strings.EqualFold(n.User, self.User) && self.Kind == "human"}
		if err := st.Live(n, now); err != nil {
			x.Dead = err.Error()
		} else if i, ok := peers[n.Name]; ok {
			p := s.Mesh.Peers[i]
			x.Path, x.RTT, x.Alive = p.Path, p.RTT, p.Alive
		}
		out.Nodes = append(out.Nodes, x)
	}
	slices.SortFunc(out.Nodes, func(a, b consoleNode) int { return strings.Compare(a.Kind+a.Name, b.Kind+b.Name) })
	for _, t := range st.Tasks {
		if now.Before(t.NotAfter) && st.Dead["task/"+t.ID] == "" {
			out.Tasks = append(out.Tasks, t)
		}
	}
	sort.Slice(out.Tasks, func(i, j int) bool { return out.Tasks[i].Created.After(out.Tasks[j].Created) })
	return out, nil
}

func (c *console) audit(ctx context.Context, _ *consoleCall) (any, error) {
	led, _, err := c.l.Ledger(ctx)
	if err != nil {
		return nil, err
	}
	st := led.State()
	evs, bad, err := chains(ctx, c.l, st)
	if err != nil {
		return nil, err
	}
	type chain struct {
		Node   string `json:"node"`
		Events int    `json:"events"`
		Error  string `json:"error,omitempty"`
	}
	out := struct {
		Chains []chain       `json:"chains"`
		Events []audit.Event `json:"events"`
	}{[]chain{}, []audit.Event{}}
	name := func(id string) string {
		if n := st.Nodes[id]; n != nil {
			return n.Name
		}
		return id
	}
	for id, e := range evs {
		x := chain{Node: name(id), Events: len(e)}
		if bad[id] != nil {
			x.Error = bad[id].Error()
		}
		out.Chains = append(out.Chains, x)
		out.Events = append(out.Events, e...)
	}
	for id, e := range bad {
		if evs[id] == nil {
			out.Chains = append(out.Chains, chain{Node: name(id), Error: e.Error()})
		}
	}
	sort.Slice(out.Chains, func(i, j int) bool { return out.Chains[i].Node < out.Chains[j].Node })
	sort.Slice(out.Events, func(i, j int) bool { return out.Events[i].Time.After(out.Events[j].Time) })
	out.Events = out.Events[:min(len(out.Events), 500)]
	return out, nil
}

func (c *console) replay(ctx context.Context, q *consoleCall) (any, error) {
	if c.identity == "" {
		return nil, errors.New("start the console with --identity and your auditor key file to open recordings")
	}
	b, err := trust.UnlockFile(c.identity, q.Passphrase)
	if err != nil {
		return nil, errors.New("the passphrase does not open the auditor key")
	}
	id, err := age.ParseHybridIdentity(string(b))
	if err != nil {
		return nil, err
	}
	led, _, err := c.l.Ledger(ctx)
	if err != nil {
		return nil, err
	}
	rec, note, err := fetchRecording(ctx, c.l, led.State(), q.Session, id)
	if err != nil {
		return nil, err
	}
	type frame struct {
		At   float64 `json:"at"`
		Kind string  `json:"kind"`
		Text string  `json:"text"`
	}
	frames := []frame{}
	for i, line := range bytes.Split(bytes.TrimSpace(rec), []byte("\n")) {
		var ev []any
		if i == 0 || json.Unmarshal(line, &ev) != nil || len(ev) != 3 {
			continue
		}
		at, _ := ev[0].(float64)
		frames = append(frames, frame{at, fmt.Sprint(ev[1]), printable(fmt.Sprint(ev[2]))})
	}
	return map[string]any{"note": note, "frames": frames}, nil
}
