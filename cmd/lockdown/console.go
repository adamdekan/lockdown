package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"filippo.io/age"
	"github.com/adamdekan/lockdown/internal/gateway"
	"github.com/adamdekan/lockdown/internal/netx"
	"github.com/adamdekan/lockdown/internal/node"
	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
)

// The interface is a static Nuxt build from ui/, see ui/README.md.
//
//go:embed all:web
var web embed.FS

// How long an unlocked admin or auditor key stays in memory without use.
const keyIdle = 10 * time.Minute

// cmdConsole serves the web interface on the loopback interface. It works like
// the other commands: everything comes from this device's own verified state,
// and every change is signed here. The control server hosts no page, so taking
// it over neither yields a key nor lets anyone show a false page.
func cmdConsole(ctx context.Context, args []string) error {
	f := newFlags("console")
	dir := f.dir()
	addr := f.String("listen", "127.0.0.1:0", "loopback address")
	idf := f.String("identity", "", "auditor key file, to replay recordings (default DIR/auditor.key)")
	ad := f.String("admin-dir", "", "directory with admin.json and admin.key, to administer the network (default DIR/admin)")
	if err := f.parse(args); err != nil {
		return err
	}
	c, lns, err := newConsole(ctx, *dir, *addr, *idf, *ad)
	if err != nil {
		return err
	}
	h, err := c.handler()
	if err != nil {
		return err
	}
	// The token is in the fragment, which browsers don't send or log.
	fmt.Println(c.link())
	return serveConsole(ctx, h, lns)
}

func (c *console) link() string { return fmt.Sprintf("http://%s/#%s", c.host, c.token) }

// newConsole takes a port on the loopback addresses and makes a token for it.
func newConsole(ctx context.Context, dir, addr, identity, adminDir string) (*console, []net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, nil, err
	}
	if !ln.Addr().(*net.TCPAddr).IP.IsLoopback() {
		ln.Close()
		return nil, nil, errors.New("the console only listens on a loopback address")
	}
	// The page's address says localhost, because browsers use security keys only
	// with a name. That name can lead to either loopback address, so nobody else
	// may answer on the other one.
	port := ln.Addr().(*net.TCPAddr).Port
	other := "[::1]"
	if ln.Addr().(*net.TCPAddr).IP.To4() == nil {
		other = "127.0.0.1"
	}
	lns := []net.Listener{ln}
	ln2, err := net.Listen("tcp", fmt.Sprintf("%s:%d", other, port))
	if errors.Is(err, syscall.EADDRINUSE) {
		ln.Close()
		return nil, nil, fmt.Errorf("port %d is in use on %s, choose another one with --listen", port, other)
	} else if err == nil {
		lns = append(lns, ln2)
	}
	b := make([]byte, 24)
	rand.Read(b)
	c := &console{ctx: ctx, l: node.NewLocal(dir), dir: dir, identity: identity, adminDir: adminDir, host: fmt.Sprintf("localhost:%d", port), token: base64.RawURLEncoding.EncodeToString(b),
		logs: map[string]*chain{}, forwards: map[string]*forward{},
		deskWhy: map[string]string{}, films: map[string]*film{}, players: map[string]*deskPlayer{}, touch: map[string]waiting{}}
	if c.identity == "" {
		c.identity = filepath.Join(dir, "auditor.key")
	}
	if c.adminDir == "" {
		c.adminDir = filepath.Join(dir, "admin")
	}
	go c.autoLock()
	go c.watchSeen()
	return c, lns, nil
}

func serveConsole(ctx context.Context, h http.Handler, lns []net.Listener) error {
	s := netx.LocalServer(h)
	context.AfterFunc(ctx, func() { s.Close() })
	for _, l := range lns[1:] {
		go s.Serve(l)
	}
	if err := s.Serve(lns[0]); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

type console struct {
	ctx                                  context.Context
	l                                    *node.Local
	dir, identity, adminDir, host, token string

	mu        sync.Mutex // guards the unlocked keys
	admin     *adminCtx
	adminTill time.Time
	auditor   age.Identity
	audTill   time.Time

	ledMu   sync.Mutex
	led     *trust.Ledger
	self    *trust.Node
	ledHash [32]byte
	ledAt   time.Time

	logMu  sync.Mutex
	logs   map[string]*chain
	logsAt time.Time

	fwdMu    sync.Mutex
	forwards map[string]*forward

	deskMu  sync.Mutex
	deskWhy map[string]string      // why a desktop didn't open, by the page's own number
	films   map[string]*film       // decrypted desktop recordings, dropped with the key
	players map[string]*deskPlayer // replays that run now

	touchMu sync.Mutex
	touch   map[string]waiting // statements that wait for a security key, by challenge

	seenMu sync.Mutex
	seen   map[string]time.Time

	loginMu   sync.Mutex
	loginStop func()
	loginDone chan struct{}
	loginErr  string
}

var inlineScript = regexp.MustCompile(`(?s)<script([^>]*)>(.*?)</script>`)

// contentPolicy allows the page's own files and exactly the inline scripts the
// build put into it. Styles may be inline: the component library and the
// terminal create them, and a style can't run code.
func contentPolicy(index []byte, host string) string {
	src := "'self'"
	for _, m := range inlineScript.FindAllSubmatch(index, -1) {
		if len(m[2]) == 0 || strings.Contains(string(m[1]), "application/json") {
			continue
		}
		h := sha256.Sum256(m[2])
		src += " 'sha256-" + base64.StdEncoding.EncodeToString(h[:]) + "'"
	}
	return "default-src 'none'; script-src 'wasm-unsafe-eval' " + src + "; style-src 'self' 'unsafe-inline'; connect-src 'self' data: ws://" + host +
		"; img-src 'self' data:; font-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
}

func (c *console) handler() (http.Handler, error) {
	files, err := fs.Sub(web, "web")
	if err != nil {
		return nil, err
	}
	index, err := fs.ReadFile(files, "index.html")
	if err != nil {
		return nil, errors.New("this binary was built without the web interface, see ui/README.md")
	}
	csp := contentPolicy(index, c.host)
	m := http.NewServeMux()
	static := http.FileServerFS(files)
	m.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.Path, "/")
		if st, err := fs.Stat(files, p); p != "" && err == nil && !st.IsDir() {
			if strings.HasPrefix(p, "_nuxt/") { // names carry a content hash
				w.Header().Set("Cache-Control", "private, max-age=31536000, immutable")
			}
			static.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(p, "_nuxt/") || strings.HasPrefix(p, "api/") {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(index) // the page routes itself
	})
	c.routes(m)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A page on another site can point its own name at 127.0.0.1.
		if r.Host != c.host {
			http.Error(w, "wrong host", http.StatusMisdirectedRequest)
			return
		}
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		m.ServeHTTP(w, r)
	}), nil
}

func (c *console) authorized(token string) bool {
	return subtle.ConstantTimeCompare([]byte(token), []byte(c.token)) == 1
}

func (c *console) routes(m *http.ServeMux) {
	raw := func(pattern string, f http.HandlerFunc) {
		m.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			t, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			if !c.authorized(t) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				json.NewEncoder(w).Encode(map[string]string{"error": "open the address that lockdown console printed"})
				return
			}
			f(w, r)
		})
	}
	api := func(pattern string, f func(ctx context.Context, q *consoleCall) (any, error)) {
		raw(pattern, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			q := consoleCall{query: r.URL.Query()}
			if r.Method == "POST" {
				d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20))
				d.DisallowUnknownFields()
				if err := d.Decode(&q); err != nil {
					w.WriteHeader(http.StatusBadRequest)
					json.NewEncoder(w).Encode(map[string]string{"error": "bad request: " + err.Error()})
					return
				}
			}
			out, err := f(r.Context(), &q)
			var locked *lockedError
			var touch *touchError
			switch {
			case errors.As(err, &touch):
				w.WriteHeader(http.StatusPreconditionRequired)
				out = map[string]any{"error": err.Error(), "touch": touch}
			case errors.As(err, &locked):
				w.WriteHeader(http.StatusLocked)
				out = map[string]string{"error": err.Error(), "locked": locked.kind}
			case err != nil:
				w.WriteHeader(http.StatusUnprocessableEntity)
				out = map[string]string{"error": err.Error()}
			case out == nil:
				out = map[string]bool{"ok": true}
			}
			json.NewEncoder(w).Encode(out)
		})
	}

	// What any person may do on their own device.
	api("GET /api/state", c.state)
	api("GET /api/sessions", c.sessions)
	api("GET /api/insights", c.insights)
	api("GET /api/approvals", c.approvals)
	api("GET /api/audit", c.audit)
	raw("GET /api/audit/export", c.export)
	api("GET /api/evidence", c.evidence)
	api("GET /api/matrix", c.matrix)
	api("GET /api/tools", func(ctx context.Context, q *consoleCall) (any, error) {
		st, _, err := c.ledger(ctx)
		if err != nil {
			return nil, err
		}
		r, err := toolsFrom(ctx, c.l, st, strings.Join(q.query["resource"], ""))
		if err != nil {
			return nil, err
		}
		out := uiTools{Upstream: r.Upstream, Pinned: r.Pinned, Tools: []uiTool{}}
		for _, t := range r.Tools {
			x := uiTool{Name: t.Name, State: t.State, Digest: t.Digest}
			if t.Now != nil {
				x.Now = readable(t.Now)
			}
			if t.Before != nil {
				x.Before = readable(t.Before)
			}
			out.Tools = append(out.Tools, x)
		}
		return out, nil
	})
	api("GET /api/store-setup", func(ctx context.Context, q *consoleCall) (any, error) {
		st, _, err := c.ledger(ctx)
		if err != nil {
			return nil, err
		}
		if st.Policy == nil {
			return nil, errors.New("no policy yet")
		}
		s, err := gateway.StoreSetup(st, strings.Join(q.query["name"], ""))
		return map[string]string{"text": s}, err
	})
	api("GET /api/history", c.history)
	api("POST /api/simulate", c.simulate)
	api("POST /api/policy/check", c.policyCheck)
	api("POST /api/request", func(ctx context.Context, q *consoleCall) (any, error) {
		if strings.TrimSpace(q.Reason) == "" {
			return nil, errors.New("say why you need it")
		}
		if q.Minutes < 1 {
			q.Minutes = 60
		}
		id, err := fileRequest(ctx, c.l, q.Resource, q.Action, q.Reason, time.Duration(q.Minutes)*time.Minute)
		return map[string]string{"id": id}, err
	})
	api("POST /api/login", c.login)
	api("POST /api/query", func(ctx context.Context, q *consoleCall) (any, error) {
		at := time.Now()
		r, err := dbQuery(ctx, c.l, q.Resource, q.Profile, q.SQL, q.Limit)
		return map[string]any{"result": r, "ms": time.Since(at).Milliseconds()}, err
	})
	api("POST /api/kube", c.kube)
	api("POST /api/forward", c.forward)
	api("POST /api/forward/stop", c.stopForward)
	api("POST /api/session/end", c.endSession)
	api("POST /api/secret/reveal", func(ctx context.Context, q *consoleCall) (any, error) { return c.vault(ctx, "reveal", q.Name) })
	api("POST /api/secret/rotate", func(ctx context.Context, q *consoleCall) (any, error) { return c.vault(ctx, "rotate", q.Name) })
	m.HandleFunc("GET /api/terminal", c.terminal)
	m.HandleFunc("GET /api/desktop", c.desktop)
	m.HandleFunc("GET /api/desktop/replay", c.desktopReplay)
	m.HandleFunc("GET /api/desktop/clock", c.desktopClock)
	api("GET /api/desktop/why", c.desktopWhy)

	// Signed with the person's approval key. It is asked for each time and
	// never kept, because these decisions give access.
	api("POST /api/decide", func(ctx context.Context, q *consoleCall) (any, error) {
		return nil, decideRequest(c.withTouch(ctx, q), c.l, q.ID, q.Approve, q.Reason, c.key(q))
	})
	api("POST /api/task", func(ctx context.Context, q *consoleCall) (any, error) {
		if strings.TrimSpace(q.Reason) == "" || len(q.Resources) == 0 || q.Minutes < 1 || q.Minutes > 24*60 {
			return nil, errors.New("a task needs a purpose, at least one resource and a duration of up to 24 hours")
		}
		id, err := giveTask(c.withTouch(ctx, q), c.l, q.Agent, q.Reason, q.Resources, time.Duration(q.Minutes)*time.Minute, q.Limits, c.key(q))
		return map[string]string{"id": id}, err
	})
	api("POST /api/securitykey", c.offerKey)
	api("GET /api/phone", c.phoneJoined)
	api("POST /api/revoke", func(ctx context.Context, q *consoleCall) (any, error) {
		return nil, revoke(ctx, c.l, q.Kind, q.Name, q.Reason, c.key(q))
	})

	// Signed with the auditor's or an admin's key, unlocked for a while.
	api("POST /api/unlock", c.unlock)
	api("POST /api/lock", func(context.Context, *consoleCall) (any, error) { c.lock(); return nil, nil })
	api("POST /api/replay", c.replay)
	c.adminRoutes(api, raw)
}

type consoleCall struct {
	query map[string][]string

	ID         string               `json:"id"`
	Kind       string               `json:"kind"`
	Name       string               `json:"name"`
	Agent      string               `json:"agent"`
	User       string               `json:"user"`
	As         string               `json:"as"`
	Resource   string               `json:"resource"`
	Action     string               `json:"action"`
	Reason     string               `json:"reason"`
	Session    string               `json:"session"`
	Profile    string               `json:"profile"`
	SQL        string               `json:"sql"`
	Method     string               `json:"method"`
	Path       string               `json:"path"`
	Body       string               `json:"body"`
	YAML       string               `json:"yaml"`
	Passphrase string               `json:"passphrase"`
	Admin      string               `json:"admin"`
	Hash       string               `json:"hash"`
	Touch      *touchAnswer         `json:"touch"`
	Doc        json.RawMessage      `json:"doc"`
	With       map[string]any       `json:"with"`
	Fields     map[string]string    `json:"fields"`
	Tags       []string             `json:"tags"`
	Keys       []policy.SecurityKey `json:"keys"`
	Resources  []string             `json:"resources"`
	Minutes    int                  `json:"minutes"`
	Hours      int                  `json:"hours"`
	Days       int                  `json:"days"`
	Uses       int                  `json:"uses"`
	Limit      int                  `json:"limit"`
	Port       int                  `json:"port"`
	Threshold  int                  `json:"threshold"`
	Epoch      int64                `json:"epoch"`
	Approve    bool                 `json:"approve"`
	Limits     trust.TaskLimits     `json:"limits"`
}

func (q *consoleCall) get(k string) string {
	if v := q.query[k]; len(v) > 0 {
		return v[0]
	}
	return ""
}

type lockedError struct{ kind string }

func (e *lockedError) Error() string { return "unlock the " + e.kind + " key first" }

func (c *console) key(q *consoleCall) func() (*trust.Key, error) {
	return func() (*trust.Key, error) {
		b, err := trust.UnlockFile(filepath.Join(c.dir, "approve.key"), q.Passphrase)
		if err != nil {
			return nil, errors.New("the passphrase does not open your approval key")
		}
		return trust.KeyFromSeed(b)
	}
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func (c *console) unlock(ctx context.Context, q *consoleCall) (any, error) {
	switch q.Kind {
	case "admin":
		if !exists(filepath.Join(c.adminDir, "admin.key")) {
			return nil, errors.New("there is no admin key on this device, start the console with --admin-dir")
		}
		a, err := unlockAdmin(ctx, c.adminDir, q.Passphrase)
		if err != nil {
			if a == nil {
				return nil, errors.New("the passphrase does not open the admin key")
			}
			return nil, err
		}
		if _, self, err := c.ledger(ctx); err == nil && self != nil && a.st.Net != c.led.Net {
			return nil, errors.New("this admin key belongs to another network than this device")
		}
		c.mu.Lock()
		c.admin, c.adminTill = a, time.Now().Add(keyIdle)
		c.mu.Unlock()
	case "auditor":
		b, err := trust.UnlockFile(c.identity, q.Passphrase)
		if errors.Is(err, os.ErrNotExist) {
			return nil, errors.New("there is no auditor key on this device, start the console with --identity")
		}
		if err != nil {
			return nil, errors.New("the passphrase does not open the auditor key")
		}
		id, err := age.ParseHybridIdentity(string(b))
		if err != nil {
			return nil, err
		}
		c.mu.Lock()
		c.auditor, c.audTill = id, time.Now().Add(keyIdle)
		c.mu.Unlock()
	default:
		return nil, errors.New("unknown key")
	}
	return nil, nil
}

func (c *console) lock() {
	c.mu.Lock()
	c.admin, c.auditor, c.adminTill, c.audTill = nil, nil, time.Time{}, time.Time{}
	c.dropFilms()
	c.mu.Unlock()
}

func (c *console) autoLock() {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-c.ctx.Done():
			return
		case now := <-t.C:
			c.mu.Lock()
			if now.After(c.adminTill) {
				c.admin, c.adminTill = nil, time.Time{}
			}
			if now.After(c.audTill) {
				c.auditor, c.audTill = nil, time.Time{}
				c.dropFilms()
			}
			c.mu.Unlock()
		}
	}
}

// asAdmin runs f with the unlocked admin key and current state. Calls run one
// after the other, so two of them can't sign on the same base.
func (c *console) asAdmin(ctx context.Context, f func(a *adminCtx) (any, error)) (any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.admin == nil || time.Now().After(c.adminTill) {
		return nil, &lockedError{"admin"}
	}
	if err := c.admin.refresh(ctx); err != nil {
		return nil, err
	}
	c.adminTill = time.Now().Add(keyIdle)
	out, err := f(c.admin)
	if err == nil {
		c.admin.refresh(ctx) // show the change at once
	}
	return out, err
}

// ledger returns the verified state of this device. The statements are parsed
// and checked again only when they changed. On a computer that is not a node
// but holds an admin key, the admin's own copy is used.
func (c *console) ledger(ctx context.Context) (*trust.State, *trust.Node, error) {
	c.ledMu.Lock()
	defer c.ledMu.Unlock()
	b, err := c.l.Raw(ctx, "GET", "/ledger", nil)
	if err != nil {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.admin != nil {
			c.led = c.admin.led
			return c.admin.st, nil, nil
		}
		if exists(filepath.Join(c.adminDir, "admin.key")) && !exists(node.SocketPath(c.dir)) {
			return nil, nil, &lockedError{"admin"}
		}
		return nil, nil, fmt.Errorf("the Lockdown service on this device does not answer, start it with: lockdown up (%w)", err)
	}
	h := sha256.Sum256(b)
	if c.led == nil || c.self == nil || h != c.ledHash || time.Since(c.ledAt) > 20*time.Second {
		led, self, err := c.l.Ledger(ctx)
		if err != nil {
			return nil, nil, err
		}
		c.led, c.self, c.ledHash, c.ledAt = led, self, h, time.Now()
	}
	return c.led.State(), c.self, nil
}

func (c *console) login(ctx context.Context, _ *consoleCall) (any, error) {
	c.loginMu.Lock()
	defer c.loginMu.Unlock()
	if c.loginStop != nil { // a second try replaces the first, which may hold the port
		c.loginStop()
		<-c.loginDone
	}
	lctx, stop := context.WithCancel(c.ctx)
	u, wait, err := startLogin(lctx, c.l, 0)
	if err != nil {
		stop()
		c.loginStop = nil
		return nil, err
	}
	done := make(chan struct{})
	c.loginErr, c.loginStop, c.loginDone = "", stop, done
	go func() {
		defer stop()
		_, err := wait()
		close(done)
		if err != nil && !errors.Is(err, context.Canceled) {
			c.loginMu.Lock()
			c.loginErr = err.Error()
			c.loginMu.Unlock()
		}
	}()
	return map[string]string{"url": u}, nil
}

// vault asks a gateway that serves the secret, which decides by policy.
func (c *console) vault(ctx context.Context, op, name string) (any, error) {
	st, _, err := c.ledger(ctx)
	if err != nil {
		return nil, err
	}
	if st.Policy == nil || st.Policy.Secret(name) == nil {
		return nil, errors.New("no such secret")
	}
	body, _ := json.Marshal(map[string]string{"name": name})
	b, err := anyGateway(ctx, c.l, st, st.Policy.Secret(name).Gateway, "/v1/secret/"+op, string(body))
	if err != nil {
		return nil, err
	}
	return json.RawMessage(b), nil
}

// anyGateway tries the gateways with a tag in turn. A refusal is final.
func anyGateway(ctx context.Context, l *node.Local, st *trust.State, tag, path, body string) ([]byte, error) {
	err := errors.New("no gateway is available")
	for _, g := range st.Gateways(tag) {
		cc, cancel := context.WithTimeout(ctx, 60*time.Second)
		var b []byte
		b, err = gatewayCall(cc, l, st, g, "POST", path, body)
		cancel()
		var no *refused
		if err == nil || errors.As(err, &no) {
			return b, err
		}
	}
	return nil, err
}
