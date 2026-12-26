// Package phone serves the page on which people approve from a phone. The
// gateway runs it, and only for resources that this gateway brokers anyway. A
// decision is a statement signed by the phone's own passkey, which every other
// node checks. The gateway can't sign for anyone.
package phone

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"filippo.io/age"
	"github.com/adamdekan/lockdown/internal/audit"
	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
	"golang.org/x/time/rate"
)

//go:embed all:web
var web embed.FS

var b64 = base64.RawURLEncoding

const (
	idle     = 15 * time.Minute // a session ends after this time without use
	longest  = 8 * time.Hour
	signTime = 2 * time.Minute
	joinTime = 10 * time.Minute

	perAddress = 40 // attempts at once from one address
	maxJoins   = 10 // phones that wait, from one address
)

type Server struct {
	Self     *trust.Node
	Identity age.Identity
	Ledger   *trust.Ledger
	Audit    *audit.Log
	Put      func(context.Context, *trust.Envelope) error
	Log      *slog.Logger
	Dir      string

	Listen, Cert, Key string
	APNs              string // file with the access to Apple's service, for the iPhone app

	csp      string
	index    []byte
	limit    map[string]*rate.Limiter // per address
	mu       sync.Mutex
	sessions map[string]*session
	nonces   map[string]time.Time // open sign-ins, by challenge
	joins    map[string]*join     // phones that wait for their owner's computer
	push     *pusher
}

type session struct {
	key        string
	host       string
	born, used time.Time
	open       map[string]*pending // statements that wait for the passkey, by challenge
}

type pending struct {
	env   *trust.Envelope
	what  audit.Event
	until time.Time
}

type join struct {
	Host  string `json:"-"`
	ID    string `json:"id"`
	Key   string `json:"key"`
	until time.Time
	from  string
}

// Run serves the page until ctx ends.
func (s *Server) Run(ctx context.Context) error {
	h, err := s.handler()
	if err != nil {
		return err
	}
	certs := &reloader{cert: s.Cert, key: s.Key}
	if _, err := certs.get(nil); err != nil {
		return fmt.Errorf("certificate of the phone page: %w", err)
	}
	ln, err := net.Listen("tcp", s.Listen)
	if err != nil {
		return fmt.Errorf("phone page: %w", err)
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 40 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 16 << 10,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: certs.get}, ErrorLog: slog.NewLogLogger(s.Log.Handler(), slog.LevelDebug)}
	go func() {
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		srv.Shutdown(c)
	}()
	go s.push.run(ctx)
	s.Log.Info("phone page is up", "listen", ln.Addr())
	if err := srv.ServeTLS(ln, "", ""); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// Kick tells the page that the ledger has changed.
func (s *Server) Kick() {
	if s.push != nil {
		s.push.kick()
	}
}

// reloader picks up a renewed certificate without a restart.
type reloader struct {
	cert, key string
	mu        sync.Mutex
	at        time.Time
	have      *tls.Certificate
}

func (r *reloader) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	st, err := os.Stat(r.cert)
	if err == nil && (r.have == nil || !st.ModTime().Equal(r.at)) {
		var c tls.Certificate
		if c, err = tls.LoadX509KeyPair(r.cert, r.key); err == nil {
			r.have, r.at = &c, st.ModTime()
		}
	}
	if r.have == nil {
		return nil, err
	}
	return r.have, nil
}

var scripts = regexp.MustCompile(`(?s)<script([^>]*)>(.*?)</script>`)

func (s *Server) handler() (http.Handler, error) {
	files, _ := fs.Sub(web, "web")
	var err error
	if s.index, err = fs.ReadFile(files, "index.html"); err != nil {
		return nil, errors.New("this binary was built without the phone page, see ui/README.md")
	}
	src := ""
	for _, m := range scripts.FindAllSubmatch(s.index, -1) {
		if len(m[2]) > 0 && !bytes.Contains(m[1], []byte("application/json")) {
			h := sha256.Sum256(m[2])
			src += " 'sha256-" + base64.StdEncoding.EncodeToString(h[:]) + "'"
		}
	}
	s.csp = "default-src 'none'; script-src 'self'" + src + "; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; font-src 'self'; manifest-src 'self'; worker-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
	s.limit = map[string]*rate.Limiter{}
	s.sessions, s.nonces, s.joins = map[string]*session{}, map[string]time.Time{}, map[string]*join{}
	if s.push, err = newPusher(s); err != nil {
		return nil, err
	}

	m := http.NewServeMux()
	static := http.FileServerFS(files)
	m.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.Path, "/")
		if st, err := fs.Stat(files, p); p != "" && err == nil && !st.IsDir() {
			if strings.HasPrefix(p, "_nuxt/") { // names carry a content hash
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			}
			static.ServeHTTP(w, r)
			return
		}
		if p != "" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(s.index)
	})
	s.routes(m)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.page(r.Host) == nil {
			http.Error(w, "this gateway serves no phone page under this name", http.StatusMisdirectedRequest)
			return
		}
		h := w.Header()
		h.Set("Content-Security-Policy", s.csp)
		h.Set("Strict-Transport-Security", "max-age=31536000")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.Set("Cache-Control", "no-store")
		m.ServeHTTP(w, r)
	}), nil
}

// page finds the policy entry for this host, if this gateway may serve it.
func (s *Server) page(host string) *policy.Phone {
	st := s.Ledger.State()
	if st.Policy == nil || st.Unread != "" {
		return nil
	}
	if p := st.Policy.Phone(strings.ToLower(host)); p != nil && s.Self.HasTag(p.Gateway) {
		return p
	}
	return nil
}

type call struct {
	Join      string           `json:"join"`
	ID        string           `json:"id"`
	Key       string           `json:"key"`
	Agent     string           `json:"agent"`
	Approve   bool             `json:"approve"`
	Comment   string           `json:"comment"`
	Challenge string           `json:"challenge"`
	Endpoint  string           `json:"endpoint"`
	Touch     *trust.Assertion `json:"touch"`
}

type failure struct {
	code int
	text string
}

func (f *failure) Error() string { return f.text }

const cookie = "__Host-lockdown"

func (s *Server) routes(m *http.ServeMux) {
	open := func(pattern string, f func(w http.ResponseWriter, r *http.Request, q *call) (any, error)) {
		m.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			q := &call{}
			var out any
			err := func() (err error) {
				if r.Method == "POST" {
					// Pages of other sites can't send this without asking first.
					if r.Header.Get("Origin") != "https://"+r.Host || r.Header.Get("Content-Type") != "application/json" {
						return &failure{http.StatusForbidden, "wrong origin"}
					}
					if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(q); err != nil {
						return &failure{http.StatusBadRequest, "bad request"}
					}
				}
				out, err = f(w, r, q)
				return err
			}()
			var fail *failure
			if errors.As(err, &fail) {
				w.WriteHeader(fail.code)
			} else if err != nil {
				w.WriteHeader(http.StatusUnprocessableEntity)
			}
			if err != nil {
				out = map[string]string{"error": err.Error()}
			} else if out == nil {
				out = map[string]bool{"ok": true}
			}
			json.NewEncoder(w).Encode(out)
		})
	}
	// Whoever calls these is unknown.
	public := func(pattern string, f func(w http.ResponseWriter, r *http.Request, q *call) (any, error)) {
		open(pattern, func(w http.ResponseWriter, r *http.Request, q *call) (any, error) {
			if !s.allow(from(r)) {
				return nil, &failure{http.StatusTooManyRequests, "too many attempts, wait a moment"}
			}
			return f(w, r, q)
		})
	}
	private := func(pattern string, f func(ctx context.Context, x *session, k *policy.SecurityKey, q *call) (any, error)) {
		open(pattern, func(w http.ResponseWriter, r *http.Request, q *call) (any, error) {
			x, k := s.who(r)
			if x == nil {
				return nil, &failure{http.StatusUnauthorized, "sign in again"}
			}
			return f(r.Context(), x, k, q)
		})
	}
	public("POST /api/join", s.join)
	public("GET /api/join/{ticket}", s.joined)
	public("POST /api/login/start", s.loginStart)
	public("POST /api/login", s.login)
	open("POST /api/logout", func(w http.ResponseWriter, r *http.Request, _ *call) (any, error) {
		if c, err := r.Cookie(cookie); err == nil {
			s.mu.Lock()
			delete(s.sessions, c.Value)
			s.mu.Unlock()
		}
		http.SetCookie(w, &http.Cookie{Name: cookie, Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		return nil, nil
	})
	private("GET /api/state", s.state)
	private("POST /api/decide", s.decide)
	private("POST /api/stop", s.stop)
	private("POST /api/sign", s.sign)
	private("POST /api/push", s.subscribe)
}

// from names the network a call comes from. A home has a whole /64 of IPv6.
func from(r *http.Request) string {
	a, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return ""
	}
	ip := a.Addr().Unmap()
	if ip.Is6() {
		p, _ := ip.WithZone("").Prefix(64)
		return p.String()
	}
	return ip.String()
}

// allow limits attempts per address, so that a stranger can't lock others out.
func (s *Server) allow(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.limit[ip]
	if l == nil {
		if len(s.limit) >= 10000 {
			for k, x := range s.limit {
				if x.Tokens() >= perAddress {
					delete(s.limit, k)
				}
			}
			if len(s.limit) >= 10000 {
				return false
			}
		}
		l = rate.NewLimiter(5, perAddress)
		s.limit[ip] = l
	}
	return l.Allow()
}

// who resolves the session. The key and its owner are checked again on every
// call, so a removed phone is out at once.
func (s *Server) who(r *http.Request) (*session, *policy.SecurityKey) {
	c, err := r.Cookie(cookie)
	if err != nil {
		return nil, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.sessions[c.Value]
	now := time.Now()
	if x == nil || x.host != r.Host || now.Sub(x.used) > idle || now.Sub(x.born) > longest {
		delete(s.sessions, c.Value)
		return nil, nil
	}
	k := s.known(x.key, r.Host)
	if k == nil {
		delete(s.sessions, c.Value)
		return nil, nil
	}
	x.used = now
	return x, k
}

// known returns a phone key in force on this page, whose owner is still here.
func (s *Server) known(id, host string) *policy.SecurityKey {
	st := s.Ledger.State()
	if st.Policy == nil || st.Unread != "" {
		return nil
	}
	k := st.Policy.PhoneKey(id)
	if k == nil || k.Phone != host || st.Person(k.User) == nil {
		return nil
	}
	return k
}

var ticket = regexp.MustCompile(`^[\w-]{22,64}$`)

// join takes the public key of a new phone. It means nothing until its owner
// has signed it at the computer and an admin has put it into the policy.
func (s *Server) join(_ http.ResponseWriter, r *http.Request, q *call) (any, error) {
	k := policy.SecurityKey{User: "x", Name: "x", ID: q.ID, Key: q.Key}
	if err := k.Check(); err != nil || !ticket.MatchString(q.Join) {
		return nil, errors.New("this code can't be used")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	mine, ip := 0, from(r)
	for t, j := range s.joins {
		if time.Now().After(j.until) {
			delete(s.joins, t)
		} else if j.from == ip {
			mine++
		}
	}
	if s.joins[q.Join] != nil {
		return nil, errors.New("this code was used already, make a new one at your computer")
	}
	if mine >= maxJoins || len(s.joins) >= 2000 {
		return nil, &failure{http.StatusTooManyRequests, "too many phones wait, try again in ten minutes"}
	}
	s.joins[q.Join] = &join{r.Host, q.ID, q.Key, time.Now().Add(joinTime), ip}
	return nil, nil
}

func (s *Server) joined(_ http.ResponseWriter, r *http.Request, _ *call) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	j := s.joins[r.PathValue("ticket")]
	if j == nil || j.Host != r.Host || time.Now().After(j.until) {
		return nil, &failure{http.StatusNotFound, "no phone yet"}
	}
	return j, nil
}

func (s *Server) loginStart(http.ResponseWriter, *http.Request, *call) (any, error) {
	nonce := make([]byte, 32)
	rand.Read(nonce)
	net := s.Ledger.State().Net
	c := b64.EncodeToString(trust.PhoneLogin(net, nonce))
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, t := range s.nonces {
		if time.Now().After(t) {
			delete(s.nonces, k)
		}
	}
	if len(s.nonces) > 100000 {
		return nil, &failure{http.StatusTooManyRequests, "too many attempts, wait a moment"}
	}
	s.nonces[c] = time.Now().Add(signTime)
	// With the nonce, an app of its own can tell a sign-in from a disguised statement.
	return map[string]string{"challenge": c, "net": net, "nonce": b64.EncodeToString(nonce)}, nil
}

func (s *Server) login(w http.ResponseWriter, r *http.Request, q *call) (any, error) {
	s.mu.Lock()
	until, ok := s.nonces[q.Challenge]
	delete(s.nonces, q.Challenge)
	s.mu.Unlock()
	if !ok || time.Now().After(until) || q.Touch == nil {
		return nil, errors.New("this took too long, try again")
	}
	k := s.known(q.ID, r.Host)
	if k == nil {
		return nil, &failure{http.StatusForbidden, "this phone isn't accepted yet, or not any more"}
	}
	c, _ := b64.DecodeString(q.Challenge)
	if err := trust.CheckAssertion(k, c, q.Touch); err != nil {
		return nil, err
	}
	t := rand.Text() + rand.Text()
	now := time.Now()
	s.mu.Lock()
	for id, x := range s.sessions {
		if now.Sub(x.used) > idle || now.Sub(x.born) > longest {
			delete(s.sessions, id)
		}
	}
	s.sessions[t] = &session{key: k.ID, host: r.Host, born: now, used: now, open: map[string]*pending{}}
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: cookie, Value: t, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	s.Audit.Write(audit.Event{Type: "phone", Outcome: "allow", Principal: k.User, User: k.User, Action: "sign in", Detail: map[string]string{"phone": k.Name}})
	return nil, nil
}

type request struct {
	ID       string    `json:"id"`
	Who      string    `json:"who"`
	User     string    `json:"user"`
	Agent    bool      `json:"agent"`
	Resource string    `json:"resource"`
	Type     string    `json:"type"`
	Action   string    `json:"action"`
	Created  time.Time `json:"created"`
	Window   int       `json:"window"` // seconds
	State    string    `json:"state"`  // waiting approved denied over
	Have     int       `json:"have"`
	Need     int       `json:"need"`
	Mine     bool      `json:"mine"` // already decided by this person
	Exact    bool      `json:"exact"`
	Readable bool      `json:"readable"`
	Summary  string    `json:"summary"`
	Reason   string    `json:"reason"`
}

type agent struct {
	Name    string    `json:"name"`
	Purpose string    `json:"purpose,omitempty"`
	Until   time.Time `json:"until,omitzero"`
}

func (s *Server) text(r *trust.Request) (*trust.RequestText, error) {
	b, err := trust.Open(r.Sealed, s.Identity)
	if err != nil {
		return nil, err
	}
	t := &trust.RequestText{}
	return t, json.Unmarshal(b, t)
}

func (s *Server) state(_ context.Context, _ *session, k *policy.SecurityKey, _ *call) (any, error) {
	st, now := s.Ledger.State(), time.Now()
	reqs, agents := []request{}, []agent{}
	for id, r := range st.Requests {
		n := st.Nodes[r.Node]
		if n == nil || st.PhoneOK(r, k) != nil || now.Sub(r.Created) > 24*time.Hour {
			continue
		}
		res := st.Policy.Resource(r.Resource)
		x := request{ID: id, Who: st.Principal(n).String(), User: n.User, Agent: n.Kind == "agent", Resource: r.Resource, Type: res.Type, Action: r.Action, Created: r.Created,
			Window: int(min(r.Window, res.Approval.MaxWindow.D()).Seconds()), State: "waiting", Need: res.Approval.Count, Exact: r.Op != ""}
		if t, err := s.text(r); err == nil {
			x.Readable, x.Reason = true, trust.Printable(t.Reason)
			if r.Via != "" { // the gateway's words, not the requester's
				x.Summary = trust.Printable(t.Summary)
			}
		}
		for _, a := range st.Approvals[id] {
			d := st.Decider(r, a)
			if d == nil {
				continue
			}
			x.Mine = x.Mine || strings.EqualFold(d.User, k.User)
			if !a.Approve {
				x.State = "denied"
				break
			}
			x.Have++
		}
		if x.State == "waiting" {
			if st.Granted(n, r.Resource, r.Action, r.Op, now) != nil {
				x.State = "approved"
			} else if x.Have >= x.Need {
				x.State = "over"
			}
		}
		reqs = append(reqs, x)
	}
	sort.Slice(reqs, func(i, j int) bool { return reqs[i].Created.After(reqs[j].Created) })
	for _, n := range st.Nodes {
		if n.Kind != "agent" || !strings.EqualFold(n.User, k.User) || st.LiveNode(n.ID) == nil {
			continue
		}
		a := agent{Name: n.Name}
		for _, t := range st.Tasks {
			if o := st.Nodes[t.Node]; t.Agent == n.Name && now.Before(t.NotAfter) && o != nil && strings.EqualFold(o.User, k.User) {
				a.Purpose, a.Until = trust.Printable(t.Purpose), t.NotAfter
			}
		}
		agents = append(agents, a)
	}
	sort.Slice(agents, func(i, j int) bool { return agents[i].Name < agents[j].Name })
	return map[string]any{"user": k.User, "phone": k.Name, "net": st.Authority.Name, "gateway": s.Self.Name, "requests": reqs, "agents": agents, "now": now, "push": s.push.public(), "apns": s.push.apns != nil}, nil
}

// offer keeps a statement until the passkey has signed it.
func (s *Server) offer(x *session, kind string, v any, k *policy.SecurityKey, what audit.Event) (any, error) {
	st := s.Ledger.State()
	e, err := trust.Sign(st.Net, kind, v)
	if err != nil {
		return nil, err
	}
	c := b64.EncodeToString(e.Challenge(st.Net))
	what.Type, what.Outcome, what.Principal, what.User = "phone", "allow", k.User, k.User
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, p := range x.open {
		if time.Now().After(p.until) || len(x.open) > 20 {
			delete(x.open, id)
		}
	}
	x.open[c] = &pending{e, what, time.Now().Add(signTime)}
	// An app of its own shows and hashes the statement itself instead of trusting the challenge.
	return map[string]string{"challenge": c, "key": k.ID, "net": st.Net, "kind": kind, "payload": string(e.Payload)}, nil
}

func (s *Server) decide(_ context.Context, x *session, k *policy.SecurityKey, q *call) (any, error) {
	st := s.Ledger.State()
	r := st.Requests[q.ID]
	if r == nil {
		return nil, errors.New("this request is gone")
	}
	if err := st.PhoneOK(r, k); err != nil {
		return nil, err
	}
	if _, err := s.text(r); err != nil && q.Approve {
		return nil, errors.New("this gateway can't read the request, so approve it at your computer")
	}
	if len(q.Comment) > 500 {
		return nil, errors.New("the comment is too long")
	}
	now, window := time.Now(), r.Window
	if res := st.Policy.Resource(r.Resource); res != nil { // never longer than what the page shows
		window = min(window, res.Approval.MaxWindow.D())
	}
	word := "deny"
	if q.Approve {
		word = "approve"
	}
	return s.offer(x, trust.KApproval, trust.Approval{ID: trust.NewID(), Request: r.ID, RequestHash: st.ReqHash[r.ID], Approve: q.Approve, Key: k.ID,
		Comment: q.Comment, Created: now, NotAfter: now.Add(window)}, k,
		audit.Event{Action: word, Resource: r.Resource, Detail: map[string]string{"request": r.ID, "phone": k.Name}})
}

func (s *Server) stop(_ context.Context, x *session, k *policy.SecurityKey, q *call) (any, error) {
	st := s.Ledger.State()
	n := st.ByName(q.Agent)
	if n == nil || n.Kind != "agent" || !strings.EqualFold(n.User, k.User) {
		return nil, errors.New("you have no such agent")
	}
	return s.offer(x, trust.KRevoke, trust.Revocation{ID: trust.NewID(), Kind: "agent", Target: n.Name, Key: k.ID, Reason: "stopped from the phone", At: time.Now()}, k,
		audit.Event{Action: "stop agent", Resource: n.Name, Detail: map[string]string{"phone": k.Name}})
}

func (s *Server) sign(ctx context.Context, x *session, k *policy.SecurityKey, q *call) (any, error) {
	s.mu.Lock()
	p := x.open[q.Challenge]
	delete(x.open, q.Challenge)
	s.mu.Unlock()
	if p == nil || time.Now().After(p.until) || q.Touch == nil {
		return nil, errors.New("this took too long, try again")
	}
	if err := trust.CheckAssertion(k, p.env.Challenge(s.Ledger.State().Net), q.Touch); err != nil {
		return nil, err
	}
	p.env.AddAssertion(k.ID, q.Touch)
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := s.Put(ctx, p.env); err != nil {
		return nil, fmt.Errorf("signed, but not delivered: %w", err)
	}
	// Show it at once, without waiting for the server's echo.
	if id, err := trust.ItemID(p.env); err == nil {
		s.Ledger.Put(&trust.Item{Kind: p.env.Kind, ID: id, Env: p.env})
	}
	s.Audit.Write(p.what)
	return nil, nil
}
