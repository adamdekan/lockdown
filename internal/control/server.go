// Package control is the coordination server and its client. The server is
// deliberately untrusted: it can delay or drop data, but every statement it
// hands out is verified by the receiver.
package control

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/adamdekan/lockdown/internal/netx"
	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/store"
	"github.com/adamdekan/lockdown/internal/trust"
	"golang.org/x/time/rate"
)

const (
	maxBody  = 4 << 20
	bodyTime = time.Minute // to send a request
	cramped  = 64 << 10    // largest body from an address with too many failed requests

	// What one person's device or agent may send. Gateways and services carry
	// recordings and the logs of others and have no such limit.
	callRate, callBurst = 50, 500
	byteRate, byteBurst = 64 << 10, 8 << 20
)

type Server struct {
	Net      string
	Store    *store.Store
	Ledger   *trust.Ledger
	Log      *slog.Logger
	syncMu   sync.Mutex
	rev      int64
	revA     atomic.Int64
	mu       sync.Mutex
	changed  chan struct{}
	nonces   map[string]time.Time
	fails    map[string]*rate.Limiter
	seen     map[string]time.Time // last request of each node
	budgets  map[string]*budget
	signed   netx.Budget // bodies whose sender is proven, by key
	unsigned netx.Budget // bodies whose sender isn't proven yet, by network
	Requests atomic.Int64
	Denied   atomic.Int64
}

func NewServer(net string, st *store.Store, log *slog.Logger) *Server {
	return &Server{Net: net, Store: st, Ledger: trust.NewLedger(net), Log: log, changed: make(chan struct{}),
		nonces: map[string]time.Time{}, fails: map[string]*rate.Limiter{}, seen: map[string]time.Time{}, budgets: map[string]*budget{},
		signed: netx.Budget{Share: 32 << 20}, unsigned: netx.Budget{Total: 32 << 20, Share: 8 << 20}}
}

// budget is what a caller may still send.
type budget struct {
	calls, bytes *rate.Limiter
	used         time.Time
}

// afford charges a caller for a request of this size.
func (s *Server) afford(c *Caller, size int) bool {
	if c.Admin || c.Node != nil && (c.Node.Kind == "gateway" || c.Node.Kind == "service") {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.budgets[c.Key]
	if b == nil {
		b = &budget{calls: rate.NewLimiter(callRate, callBurst), bytes: rate.NewLimiter(byteRate, byteBurst)}
		s.budgets[c.Key] = b
	}
	b.used = time.Now()
	return b.calls.Allow() && b.bytes.AllowN(b.used, size)
}

// catchUp folds everything other servers or requests have stored.
func (s *Server) catchUp(ctx context.Context) error {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	moved := false
	for {
		recs, more, err := s.Store.Since(ctx, s.rev, 500)
		if err != nil {
			return err
		}
		for _, r := range recs {
			it := &trust.Item{Kind: r.Kind, ID: r.ID, Rev: r.Rev, Deleted: r.Data == nil}
			if !it.Deleted {
				it.Env = &trust.Envelope{}
				if err := json.Unmarshal(r.Data, it.Env); err != nil {
					s.Log.Error("corrupt item", "kind", r.Kind, "id", r.ID)
					s.rev = r.Rev
					continue
				}
			}
			if err := s.Ledger.Put(it); err != nil {
				s.Log.Error("stored item rejected", "kind", r.Kind, "id", r.ID, "err", err)
			}
			s.rev = r.Rev
			moved = true
		}
		if !more {
			break
		}
	}
	if moved {
		s.revA.Store(s.rev)
		s.mu.Lock()
		close(s.changed)
		s.changed = make(chan struct{})
		s.mu.Unlock()
	}
	return nil
}

// Run keeps the in-memory view current until ctx ends.
func (s *Server) Run(ctx context.Context) error {
	if err := s.catchUp(ctx); err != nil {
		return err
	}
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		n := 0
		for {
			ch := s.Store.Changed()
			select {
			case <-ctx.Done():
				return
			case <-ch:
			case <-t.C:
				if n++; n%300 == 0 {
					s.janitor(ctx)
				}
			}
			if err := s.catchUp(ctx); err != nil && ctx.Err() == nil {
				s.Log.Warn("database", "err", err)
			}
		}
	}()
	return nil
}

// tidy forgets what no longer matters. Every server does it for itself.
func (s *Server) tidy() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for n, t := range s.nonces {
		if time.Since(t) > 5*time.Minute {
			delete(s.nonces, n)
		}
	}
	for k, b := range s.budgets {
		if time.Since(b.used) > byteBurst/byteRate*time.Second { // full again
			delete(s.budgets, k)
		}
	}
	clear(s.fails)
}

// janitor drops finished access requests; the audit trail keeps the record.
func (s *Server) janitor(ctx context.Context) {
	s.tidy()
	if ok, err := s.Store.Claim(ctx, "janitor", fmt.Sprintf("%p", s), 4*time.Minute); err != nil || !ok {
		return
	}
	st := s.Ledger.State()
	for id, r := range st.Requests {
		if time.Since(r.Created) > 48*time.Hour+r.Window {
			s.Store.Put(ctx, trust.KRequest, id, nil, false)
		}
	}
	s.forgetJobs(ctx, st)
	for _, o := range st.KeyOffers {
		if time.Since(o.Created) > 30*24*time.Hour || st.Policy != nil && slices.ContainsFunc(st.Policy.SecurityKeys, func(k policy.SecurityKey) bool { return k.ID == o.Key.ID }) {
			s.Store.Put(ctx, trust.KKeyOffer, o.ID, nil, false)
		}
	}
}

// Caller is an authenticated client.
type Caller struct {
	Key        string
	Admin      bool
	Node       *trust.Node
	Delegation *trust.Delegation
}

func (c *Caller) id() string {
	if c.Node != nil {
		return c.Node.ID
	}
	return c.Key
}

func (c *Caller) auditor(st *trust.State) bool {
	return c.Admin || st.Auditor(c.Node)
}

func authPayload(method, uri, sum, ts, nonce string) []byte {
	return []byte(strings.Join([]string{method, uri, sum, ts, nonce}, "\n"))
}

func bodyHash(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// sign proves who sends a request. The hash of the body goes along, so that the
// server can check the signature before it reads the body.
func sign(h http.Header, k *trust.Key, net, method, uri string, body []byte) {
	ts, nonce, sum := strconv.FormatInt(time.Now().Unix(), 10), trust.NewID(), bodyHash(body)
	h.Set("Lockdown-Key", k.Public())
	h.Set("Lockdown-Time", ts)
	h.Set("Lockdown-Nonce", nonce)
	h.Set("Lockdown-Body", sum)
	h.Set("Lockdown-Signature", hex.EncodeToString(k.SignRaw(net, "http", authPayload(method, uri, sum, ts, nonce))))
}

var errUnknown = errors.New("unknown, expired or revoked identity")

// caller looks up who a key belongs to. It proves nothing yet.
func (s *Server) caller(key string) *Caller {
	st := s.Ledger.State()
	c := &Caller{Key: key}
	if st.Authority != nil {
		c.Admin = slices.Contains(st.Authority.Keys(), key)
	}
	c.Node = st.LiveNode(trust.NodeID(key))
	for _, d := range st.Delegations {
		if d.Key == key && st.Dead["delegation/"+d.ID] == "" && time.Now().Before(d.NotAfter) {
			c.Delegation = d
		}
	}
	if !c.Admin && c.Node == nil && c.Delegation == nil {
		return nil
	}
	return c
}

func (s *Server) authenticate(r *http.Request, sum string) (*Caller, error) {
	key, ts, nonce := r.Header.Get("Lockdown-Key"), r.Header.Get("Lockdown-Time"), r.Header.Get("Lockdown-Nonce")
	sig, err := hex.DecodeString(r.Header.Get("Lockdown-Signature"))
	t, err2 := strconv.ParseInt(ts, 10, 64)
	if err != nil || err2 != nil || key == "" || len(nonce) < 16 || len(nonce) > 64 {
		return nil, errors.New("missing credentials")
	}
	if d := time.Since(time.Unix(t, 0)); d > 2*time.Minute || d < -2*time.Minute {
		return nil, errors.New("clock differs too much")
	}
	if !trust.VerifyRaw(key, s.Net, "http", authPayload(r.Method, r.URL.RequestURI(), sum, ts, nonce), sig) {
		return nil, errors.New("bad signature")
	}
	c := s.caller(key)
	if c == nil {
		return nil, errUnknown
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, dup := s.nonces[key+nonce]; dup {
		return nil, errors.New("replayed request")
	}
	s.nonces[key+nonce] = time.Now()
	if c.Node != nil {
		s.seen[c.Node.ID] = time.Now()
	}
	return c, nil
}

func (s *Server) allowFail(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.fails[ip]
	if l == nil {
		if len(s.fails) >= 10000 { // forgotten in tidy
			return false
		}
		l = rate.NewLimiter(2, 30)
		s.fails[ip] = l
	}
	return l.Tokens() >= 1
}

func (s *Server) noteFail(ip string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if l := s.fails[ip]; l != nil {
		l.Allow()
	}
}

type handler func(ctx context.Context, c *Caller, r *http.Request, body []byte) (any, int, error)

func (s *Server) wrap(h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.Requests.Add(1)
		from := netx.Network(r.RemoteAddr)
		fail := func(code int, err error) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(code)
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		}
		deny := func(code int, err error) {
			s.Denied.Add(1)
			s.noteFail(from)
			fail(code, err)
		}
		var c *Caller
		var body []byte
		var err error
		if sum := r.Header.Get("Lockdown-Body"); sum != "" {
			// The signature covers the hash of the body. It is checked before
			// anything of the body is read, so a stranger can't take memory
			// or keep a member out.
			if s.caller(r.Header.Get("Lockdown-Key")) == nil {
				deny(http.StatusUnauthorized, errUnknown)
				return
			}
			if c, err = s.authenticate(r, sum); err != nil {
				deny(http.StatusUnauthorized, err)
				return
			}
			size := r.ContentLength
			if size < 0 {
				size = maxBody
			}
			if size > maxBody {
				fail(http.StatusRequestEntityTooLarge, errors.New("request is too large"))
				return
			}
			if !s.afford(c, int(size)) {
				fail(http.StatusTooManyRequests, netx.ErrShare)
				return
			}
			var done func()
			body, done, err = s.signed.Read(c.Key, http.MaxBytesReader(w, r.Body, maxBody))
			defer done()
			if err != nil {
				fail(tooMuch(err), err)
				return
			}
			if bodyHash(body) != sum {
				deny(http.StatusUnauthorized, errors.New("the body isn't what the signature covers"))
				return
			}
		} else {
			// Version 0.1.1 and older: the signature can only be checked once
			// the whole body is here. Until then it counts against a small
			// budget. If strangers use that up, only uploads from old
			// versions have to wait.
			known, limit := s.caller(r.Header.Get("Lockdown-Key")) != nil, int64(maxBody)
			if !s.allowFail(from) {
				if limit = cramped; !known || r.ContentLength > limit {
					fail(http.StatusTooManyRequests, errors.New("too many failed requests"))
					return
				}
			}
			if !known {
				deny(http.StatusUnauthorized, errUnknown)
				return
			}
			var done func()
			body, done, err = s.unsigned.Read(from, http.MaxBytesReader(w, r.Body, limit))
			defer done()
			if errors.Is(err, netx.ErrFull) { // not the fault of this client
				s.Denied.Add(1)
				fail(tooMuch(err), err)
				return
			}
			if err != nil {
				deny(tooMuch(err), err)
				return
			}
			if c, err = s.authenticate(r, bodyHash(body)); err != nil {
				deny(http.StatusUnauthorized, err)
				return
			}
			if !s.afford(c, len(body)) {
				fail(http.StatusTooManyRequests, netx.ErrShare)
				return
			}
		}
		http.NewResponseController(w).SetReadDeadline(time.Time{}) // a long poll goes on
		v, code, err := h(r.Context(), c, r, body)
		if err != nil {
			if code == 0 {
				code = http.StatusBadRequest
			}
			if code == http.StatusInternalServerError {
				s.Log.Error("request failed", "path", r.URL.Path, "err", err)
				err = errors.New("internal error")
			}
			fail(code, err)
			return
		}
		if b, ok := v.([]byte); ok {
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Write(b)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(v)
	}
}

func tooMuch(err error) int {
	switch {
	case errors.Is(err, netx.ErrFull):
		return http.StatusServiceUnavailable
	case errors.Is(err, netx.ErrShare):
		return http.StatusTooManyRequests
	}
	return http.StatusRequestEntityTooLarge
}

func forbidden(msg string) (any, int, error) { return nil, http.StatusForbidden, errors.New(msg) }
func internal(err error) (any, int, error)   { return nil, http.StatusInternalServerError, err }

func (s *Server) Handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("POST /v1/put", s.wrap(s.put))
	m.HandleFunc("GET /v1/sync", s.wrap(s.sync))
	m.HandleFunc("POST /v1/claim", s.wrap(s.claim))
	m.HandleFunc("POST /v1/claimed", s.wrap(s.claimed))
	m.HandleFunc("POST /v1/audit", s.wrap(s.auditPost))
	m.HandleFunc("GET /v1/audit", s.wrap(s.auditGet))
	m.HandleFunc("GET /v1/seen", s.wrap(s.seenGet))
	m.HandleFunc("GET /v1/audit/mine", s.wrap(s.auditMine))
	m.HandleFunc("POST /v1/return", s.wrap(s.giveBack))
	m.HandleFunc("GET /v1/audit/heads", s.wrap(s.auditHeads))
	m.HandleFunc("PUT /v1/rec/{id}/{n}", s.wrap(s.recPut))
	m.HandleFunc("GET /v1/rec/{id}/{n}", s.wrap(s.recGet))
	m.HandleFunc("GET /v1/rec", s.wrap(s.recList))
	m.HandleFunc("DELETE /v1/rec/{id}", s.wrap(s.recDelete))
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok\n") })
	m.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		ctx, c := context.WithTimeout(r.Context(), 2*time.Second)
		defer c()
		if err := s.Store.Ping(ctx); err != nil {
			http.Error(w, "database unavailable", http.StatusServiceUnavailable)
			return
		}
		io.WriteString(w, "ready\n")
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NewResponseController(w).SetReadDeadline(time.Now().Add(bodyTime))
		m.ServeHTTP(w, r)
	})
}

func (s *Server) put(ctx context.Context, c *Caller, r *http.Request, body []byte) (any, int, error) {
	e := &trust.Envelope{}
	if err := json.Unmarshal(body, e); err != nil {
		return nil, 0, err
	}
	if len(e.Sigs) > trust.MaxSent {
		return nil, 0, errors.New("too many signatures")
	}
	if err := s.catchUp(ctx); err != nil {
		return internal(err)
	}
	if err := s.Ledger.Check(e); err != nil {
		return nil, http.StatusConflict, err
	}
	id, _ := trust.ItemID(e)
	rev, code, err := s.keep(ctx, e, id, c.Admin || s.returning(c))
	if err != nil {
		return nil, code, err
	}
	if err := s.catchUp(ctx); err != nil {
		return internal(err)
	}
	if e.Kind != trust.KPresence {
		s.Log.Info("accepted", "kind", e.Kind, "id", id, "by", c.id())
	}
	return map[string]int64{"rev": rev}, 0, nil
}

// keep stores a statement, or adds its signatures to what is there.
func (s *Server) keep(ctx context.Context, e *trust.Envelope, id string, touch bool) (rev int64, code int, err error) {
	old := s.Ledger.Get(e.Kind, id)
	if old != nil && old.Env.Hash() == e.Hash() {
		var more []trust.Sig
		for _, x := range e.Sigs {
			if !slices.ContainsFunc(more, func(o trust.Sig) bool { return o.Key == x.Key }) && s.Ledger.Matters(e, x.Key) && trust.VerifyRaw(x.Key, s.Net, e.Kind, e.Payload, x.Sig) {
				more = append(more, x)
			}
		}
		// Another server may add one at the same moment, so this starts from
		// what is stored and not from what is known here. Nobody else can
		// write meanwhile, so there is little to do in here.
		rev, err = s.Store.Change(ctx, e.Kind, id, func(b []byte) []byte {
			m := &trust.Envelope{}
			if json.Unmarshal(b, m) != nil || m.Hash() != e.Hash() {
				m = old.Env.Clone()
			}
			n := len(m.Sigs)
			for _, x := range more {
				if !m.SignedBy(s.Net, x.Key) {
					m.Sigs = append(m.Sigs, x)
				}
			}
			if touch {
				m.AddTouches(e)
			}
			if len(m.Sigs) == n {
				return nil
			}
			b, _ = json.Marshal(m)
			return b
		})
	} else {
		b, _ := json.Marshal(e)
		rev, err = s.Store.Put(ctx, e.Kind, id, b, old == nil)
		if errors.Is(err, store.ErrConflict) && s.catchUp(ctx) == nil && s.Ledger.Get(e.Kind, id) == nil {
			// What is stored there was never accepted. It must not block the place.
			rev, err = s.Store.Put(ctx, e.Kind, id, b, false)
		}
	}
	if errors.Is(err, store.ErrConflict) {
		return 0, http.StatusConflict, err
	} else if err != nil {
		return 0, http.StatusInternalServerError, err
	}
	return rev, 0, nil
}

// jobsKept is how long the identity of a job stays after it has expired. An
// evidence file needs it, and the console shows who that was.
const jobsKept = 30 * 24 * time.Hour

// forgetJobs keeps the state small in a network where jobs come and go. An
// expired identity stays worthless without its record.
func (s *Server) forgetJobs(ctx context.Context, st *trust.State) {
	gone := map[string]bool{}
	for id, n := range st.Nodes {
		if st.Delegations[n.Delegation].Ephemeral() && time.Since(n.NotAfter) > jobsKept {
			gone[id] = true
			s.Store.Put(ctx, trust.KNode, id, nil, false)
			s.Store.Put(ctx, trust.KPresence, id, nil, false)
		}
	}
	if len(gone) == 0 {
		return
	}
	for _, it := range s.Ledger.All(trust.KRevoke) {
		if r, err := trust.Decode[trust.Revocation](it.Env); err == nil && r.Kind == "node" && gone[r.Target] {
			s.Store.Put(ctx, trust.KRevoke, it.ID, nil, false)
		}
	}
	s.Log.Info("forgot the identities of jobs that ended long ago", "count", len(gone))
}

// visible limits what a client learns to what it needs.
func visible(st *trust.State, c *Caller, it *trust.Item) bool {
	if c.Admin || it.Deleted {
		return true
	}
	n := c.Node
	if n == nil || n.Kind == "agent" {
		// Jobs join often, so they don't get the many that are gone.
		if id := it.ID; it.Kind == trust.KNode || it.Kind == trust.KPresence {
			if o := st.Nodes[id]; o != nil && st.LiveNode(id) == nil && st.Delegations[o.Delegation].Ephemeral() {
				return false
			}
		}
	}
	switch it.Kind {
	case trust.KSecret:
		if n == nil || n.Kind != "gateway" || st.Policy == nil {
			return false
		}
		sec, err := trust.Decode[trust.Secret](it.Env)
		if err != nil {
			return false
		}
		d := st.Policy.Secret(sec.Name)
		return d != nil && n.HasTag(d.Gateway)
	case trust.KKeyOffer:
		return n != nil && n.Kind == "human"
	case trust.KRequest, trust.KApproval, trust.KTask, trust.KSSO:
		if n == nil {
			return false
		}
		if n.Kind == "human" || n.Kind == "gateway" {
			return it.Kind != trust.KSSO || n.Kind == "gateway" || it.ID == n.ID
		}
		switch it.Kind {
		case trust.KRequest:
			q, err := trust.Decode[trust.Request](it.Env)
			return err == nil && q.Node == n.ID
		case trust.KApproval:
			q, err := trust.Decode[trust.Approval](it.Env)
			return err == nil && st.Requests[q.Request] != nil && st.Requests[q.Request].Node == n.ID
		case trust.KTask:
			q, err := trust.Decode[trust.Task](it.Env)
			return err == nil && q.Agent == n.Name
		}
		return false
	}
	return true
}

type syncReply struct {
	Items []*trust.Item `json:"items"`
	Rev   int64         `json:"rev"`
	More  bool          `json:"more"`
	Store string        `json:"store"` // which database answers, see store.Store
}

func (s *Server) sync(ctx context.Context, c *Caller, r *http.Request, _ []byte) (any, int, error) {
	since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
	wait, _ := strconv.Atoi(r.URL.Query().Get("wait"))
	deadline := time.NewTimer(time.Duration(min(max(wait, 0), 50)) * time.Second)
	defer deadline.Stop()
	if q := r.URL.Query().Get("store"); q != "" && q != s.Store.ID {
		return syncReply{Rev: since, Store: s.Store.ID}, 0, nil
	}
	for {
		s.mu.Lock()
		ch := s.changed
		s.mu.Unlock()
		if s.revA.Load() > since {
			recs, more, err := s.Store.Since(ctx, since, 500)
			if err != nil {
				return internal(err)
			}
			st := s.Ledger.State()
			rep := syncReply{Rev: since, More: more, Store: s.Store.ID}
			for _, x := range recs {
				rep.Rev = x.Rev
				it := &trust.Item{Kind: x.Kind, ID: x.ID, Rev: x.Rev, Deleted: x.Data == nil}
				if !it.Deleted {
					it.Env = &trust.Envelope{}
					if json.Unmarshal(x.Data, it.Env) != nil {
						continue
					}
				}
				if visible(st, c, it) {
					rep.Items = append(rep.Items, it)
				}
			}
			if len(rep.Items) > 0 || rep.More {
				return rep, 0, nil
			}
			since = rep.Rev
			continue
		}
		select {
		case <-ch:
		case <-deadline.C:
			return syncReply{Rev: since, Store: s.Store.ID}, 0, nil
		case <-ctx.Done():
			return nil, 0, ctx.Err()
		}
	}
}

func (s *Server) claim(ctx context.Context, c *Caller, _ *http.Request, body []byte) (any, int, error) {
	if c.Node == nil || c.Node.Kind != "gateway" {
		return forbidden("gateways only")
	}
	var q struct {
		Key string        `json:"key"`
		TTL time.Duration `json:"ttl"`
	}
	if err := json.Unmarshal(body, &q); err != nil || q.Key == "" || len(q.Key) > 200 || q.TTL < 0 {
		return nil, 0, errors.New("bad claim")
	}
	// After a restore nobody knows which approvals had been used up since the
	// backup. All from before count as used, people are asked once more.
	// The same goes for what tasks had used up of their limits.
	if !s.Store.Restored.IsZero() {
		st, made := s.Ledger.State(), time.Now()
		if id, ok := strings.CutPrefix(q.Key, "op/"); ok {
			made = time.Time{}
			if x := st.Requests[id]; x != nil {
				made = x.Created
			}
		} else if id, ok := strings.CutPrefix(q.Key, "task/"); ok {
			made = time.Time{}
			if x := st.Tasks[strings.SplitN(id, "/", 2)[0]]; x != nil {
				made = x.Created
			}
		}
		if made.Before(s.Store.Restored) {
			return map[string]bool{"ok": false}, 0, nil
		}
	}
	ok, err := s.Store.Claim(ctx, "gw/"+q.Key, c.Node.ID, q.TTL)
	if err != nil {
		return internal(err)
	}
	return map[string]bool{"ok": ok}, 0, nil
}

func (s *Server) claimed(ctx context.Context, c *Caller, _ *http.Request, body []byte) (any, int, error) {
	if c.Node == nil || c.Node.Kind != "gateway" {
		return forbidden("gateways only")
	}
	var q struct {
		Key string `json:"key"`
	}
	if err := json.Unmarshal(body, &q); err != nil || q.Key == "" || len(q.Key) > 200 {
		return nil, 0, errors.New("bad claim")
	}
	ok, err := s.Store.Claimed(ctx, "gw/"+q.Key)
	if err != nil {
		return internal(err)
	}
	return map[string]bool{"ok": ok}, 0, nil
}

func (s *Server) auditPost(ctx context.Context, c *Caller, _ *http.Request, body []byte) (any, int, error) {
	if c.Node == nil {
		return forbidden("nodes only")
	}
	var envs []*trust.Envelope
	if err := json.Unmarshal(body, &envs); err != nil || len(envs) > 1000 {
		return nil, 0, errors.New("bad batch")
	}
	recs := make([]store.AuditRec, 0, len(envs))
	for _, e := range envs {
		var h struct {
			Emitter string `json:"emitter"`
			Seq     int64  `json:"seq"`
		}
		if e == nil || json.Unmarshal(e.Payload, &h) != nil || h.Emitter != c.Node.ID || h.Seq < 1 || len(e.Sigs) != 1 || !e.SignedBy(s.Net, c.Node.SignKey) {
			return forbidden("event not signed by its emitter")
		}
		b, _ := json.Marshal(e)
		recs = append(recs, store.AuditRec{Emitter: h.Emitter, Seq: h.Seq, Data: b})
	}
	if err := s.Store.AppendAudit(ctx, recs); errors.Is(err, store.ErrConflict) {
		return nil, http.StatusConflict, err
	} else if err != nil {
		return internal(err)
	}
	return map[string]int{"stored": len(recs)}, 0, nil
}

func (s *Server) auditGet(ctx context.Context, c *Caller, r *http.Request, _ []byte) (any, int, error) {
	q := r.URL.Query()
	if st := s.Ledger.State(); !c.Admin && !st.LogReader(c.Node) && !tends(st, c.Node, q.Get("emitter")) {
		return forbidden("auditors only")
	}
	after, _ := strconv.ParseInt(q.Get("after"), 10, 64)
	limit, err := strconv.Atoi(q.Get("limit"))
	if err != nil || limit < 1 || limit > 1000 {
		limit = 1000
	}
	recs, err := s.Store.Audit(ctx, q.Get("emitter"), after, limit)
	if err != nil {
		return internal(err)
	}
	out := make([]json.RawMessage, len(recs))
	for i := range recs {
		out[i] = recs[i].Data
	}
	return out, 0, nil
}

// seenGet tells people and admins how many seconds ago each node last talked to
// this server. It is a hint for screens. Nothing is decided on it.
func (s *Server) seenGet(_ context.Context, c *Caller, _ *http.Request, _ []byte) (any, int, error) {
	if !c.Admin && (c.Node == nil || c.Node.Kind != "human") {
		return forbidden("people and admins only")
	}
	out := map[string]int64{}
	st := s.Ledger.State()
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, t := range s.seen {
		if st.LiveNode(id) == nil {
			delete(s.seen, id)
			continue
		}
		out[id] = int64(time.Since(t).Seconds())
	}
	return out, 0, nil
}

// auditMine tells a node how much of its own log is stored here.
func (s *Server) auditMine(ctx context.Context, c *Caller, _ *http.Request, _ []byte) (any, int, error) {
	if c.Node == nil {
		return forbidden("nodes only")
	}
	n, err := s.Store.AuditHead(ctx, c.Node.ID)
	if err != nil {
		return internal(err)
	}
	return map[string]int64{"seq": n}, 0, nil
}

func (s *Server) auditHeads(ctx context.Context, c *Caller, _ *http.Request, _ []byte) (any, int, error) {
	if !c.Admin && !s.Ledger.State().LogReader(c.Node) {
		return forbidden("auditors only")
	}
	h, err := s.Store.AuditHeads(ctx)
	if err != nil {
		return internal(err)
	}
	return h, 0, nil
}
