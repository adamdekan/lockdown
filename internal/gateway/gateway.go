// Package gateway brokers privileged sessions. It is the only component that
// can decrypt credentials. Users and agents reach resources through it, it
// authorizes, injects the credential, records, and ends the session as soon as
// the authorization no longer holds.
package gateway

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"filippo.io/age"
	"github.com/adamdekan/lockdown/internal/audit"
	"github.com/adamdekan/lockdown/internal/control"
	"github.com/adamdekan/lockdown/internal/mesh"
	"github.com/adamdekan/lockdown/internal/netx"
	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
	"golang.org/x/crypto/ssh"
	"golang.org/x/time/rate"
)

type Gateway struct {
	Self     *trust.Node
	Key      *trust.Key
	Identity age.Identity
	HostKey  ssh.Signer
	Ledger   *trust.Ledger
	Mesh     *mesh.Engine
	Stack    mesh.Stack
	Audit    *audit.Log
	Ctl      *control.Client
	Dir      string
	Log      *slog.Logger

	mu        sync.Mutex
	sessions  map[string]*Session
	listeners map[string]*listener
	limits    map[string]*rate.Limiter
	sso       map[string]ssoResult
	cancels   map[uint64]func()
	kills     map[string]myKill     // by resource and thread number
	streams   map[string]streamFail // why a kubectl stream did not open
	versions  map[string]string     // of MySQL servers, by address
	opened    map[string]opened     // credentials used within the last minute
	seen      map[string]int64      // highest secret version used, survives restarts
	lastLink  atomic.Int64
	unread    string // as last logged, see trust.State
	conns     connCount
	shells    connCount          // SSH sessions
	bodies    netx.Budget        // calls that are still arriving, by node
	budgets   map[string]*budget // by task and kind of limit
	used      map[string]int64   // approvals for one exact call, already spent here, and when
	tools     toolCache
	stores    storeCache
	kick      chan struct{}
	recq      chan struct{}
	resend    atomic.Bool
	redo      atomic.Bool
	overdue   atomic.Int64
	counts    [3]atomic.Int64 // allowed, denied, waiting for something
}

type listener struct {
	res  *policy.Resource
	lns  []net.Listener
	stop context.CancelFunc
}

// Linked records contact with a control server.
func (g *Gateway) Linked() { g.lastLink.Store(time.Now().Unix()) }

// Kick re-evaluates everything, for example because the ledger changed.
func (g *Gateway) Kick() {
	select {
	case g.kick <- struct{}{}:
	default:
	}
}

func (g *Gateway) Init() error {
	g.sessions, g.listeners = map[string]*Session{}, map[string]*listener{}
	g.limits, g.sso, g.cancels = map[string]*rate.Limiter{}, map[string]ssoResult{}, map[uint64]func(){}
	g.streams, g.used, g.budgets = map[string]streamFail{}, map[string]int64{}, map[string]*budget{}
	g.conns.n = map[string]int{}
	g.bodies.Share = maxBodies
	g.kills, g.versions = map[string]myKill{}, map[string]string{}
	g.kick, g.recq = make(chan struct{}, 1), make(chan struct{}, 1)
	g.seen, g.opened = map[string]int64{}, map[string]opened{}
	if b, err := os.ReadFile(filepath.Join(g.Dir, "secrets.seen")); err == nil {
		if err := json.Unmarshal(b, &g.seen); err != nil {
			return err
		}
	}
	if b, err := os.ReadFile(g.usedFile()); err == nil {
		if err := json.Unmarshal(b, &g.used); err != nil {
			return err
		}
	}
	return errors.Join(os.MkdirAll(filepath.Join(g.Dir, "rec"), 0o700), os.MkdirAll(filepath.Join(g.Dir, "rec-sent"), 0o700))
}

func (g *Gateway) Run(ctx context.Context) error {
	if err := g.serveAPI(ctx); err != nil {
		return err
	}
	go g.shipRecordings(ctx)
	go g.expireLoop(ctx)
	go (&ProvidedGroups{Ledger: g.Ledger, Log: g.Log, Changed: func() { g.Kick(); g.Mesh.Kick() }}).Run(ctx)
	go g.vaultLoop(ctx)
	go g.watchTools(ctx)
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		g.reconcile(ctx)
		g.recheck()
		select {
		case <-ctx.Done():
			g.mu.Lock()
			ss := make([]*Session, 0, len(g.sessions))
			for _, s := range g.sessions {
				ss = append(ss, s)
			}
			g.mu.Unlock()
			for _, s := range ss {
				s.End("gateway shutdown")
			}
			return nil
		case <-g.kick:
		case <-t.C:
		}
	}
}

// reconcile opens and closes listeners to match policy.
func (g *Gateway) reconcile(ctx context.Context) {
	st := g.Ledger.State()
	if st.Unread != g.unread {
		if g.unread = st.Unread; g.unread != "" {
			g.Log.Error("refusing all access until this program is updated", "why", g.unread)
		} else {
			g.Log.Info("the policy can be read again")
		}
	}
	want := map[string]*policy.Resource{}
	if st.Policy != nil && st.LiveNode(g.Self.ID) != nil {
		for _, r := range st.Policy.Resources {
			if g.Self.HasTag(r.Gateway) {
				want[r.Name] = r
			}
		}
	}
	for name, l := range g.listeners {
		r := want[name]
		if r != nil && r.Type == l.res.Type && r.Port == l.res.Port && r.VIP4 == l.res.VIP4 {
			continue // handlers look up the current definition themselves
		}
		l.stop()
		for _, x := range l.lns {
			x.Close()
		}
		g.Stack.DelAddr(l.res.VIP4)
		g.Stack.DelAddr(l.res.VIP6)
		delete(g.listeners, name)
	}
	for name, r := range want {
		if g.listeners[name] != nil {
			continue
		}
		lctx, stop := context.WithCancel(ctx)
		l := &listener{res: r, stop: stop}
		var err error
		for _, a := range mesh.Usable(g.Stack, r.VIP6, r.VIP4) {
			if err = g.Stack.AddAddr(a); err != nil {
				break
			}
			var ln net.Listener
			if ln, err = g.Stack.ListenTCP(netip.AddrPortFrom(a, uint16(r.Port))); err != nil {
				break
			}
			l.lns = append(l.lns, ln)
		}
		if err != nil {
			g.Log.Error("cannot serve resource", "resource", name, "err", err)
			stop()
			for _, x := range l.lns {
				x.Close()
			}
			continue
		}
		g.listeners[name] = l
		for _, ln := range l.lns {
			go g.serve(lctx, name, r.Type, g.fair(ln))
		}
		g.Log.Info("serving", "resource", name, "type", r.Type, "vip", r.VIP6)
	}
}

func (g *Gateway) serve(ctx context.Context, name, typ string, ln net.Listener) {
	if typ == "http" || typ == "mcp" || typ == "kubernetes" {
		h := g.httpHandler(name)
		if typ == "kubernetes" {
			h = g.kubeHandler(name)
		}
		s := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10}
		context.AfterFunc(ctx, func() { s.Close() })
		s.Serve(ln)
		return
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go func() {
			defer c.Close()
			defer func() {
				if p := recover(); p != nil {
					g.Log.Error("session handler", "resource", name, "panic", p)
				}
			}()
			n := g.Mesh.WhoIs(c.RemoteAddr())
			if n == nil {
				return
			}
			switch typ {
			case "ssh":
				g.serveSSH(ctx, c, n, name)
			case "postgres":
				g.servePostgres(ctx, c, n, name)
			case "mysql":
				g.serveMySQL(ctx, c, n, name)
			case "rdp":
				g.serveRDP(ctx, c, n, name)
			case "vnc":
				g.serveVNC(ctx, c, n, name)
			case "tcp":
				g.serveTCP(ctx, c, n, name)
			}
		}()
	}
}

// Access is one thing a principal wants to do.
type Access struct {
	Node     *trust.Node
	Resource string
	Action   string
	Op       string   // digest of the exact operation, for per request approval
	parts    [][]byte // what Op is the digest of
	Summary  string   // shown to approvers, sealed
	cut      bool     // Summary leaves something out, see describe
	plan     *plan    // only announced, as a step of it
	Facts    policy.Facts
}

type authz struct {
	res   *policy.Resource
	v     policy.Verdict
	grant *trust.Grant
	task  *trust.Task
	seq   int64 // of the event that says so
}

// exact names the operation by everything that defines it.
func (a *Access) exact(parts ...string) {
	a.Op, a.parts = policy.Digest(parts...), nil
	for _, p := range parts {
		a.parts = append(a.parts, []byte(p))
	}
}

// fresh fails when what this gateway knows may be too old, so that a
// revocation could have been missed.
func (g *Gateway) fresh(st *trust.State) error {
	if time.Since(time.Unix(g.lastLink.Load(), 0)) > st.Policy.OfflineMax.D() {
		return errors.New("no contact with a control server for too long, refusing on stale state")
	}
	return nil
}

func (g *Gateway) fair(ln net.Listener) net.Listener {
	return &fairListener{Listener: ln, who: g.Mesh.WhoIs, count: &g.conns}
}

var errUnread = errors.New("the policy in force needs a newer version of Lockdown than this gateway runs, access is refused until it is updated")
var errGone = errors.New("resource does not exist")

// authorize evaluates current verified state. It has no side effects.
func (g *Gateway) authorize(a *Access) (authz, error) { return g.evaluate(a, true) }

func (g *Gateway) evaluate(a *Access, wait bool) (authz, error) {
	st := g.Ledger.State()
	now := time.Now()
	var z authz
	if st.Policy == nil {
		return z, errors.New("no valid policy")
	}
	if st.LiveNode(g.Self.ID) == nil {
		return z, errors.New("this gateway is revoked or expired")
	}
	if st.Unread != "" {
		return z, errUnread
	}
	if err := g.fresh(st); err != nil {
		return z, err
	}
	if err := st.Live(st.Nodes[a.Node.ID], now); err != nil {
		return z, fmt.Errorf("identity is no longer valid: %w", err)
	}
	z.res = st.Policy.Resource(a.Resource)
	if z.res == nil || !g.Self.HasTag(z.res.Gateway) {
		return z, errGone
	}
	f := a.Facts
	f.Now = now
	if a.Node.Kind == "agent" {
		if z.task = st.ActiveTask(a.Node, a.Resource, now); z.task != nil {
			f.Task, f.Purpose = true, z.task.Purpose
		}
	}
	f.SSO = g.ssoFresh(st, a.Node, now, wait)
	op := ""
	if z.res.Approval.PerRequest {
		op = a.Op
	}
	if z.grant = st.Granted(a.Node, a.Resource, a.Action, op, now, g.wasUsed); z.grant != nil {
		f.Approved, f.Approvals = true, len(z.grant.Approvers)
	}
	z.v = st.Engine.Decide(st.Principal(a.Node), a.Action, st.Engine.TargetFor(z.res), f)
	return z, nil
}

func (g *Gateway) event(typ string, a *Access, z *authz) audit.Event {
	st := g.Ledger.State()
	ev := audit.Event{Type: typ, Principal: st.Principal(a.Node).String(), User: a.Node.User, Node: a.Node.ID, Resource: a.Resource, Action: a.Action, Detail: map[string]string{}}
	if st.Policy != nil {
		ev.Detail["policy"] = fmt.Sprint(st.Policy.Epoch)
	}
	if c := a.Facts; c.Tool != "" {
		ev.Detail["call"] = "tool " + c.Tool
	} else if c.Method != "" {
		ev.Detail["call"] = strings.TrimSpace(c.Method + " " + c.Path) // without the query, which can hold anything
	}
	if z != nil {
		ev.Outcome, ev.Policies = string(z.v.Outcome), z.v.Policies
		if z.task != nil {
			ofTask(&ev, z.task)
		}
		if z.grant != nil {
			ev.Detail["request"] = z.grant.Request
			ev.Detail["approved_by"] = strings.Join(z.grant.Approvers, ",")
			if r := st.Requests[z.grant.Request]; r != nil {
				if r.Plan != "" {
					ev.Detail["plan"], ev.Detail["step"] = r.Plan, fmt.Sprintf("%d of %d", r.Step, r.Of)
				}
				var after []string
				for _, at := range z.grant.At {
					after = append(after, fmt.Sprint(int(at.Sub(r.Created).Seconds())))
				}
				ev.Detail["decided_after"] = strings.Join(after, ",") // seconds, one for each approver
				ev.Detail["request_sha256"] = st.ReqHash[z.grant.Request]
			}
		}
	}
	if a.Facts.Login != "" {
		ev.Detail["login"] = a.Facts.Login
	}
	if a.Facts.Verb != "" {
		ev.Detail["verb"], ev.Detail["kind"] = a.Facts.Verb, a.Facts.Kind
		if a.Facts.Namespace != "" {
			ev.Detail["namespace"] = a.Facts.Namespace
		}
		if a.Facts.Object != "" {
			ev.Detail["object"] = a.Facts.Object
		}
	}
	if a.Op != "" {
		ev.Detail["op_sha256"] = a.Op
	}
	return ev
}

// ofTask says for which task something happened.
func ofTask(ev *audit.Event, t *trust.Task) {
	if t != nil {
		ev.Task, ev.Purpose = t.ID, t.Purpose
	}
}

// DeniedError explains a refusal to the caller.
type DeniedError struct {
	Outcome policy.Outcome
	Request string
	Msg     string
}

func (e *DeniedError) Error() string { return e.Msg }

// admit authorizes with all side effects: the audit event, the approval
// request when one is needed, and the single use of a per request approval.
// The event is durable before access is given; if it cannot be, nobody gets in.
func (g *Gateway) admit(ctx context.Context, typ string, a *Access) (z authz, err error) {
	defer func() {
		var de *DeniedError
		switch {
		case err == nil:
			g.counts[0].Add(1)
		case errors.As(err, &de) && de.Outcome != policy.Deny:
			g.counts[2].Add(1)
		default:
			g.counts[1].Add(1)
		}
	}()
	counted := false
	for {
		z, err = g.authorize(a)
		if err != nil {
			ev := g.event(typ, a, nil)
			ev.Outcome, ev.Detail["reason"] = "deny", err.Error()
			g.Audit.Write(ev)
			return z, &DeniedError{policy.Deny, "", err.Error()}
		}
		if z.v.Outcome != policy.Allow {
			break
		}
		deny := func(reason, msg string) (authz, error) {
			z.v.Outcome = policy.Deny
			ev := g.event(typ, a, &z)
			ev.Detail["reason"] = reason
			g.Audit.Write(ev)
			return z, &DeniedError{policy.Deny, "", msg}
		}
		if !counted {
			if !g.rateOK(z.res, a.Node) {
				return deny("rate limit", "rate limit reached for this resource")
			}
			if err := g.spendCall(ctx, z.task, a); err != nil {
				return deny(err.Error(), err.Error())
			}
			counted = true
		}
		if z.grant == nil || !z.res.Approval.PerRequest {
			break
		}
		if ok, err := g.stepsTaken(ctx, z.grant.After); err != nil {
			return deny(err.Error(), "the plan can't go on while no control server is reachable")
		} else if !ok {
			return deny("out of order", "this is a later step of an approved plan. The step before it has not been taken, or was changed")
		}
		ok, err := g.redeem(ctx, z.grant.Request)
		if err != nil {
			return z, &DeniedError{policy.Deny, "", "approval cannot be redeemed while no control server is reachable"}
		}
		if ok {
			break
		}
		// Used up. Another approval may be there, or this asks again.
	}
	de := &DeniedError{Outcome: z.v.Outcome}
	switch z.v.Outcome {
	case policy.Allow:
		ev := g.event(typ, a, &z)
		if err := g.Audit.Append(&ev); err != nil {
			return z, &DeniedError{policy.Deny, "", "the audit log is unavailable, access refused"}
		}
		z.seq = ev.Seq
		return z, nil
	case policy.NeedsApproval:
		id, err := g.fileRequest(ctx, a, z.res)
		if err != nil {
			de.Msg = "approval is required but the request could not be filed: " + err.Error()
		} else {
			de.Request = id
			de.Msg = "approval required, request " + id + " is waiting for " + strings.Join(z.res.Approval.By, " or ")
		}
	case policy.NeedsSSO:
		de.Msg = "a fresh single sign-on is required, run: lockdown login"
	case policy.NeedsTask:
		de.Msg = "this agent has no active task for " + a.Resource + ", its sponsor must start one"
	default:
		de.Msg = fmt.Sprintf("denied by policy: %s on %s", a.Action, a.Resource)
	}
	ev := g.event(typ, a, &z)
	if de.Request != "" {
		ev.Detail["request"] = de.Request
	}
	if len(z.v.Errors) > 0 {
		ev.Detail["policy_error"] = strings.Join(z.v.Errors, "; ")
	}
	g.Audit.Write(ev)
	return z, de
}

// redeem uses up an approval of one call. The server keeps the record for all
// gateways. This gateway also remembers on its own, in case that server lies.
func (g *Gateway) redeem(ctx context.Context, request string) (bool, error) {
	mark := func(at int64) (was bool, err error) {
		g.mu.Lock()
		defer g.mu.Unlock()
		if was = g.used[request] != 0; at == 0 {
			delete(g.used, request)
		} else {
			g.used[request] = at
		}
		maps.DeleteFunc(g.used, func(_ string, at int64) bool { return time.Now().Unix()-at > 90*24*3600 })
		b, _ := json.Marshal(g.used)
		return was, trust.WriteFile(g.usedFile(), b)
	}
	used, err := mark(time.Now().Unix())
	if used {
		return false, nil
	}
	ok := false
	if err == nil {
		ok, err = g.Ctl.Claim(ctx, "op/"+request, 0)
	}
	if err != nil {
		mark(0)
	}
	return ok, err
}

func (g *Gateway) usedFile() string { return filepath.Join(g.Dir, "approvals.used") }

func (g *Gateway) wasUsed(request string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.used[request] != 0
}

// stepsTaken tells whether these approvals were redeemed, at any gateway.
func (g *Gateway) stepsTaken(ctx context.Context, requests []string) (bool, error) {
	for _, id := range requests {
		if g.wasUsed(id) {
			continue
		}
		if ok, err := g.Ctl.Claimed(ctx, "op/"+id); err != nil || !ok {
			return false, err
		}
	}
	return true, nil
}

// fileRequest reuses an open request for the same access when there is one.
func (g *Gateway) fileRequest(ctx context.Context, a *Access, res *policy.Resource) (string, error) {
	st := g.Ledger.State()
	op := ""
	if res.Approval.PerRequest {
		op = a.Op
		if a.cut {
			return "", fmt.Errorf("it is too long to be shown to an approver in full (limit %d KB)", maxShown>>10)
		}
	}
	for id, r := range st.Requests {
		if r.Node == a.Node.ID && r.Resource == a.Resource && r.Action == a.Action && r.Op == op &&
			len(st.Approvals[id]) == 0 && time.Since(r.Created) < 30*time.Minute && a.plan.has(r) {
			return id, nil
		}
	}
	r := &trust.Request{ID: trust.NewID(), Node: a.Node.ID, Resource: a.Resource, Action: a.Action, Op: op,
		Window: min(res.Approval.MaxWindow.D(), time.Hour), Created: time.Now(), Via: g.Self.ID}
	t := trust.RequestText{Summary: a.Summary}
	if a.plan != nil {
		r.Plan, r.Step, r.Of, t.Title = a.plan.ID, a.plan.Step, a.plan.Of, a.plan.Title
	}
	if a.Facts.Purpose != "" {
		t.Reason = a.Facts.Purpose
	}
	if tk := st.ActiveTask(a.Node, a.Resource, time.Now()); tk != nil {
		t.Reason = tk.Purpose
	}
	if err := st.SealRequest(r, t); err != nil {
		return "", err
	}
	env, err := trust.Sign(st.Net, trust.KRequest, r, g.Key)
	if err != nil {
		return "", err
	}
	if _, err := g.Ctl.Put(ctx, env); err != nil {
		return "", err
	}
	g.Ledger.Put(&trust.Item{Kind: trust.KRequest, ID: r.ID, Env: env})
	return r.ID, nil
}

func (g *Gateway) rateOK(r *policy.Resource, n *trust.Node) bool {
	if r.Limits.PerMinute == 0 {
		return true
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	k := n.ID + "/" + r.Name
	l := g.limits[k]
	if l == nil || l.Burst() != r.Limits.PerMinute {
		l = rate.NewLimiter(rate.Limit(float64(r.Limits.PerMinute)/60), r.Limits.PerMinute)
		g.limits[k] = l
	}
	return l.Allow()
}

// Session is a live privileged connection.
type Session struct {
	ID      string
	Access  *Access
	Started time.Time
	Rec     *Recorder
	Ctx     context.Context
	g       *Gateway
	cancel  context.CancelFunc
	once    sync.Once
	max     time.Duration
	task    *trust.Task
	reason  string
	single  bool // began with an approval for one call, which is used up now
	detail  map[string]string
}

// open admits an access and starts a recorded session.
func (g *Gateway) open(ctx context.Context, a *Access, header any) (*Session, *authz, error) {
	z, err := g.admit(ctx, "session.request", a)
	if err != nil {
		return nil, nil, err
	}
	s, err := g.begin(ctx, a, &z, header)
	return s, &z, err
}

// begin starts the session of an admitted access.
func (g *Gateway) begin(ctx context.Context, a *Access, z *authz, header any) (_ *Session, err error) {
	id := g.Self.ID + "-" + trust.NewID()
	s := &Session{ID: id, Access: a, Started: time.Now(), g: g, task: z.task, max: z.res.Limits.MaxSession.D(), single: z.grant != nil && z.res.Approval.PerRequest, detail: map[string]string{}}
	s.Ctx, s.cancel = context.WithCancel(ctx)
	if z.res.Type != "tcp" {
		if s.Rec, err = g.newRecorder(id, header, func(err error) { s.End("recording failed: " + err.Error()) }); err != nil {
			s.cancel()
			return nil, &DeniedError{policy.Deny, "", "the session cannot be recorded, access refused"}
		}
		g.prove(s.Rec, a, z)
	}
	ev := g.event("session.start", a, z)
	ev.Session = id
	if err := g.Audit.Write(ev); err != nil {
		s.cancel()
		if s.Rec != nil {
			s.Rec.Close()
		}
		return nil, &DeniedError{policy.Deny, "", "the audit log is unavailable, access refused"}
	}
	g.mu.Lock()
	g.sessions[id] = s
	g.mu.Unlock()
	return s, nil
}

// Note adds a value to the closing audit event.
func (s *Session) Note(k, v string) { s.g.mu.Lock(); s.detail[k] = v; s.g.mu.Unlock() }

// End closes the session once and records why.
func (s *Session) End(reason string) {
	s.once.Do(func() {
		s.reason = reason
		s.cancel()
		s.g.mu.Lock()
		delete(s.g.sessions, s.ID)
		det := map[string]string{"reason": reason, "duration": time.Since(s.Started).Round(time.Millisecond).String()}
		for k, v := range s.detail {
			det[k] = v
		}
		s.g.mu.Unlock()
		if s.Rec != nil {
			n, sum := s.Rec.Close()
			det["recording_chunks"], det["recording_sha256"] = fmt.Sprint(n), sum
			det["content_sha256"] = s.Rec.Content()
		}
		ev := s.g.event("session.end", s.Access, nil)
		ev.Session, ev.Detail = s.ID, det
		ofTask(&ev, s.task)
		if err := s.g.Audit.Write(ev); err != nil {
			s.g.Log.Error("audit", "err", err)
		}
	})
}

// Reason is why the session ended, valid after End.
func (s *Session) Reason() string { return s.reason }

// recheck ends every session that would not be allowed any more.
func (g *Gateway) recheck() {
	g.mu.Lock()
	ss := make([]*Session, 0, len(g.sessions))
	for _, s := range g.sessions {
		ss = append(ss, s)
	}
	g.mu.Unlock()
	for _, s := range ss {
		if time.Since(s.Started) > s.max {
			s.End("maximum session time reached")
			continue
		}
		z, err := g.evaluate(s.Access, false)
		if err != nil {
			s.End(err.Error())
		} else if z.v.Outcome != policy.Allow && !(z.v.Outcome == policy.NeedsApproval && z.res.Approval.PerRequest && s.single) {
			s.End("access withdrawn: now " + string(z.v.Outcome))
		}
	}
}

func (g *Gateway) SessionCount() int { g.mu.Lock(); defer g.mu.Unlock(); return len(g.sessions) }

var simpleRE = regexp.MustCompile(`^[A-Za-z0-9 _./:=@%+,-]+$`)

// tlsConfig builds the client configuration for an upstream.
func tlsConfig(t policy.TLS, host string) (*tls.Config, error) {
	c := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}
	if t.ServerName != "" {
		c.ServerName = t.ServerName
	}
	if t.CA != "" {
		c.RootCAs = x509.NewCertPool()
		if !c.RootCAs.AppendCertsFromPEM([]byte(t.CA)) {
			return nil, errors.New("tls.ca holds no certificate")
		}
	}
	return c, nil
}

// waitApproval blocks an interactive user until the request is decided.
func (g *Gateway) waitApproval(ctx context.Context, a *Access) bool {
	end := time.Now().Add(10 * time.Minute)
	for time.Now().Before(end) {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(300 * time.Millisecond):
		}
		z, err := g.authorize(a)
		if err != nil || (z.v.Outcome != policy.NeedsApproval && z.v.Outcome != policy.Allow) {
			return false
		}
		if z.v.Outcome == policy.Allow {
			return true
		}
		st := g.Ledger.State()
		for id, r := range st.Requests {
			if r.Node == a.Node.ID && r.Resource == a.Resource && r.Action == a.Action && time.Since(r.Created) < 10*time.Minute &&
				slices.ContainsFunc(st.Approvals[id], func(x *trust.Approval) bool { return !x.Approve }) {
				return false
			}
		}
	}
	return false
}

// LinkedAt restores the time of the last contact after a restart.
func (g *Gateway) LinkedAt(t time.Time) { g.lastLink.Store(t.Unix()) }

// Metrics writes numbers for Prometheus.
func (g *Gateway) Metrics(w io.Writer) {
	g.mu.Lock()
	open := len(g.sessions)
	g.mu.Unlock()
	fmt.Fprintf(w, "# HELP lockdown_sessions Open sessions.\n# TYPE lockdown_sessions gauge\nlockdown_sessions %d\n", open)
	fmt.Fprintf(w, "# HELP lockdown_access_total Decisions about access.\n# TYPE lockdown_access_total counter\nlockdown_access_total{outcome=\"allow\"} %d\nlockdown_access_total{outcome=\"deny\"} %d\nlockdown_access_total{outcome=\"wait\"} %d\n",
		g.counts[0].Load(), g.counts[1].Load(), g.counts[2].Load())
	es, _ := os.ReadDir(filepath.Join(g.Dir, "rec"))
	fmt.Fprintf(w, "# HELP lockdown_recording_parts_waiting Parts of recordings that no control server has yet.\n# TYPE lockdown_recording_parts_waiting gauge\nlockdown_recording_parts_waiting %d\n", len(es))
	fmt.Fprintf(w, "# HELP lockdown_recordings_overdue Recordings whose time is over and that could not be deleted yet.\n# TYPE lockdown_recordings_overdue gauge\nlockdown_recordings_overdue %d\n", g.overdue.Load())
}
