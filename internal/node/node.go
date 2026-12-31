// Package node runs one member of the network: it enrolls, keeps the verified
// state in sync, runs the data plane and, on gateways, the session broker.
package node

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	mrand "math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"filippo.io/age"
	"github.com/adamdekan/lockdown/internal/audit"
	"github.com/adamdekan/lockdown/internal/control"
	"github.com/adamdekan/lockdown/internal/gateway"
	"github.com/adamdekan/lockdown/internal/mesh"
	"github.com/adamdekan/lockdown/internal/phone"
	"github.com/adamdekan/lockdown/internal/relay"
	"github.com/adamdekan/lockdown/internal/scim"
	"github.com/adamdekan/lockdown/internal/trust"
	"github.com/adamdekan/lockdown/internal/workload"
	"golang.org/x/crypto/ssh"
	"golang.org/x/time/rate"
)

// Token is a join token. It pins the network, so a rogue server cannot
// impersonate it, and holds the delegated enrollment key.
type Token struct {
	Net        string   `json:"n"`
	Control    []string `json:"c"`
	Delegation string   `json:"d"`
	Seed       []byte   `json:"k"`
}

const tokenPrefix = "ldj1_"

func (t *Token) String() string {
	b, _ := json.Marshal(t)
	return tokenPrefix + base64.RawURLEncoding.EncodeToString(b)
}

func ParseToken(s string) (*Token, error) {
	s, ok := strings.CutPrefix(strings.TrimSpace(s), tokenPrefix)
	b, err := base64.RawURLEncoding.DecodeString(s)
	t := &Token{}
	if !ok || err != nil || json.Unmarshal(b, t) != nil {
		return nil, errors.New("not a valid join token")
	}
	return t, nil
}

// Identity is the node's private state on disk.
type Identity struct {
	Net     string      `json:"net"`
	Control []string    `json:"control"`
	Sign    []byte      `json:"sign"`
	WG      []byte      `json:"wg"`
	Age     string      `json:"age"`
	Host    []byte      `json:"host,omitempty"`
	Node    *trust.Node `json:"node"`
	Range4  string      `json:"range4,omitempty"` // of the network, from its first signed statement
}

func identityPath(dir string) string { return filepath.Join(dir, "node.key") }

func LoadIdentity(dir string) (*Identity, error) {
	b, err := os.ReadFile(identityPath(dir))
	if err != nil {
		return nil, err
	}
	id := &Identity{}
	return id, json.Unmarshal(b, id)
}

// Enroll creates keys and a node identity from a join token.
func Enroll(ctx context.Context, dir string, tok *Token, name, passphrase string) (*Identity, error) {
	dk, err := trust.KeyFromSeed(tok.Seed)
	if err != nil {
		return nil, err
	}
	cl, err := control.NewClient(tok.Net, dk, tok.Control)
	if err != nil {
		return nil, err
	}
	l, err := cl.Pull(ctx)
	if err != nil {
		return nil, err
	}
	st := l.State()
	d := st.Delegations[tok.Delegation]
	if d == nil {
		return nil, errors.New("this join token is not signed by the network's admins")
	}
	if name == "" {
		if name = d.Name; name == "" || strings.HasSuffix(name, "*") {
			h, _ := os.Hostname()
			h, _, _ = strings.Cut(h, ".")
			name = strings.TrimSuffix(d.Name, "*") + h
		}
	}
	sk, wg, ag, err := newKeys()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	id := &Identity{Net: tok.Net, Control: tok.Control, Sign: sk.Seed(), WG: wg.Bytes(), Age: ag.String(), Range4: st.Addrs().Range.String()}
	nid := trust.NodeID(sk.Public())
	n := &trust.Node{ID: nid, Name: strings.ToLower(name), Kind: d.Kind, User: d.User, Tags: d.Tags, SignKey: sk.Public(),
		WGKey: base64.RawURLEncoding.EncodeToString(wg.PublicKey().Bytes()), Recipient: ag.Recipient().String(),
		IP6: trust.NodeIP6(tok.Net, nid), Delegation: d.ID, NotBefore: now, NotAfter: now.Add(d.NodeTTL)}
	used := map[netip.Addr]bool{}
	for _, o := range st.Nodes {
		used[o.IP4] = true
	}
	for salt := 0; ; salt++ {
		n.IP4 = st.Addrs().Pick(nid, salt)
		if !used[n.IP4] && st.Addrs().ForNode(n.IP4) {
			break
		}
	}
	if d.Kind == "gateway" {
		hk := trust.NewKey()
		id.Host = hk.Seed()
		s, err := ssh.NewSignerFromKey(hk.Private())
		if err != nil {
			return nil, err
		}
		n.SSHHostKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey())))
	}
	if d.Kind == "human" {
		// Approvals need this second key. It is useless without the
		// passphrase, so software running as the user cannot approve anything.
		ak := trust.NewKey()
		if err := trust.LockFile(filepath.Join(dir, "approve.key"), passphrase, ak.Seed()); err != nil {
			return nil, err
		}
		n.ApproveKey = ak.Public()
	}
	id.Node = n
	env, err := trust.Sign(tok.Net, trust.KNode, n, dk, sk)
	if err != nil {
		return nil, err
	}
	if _, err := cl.Put(ctx, env); err != nil {
		return nil, fmt.Errorf("enrollment refused: %w", err)
	}
	b, _ := json.Marshal(id)
	return id, trust.WriteFile(identityPath(dir), b)
}

func newKeys() (*trust.Key, *ecdh.PrivateKey, *age.HybridIdentity, error) {
	wg, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	ag, err := age.GenerateHybridIdentity()
	return trust.NewKey(), wg, ag, err
}

// JoinWorkload creates an identity for a job, vouched for by its platform. It
// exists only in memory.
func JoinWorkload(ctx context.Context, src *workload.Source) (*Identity, error) {
	sk, wg, ag, err := newKeys()
	if err != nil {
		return nil, err
	}
	o, n, err := src.Join(ctx, &trust.Node{WGKey: base64.RawURLEncoding.EncodeToString(wg.PublicKey().Bytes()), Recipient: ag.Recipient().String()}, sk)
	if err != nil {
		return nil, err
	}
	return &Identity{Net: o.Net, Control: o.Control, Sign: sk.Seed(), WG: wg.Bytes(), Age: ag.String(), Range4: o.Range4, Node: n}, nil
}

type Options struct {
	Workload     bool // a short-lived identity that is given back at the end
	Dir          string
	Userspace    bool
	Interface    string
	Port         uint16
	ExitNode     string
	AcceptRoutes bool
	DNSUpstreams []string
	Proxy        string // local SOCKS5 and HTTP proxy address
	Relay        *relay.Server
	PhoneListen  string // gateways: serve the phone page here, with this certificate
	PhoneCert    string
	PhoneKey     string
	PhoneAPNs    string
	SCIM         *scim.Server // services: take leavers from the identity provider
	Metrics      string       // address for Prometheus
	Log          *slog.Logger
}

type Node struct {
	Opt    Options
	ID     *Identity
	Key    *trust.Key
	Age    *age.HybridIdentity
	Ledger *trust.Ledger
	Ctl    *control.Client
	Mesh   *mesh.Engine
	Audit  *audit.Log
	GW     *gateway.Gateway
	Phone  *phone.Server
	Log    *slog.Logger

	mu        sync.Mutex
	linkErr   error
	linkAt    time.Time
	flows     map[string]time.Time
	flowRates map[string]*flowRate
	flowQ     chan audit.Event
}

// Run operates the node until ctx ends.
func Run(ctx context.Context, opt Options, id *Identity) error {
	n := &Node{Opt: opt, ID: id, Log: opt.Log, flows: map[string]time.Time{}, flowRates: map[string]*flowRate{}, flowQ: make(chan audit.Event, 1024)}
	var err error
	if n.Key, err = trust.KeyFromSeed(id.Sign); err != nil {
		return err
	}
	if n.Age, err = age.ParseHybridIdentity(id.Age); err != nil {
		return err
	}
	if n.Ctl, err = control.NewClient(id.Net, n.Key, id.Control); err != nil {
		return err
	}
	n.Ledger = trust.NewLedger(id.Net)
	cache := filepath.Join(opt.Dir, "ledger.json")
	if err := n.Ledger.Load(cache); err != nil && !errors.Is(err, os.ErrNotExist) {
		opt.Log.Warn("local state cache unusable, fetching again", "err", err)
		n.Ledger = trust.NewLedger(id.Net)
	}
	if n.Audit, err = audit.Open(opt.Dir, id.Net, n.Key, opt.Log); err != nil {
		return err
	}
	defer n.Audit.Close()

	addrs, err := trust.ParseRange(id.Range4)
	if err != nil {
		return err
	}
	var st mesh.Stack
	if opt.Userspace {
		st, err = mesh.NewNetstack()
	} else {
		st, err = mesh.NewKernelStack(opt.Interface, addrs.Range, trust.Prefix6(id.Net))
	}
	if err != nil {
		return fmt.Errorf("network interface: %w", err)
	}
	n.Mesh, err = mesh.New(ctx, mesh.Config{Addrs: addrs, Self: id.Node, SignKey: n.Key, WGPriv: id.WG, Port: opt.Port, Stack: st,
		DNSUpstreams: opt.DNSUpstreams, ExitNode: opt.ExitNode, AcceptRoutes: opt.AcceptRoutes, OnFlow: n.onFlow,
		Publish: func(e *trust.Envelope) error {
			c, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			_, err := n.Ctl.Put(c, e)
			return err
		}}, n.Ledger, opt.Log)
	if err != nil {
		return err
	}
	if id.Node.Kind == "gateway" {
		hk, err := trust.KeyFromSeed(id.Host)
		if err != nil {
			return err
		}
		hs, err := ssh.NewSignerFromKey(hk.Private())
		if err != nil {
			return err
		}
		n.GW = &gateway.Gateway{Self: id.Node, Key: n.Key, Identity: n.Age, HostKey: hs, Ledger: n.Ledger, Mesh: n.Mesh, Stack: st,
			Audit: n.Audit, Ctl: n.Ctl, Dir: opt.Dir, Log: opt.Log}
		if err := n.GW.Init(); err != nil {
			return err
		}
		if opt.PhoneListen != "" {
			n.Phone = &phone.Server{Self: id.Node, Identity: n.Age, Ledger: n.Ledger, Audit: n.Audit, Dir: opt.Dir, Log: opt.Log,
				Put:    func(ctx context.Context, e *trust.Envelope) error { _, err := n.Ctl.Put(ctx, e); return err },
				Listen: opt.PhoneListen, Cert: opt.PhoneCert, Key: opt.PhoneKey, APNs: opt.PhoneAPNs}
		}
		if _, err := os.Stat(cache); err == nil {
			n.GW.LinkedAt(n.lastLink())
		}
	}
	save := make(chan struct{}, 1)
	onChange := func() {
		n.Mesh.Kick()
		if n.GW != nil {
			n.GW.Kick()
		}
		if n.Phone != nil {
			n.Phone.Kick()
		}
		if opt.Relay != nil {
			opt.Relay.Recheck()
		}
		if p := n.Ledger.State().Policy; p != nil && len(p.Control) > 0 {
			urls := slices.Clone(p.Control)
			for _, u := range id.Control {
				if !slices.Contains(urls, u) {
					urls = append(urls, u)
				}
			}
			if err := n.Ctl.SetURLs(urls); err != nil {
				opt.Log.Warn("control servers in policy", "err", err)
			}
		}
		select {
		case save <- struct{}{}:
		default:
		}
	}
	onLink := func(err error) {
		n.mu.Lock()
		was := n.linkErr
		n.linkErr = err
		if err == nil {
			n.linkAt = time.Now()
		}
		n.mu.Unlock()
		if err == nil && n.GW != nil {
			n.GW.Linked()
		}
		if err != nil && was == nil {
			opt.Log.Warn("control server unreachable, continuing on verified local state", "err", err)
		} else if err == nil && was != nil {
			opt.Log.Info("control server reachable again")
		}
	}
	n.Ctl.OnStore = func(id string) { n.onStore(ctx, id) }
	var wg sync.WaitGroup
	wg.Go(func() { n.Ctl.Follow(ctx, n.Ledger, opt.Log, onChange, onLink) })
	wg.Go(n.Mesh.Run)
	go n.Audit.Ship(ctx, n.Ctl.PutAudit, n.Ctl.AuditHead)
	go n.flowWriter(ctx)
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				n.saveLink()
			case <-save:
				time.Sleep(300 * time.Millisecond)
				if err := n.Ledger.Save(cache); err != nil {
					opt.Log.Warn("cannot save local state", "err", err)
				}
				n.saveLink()
			}
		}
	}()
	errc := make(chan error, 4)
	if n.GW != nil {
		wg.Go(func() {
			if err := n.GW.Run(ctx); err != nil {
				errc <- err
			}
		})
	}
	if id.Node.Kind == "human" {
		go (&gateway.ProvidedGroups{Ledger: n.Ledger, Log: opt.Log, Changed: n.Mesh.Kick}).Run(ctx)
	}
	if s := opt.SCIM; s != nil {
		s.Self, s.Key, s.Ledger, s.Audit, s.Log, s.Dir = id.Node, n.Key, n.Ledger, func(ev audit.Event) error { return n.Audit.Append(&ev) }, opt.Log, opt.Dir
		s.Put = func(ctx context.Context, e *trust.Envelope) error { _, err := n.Ctl.Put(ctx, e); return err }
		wg.Go(func() {
			if err := s.Run(ctx); err != nil {
				errc <- err
			}
		})
	}
	if n.Phone != nil {
		wg.Go(func() {
			if err := n.Phone.Run(ctx); err != nil {
				errc <- err
			}
		})
	}
	if err := n.serveLocal(ctx); err != nil {
		return err
	}
	if opt.Proxy != "" {
		if err := n.serveProxy(ctx); err != nil {
			return err
		}
	}
	if err := n.serveMetrics(ctx); err != nil {
		return err
	}
	opt.Log.Info("node is up", "name", id.Node.Name, "kind", id.Node.Kind, "ip6", id.Node.IP6, "ip4", id.Node.IP4)
	select {
	case <-ctx.Done():
	case err = <-errc:
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
	}
	if opt.Workload {
		n.leave(ctx)
	}
	return err
}

// leave hands over the last events and ends the identity.
func (n *Node) leave(ctx context.Context) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 8*time.Second)
	defer cancel()
	if err := n.Audit.Flush(ctx, n.Ctl.PutAudit); err != nil {
		n.Log.Warn("the last events didn't reach the control server", "err", err)
	}
	if err := workload.Leave(ctx, n.Ctl, n.ID.Net, n.ID.Node, n.Key); err != nil {
		n.Log.Warn("cannot end this identity now, it expires by itself", "at", n.ID.Node.NotAfter, "err", err)
		return
	}
	n.Log.Info("left the network", "name", n.ID.Node.Name)
}

// onStore notices that the servers came back from a backup, also when that
// happened while this node was off. Then the node hands them what they lack.
func (n *Node) onStore(ctx context.Context, id string) {
	p := filepath.Join(n.Opt.Dir, "store-id")
	old, _ := os.ReadFile(p)
	if string(old) == id {
		return
	}
	if len(old) == 0 {
		trust.WriteFile(p, []byte(id))
		return
	}
	n.Opt.Log.Warn("the control servers were restored from a backup, sending them what they lack")
	n.Mesh.Republish()
	n.Audit.Resend()
	if n.GW != nil {
		n.GW.Resend()
	}
	if n.ID.Node.Kind == "agent" {
		trust.WriteFile(p, []byte(id))
		return // sees only a small part, the others have it all
	}
	go func() {
		for wait := time.Second; ctx.Err() == nil; wait = min(2*wait, time.Minute) {
			time.Sleep(wait/2 + mrand.N(wait))
			c, cancel := context.WithTimeout(ctx, 5*time.Minute)
			k, err := n.Ctl.GiveBack(c, n.Ledger, n.ID.Node.ID, n.Opt.Log)
			cancel()
			if err == nil {
				n.Opt.Log.Info("the control servers have everything this node knows", "returned", k)
				trust.WriteFile(p, []byte(id))
				return
			}
			n.Opt.Log.Warn("cannot return statements yet", "err", err)
		}
	}()
}

// The time of the last contact survives restarts, otherwise restarting a
// gateway would extend how long it may run on stale state.
func (n *Node) saveLink() {
	n.mu.Lock()
	at := n.linkAt
	n.mu.Unlock()
	if !at.IsZero() {
		trust.WriteFile(filepath.Join(n.Opt.Dir, "last-link"), []byte(at.UTC().Format(time.RFC3339)))
	}
}

func (n *Node) lastLink() time.Time {
	b, _ := os.ReadFile(filepath.Join(n.Opt.Dir, "last-link"))
	t, _ := time.Parse(time.RFC3339, strings.TrimSpace(string(b)))
	return t
}

// onFlow records connection decisions of the packet filter, one event per
// distinct flow and minute. It must never block the data path.
func (n *Node) onFlow(src *trust.Node, dst netip.Addr, proto string, port uint16, ok bool, why []string) {
	who := "unknown"
	ev := audit.Event{Type: "flow", Outcome: "deny", Policies: why}
	if ok {
		ev.Outcome = "allow"
	}
	if src != nil {
		p := n.Ledger.State().Principal(src)
		who, ev.Node, ev.User = p.String(), src.ID, src.User
	}
	ev.Principal = who
	ev.Resource, ev.Action = dst.String(), fmt.Sprintf("%s/%d", proto, port)
	key := who + ev.Resource + ev.Action + ev.Outcome
	n.mu.Lock()
	if time.Since(n.flows[key]) < time.Minute {
		n.mu.Unlock()
		return
	}
	if len(n.flows) > 20000 {
		clear(n.flows)
	}
	n.flows[key] = time.Now()
	// One device that tries thousands of ports must not fill the log, which
	// everybody keeps. What isn't written is counted.
	r := n.flowRates[who+ev.Outcome]
	if r == nil {
		r = &flowRate{l: rate.NewLimiter(1, 100), ev: audit.Event{Type: "flow.more", Outcome: ev.Outcome, Principal: who, Node: ev.Node, User: ev.User}}
		n.flowRates[who+ev.Outcome] = r
	}
	if !r.l.Allow() {
		r.more++
		n.mu.Unlock()
		return
	}
	n.mu.Unlock()
	select {
	case n.flowQ <- ev:
	default:
	}
}

// flowRate limits the events about the connections of one device.
type flowRate struct {
	l    *rate.Limiter
	ev   audit.Event
	more int64 // not written since the last summary
}

// moreFlows says how many connections are missing in the log.
func (n *Node) moreFlows() (out []audit.Event) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for k, r := range n.flowRates {
		if r.more > 0 {
			ev := r.ev
			ev.Detail = map[string]string{"count": fmt.Sprint(r.more)}
			out, r.more = append(out, ev), 0
		} else if r.l.Tokens() >= 100 {
			delete(n.flowRates, k)
		}
	}
	return out
}

func (n *Node) flowWriter(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			for _, ev := range n.moreFlows() {
				n.Audit.Write(ev)
			}
		case ev := <-n.flowQ:
			n.Audit.Write(ev)
		}
	}
}
