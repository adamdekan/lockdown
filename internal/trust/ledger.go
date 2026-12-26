package trust

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/adamdekan/lockdown/internal/policy"
)

// Item is a stored statement with the revision the control server gave it.
type Item struct {
	Kind    string    `json:"kind"`
	ID      string    `json:"id"`
	Rev     int64     `json:"rev"`
	Env     *Envelope `json:"env,omitempty"`
	Deleted bool      `json:"deleted,omitempty"`
}

// Ledger folds statements into a verified State. The result depends only on
// the statements themselves, never on who delivered them.
type Ledger struct {
	Net     string
	mu      sync.Mutex
	items   map[string]map[string]*Item
	parsed  map[*Envelope]any
	engines map[string]*policy.Engine
	sigOK   map[string]bool
	state   *State
	dirty   bool
}

func NewLedger(net string) *Ledger {
	return &Ledger{Net: net, items: map[string]map[string]*Item{}, parsed: map[*Envelope]any{},
		engines: map[string]*policy.Engine{}, sigOK: map[string]bool{}, dirty: true}
}

// NetID is the hash of the genesis statement. Join tokens pin it.
func NetID(genesis *Envelope) string { return genesis.Hash()[:32] }

func (l *Ledger) signedBy(e *Envelope, key string) bool {
	h := e.Kind + e.Hash() + key
	for _, s := range e.Sigs {
		if s.Key != key {
			continue
		}
		k := h + string(s.Sig)
		ok, hit := l.sigOK[k]
		if !hit {
			ok = VerifyRaw(key, l.Net, e.Kind, e.Payload, s.Sig)
			if e.Kind != KPresence { // rewritten often, caching would grow without bound
				l.sigOK[k] = ok
			}
		}
		if ok {
			return true
		}
	}
	return false
}

func (l *Ledger) quorum(e *Envelope, a *Authority) bool {
	n := 0
	for _, k := range a.Keys() {
		if l.signedBy(e, k) {
			n++
		}
	}
	return n >= a.Threshold
}

func (l *Ledger) anyAdmin(e *Envelope, a *Authority) bool {
	return slices.ContainsFunc(a.Keys(), func(k string) bool { return l.signedBy(e, k) })
}

func Ephemeral(kind string) bool {
	switch kind {
	case KPresence, KSSO, KRequest, KSecret, KKeyOffer:
		return true
	}
	return false
}

// Put adds a statement. It is stored if well formed; whether it has any effect
// is decided when the state is folded.
func (l *Ledger) Put(it *Item) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if it.Deleted {
		if Ephemeral(it.Kind) {
			if o := l.items[it.Kind][it.ID]; o != nil {
				delete(l.parsed, o.Env)
			}
			delete(l.items[it.Kind], it.ID)
			l.dirty = true
		}
		return nil
	}
	if it.Env == nil || it.Env.Kind != it.Kind {
		return errors.New("kind mismatch")
	}
	id, err := ItemID(it.Env)
	if err != nil {
		return err
	}
	if id != it.ID {
		return fmt.Errorf("%s: id %q does not match payload %q", it.Kind, it.ID, id)
	}
	if it.Kind == KGenesis && NetID(it.Env) != l.Net {
		return errors.New("genesis does not match the pinned network")
	}
	m := l.items[it.Kind]
	if m == nil {
		m = map[string]*Item{}
		l.items[it.Kind] = m
	}
	if old := m[id]; old != nil && old.Env.Hash() != it.Env.Hash() {
		switch it.Kind {
		case KPresence, KSSO:
			if l.at(old.Env).After(l.at(it.Env)) {
				return nil
			}
		default:
			// First version wins; statements are immutable.
			return fmt.Errorf("%s %s: conflicting content", it.Kind, id)
		}
	} else if old != nil {
		have := map[string]bool{}
		for _, s := range old.Env.Sigs {
			have[s.Key] = true
		}
		if !slices.ContainsFunc(it.Env.Sigs, func(s Sig) bool { return !have[s.Key] }) {
			old.Rev = max(old.Rev, it.Rev)
			return nil
		}
		merged := *it.Env
		merged.Sigs = slices.Clone(old.Env.Sigs)
		for _, s := range it.Env.Sigs {
			if !have[s.Key] {
				merged.Sigs = append(merged.Sigs, s)
			}
		}
		// Keep the original position: uses of a delegation are counted in order.
		it = &Item{Kind: it.Kind, ID: it.ID, Rev: old.Rev, Env: &merged}
	}
	m[id] = it
	l.dirty = true
	return nil
}

func (l *Ledger) at(e *Envelope) time.Time {
	var p struct {
		At time.Time `json:"at"`
	}
	json.Unmarshal(e.Payload, &p)
	return p.At
}

// Get returns a stored statement.
func (l *Ledger) Get(kind, id string) *Item {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.items[kind][id]
}

// All returns the stored statements of a kind in revision order.
func (l *Ledger) All(kind string) []*Item {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.sorted(kind)
}

func (l *Ledger) sorted(kind string) []*Item {
	out := make([]*Item, 0, len(l.items[kind]))
	for _, it := range l.items[kind] {
		out = append(out, it)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Rev != out[j].Rev {
			return out[i].Rev < out[j].Rev
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func parsed[T any](l *Ledger, e *Envelope) *T {
	if v, ok := l.parsed[e]; ok {
		t, _ := v.(*T)
		return t
	}
	v, err := decode[T](e)
	if err != nil {
		v = nil
	}
	l.parsed[e] = v
	return v
}

// State is an immutable verified view of the network.
type State struct {
	Net         string
	Authority   *Authority
	AuthHash    string
	EverAdmin   []string
	Policy      *policy.Doc
	PolicyHash  string
	Engine      *policy.Engine
	Delegations map[string]*Delegation
	Nodes       map[string]*Node // cryptographically valid, check Live before trusting
	Dead        map[string]string
	Secrets     map[string][]*Secret // newest first
	Requests    map[string]*Request
	ReqHash     map[string]string
	Approvals   map[string][]*Approval // by request
	Tasks       map[string]*Task
	Presence    map[string]*Presence
	SSO         map[string]*SSO
	KeyOffers   []*KeyOffer
	byWG        map[string]*Node
	byIP        map[netip.Addr]*Node
	byName      map[string]*Node
	Problems    []string
}

func (l *Ledger) State() *State {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.dirty || l.state == nil {
		l.state = l.fold()
		l.dirty = false
	}
	return l.state
}

func (l *Ledger) fold() *State {
	s := &State{Net: l.Net, Delegations: map[string]*Delegation{}, Nodes: map[string]*Node{}, Dead: map[string]string{},
		Secrets: map[string][]*Secret{}, Requests: map[string]*Request{}, ReqHash: map[string]string{},
		Approvals: map[string][]*Approval{}, Tasks: map[string]*Task{}, Presence: map[string]*Presence{}, SSO: map[string]*SSO{},
		byWG: map[string]*Node{}, byIP: map[netip.Addr]*Node{}, byName: map[string]*Node{}}
	prob := func(f string, a ...any) { s.Problems = append(s.Problems, fmt.Sprintf(f, a...)) }

	// Authority chain.
	g := l.items[KGenesis]["0"]
	if g == nil {
		return s
	}
	a := parsed[Authority](l, g.Env)
	if a == nil || a.Epoch != 0 || a.check() != nil || !l.quorum(g.Env, a) {
		prob("invalid genesis")
		return s
	}
	s.Authority, s.AuthHash, s.EverAdmin = a, g.Env.Hash(), a.Keys()
	for {
		it := l.items[KAuthority][fmt.Sprintf("%010d", s.Authority.Epoch+1)]
		if it == nil {
			break
		}
		n := parsed[Authority](l, it.Env)
		if n == nil || n.Prev != s.AuthHash || n.check() != nil || !l.quorum(it.Env, s.Authority) {
			prob("authority epoch %d rejected", s.Authority.Epoch+1)
			break
		}
		s.Authority, s.AuthHash = n, it.Env.Hash()
		s.EverAdmin = append(s.EverAdmin, n.Keys()...)
	}
	auth := s.Authority

	// Policy: highest epoch with a quorum of the current admins.
	pol := l.sorted(KPolicy)
	sort.Slice(pol, func(i, j int) bool { return pol[i].ID > pol[j].ID })
	for _, it := range pol {
		if !l.quorum(it.Env, auth) {
			continue // may still be collecting signatures
		}
		h := it.Env.Hash()
		en := l.engines[h]
		if en == nil {
			d, err := policy.ParseJSON(it.Env.Payload)
			if err == nil {
				err = d.Normalize()
			}
			if err == nil {
				en, err = policy.Compile(d)
			}
			if err != nil {
				prob("policy %s: %v", it.ID, err)
				continue
			}
			l.engines[h] = en
		}
		s.Policy, s.Engine, s.PolicyHash = en.Doc, en, h
		break
	}

	for _, it := range l.sorted(KDelegation) {
		d := parsed[Delegation](l, it.Env)
		if d == nil {
			continue
		}
		ok := l.anyAdmin(it.Env, auth)
		if d.Kind == "gateway" || d.Kind == "relay" {
			ok = l.quorum(it.Env, auth) // these see secrets or traffic metadata
		}
		if !ok {
			prob("delegation %s: not signed by enough current admins", d.ID)
			continue
		}
		s.Delegations[d.ID] = d
	}

	// Nodes.
	uses := map[string]int{}
	var order []*Node
	for _, it := range l.sorted(KNode) {
		n := parsed[Node](l, it.Env)
		if n == nil {
			continue
		}
		d := s.Delegations[n.Delegation]
		if d == nil {
			prob("node %s: unknown delegation", n.ID)
			continue
		}
		if !l.signedBy(it.Env, d.Key) || !l.signedBy(it.Env, n.SignKey) {
			prob("node %s: bad signature", n.ID)
			continue
		}
		if err := checkNode(l.Net, n, d); err != nil {
			prob("node %s: %v", n.ID, err)
			continue
		}
		uses[d.ID]++
		if d.MaxUses > 0 && uses[d.ID] > d.MaxUses {
			prob("node %s: join token used too often", n.ID)
			continue
		}
		s.Nodes[n.ID] = n
		order = append(order, n)
	}

	// Revocations are fail-safe: any past or present admin, the owner of the
	// node, or the sponsor of an agent can withdraw trust. Nobody can restore it.
	for _, it := range l.sorted(KRevoke) {
		r := parsed[Revocation](l, it.Env)
		if r == nil {
			continue
		}
		admin := slices.ContainsFunc(s.EverAdmin, func(k string) bool { return l.signedBy(it.Env, k) })
		by := ""
		if !admin {
			for _, n := range s.Nodes {
				if n.ApproveKey != "" && l.signedBy(it.Env, n.ApproveKey) {
					by = n.User
				}
			}
			if by == "" && (r.Kind == "agent" || r.Kind == "task") {
				by = l.phoneEver(s, it.Env, r.Key)
			}
		}
		if !admin && by == "" {
			continue
		}
		why := "revoked: " + r.Reason
		for id, n := range s.Nodes {
			if !admin && n.User != by {
				continue
			}
			if (r.Kind == "node" && id == r.Target) ||
				(r.Kind == "agent" && n.Kind == "agent" && n.Name == r.Target && !n.NotBefore.After(r.At)) ||
				(r.Kind == "user" && n.User != "" && strings.EqualFold(n.User, r.Target) && !n.NotBefore.After(r.At)) ||
				(r.Kind == "delegation" && n.Delegation == r.Target) {
				s.Dead["node/"+id] = why
			}
		}
		switch r.Kind {
		case "delegation":
			if admin {
				s.Dead["delegation/"+r.Target] = why
			}
		case "task", "approval":
			// Resolved below once owners are known.
			s.Dead[r.Kind+"/"+r.Target+"/"+by] = why
		}
	}
	now := time.Now()
	for _, n := range order {
		if s.Live(n, now) != nil {
			continue
		}
		// WireGuard public keys are public, so the first enrollment owns one.
		if s.byWG[n.WGKey] != nil {
			prob("node %s: wireguard key already in use", n.ID)
			s.Dead["node/"+n.ID] = "duplicate wireguard key"
			continue
		}
		s.byWG[n.WGKey] = n
		// Two live claims on one name or address mean someone is cheating or
		// something broke. Neither gets it.
		if o, dup := s.byName[n.Name]; dup {
			prob("name %q claimed by several nodes, disabled", n.Name)
			if o != nil {
				s.byName[n.Name] = nil
			}
		} else {
			s.byName[n.Name] = n
		}
		for _, ip := range []netip.Addr{n.IP4, n.IP6} {
			if _, dup := s.byIP[ip]; dup {
				prob("address %s claimed by several nodes, disabled", ip)
				s.byIP[ip] = nil
			} else {
				s.byIP[ip] = n
			}
		}
	}

	for _, it := range l.sorted(KSecret) {
		sec := parsed[Secret](l, it.Env)
		if sec == nil || s.Policy == nil {
			continue
		}
		decl := s.Policy.Secret(sec.Name)
		if decl == nil {
			continue
		}
		ok := slices.Contains(auth.Keys(), sec.By) && l.signedBy(it.Env, sec.By)
		if n := s.Nodes[sec.By]; !ok && n != nil && n.Kind == "gateway" && n.HasTag(decl.Gateway) && l.signedBy(it.Env, n.SignKey) {
			ok = true
			for _, rv := range l.items[KRevoke] {
				if r := parsed[Revocation](l, rv.Env); r != nil && s.Dead["node/"+n.ID] != "" && sec.Created.After(r.At) &&
					(r.Target == n.ID || r.Target == n.Delegation) {
					ok = false
				}
			}
		}
		if !ok {
			prob("secret %s: not signed by an admin or its gateway", it.ID)
			continue
		}
		s.Secrets[sec.Name] = append(s.Secrets[sec.Name], sec)
	}
	for _, v := range s.Secrets {
		sort.Slice(v, func(i, j int) bool { return v[i].Version > v[j].Version })
	}

	for _, it := range l.sorted(KRequest) {
		r := parsed[Request](l, it.Env)
		if r == nil || s.Nodes[r.Node] == nil {
			continue
		}
		signer := s.Nodes[r.Node]
		if r.Via != "" {
			signer = s.Nodes[r.Via]
			if signer == nil || signer.Kind != "gateway" {
				continue
			}
		}
		if l.signedBy(it.Env, signer.SignKey) {
			s.Requests[r.ID], s.ReqHash[r.ID] = r, it.Env.Hash()
		}
	}
	for _, it := range l.sorted(KApproval) {
		ap := parsed[Approval](l, it.Env)
		if ap == nil || s.ReqHash[ap.Request] == "" || s.ReqHash[ap.Request] != ap.RequestHash {
			continue
		}
		if ap.Key != "" {
			if k := l.phone(s, it.Env, ap.Key); k != nil && ap.Node == "" && s.Dead["approval/"+ap.ID+"/"] == "" && s.Dead["approval/"+ap.ID+"/"+k.User] == "" {
				s.Approvals[ap.Request] = append(s.Approvals[ap.Request], ap)
			}
			continue
		}
		n := s.Nodes[ap.Node]
		if n == nil || n.Kind != "human" || n.ApproveKey == "" || !l.signedBy(it.Env, n.ApproveKey) || ap.Approve && !l.touched(s, it.Env, n.User) {
			continue
		}
		if s.Dead["approval/"+ap.ID+"/"] != "" || s.Dead["approval/"+ap.ID+"/"+n.User] != "" {
			continue
		}
		s.Approvals[ap.Request] = append(s.Approvals[ap.Request], ap)
	}
	for _, it := range l.sorted(KTask) {
		t := parsed[Task](l, it.Env)
		if t == nil {
			continue
		}
		n := s.Nodes[t.Node]
		if n == nil || n.Kind != "human" || n.ApproveKey == "" || !l.signedBy(it.Env, n.ApproveKey) || !l.touched(s, it.Env, n.User) {
			continue
		}
		if s.Dead["task/"+t.ID+"/"] != "" || s.Dead["task/"+t.ID+"/"+n.User] != "" {
			continue
		}
		s.Tasks[t.ID] = t
	}
	for id, it := range l.items[KPresence] {
		n := s.Nodes[id]
		if n == nil || !l.signedBy(it.Env, n.SignKey) {
			continue
		}
		if p, err := decode[Presence](it.Env); err == nil {
			s.Presence[id] = p
		}
	}
	for _, it := range l.sorted(KKeyOffer) {
		o := parsed[KeyOffer](l, it.Env)
		if o == nil {
			continue
		}
		n := s.Nodes[o.Node]
		if n != nil && n.Kind == "human" && n.ApproveKey != "" && l.signedBy(it.Env, n.ApproveKey) && strings.EqualFold(o.Key.User, n.User) && o.Key.Check() == nil {
			s.KeyOffers = append(s.KeyOffers, o)
		}
	}
	for id, it := range l.items[KSSO] {
		n := s.Nodes[id]
		if n == nil || !l.signedBy(it.Env, n.SignKey) {
			continue
		}
		if p := parsed[SSO](l, it.Env); p != nil {
			s.SSO[id] = p
		}
	}
	return s
}

func checkNode(net string, n *Node, d *Delegation) error {
	switch {
	case n.ID != NodeID(n.SignKey):
		return errors.New("id does not match key")
	case n.IP6 != NodeIP6(net, n.ID):
		return errors.New("address does not match key")
	case !Range4.Contains(n.IP4) || policy.VIPRange4.Contains(n.IP4) || n.IP4 == DNSAddr:
		return errors.New("address out of range")
	case n.Kind != d.Kind || !strings.EqualFold(n.User, d.User) || !slices.Equal(n.Tags, d.Tags):
		return errors.New("claims exceed the join token")
	case !policy.ValidName(n.Name) || !d.NameOK(n.Name):
		return errors.New("name not allowed")
	case n.NotBefore.Before(d.NotBefore.Add(-time.Minute)) || n.NotBefore.After(d.NotAfter):
		return errors.New("enrolled outside the token's validity")
	case d.NodeTTL <= 0 || n.NotAfter.After(n.NotBefore.Add(d.NodeTTL)):
		return errors.New("lifetime exceeds the join token")
	case (n.Kind == "human" || n.Kind == "agent") && n.User == "":
		return errors.New("no accountable user")
	}
	if b, err := b64.DecodeString(n.WGKey); err != nil || len(b) != 32 {
		return errors.New("bad wireguard key")
	}
	return nil
}

// Live returns nil when a node may be trusted right now.
func (s *State) Live(n *Node, now time.Time) error {
	if n == nil {
		return errors.New("unknown node")
	}
	if w := s.Dead["node/"+n.ID]; w != "" {
		return errors.New(w)
	}
	if now.Before(n.NotBefore.Add(-2 * time.Minute)) {
		return errors.New("not valid yet")
	}
	if now.After(n.NotAfter) {
		return errors.New("expired")
	}
	return nil
}

func (s *State) live(n *Node) *Node {
	if n == nil || s.Live(n, time.Now()) != nil {
		return nil
	}
	return n
}

func (s *State) ByIP(a netip.Addr) *Node  { return s.live(s.byIP[a.Unmap()]) }
func (s *State) ByWG(k string) *Node      { return s.live(s.byWG[k]) }
func (s *State) ByName(n string) *Node    { return s.live(s.byName[strings.ToLower(n)]) }
func (s *State) UsableIP4(n *Node) bool   { return s.byIP[n.IP4] == n }
func (s *State) LiveNode(id string) *Node { return s.live(s.Nodes[id]) }

// Gateways returns the live gateways that carry a tag, in a stable order.
func (s *State) Gateways(tag string) []*Node {
	var out []*Node
	for _, n := range s.Nodes {
		if n.Kind == "gateway" && n.HasTag(tag) && s.live(n) != nil {
			out = append(out, n)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (s *State) Principal(n *Node) policy.Principal {
	k := n.Kind
	if k != "human" && k != "agent" {
		k = "service"
	}
	return policy.Principal{Kind: k, Name: n.Name, User: strings.ToLower(n.User), Tags: n.Tags}
}

// ActiveSecret is the newest usable version.
func (s *State) ActiveSecret(name string) *Secret {
	for _, v := range s.Secrets[name] {
		if v.State == "active" {
			return v
		}
	}
	return nil
}

// ActiveTask finds a live mandate that covers the resource.
func (s *State) ActiveTask(agent *Node, resource string, now time.Time) *Task {
	var best *Task
	for _, t := range s.Tasks {
		sp := s.LiveNode(t.Node)
		if t.Agent != agent.Name || sp == nil || !strings.EqualFold(sp.User, agent.User) {
			continue
		}
		if now.After(t.NotAfter) || now.Before(t.Created.Add(-2*time.Minute)) || t.NotAfter.Sub(t.Created) > 24*time.Hour {
			continue
		}
		if t.Created.Before(agent.NotBefore.Add(-2 * time.Minute)) {
			continue // written for an earlier holder of the name
		}
		if slices.Contains(t.Resources, resource) && (best == nil || t.NotAfter.After(best.NotAfter)) {
			best = t
		}
	}
	return best
}

// SealRequest encrypts the request text to everyone who may approve it, plus
// the requester.
func (s *State) SealRequest(r *Request, t RequestText) error {
	res := s.Policy.Resource(r.Resource)
	req := s.Nodes[r.Node]
	if res == nil || req == nil {
		return errors.New("unknown resource or requester")
	}
	to := []string{req.Recipient}
	for _, n := range s.Nodes {
		if s.live(n) == nil || n.ID == req.ID {
			continue
		}
		// The gateway shows it on the approver's phone, where that is set up.
		page := n.Kind == "gateway" && n.HasTag(res.Gateway) && slices.ContainsFunc(s.Policy.Phones, func(p policy.Phone) bool { return p.Gateway == res.Gateway })
		if page || s.mayApprove(r, n) == nil {
			to = append(to, n.Recipient)
		}
	}
	b, _ := json.Marshal(t)
	var err error
	r.Sealed, err = Seal(b, to)
	return err
}

// Grant is an approval in force.
type Grant struct {
	Request   string
	Approvers []string
	Until     time.Time
}

// ApproverOK applies the separation of duties rules.
func (s *State) ApproverOK(r *Request, approver *Node) error {
	if err := s.mayApprove(r, approver); err != nil {
		return err
	}
	if s.Policy.Resource(r.Resource).Approval.SecurityKey && len(s.Policy.KeysOf(approver.User)) == 0 {
		return errors.New("approvals here need a security key, and you have none in the policy")
	}
	return nil
}

func (s *State) mayApprove(r *Request, approver *Node) error {
	res := s.Policy.Resource(r.Resource)
	req := s.Nodes[r.Node]
	switch {
	case res == nil || req == nil:
		return errors.New("unknown resource or requester")
	case approver == nil || approver.Kind != "human":
		return errors.New("only a human can approve")
	case !s.Policy.InGroup(approver.User, res.Approval.By):
		return errors.New("not an approver for this resource")
	case strings.EqualFold(approver.User, req.User) && req.Kind != "agent":
		return errors.New("you cannot approve your own request")
	case strings.EqualFold(approver.User, req.User) && res.Approval.NoSponsor:
		return errors.New("the sponsor cannot approve its own agent here")
	}
	return nil
}

// Granted looks for enough distinct approvals for this exact access.
func (s *State) Granted(node *Node, resource, action, op string, now time.Time) *Grant {
	if s.Policy == nil {
		return nil
	}
	res := s.Policy.Resource(resource)
	if res == nil {
		return nil
	}
	var best *Grant
	for id, r := range s.Requests {
		if r.Node != node.ID || r.Resource != resource || r.Action != action || r.Op != op {
			continue
		}
		if res.Approval.PerRequest && r.Op == "" {
			continue
		}
		g := &Grant{Request: id}
		denied := false
		for _, ap := range s.Approvals[id] {
			n := s.Decider(r, ap)
			if n == nil {
				continue
			}
			if !ap.Approve {
				denied = true
				break
			}
			until := ap.Created.Add(min(r.Window, res.Approval.MaxWindow.D()))
			if ap.NotAfter.Before(until) {
				until = ap.NotAfter
			}
			if now.After(until) || now.Before(ap.Created.Add(-2*time.Minute)) || slices.Contains(g.Approvers, strings.ToLower(n.User)) {
				continue
			}
			g.Approvers = append(g.Approvers, strings.ToLower(n.User))
			if g.Until.IsZero() || until.Before(g.Until) {
				g.Until = until
			}
		}
		if !denied && len(g.Approvers) >= res.Approval.Count && (best == nil || g.Until.After(best.Until)) {
			best = g
		}
	}
	return best
}

// Check decides whether the control server should accept a new statement. It is
// hygiene, not security: nodes fold and verify everything again themselves.
func (l *Ledger) Check(e *Envelope) error {
	id, err := ItemID(e)
	if err != nil {
		return err
	}
	st := l.State()
	l.mu.Lock()
	defer l.mu.Unlock()
	if old := l.items[e.Kind][id]; old != nil && old.Env.Hash() != e.Hash() && e.Kind != KPresence && e.Kind != KSSO {
		return fmt.Errorf("%s %s already exists", e.Kind, id)
	}
	if st.Authority == nil {
		return errors.New("network not initialized")
	}
	now := time.Now()
	bad := errors.New("signature does not authorize this statement")
	switch e.Kind {
	case KGenesis:
		return errors.New("genesis is fixed")
	case KAuthority, KPolicy:
		if !l.anyAdmin(e, st.Authority) {
			return bad
		}
		if e.Kind == KPolicy {
			d, err := policy.ParseJSON(e.Payload)
			if err != nil {
				return err
			}
			if err := d.Normalize(); err != nil {
				return err
			}
			en, err := policy.Compile(d)
			if err != nil {
				return err
			}
			return en.RunTests()
		}
	case KDelegation:
		if !l.anyAdmin(e, st.Authority) {
			return bad
		}
	case KNode:
		n, err := decode[Node](e)
		if err != nil {
			return err
		}
		d := st.Delegations[n.Delegation]
		if d == nil || st.Dead["delegation/"+n.Delegation] != "" || now.After(d.NotAfter) {
			return errors.New("join token is unknown, revoked or expired")
		}
		if !l.signedBy(e, d.Key) || !l.signedBy(e, n.SignKey) {
			return bad
		}
		if err := checkNode(l.Net, n, d); err != nil {
			return err
		}
		used := 0
		for _, it := range l.items[KNode] {
			if o := parsed[Node](l, it.Env); o != nil && o.Delegation == d.ID && o.ID != n.ID {
				used++
			}
		}
		if d.MaxUses > 0 && used >= d.MaxUses {
			return errors.New("join token has been used up")
		}
		for _, o := range st.Nodes {
			if o.ID == n.ID || st.Live(o, now) != nil {
				continue
			}
			if o.Name == n.Name {
				return fmt.Errorf("name %q is in use", n.Name)
			}
			if o.IP4 == n.IP4 {
				return errors.New("address in use")
			}
			if o.WGKey == n.WGKey {
				return errors.New("key in use")
			}
		}
	case KRevoke:
		if l.anyAdmin(e, st.Authority) {
			return nil
		}
		for _, n := range st.Nodes {
			if n.ApproveKey != "" && st.Live(n, now) == nil && l.signedBy(e, n.ApproveKey) {
				return nil
			}
		}
		if r, err := decode[Revocation](e); err == nil && l.phoneEver(st, e, r.Key) != "" {
			return nil
		}
		return bad
	default:
		if len(e.Sigs) == 0 {
			return bad
		}
		if e.Kind == KApproval {
			if a, err := decode[Approval](e); err == nil && l.phone(st, e, a.Key) != nil {
				return nil
			}
		}
		// The remaining kinds are signed by a live node or by an admin.
		if l.anyAdmin(e, st.Authority) {
			return nil
		}
		for _, n := range st.Nodes {
			if (e.Sigs[0].Key == n.SignKey || e.Sigs[0].Key == n.ApproveKey) && st.Live(n, now) == nil && l.signedBy(e, e.Sigs[0].Key) {
				return nil
			}
		}
		return bad
	}
	return nil
}

// Save and Load keep a local copy so a node can restart while every control
// server is down, and so that nothing it has seen can be rolled back.
func (l *Ledger) Save(path string) error {
	l.mu.Lock()
	var all []*Item
	for k := range l.items {
		all = append(all, l.sorted(k)...)
	}
	l.mu.Unlock()
	b, err := json.Marshal(all)
	if err != nil {
		return err
	}
	return WriteFile(path, b)
}

func (l *Ledger) Load(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var all []*Item
	if err := json.Unmarshal(b, &all); err != nil {
		return err
	}
	for _, it := range all {
		if err := l.Put(it); err != nil {
			return err
		}
	}
	return nil
}
