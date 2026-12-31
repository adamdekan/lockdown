package trust

import (
	"bytes"
	"cmp"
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

	"filippo.io/age"
	"github.com/adamdekan/lockdown/internal/policy"
)

// Item is a stored statement with the revision the control server gave it.
type Item struct {
	Kind    string    `json:"kind"`
	ID      string    `json:"id"`
	Rev     int64     `json:"rev"`
	Env     *Envelope `json:"env,omitempty"`
	Deleted bool      `json:"deleted,omitempty"`
	Seen    int64     `json:"seen,omitempty"` // the order in which this ledger learned of it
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
	sigMax  int  // of those in sigOK
	trial   bool // a statement is only being looked at, so nothing about it is kept
	state   *State
	dirty   bool
	groups  map[string][]string
	seen    int64
}

// SetGroups adds what this node has verified itself about the groups of people
// at the identity provider: lower case user, then groups of the policy.
func (l *Ledger) SetGroups(g map[string][]string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.groups, l.dirty = g, true
}

func NewLedger(net string) *Ledger {
	return &Ledger{Net: net, items: map[string]map[string]*Item{}, parsed: map[*Envelope]any{},
		engines: map[string]*policy.Engine{}, sigOK: map[string]bool{}, dirty: true}
}

// NetID is the hash of the genesis statement. Join tokens pin it.
func NetID(genesis *Envelope) string { return genesis.Hash()[:32] }

func (l *Ledger) signedBy(e *Envelope, key string) bool {
	return slices.ContainsFunc(e.Sigs, func(s Sig) bool { return s.Key == key && l.verified(e, s) })
}

func (l *Ledger) verified(e *Envelope, s Sig) bool {
	k := e.Kind + e.Hash() + s.Key + string(s.Sig)
	ok, hit := l.sigOK[k]
	if !hit {
		ok = VerifyRaw(s.Key, l.Net, e.Kind, e.Payload, s.Sig)
		if ok && !l.trial && e.Kind != KPresence && e.Kind != KSSO { // rewritten often, caching would grow without bound
			if len(l.sigOK) >= max(l.sigMax, 50000) { // most are of statements that are gone
				n := 0
				for _, m := range l.items {
					n += len(m)
				}
				clear(l.sigOK)
				l.sigMax = 8 * n
			}
			l.sigOK[k] = true
		}
	}
	return ok
}

func (l *Ledger) quorum(e *Envelope, a *Authority) bool {
	n := 0
	for _, k := range a.Keys() {
		if l.byAdmin(e, a, k) {
			n++
		}
	}
	return n >= a.Threshold
}

func (l *Ledger) anyAdmin(e *Envelope, a *Authority) bool {
	return slices.ContainsFunc(a.Keys(), func(k string) bool { return l.byAdmin(e, a, k) })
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
	if e := it.Env; e != nil {
		defer func() {
			if o := l.items[e.Kind][it.ID]; o == nil || o.Env != e {
				delete(l.parsed, e)
			}
		}()
	}
	if it.Deleted {
		if Ephemeral(it.Kind) || l.longGone(it) {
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
	if (it.Kind == KPresence || it.Kind == KSSO) && !l.ownNews(id, it.Env) {
		return fmt.Errorf("%s %s: not signed by the node itself", it.Kind, id)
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
			delete(l.parsed, old.Env)
		default:
			// Statements are immutable, so the first version wins. But whoever
			// delivers them must not be able to block a real one by sending
			// something else under its id first.
			st := l.current()
			was, _ := l.standing(st, old.Env)
			is, _ := l.standing(st, it.Env)
			if is <= was {
				return fmt.Errorf("%s %s: conflicting content", it.Kind, id)
			}
			delete(l.parsed, old.Env)
		}
	} else if old != nil {
		merged := *it.Env
		merged.Sigs = slices.Clone(old.Env.Sigs)
		for _, s := range it.Env.Sigs {
			if !slices.ContainsFunc(merged.Sigs, func(o Sig) bool { return sameSig(o, s) }) && l.sound(it.Env, s) {
				merged.Sigs = append(merged.Sigs, s)
			}
		}
		merged.Sigs = l.trim(&merged)
		delete(l.parsed, &merged)
		if slices.EqualFunc(merged.Sigs, old.Env.Sigs, sameSig) {
			old.Rev = max(old.Rev, it.Rev)
			return nil
		}
		// Keep the original position: uses of a delegation are counted in order.
		delete(l.parsed, old.Env)
		it = &Item{Kind: it.Kind, ID: it.ID, Rev: old.Rev, Seen: old.Seen, Env: &merged}
	} else if slices.ContainsFunc(it.Env.Sigs, func(s Sig) bool { return !l.sound(it.Env, s) }) || len(it.Env.Sigs) > maxSigs {
		// A bad signature under a real key would hide the good one later.
		clean := *it.Env
		clean.Sigs = nil
		for _, s := range it.Env.Sigs {
			if !slices.ContainsFunc(clean.Sigs, func(o Sig) bool { return sameSig(o, s) }) && l.sound(it.Env, s) {
				clean.Sigs = append(clean.Sigs, s)
			}
		}
		clean.Sigs = l.trim(&clean)
		it = &Item{Kind: it.Kind, ID: it.ID, Rev: it.Rev, Seen: it.Seen, Env: &clean}
	}
	if it.Seen == 0 {
		it.Seen = l.seen + 1
	}
	l.seen = max(l.seen, it.Seen)
	m[id] = it
	l.dirty = true
	return nil
}

// longGone tells whether a statement is only about a job whose identity has
// expired. No server may make a node forget anything else, least of all that
// an identity was withdrawn.
func (l *Ledger) longGone(it *Item) bool {
	o := l.items[it.Kind][it.ID]
	if o == nil {
		return false
	}
	id := it.ID
	if it.Kind == KRevoke {
		r := parsed[Revocation](l, o.Env)
		if r == nil || r.Kind != "node" {
			return false
		}
		id = r.Target
	} else if it.Kind != KNode {
		return false
	}
	s := l.current()
	n := s.Nodes[id]
	if n == nil { // the node went first, and without it a revocation has no effect
		return it.Kind == KRevoke && l.items[KNode][id] == nil
	}
	return s.Delegations[n.Delegation].Ephemeral() && time.Since(n.NotAfter) > 24*time.Hour
}

const (
	maxSigs = 64
	// MaxSent is how many signatures somebody may hand to a control server with
	// one statement. Each has to be verified.
	MaxSent  = 2 * maxSigs
	maxAhead = 10 * time.Minute
	// maxWindow is how long an approval can be asked for, unless the policy says more.
	maxWindow = 30 * 24 * time.Hour
	// MaxOpenRequests keeps one node from burying the approvers.
	MaxOpenRequests = 30
)

// sound drops signatures that are plainly wrong. Those of security keys need
// the policy and are judged when the state is folded.
func (l *Ledger) sound(e *Envelope, s Sig) bool {
	return e.Kind == KPresence || strings.HasPrefix(s.Key, hwPrefix) || l.verified(e, s)
}

// sameSig tells whether two signatures say the same. One of each key is enough,
// except for security keys, whose signatures can't be judged alone.
func sameSig(a, b Sig) bool {
	return a.Key == b.Key && (!strings.HasPrefix(a.Key, hwPrefix) || bytes.Equal(a.Sig, b.Sig))
}

// trim keeps the signatures of a statement few. Anybody can make keys and sign
// with them, so those that can matter stay first.
func (l *Ledger) trim(e *Envelope) []Sig {
	if len(e.Sigs) <= maxSigs {
		return e.Sigs
	}
	w := make(map[string]int, len(e.Sigs))
	st := l.current()
	for _, s := range e.Sigs {
		k := s.Key + string(s.Sig)
		if w[k] = l.weight(st, e, s.Key); strings.HasPrefix(s.Key, hwPrefix) && w[k] > 1 && !l.touchedBy(st, e, s) {
			w[k] = 0
		}
	}
	out := slices.Clone(e.Sigs)
	slices.SortStableFunc(out, func(a, b Sig) int { return w[b.Key+string(b.Sig)] - w[a.Key+string(a.Sig)] })
	return out[:maxSigs]
}

// weight tells how much a signature of this key can matter for a statement: 0
// for a key that nobody knows, 3 for those that statements of its kind need.
func (l *Ledger) weight(st *State, e *Envelope, key string) int {
	if slices.Contains(st.EverAdmin, key) {
		return 3
	}
	if e.Kind == KNode {
		if n := parsed[Node](l, e); n != nil && (key == n.SignKey || st.Delegations[n.Delegation] != nil && key == st.Delegations[n.Delegation].Key) {
			return 3
		}
	}
	if id, ok := strings.CutPrefix(key, hwPrefix); ok {
		if len(st.hwKeys(id)) > 0 {
			return 2
		}
		return 1
	}
	for _, n := range st.Nodes {
		if key == n.SignKey || key == n.ApproveKey {
			return 2
		}
	}
	for _, d := range st.Delegations {
		if key == d.Key { // it ends the identity of a job
			return 2
		}
	}
	return 0
}

// hwKeys finds the security keys and phones with this id.
func (s *State) hwKeys(id string) (out []policy.SecurityKey) {
	is := func(k policy.SecurityKey) bool { return k.ID == id }
	if s.Authority != nil {
		for _, a := range s.Authority.Admins {
			if i := slices.IndexFunc(a.SecurityKeys, is); i >= 0 {
				out = append(out, a.SecurityKeys[i])
			}
		}
	}
	if s.Policy != nil {
		if i := slices.IndexFunc(s.Policy.SecurityKeys, is); i >= 0 {
			out = append(out, s.Policy.SecurityKeys[i])
		}
	}
	return out
}

func (l *Ledger) touchedBy(st *State, e *Envelope, s Sig) bool {
	one := *e
	one.Sigs = []Sig{s}
	keys := st.hwKeys(strings.TrimPrefix(s.Key, hwPrefix))
	return one.Touched(l.Net, keys) || one.touchedHard(l.Net, keys)
}

// Matters tells whether a signature of this key can have any effect on this
// statement. The server stores no others.
func (l *Ledger) Matters(e *Envelope, key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.weight(l.current(), e, key) > 1
}

// ownNews tells whether a node reports about itself. Its id is the hash of the
// signing key, so this needs no other statement.
func (l *Ledger) ownNews(id string, e *Envelope) bool {
	return slices.ContainsFunc(e.Sigs, func(s Sig) bool { return NodeID(s.Key) == id && l.verified(e, s) })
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
	Net        string
	Authority  *Authority
	AuthHash   string
	EverAdmin  []string
	chain      map[string]bool // hashes of the accepted authority statements
	Policy     *policy.Doc
	PolicyHash string
	Engine     *policy.Engine
	// Unread says why the newest rules that enough admins signed can't be read
	// here, usually because this version is too old for them. Policy is then the
	// one before. It still helps to reach the others, but it gives no access.
	Unread      string
	Groups      map[string][]string // from the identity provider, see SetGroups
	addrs       Addrs
	SignInAfter map[string]time.Time // logins of this user up to then no longer count
	Delegations map[string]*Delegation
	Nodes       map[string]*Node // cryptographically valid, check Live before trusting
	Dead        map[string]string
	Secrets     map[string][]*Secret // newest first
	Requests    map[string]*Request
	ReqHash     map[string]string
	Approvals   map[string][]*Approval // by request
	Tasks       map[string]*Task
	Withdrawn   []*Task // ended by a person before their time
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
	return l.current()
}

func (l *Ledger) current() *State {
	if l.dirty || l.state == nil {
		l.state = l.fold()
		l.dirty = false
	}
	return l.state
}

func (l *Ledger) fold() *State {
	s := &State{Net: l.Net, Groups: l.groups, SignInAfter: map[string]time.Time{}, Delegations: map[string]*Delegation{}, Nodes: map[string]*Node{}, Dead: map[string]string{},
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
	if s.addrs, _ = ParseRange(a.Range4); !s.addrs.Range.IsValid() {
		prob("invalid address range")
		return s
	}
	s.Authority, s.AuthHash, s.EverAdmin = a, g.Env.Hash(), a.Keys()
	s.chain = map[string]bool{s.AuthHash: true}
	for {
		it := l.items[KAuthority][fmt.Sprintf("%010d", s.Authority.Epoch+1)]
		if it == nil {
			break
		}
		n := parsed[Authority](l, it.Env)
		if (n == nil || n.Needs > policy.Format) && l.quorum(it.Env, s.Authority) {
			n = nil
			s.Unread = fmt.Sprintf("authority epoch %d can't be read", s.Authority.Epoch+1)
		}
		if n == nil || n.Prev != s.AuthHash || n.check() != nil || !l.quorum(it.Env, s.Authority) {
			prob("authority epoch %d rejected", s.Authority.Epoch+1)
			break
		}
		s.Authority, s.AuthHash = n, it.Env.Hash()
		s.chain[s.AuthHash] = true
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
				why := fmt.Sprintf("policy %s can't be read by this version of Lockdown: %v", strings.TrimLeft(it.ID, "0"), err)
				if s.Unread == "" {
					s.Unread = why
				}
				prob("%s", why)
				continue
			}
			l.engines[h] = en
		}
		s.Policy, s.Engine, s.PolicyHash = en.Doc, en, h
		break
	}
	if s.Unread == "" && auth.PolicyMin > 0 && (s.Policy == nil || s.Policy.Epoch < auth.PolicyMin) {
		// Older rules may still carry enough signatures. Whoever delivers the
		// statements must not get them back by leaving out the newer ones.
		s.Unread = fmt.Sprintf("policy %d or a newer one is missing here, or the admins of today haven't signed it yet", auth.PolicyMin)
	}
	if s.Unread != "" && s.Policy != nil {
		s.Engine = policy.Closed(s.Policy)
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
	// By the order in which they came to this ledger and not by the numbers of
	// the server, or a server could count a used token for somebody else.
	nodes := l.sorted(KNode)
	slices.SortStableFunc(nodes, func(a, b *Item) int { return cmp.Compare(a.Seen, b.Seen) })
	for _, it := range nodes {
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
		if err := checkNode(l.Net, s.addrs, n, d); err != nil {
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
		admin := l.anyAdminKey(it.Env, s.EverAdmin)
		if !admin && (r.Kind == "user" || r.Kind == "login") {
			admin = l.directoryEver(s, it.Env)
		}
		var by []string // lower case
		if !admin {
			by = l.signers(s, it.Env, r)
			if len(by) == 0 {
				if l.ended(s, it.Env, r) {
					s.Dead["node/"+r.Target] = "revoked: " + r.Reason
				}
				continue
			}
		}
		mine := func(user string) bool { return admin || slices.Contains(by, strings.ToLower(user)) }
		why := "revoked: " + r.Reason
		// A join token made before the revocation belongs to what was revoked. A
		// node picks its own start date, so the token's date counts too.
		before := func(n *Node) bool {
			return !n.NotBefore.After(r.At) || !s.Delegations[n.Delegation].NotBefore.After(r.At)
		}
		for id, n := range s.Nodes {
			if mine(n.User) && ((r.Kind == "node" && id == r.Target) ||
				(r.Kind == "agent" && n.Kind == "agent" && n.Name == r.Target && before(n)) ||
				(r.Kind == "user" && n.User != "" && strings.EqualFold(n.User, r.Target) && before(n)) ||
				(r.Kind == "delegation" && n.Delegation == r.Target)) {
				s.Dead["node/"+id] = why
			}
		}
		for id, d := range s.Delegations {
			if (r.Kind == "delegation" && admin && id == r.Target) || (mine(d.User) && !d.NotBefore.After(r.At) &&
				((r.Kind == "user" && d.User != "" && strings.EqualFold(d.User, r.Target)) || (r.Kind == "agent" && d.Kind == "agent" && d.Name == r.Target))) {
				s.Dead["delegation/"+id] = why
			}
		}
		if u := strings.ToLower(r.Target); r.Kind == "login" && mine(u) && r.At.After(s.SignInAfter[u]) {
			s.SignInAfter[u] = r.At
		}
		if r.Kind == "task" || r.Kind == "approval" {
			// Resolved below once owners are known.
			if admin {
				by = []string{""}
			}
			for _, u := range by {
				s.Dead[r.Kind+"/"+r.Target+"/"+u] = why
			}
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
		ok := l.byAdmin(it.Env, auth, sec.By)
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
		if n := s.filer(r); n != nil && l.signedBy(it.Env, n.SignKey) {
			s.Requests[r.ID], s.ReqHash[r.ID] = r, it.Env.Hash()
		}
	}
	for _, it := range l.sorted(KApproval) {
		ap := parsed[Approval](l, it.Env)
		if ap == nil || !s.covers(ap) {
			continue
		}
		file := func() {
			for _, x := range ap.Steps() {
				s.Approvals[x.Request] = append(s.Approvals[x.Request], ap)
			}
		}
		if ap.Key != "" {
			if k := l.phone(s, it.Env, ap.Key); k != nil && ap.Node == "" && !s.withdrawn("approval", ap.ID, k.User) {
				file()
			}
			continue
		}
		n := s.Nodes[ap.Node]
		if n == nil || n.Kind != "human" || n.ApproveKey == "" || !l.signedBy(it.Env, n.ApproveKey) || ap.Approve && !l.touched(s, it.Env, n.User) {
			continue
		}
		if s.withdrawn("approval", ap.ID, n.User) {
			continue
		}
		file()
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
		if s.withdrawn("task", t.ID, n.User) {
			s.Withdrawn = append(s.Withdrawn, t)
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

// covers checks that an approval names requests exactly as they are. If one step
// of a plan differs, the signature is good for none of them.
func (s *State) covers(ap *Approval) bool {
	steps, seen := ap.Steps(), map[string]bool{}
	if len(steps) > MaxOpenRequests || steps[0] != (PlanStep{ap.Request, ap.RequestHash}) {
		return false
	}
	for _, x := range steps {
		r := s.Requests[x.Request]
		if r == nil || s.ReqHash[x.Request] != x.Hash || seen[x.Request] || r.Node != s.Requests[ap.Request].Node {
			return false
		}
		seen[x.Request] = true
	}
	return true
}

// PlanOf returns the steps of the plan that a request belongs to, in order, or
// nothing when some are missing or the plan contradicts itself.
func (s *State) PlanOf(r *Request) []*Request {
	if r.Plan == "" || r.Of < 1 || r.Of > MaxOpenRequests {
		return nil
	}
	out := make([]*Request, r.Of)
	for _, x := range s.Requests {
		if x.Plan != r.Plan || x.Node != r.Node {
			continue
		}
		if x.Of != r.Of || x.Step < 1 || x.Step > r.Of || out[x.Step-1] != nil || x.Via == "" || x.Op == "" {
			return nil
		}
		out[x.Step-1] = x
	}
	if slices.Contains(out, nil) {
		return nil
	}
	return out
}

// Approve writes the decision about a request, or about the whole plan when
// steps has more than one. The caller fills in who decides.
func (s *State) Approve(steps []*Request, yes bool, now time.Time) Approval {
	r := steps[0]
	a := Approval{ID: NewID(), Request: r.ID, RequestHash: s.ReqHash[r.ID], Approve: yes, Created: now}
	for _, x := range steps {
		until := now.Add(x.Window)
		if res := s.Policy.Resource(x.Resource); res != nil {
			until = now.Add(min(x.Window, res.Approval.MaxWindow.D()))
		}
		if a.NotAfter.Before(until) {
			a.NotAfter = until // each step has its own limit on top
		}
		if len(steps) > 1 {
			a.Plan = append(a.Plan, PlanStep{x.ID, s.ReqHash[x.ID]})
		}
	}
	return a
}

// filer is the node that has to sign a request: the gateway that saw the exact
// operation, or the node itself, which can only ask for a kind of access. Text
// about an exact operation must come from the gateway, or a requester could
// have one thing read and another one approved.
func (s *State) filer(r *Request) *Node {
	if r.Via == "" {
		if r.Op != "" {
			return nil
		}
		return s.Nodes[r.Node]
	}
	n := s.Nodes[r.Via]
	if n == nil || n.Kind != "gateway" || s.Policy == nil {
		return nil
	}
	if res := s.Policy.Resource(r.Resource); res == nil || !n.HasTag(res.Gateway) {
		return nil
	}
	return n
}

func (s *State) withdrawn(kind, id, user string) bool {
	return s.Dead[kind+"/"+id+"/"] != "" || s.Dead[kind+"/"+id+"/"+strings.ToLower(user)] != ""
}

// IsDirectory tells whether a node may pass on that somebody has left.
func (s *State) IsDirectory(n *Node) bool {
	return n != nil && n.Kind == "service" && s.Policy != nil && slices.ContainsFunc(s.Policy.Directory, n.HasTag)
}

// directoryEver tells whether a service signed this that had the right to under
// any policy so far. Who has left must not come back because the service was
// replaced.
func (l *Ledger) directoryEver(s *State, e *Envelope) bool {
	var by *Node
	for _, n := range s.Nodes {
		if n.Kind == "service" && len(n.Tags) > 0 && l.signedBy(e, n.SignKey) {
			by = n
		}
	}
	if by == nil {
		return false
	}
	for _, it := range l.sorted(KPolicy) {
		if !slices.ContainsFunc(s.EverAdmin, func(k string) bool { return l.signedBy(it.Env, k) }) {
			continue
		}
		var d struct {
			Directory []string `json:"directory"`
		}
		if json.Unmarshal(it.Env.Payload, &d) == nil && slices.ContainsFunc(d.Directory, by.HasTag) {
			return true
		}
	}
	return false
}

// signers names the people, in lower case, whose key signed a revocation. An
// enrollment can claim any public key as its own, so all of them count, not one.
func (l *Ledger) signers(s *State, e *Envelope, r *Revocation) []string {
	var out []string
	for _, n := range s.Nodes {
		if n.ApproveKey != "" && l.signedBy(e, n.ApproveKey) {
			out = append(out, strings.ToLower(n.User))
		}
	}
	if len(out) == 0 && (r.Kind == "agent" || r.Kind == "task") {
		if u := l.phoneEver(s, e, r.Key); u != "" {
			out = append(out, u)
		}
	}
	return out
}

// ended tells whether a job, or the service that signed it in, gives its
// short-lived identity back. It can only end that one.
func (l *Ledger) ended(s *State, e *Envelope, r *Revocation) bool {
	if r.Kind != "node" {
		return false
	}
	n := s.Nodes[r.Target]
	if n == nil {
		return false
	}
	d := s.Delegations[n.Delegation]
	return d.Ephemeral() && (l.signedBy(e, n.SignKey) || l.signedBy(e, d.Key))
}

// standing tells how well a statement is backed by the signatures its kind
// needs: 0 not at all, more is better. For kinds that a node signs it also
// returns that node.
func (l *Ledger) standing(s *State, e *Envelope) (int, *Node) {
	if s.Authority == nil {
		return 0, nil
	}
	by := func(n *Node, key func(*Node) string) (int, *Node) {
		if n != nil && key(n) != "" && l.signedBy(e, key(n)) {
			return 1, n
		}
		return 0, nil
	}
	device := func(n *Node) string { return n.SignKey }
	person := func(n *Node) string { return n.ApproveKey }
	switch e.Kind {
	case KGenesis:
		return 3, nil
	case KAuthority, KPolicy, KDelegation:
		switch {
		case e.Kind == KAuthority && s.chain[e.Hash()]:
			return 3, nil
		case l.quorum(e, s.Authority):
			return 2, nil
		case l.anyAdmin(e, s.Authority):
			return 1, nil
		}
	case KNode:
		if n := parsed[Node](l, e); n != nil {
			if d := s.Delegations[n.Delegation]; d != nil && n.ID == NodeID(n.SignKey) && l.signedBy(e, d.Key) && l.signedBy(e, n.SignKey) {
				return 1, nil
			}
		}
	case KRevoke:
		if l.anyAdminKey(e, s.EverAdmin) {
			return 2, nil
		}
		if r := parsed[Revocation](l, e); r != nil && (len(l.signers(s, e, r)) > 0 || l.ended(s, e, r) || (r.Kind == "user" || r.Kind == "login") && l.directoryEver(s, e)) {
			return 1, nil
		}
	case KSecret:
		if x := parsed[Secret](l, e); x != nil {
			if l.byAdmin(e, s.Authority, x.By) {
				return 1, nil
			}
			if n := s.Nodes[x.By]; n != nil && n.Kind == "gateway" && s.Policy != nil {
				if d := s.Policy.Secret(x.Name); d != nil && n.HasTag(d.Gateway) {
					return by(n, device)
				}
			}
		}
	case KRequest:
		if r := parsed[Request](l, e); r != nil && s.Nodes[r.Node] != nil {
			return by(s.filer(r), device)
		}
	case KApproval:
		if a := parsed[Approval](l, e); a != nil {
			if a.Key != "" {
				if l.phone(s, e, a.Key) != nil {
					return 1, nil
				}
				return 0, nil
			}
			return by(s.Nodes[a.Node], person)
		}
	case KTask:
		if t := parsed[Task](l, e); t != nil {
			return by(s.Nodes[t.Node], person)
		}
	case KKeyOffer:
		if o := parsed[KeyOffer](l, e); o != nil {
			return by(s.Nodes[o.Node], person)
		}
	case KPresence, KSSO:
		if id, err := ItemID(e); err == nil {
			return by(s.Nodes[id], device)
		}
	}
	return 0, nil
}

func checkNode(net string, a Addrs, n *Node, d *Delegation) error {
	switch {
	case n.ID != NodeID(n.SignKey):
		return errors.New("id does not match key")
	case n.IP6 != NodeIP6(net, n.ID):
		return errors.New("address does not match key")
	case !a.ForNode(n.IP4):
		return errors.New("address out of range")
	case n.Kind != d.Kind || strings.ToLower(n.User) != strings.ToLower(d.User) || !slices.Equal(n.Tags, d.Tags):
		return errors.New("claims exceed the join token")
	case !policy.ValidName(n.Name) || !d.NameOK(n.Name):
		return errors.New("name not allowed")
	case n.NotBefore.Before(d.NotBefore.Add(-time.Minute)) || n.NotBefore.After(d.NotAfter):
		return errors.New("enrolled outside the token's validity")
	case d.NodeTTL <= 0 || n.NotAfter.After(n.NotBefore.Add(d.NodeTTL)):
		return errors.New("lifetime exceeds the join token")
	case (n.Kind == "human" || n.Kind == "agent") && n.User == "":
		return errors.New("no accountable user")
	case n.Kind != "human" && n.ApproveKey != "":
		return errors.New("only a person can hold an approval key")
	}
	if b, err := b64.DecodeString(n.WGKey); err != nil || len(b) != 32 || b64.EncodeToString(b) != n.WGKey { // one spelling only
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

func (s *State) ByIP(a netip.Addr) *Node { return s.live(s.byIP[a.Unmap()]) }
func (s *State) ByWG(k string) *Node     { return s.live(s.byWG[k]) }
func (s *State) ByName(n string) *Node   { return s.live(s.byName[strings.ToLower(n)]) }

// Auditor tells whether a node belongs to a person who may read the audit log.
func (s *State) Auditor(n *Node) bool {
	return n != nil && n.Kind == "human" && s.Policy != nil && s.Unread == "" && s.Policy.IsAuditor(n.User)
}

// LogReader is an Auditor, or a service that the policy lets read the log.
func (s *State) LogReader(n *Node) bool {
	return s.Auditor(n) || n != nil && n.Kind == "service" && s.Policy != nil && s.Unread == "" && slices.ContainsFunc(s.Policy.LogReaders, n.HasTag)
}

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
	return policy.Principal{Kind: k, Name: n.Name, User: strings.ToLower(n.User), Tags: n.Tags, Groups: s.Groups[strings.ToLower(n.User)]}
}

// InGroup is the same question for the policy and the identity provider.
func (s *State) InGroup(user string, list []string) bool {
	return s.Policy.InGroup(user, list) || slices.ContainsFunc(s.Groups[strings.ToLower(user)], func(g string) bool { return slices.Contains(list, "group:"+g) })
}

// GroupsOf lists all groups of a person.
func (s *State) GroupsOf(user string) []string {
	out := slices.Clone(s.Groups[strings.ToLower(user)])
	if s.Policy != nil && user != "" {
		for g := range s.Policy.Groups {
			if s.Policy.InGroup(user, []string{"group:" + g}) && !slices.Contains(out, g) {
				out = append(out, g)
			}
		}
	}
	slices.Sort(out)
	return out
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

// PendingSecrets are the versions of rotations that began after the active one
// and that nobody confirmed, newest first. The target may use any of them.
func (s *State) PendingSecrets(name string) []*Secret {
	for i, v := range s.Secrets[name] {
		if v.State == "active" {
			return s.Secrets[name][:i]
		}
	}
	return nil
}

// Unsettled says that a rotation of the secret began and has no known end.
func (s *State) Unsettled(name string) bool {
	a := s.ActiveSecret(name)
	return a != nil && (len(s.PendingSecrets(name)) > 0 || a.Meta[MetaUnconfirmed] != "")
}

// CutOff says that nobody works on such a rotation any more.
func (s *State) CutOff(name string, now time.Time) bool {
	return s.Unsettled(name) && now.Sub(s.Secrets[name][0].Created) >= RotationMax
}

// RotationMax is longer than any rotation takes.
const RotationMax = 2 * time.Minute

// SecretValue is one value that a target may accept.
type SecretValue struct {
	Version   int64
	Confirmed bool
	Created   time.Time
	Fields    map[string]string // nil if the key can't open it
}

// OpenSecret returns the confirmed value first, then those of rotations whose
// end is unknown, newest first.
func (s *State) OpenSecret(name string, id age.Identity) ([]SecretValue, error) {
	a := s.ActiveSecret(name)
	if a == nil {
		return nil, fmt.Errorf("no credential stored for %q", name)
	}
	d, err := a.Open(id)
	if err != nil {
		return nil, err
	}
	out := []SecretValue{{a.Version, true, a.Created, d.Fields}}
	for _, p := range s.PendingSecrets(name) {
		v := SecretValue{Version: p.Version, Created: p.Created}
		if d, err := p.Open(id); err == nil {
			v.Fields = d.Fields
		}
		out = append(out, v)
	}
	for _, f := range d.Unconfirmed {
		out = append(out, SecretValue{Version: a.Version, Created: a.Created, Fields: f})
	}
	return out, nil
}

// Open decrypts a version and checks that the content belongs to it.
func (s *Secret) Open(id age.Identity) (*SecretData, error) {
	pt, err := Open(s.Ciphertext, id)
	if err != nil {
		return nil, err
	}
	d := &SecretData{}
	if err := json.Unmarshal(pt, d); err != nil || d.Name != s.Name || d.Version != s.Version {
		return nil, errors.New("secret content does not match its record")
	}
	return d, nil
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
// the requester. more are nodes that can read it too: approvers through a group
// of the identity provider, whom only the gateway knows.
func (s *State) SealRequest(r *Request, t RequestText, more ...string) error {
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
		if page || s.mayApprove(r, n) == nil || n.Kind == "human" && slices.Contains(more, n.ID) {
			to = append(to, n.Recipient)
		}
	}
	b, _ := json.Marshal(t)
	var err error
	r.Sealed, err = Seal(b, to)
	return err
}

// ProvidesApprovers tells whether a group of the identity provider approves here.
func (s *State) ProvidesApprovers(resource string) bool {
	if s.Policy == nil || s.Policy.OIDC == nil {
		return false
	}
	r := s.Policy.Resource(resource)
	return r != nil && slices.ContainsFunc(r.Approval.By, func(b string) bool {
		g, ok := strings.CutPrefix(b, "group:")
		return ok && s.Policy.OIDC.Groups[g] != nil
	})
}

// Approvers lists the devices of all who may approve a request.
func (s *State) Approvers(r *Request) []string {
	var out []string
	for id, n := range s.Nodes {
		if s.live(n) != nil && s.mayApprove(r, n) == nil {
			out = append(out, id)
		}
	}
	return out
}

// Grant is an approval in force.
type Grant struct {
	Request   string
	Approvers []string
	At        []time.Time // when each of them signed
	Until     time.Time
	After     []string // earlier steps of the plan that must have been taken
	step      int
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
	case !s.InGroup(approver.User, res.Approval.By):
		return errors.New("not an approver for this resource")
	case strings.EqualFold(approver.User, req.User) && req.Kind != "agent":
		return errors.New("you cannot approve your own request")
	case strings.EqualFold(approver.User, req.User) && res.Approval.NoSponsor:
		return errors.New("the sponsor cannot approve its own agent here")
	}
	return nil
}

// Granted looks for enough distinct approvals for this exact access. used tells
// which requests have been redeemed already.
func (s *State) Granted(node *Node, resource, action, op string, now time.Time, used ...func(request string) bool) *Grant {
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
		if res.Approval.PerRequest && r.Op == "" || slices.ContainsFunc(used, func(f func(string) bool) bool { return f(id) }) {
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
			g.Approvers, g.At = append(g.Approvers, strings.ToLower(n.User)), append(g.At, ap.Created)
			if i := slices.IndexFunc(ap.Plan, func(x PlanStep) bool { return x.Request == id }); i > 0 {
				g.step = max(g.step, i)
				if p := ap.Plan[i-1].Request; !slices.Contains(g.After, p) {
					g.After = append(g.After, p)
				}
			}
			if g.Until.IsZero() || until.Before(g.Until) {
				g.Until = until
			}
		}
		if !denied && len(g.Approvers) >= res.Approval.Count && (best == nil || g.step < best.step || g.step == best.step && g.Until.After(best.Until)) {
			best = g
		}
	}
	return best
}

// Backed tells whether the party that has to sign a statement has done so.
func (l *Ledger) Backed(e *Envelope) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	st := l.current()
	defer l.look(e)()
	n, _ := l.standing(st, e)
	return n > 0
}

// look is for statements that aren't stored, or not yet. It ends with the
// function that it returns.
func (l *Ledger) look(e *Envelope) func() {
	l.trial = true
	return func() {
		l.trial = false
		delete(l.parsed, e)
	}
}

// maxPayload is for statements that a node can make without an admin.
const maxPayload = 512 << 10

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
	if st.Authority == nil {
		return errors.New("network not initialized")
	}
	defer l.look(e)()
	if e.Kind != KAuthority && e.Kind != KPolicy && e.Kind != KDelegation && e.Kind != KSecret && len(e.Payload) > maxPayload {
		return errors.New("too large")
	}
	rank, signer := l.standing(st, e)
	if old := l.items[e.Kind][id]; old != nil && old.Env.Hash() != e.Hash() && e.Kind != KPresence && e.Kind != KSSO {
		if was, _ := l.standing(st, old.Env); rank <= was {
			return fmt.Errorf("%s %s already exists", e.Kind, id)
		}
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
		if err := checkNode(l.Net, st.Addrs(), n, d); err != nil {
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
		if l.anyAdminKey(e, st.Authority.Keys()) {
			return nil
		}
		for _, n := range st.Nodes {
			if n.ApproveKey != "" && st.Live(n, now) == nil && l.signedBy(e, n.ApproveKey) {
				return nil
			}
		}
		if r, err := decode[Revocation](e); err == nil && (l.phoneEver(st, e, r.Key) != "" || l.ended(st, e, r)) {
			return nil
		} else if err == nil && (r.Kind == "user" || r.Kind == "login") {
			for _, n := range st.Nodes {
				if st.IsDirectory(n) && st.Live(n, now) == nil && l.signedBy(e, n.SignKey) && now.Sub(r.At).Abs() < maxAhead {
					return nil
				}
			}
		}
		return bad
	default:
		// Each of the remaining kinds has exactly one party that may sign it.
		if rank == 0 || signer != nil && st.Live(signer, now) != nil {
			return bad
		}
		switch e.Kind {
		case KPresence, KSSO:
			if l.at(e).After(now.Add(maxAhead)) {
				return errors.New("this node's clock is ahead")
			}
		case KRequest:
			r, longest := parsed[Request](l, e), maxWindow
			if res := st.Policy.Resource(r.Resource); res != nil {
				longest = max(longest, res.Approval.MaxWindow.D())
			}
			if now.Sub(r.Created).Abs() > maxAhead || r.Window < 0 || r.Window > longest {
				return errors.New("request with a bad time")
			}
			open := 0
			for id, o := range st.Requests {
				if o.Node == r.Node && len(st.Approvals[id]) == 0 && now.Sub(o.Created) < time.Hour {
					open++
				}
			}
			if open >= MaxOpenRequests {
				return errors.New("too many requests of this node wait for an answer")
			}
		}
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

// Revocable tells before the signature whether a revocation would do anything.
// A mistyped name must not look like success. An empty user stands for an admin.
func (s *State) Revocable(kind, target, user string) error {
	found, mine := false, false
	see := func(owner string) {
		found = true
		mine = mine || user == "" || strings.EqualFold(owner, user)
	}
	for id, n := range s.Nodes {
		if s.Dead["node/"+id] == "" && (kind == "node" && id == target || kind == "agent" && n.Kind == "agent" && n.Name == target ||
			kind == "user" && n.User != "" && strings.EqualFold(n.User, target) || kind == "delegation" && n.Delegation == target) {
			see(n.User)
		}
	}
	for id, d := range s.Delegations {
		if s.Dead["delegation/"+id] == "" && (kind == "delegation" && id == target || kind == "agent" && d.Kind == "agent" && d.Name == target ||
			kind == "user" && d.User != "" && strings.EqualFold(d.User, target)) {
			see(d.User)
		}
	}
	if kind == "user" && user == "" && s.Policy != nil { // no device yet, but known by name
		for _, us := range s.Policy.Groups {
			found = found || slices.ContainsFunc(us, func(u string) bool { return strings.EqualFold(u, target) })
		}
		mine = found
	}
	if kind == "login" {
		for _, n := range s.Nodes {
			if n.Kind == "human" && strings.EqualFold(n.User, target) && s.Dead["node/"+n.ID] == "" {
				see(n.User)
			}
		}
	}
	if t := s.Tasks[target]; kind == "task" && t != nil {
		see(s.Nodes[t.Node].User)
	}
	switch {
	case !found:
		return fmt.Errorf("there is no %s %q with access, nothing was revoked", kind, target)
	case !mine:
		return fmt.Errorf("%s %q isn't yours, only an admin can revoke it", kind, target)
	}
	return nil
}
