// lockdown-verify checks an evidence file without Lockdown, without a network
// and without trusting whoever sent the file. It uses the Go standard library
// only and shares no code with the product, so an auditor can read it in one go
// and build it alone: go build cmd/lockdown-verify/main.go
package main

import (
	"bufio"
	"bytes"
	"cmp"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

func main() {
	network := flag.String("network", "", "identity of the network, from its owner and not from this file")
	admins := flag.Int("admins", -1, "version of the list of admins that the owner has now, the first one is 0")
	full := flag.Bool("full", false, "print the recorded content of every session in full")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: lockdown-verify [--network ID] [--admins VERSION] [--full] FILE")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}
	b, err := os.ReadFile(flag.Arg(0))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	r := Verify(b, *network, *admins)
	r.Print(os.Stdout, *full)
	if len(r.Bad) > 0 {
		os.Exit(1)
	}
}

// ---- What the file holds. Fields that aren't checked or shown are left out.

type envelope struct {
	Kind    string `json:"kind"`
	Payload []byte `json:"payload"`
	Sigs    []sig  `json:"sigs"`
}

type sig struct {
	Key string `json:"key"`
	Sig []byte `json:"sig"`
}

type seal struct {
	Format  int             `json:"format"`
	Net     string          `json:"net"`
	Task    string          `json:"task"`
	Node    string          `json:"node"`
	Created time.Time       `json:"created"`
	SHA256  string          `json:"sha256"`
	Logs    map[string]*log `json:"logs"`
	Missing []string        `json:"missing"`
}

type log struct {
	Seq   int64  `json:"seq"`
	Hash  string `json:"hash"`
	Whole bool   `json:"whole"`
}

type line struct {
	Type    string    `json:"type"`
	Env     *envelope `json:"env"`
	Session string    `json:"session"`
	Content string    `json:"content"`
}

type securityKey struct {
	User  string `json:"user"`
	ID    string `json:"id"`
	Key   string `json:"key"`
	Phone string `json:"phone"`
}

type authority struct {
	Epoch     int64   `json:"epoch"`
	Prev      string  `json:"prev"`
	Threshold int     `json:"threshold"`
	Admins    []admin `json:"admins"`
}

type admin struct {
	Name         string        `json:"name"`
	Key          string        `json:"key"`
	SecurityKeys []securityKey `json:"security_keys"`
}

type policy struct {
	Epoch        int64               `json:"epoch"`
	Groups       map[string][]string `json:"groups"`
	Resources    []resource          `json:"resources"`
	SecurityKeys []securityKey       `json:"security_keys"`
	OfflineMax   string              `json:"offline_max"`
	Auditors     []auditor           `json:"auditors"`
}

type auditor struct {
	User string `json:"user"`
}

type resource struct {
	Name     string `json:"name"`
	Approval struct {
		By          []string `json:"by"`
		Count       int      `json:"count"`
		NoSponsor   bool     `json:"no_sponsor"`
		PerRequest  bool     `json:"per_request"`
		SecurityKey bool     `json:"security_key"`
	} `json:"approval"`
}

type delegation struct {
	ID   string   `json:"id"`
	Key  string   `json:"key"`
	Kind string   `json:"kind"`
	User string   `json:"user"`
	Tags []string `json:"tags"`
}

type node struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Kind       string   `json:"kind"`
	User       string   `json:"user"`
	Tags       []string `json:"tags"`
	SignKey    string   `json:"sign_key"`
	ApproveKey string   `json:"approve_key"`
	Delegation string   `json:"delegation"`
}

type task struct {
	ID        string    `json:"id"`
	Agent     string    `json:"agent"`
	Node      string    `json:"node"`
	Purpose   string    `json:"purpose"`
	Resources []string  `json:"resources"`
	Created   time.Time `json:"created"`
	NotAfter  time.Time `json:"not_after"`
	Limits    struct {
		Calls   int64 `json:"calls"`
		Rows    int64 `json:"rows"`
		Changes int64 `json:"changes"`
	} `json:"limits"`
}

type request struct {
	ID       string `json:"id"`
	Node     string `json:"node"`
	Resource string `json:"resource"`
	Action   string `json:"action"`
	Op       string `json:"op"`
	Via      string `json:"via"`
}

type step struct {
	Request string `json:"request"`
	Hash    string `json:"hash"`
}

type approval struct {
	ID          string    `json:"id"`
	Request     string    `json:"request"`
	RequestHash string    `json:"request_hash"`
	Approve     bool      `json:"approve"`
	Node        string    `json:"node"`
	Key         string    `json:"key"`
	Comment     string    `json:"comment"`
	Created     time.Time `json:"created"`
	NotAfter    time.Time `json:"not_after"`
	Plan        []step    `json:"plan"`

	env *envelope
}

type revocation struct {
	ID     string    `json:"id"`
	Kind   string    `json:"kind"`
	Key    string    `json:"key"`
	Target string    `json:"target"`
	Reason string    `json:"reason"`
	At     time.Time `json:"at"`
}

type event struct {
	Emitter   string            `json:"emitter"`
	Seq       int64             `json:"seq"`
	Prev      string            `json:"prev"`
	Time      time.Time         `json:"time"`
	Type      string            `json:"type"`
	Outcome   string            `json:"outcome"`
	Principal string            `json:"principal"`
	User      string            `json:"user"`
	Node      string            `json:"node"`
	Resource  string            `json:"resource"`
	Action    string            `json:"action"`
	Session   string            `json:"session"`
	Task      string            `json:"task"`
	Policies  []string          `json:"policies"`
	Detail    map[string]string `json:"detail"`

	hash string
}

// ---- Signatures

var b64 = base64.RawURLEncoding

func (e *envelope) hash() string { h := sha256.Sum256(e.Payload); return hex.EncodeToString(h[:]) }

// signedText is DSSE v1. The type names the network and the kind of statement,
// so a signature is good in one place only.
func signedText(net, kind string, payload []byte) []byte {
	t := "lockdown/v1/" + net + "/" + kind
	return append(fmt.Appendf(nil, "DSSEv1 %d %s %d ", len(t), t, len(payload)), payload...)
}

func (e *envelope) signedBy(net, key string) bool {
	raw, ok := strings.CutPrefix(key, "ed25519:")
	pub, err := b64.DecodeString(raw)
	if !ok || err != nil || len(pub) != ed25519.PublicKeySize {
		return false
	}
	return slices.ContainsFunc(e.Sigs, func(s sig) bool {
		return s.Key == key && ed25519.Verify(pub, signedText(net, e.Kind, e.Payload), s.Sig)
	})
}

type assertion struct {
	Auth   []byte   `json:"auth"`
	Client []byte   `json:"client"`
	Sig    []byte   `json:"sig"`
	Path   [][]byte `json:"path"`
}

// touched tells whether one of these security keys has signed too. Admins need
// one that can't be copied, and may sign many statements with one touch.
func (e *envelope) touched(net string, keys []securityKey, admin bool) bool {
	for _, s := range e.Sigs {
		id, ok := strings.CutPrefix(s.Key, "webauthn:")
		var a assertion
		if !ok || json.Unmarshal(s.Sig, &a) != nil {
			continue
		}
		h := sha256.Sum256(signedText(net, e.Kind, e.Payload))
		want := h[:]
		if admin && len(a.Path) > 0 {
			if want = climb(net, want, a.Path); want == nil {
				continue
			}
		}
		for i := range keys {
			if keys[i].ID == id && a.valid(&keys[i], want) && !(admin && a.Auth[32]&8 != 0) {
				return true
			}
		}
	}
	return false
}

// climb goes from a leaf of a hash tree to the root that was signed.
func climb(net string, h []byte, path [][]byte) []byte {
	if len(path) > 32 {
		return nil
	}
	for _, p := range path {
		if len(p) != 1+sha256.Size {
			return nil
		}
		l, r := h, p[1:]
		if p[0] == 0 {
			l, r = r, l
		}
		s := sha256.Sum256(slices.Concat([]byte{1}, l, r))
		h = s[:]
	}
	s := sha256.Sum256(signedText(net, "batch", h))
	return s[:]
}

// valid checks a WebAuthn assertion: right challenge, right page, the key was
// touched and has checked its user.
func (a *assertion) valid(k *securityKey, challenge []byte) bool {
	var c struct {
		Type, Challenge, Origin string
		CrossOrigin             bool
	}
	if json.Unmarshal(a.Client, &c) != nil || c.Type != "webauthn.get" || c.Challenge != b64.EncodeToString(challenge) || c.CrossOrigin {
		return false
	}
	u, err := url.Parse(c.Origin)
	if err != nil || k.Phone != "" && c.Origin != "https://"+k.Phone || k.Phone == "" && (u.Scheme != "http" || u.Hostname() != "localhost") {
		return false
	}
	rp := sha256.Sum256([]byte(u.Hostname()))
	if len(a.Auth) < 37 || !bytes.Equal(a.Auth[:32], rp[:]) || a.Auth[32]&5 != 5 {
		return false
	}
	der, err := b64.DecodeString(k.Key)
	if err != nil {
		return false
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return false
	}
	ch := sha256.Sum256(a.Client)
	msg := slices.Concat(a.Auth, ch[:])
	sum := sha256.Sum256(msg)
	switch p := pub.(type) {
	case *ecdsa.PublicKey:
		return ecdsa.VerifyASN1(p, sum[:], a.Sig)
	case ed25519.PublicKey:
		return ed25519.Verify(p, msg, a.Sig)
	case *rsa.PublicKey:
		return p.N.BitLen() >= 2048 && p.E == 65537 && rsa.VerifyPKCS1v15(p, crypto.SHA256, sum[:], a.Sig) == nil
	}
	return false
}

func (a *authority) admins(net string, e *envelope) int {
	n := 0
	for i := range a.Admins {
		x := &a.Admins[i]
		if !slices.ContainsFunc(a.Admins[:i], func(y admin) bool { return y.Key == x.Key }) && e.signedBy(net, x.Key) && (len(x.SecurityKeys) == 0 || e.touched(net, x.SecurityKeys, true)) {
			n++
		}
	}
	return n
}

func (a *authority) quorum(net string, e *envelope) bool {
	return a.Threshold > 0 && a.admins(net, e) >= a.Threshold
}

// ---- The report

// Report is what the check has found.
type Report struct {
	Bad   []string // reasons why the file proves nothing
	Good  []string
	Notes []string // what a reader has to know
	Task  *task
	Who   string // the person who gave the mandate
	Calls []*Call
}

// Call is one thing the agent asked for.
type Call struct {
	Ev       *event
	Gateway  string
	Result   string
	Approved []string
	Text     string // what was approved or recorded
	session  string
}

func (r *Report) bad(f string, a ...any)  { r.Bad = append(r.Bad, fmt.Sprintf(f, a...)) }
func (r *Report) good(f string, a ...any) { r.Good = append(r.Good, fmt.Sprintf(f, a...)) }
func (r *Report) note(f string, a ...any) { r.Notes = append(r.Notes, fmt.Sprintf(f, a...)) }

const skew = 2 * time.Minute // between the clocks of gateways and people

type verifier struct {
	*Report
	net      string
	seal     seal
	atLeast  int // version of the list of admins
	chain    []*authority
	policies map[string]*policy
	tokens   map[string]*delegation
	nodes    map[string]*node
	requests map[string]*envelope // by hash
	yes, no  []*approval
	revoked  []*revocation
	events   []*event
	records  map[string]string
}

// Verify checks a whole file. The list of admins in it must be at least as new
// as version admins, -1 for any.
func Verify(file []byte, network string, admins int) *Report {
	v := &verifier{Report: &Report{}, atLeast: admins, policies: map[string]*policy{}, tokens: map[string]*delegation{}, nodes: map[string]*node{}, requests: map[string]*envelope{}, records: map[string]string{}}
	if err := v.run(file, network); err != nil {
		v.bad("%v", err)
	}
	return v.Report
}

func read[T any](e *envelope) (*T, error) {
	v := new(T)
	if e == nil {
		return nil, errors.New("a line without a statement")
	}
	return v, json.Unmarshal(e.Payload, v)
}

func (v *verifier) run(file []byte, network string) error {
	first, rest, ok := bytes.Cut(file, []byte("\n"))
	var top envelope
	if !ok || json.Unmarshal(first, &top) != nil || top.Kind != "evidence" {
		return errors.New("this is not an evidence file")
	}
	if again, _ := json.Marshal(&top); !bytes.Equal(again, first) {
		return errors.New("the first line was changed")
	}
	if err := json.Unmarshal(top.Payload, &v.seal); err != nil || v.seal.Format != 1 {
		return errors.New("this file has a format that this program doesn't know")
	}
	v.net = v.seal.Net
	if h := sha256.Sum256(rest); hex.EncodeToString(h[:]) != v.seal.SHA256 {
		v.bad("the content was changed after the file was made")
	}
	var statements []*envelope
	var events []*envelope
	sc := bufio.NewScanner(bytes.NewReader(rest))
	sc.Buffer(nil, len(rest)+1)
	for n := 2; sc.Scan(); n++ {
		var l line
		if err := json.Unmarshal(sc.Bytes(), &l); err != nil {
			return fmt.Errorf("line %d is unreadable", n)
		}
		switch {
		case l.Type == "statement" && l.Env != nil:
			statements = append(statements, l.Env)
		case l.Type == "event" && l.Env != nil:
			events = append(events, l.Env)
		case l.Type == "recording":
			v.records[l.Session] = l.Content
		default:
			return fmt.Errorf("line %d is of an unknown kind", n)
		}
	}
	of := func(kind string) (out []*envelope) {
		for _, e := range statements {
			if e.Kind == kind {
				out = append(out, e)
			}
		}
		return out
	}
	if err := v.admins(of("genesis"), of("authority"), network); err != nil {
		return err
	}
	switch last := v.chain[len(v.chain)-1]; {
	case v.atLeast > len(v.chain)-1:
		return fmt.Errorf("the owner has version %d of the list of admins, this file ends with version %d. Somebody who isn't an admin any more could have made it", v.atLeast, len(v.chain)-1)
	case v.atLeast < 0:
		var who []string
		for _, a := range last.Admins {
			who = append(who, a.Name)
		}
		v.note("the list of admins ends with version %d: %s. Ask the owner whether there is a newer one, or somebody who was removed could have made this file. With --admins VERSION this program does it", len(v.chain)-1, strings.Join(who, ", "))
	}
	if err := v.members(of("policy"), of("delegation"), of("node")); err != nil {
		return err
	}
	by := v.nodes[v.seal.Node]
	if by != nil && by.Kind != "human" {
		return fmt.Errorf("%s made this file, but only a person who may read the log can vouch for one", name(by))
	}
	if by == nil || !top.signedBy(v.net, by.SignKey) {
		return errors.New("the signature of whoever made this file is not valid")
	}
	v.good("made by %s on %s, %s", name(by), by.Name, v.seal.Created.Format(time.RFC3339))
	if !slices.ContainsFunc(slices.Collect(maps.Values(v.policies)), func(p *policy) bool {
		return slices.ContainsFunc(p.Auditors, func(a auditor) bool { return strings.EqualFold(a.User, by.User) })
	}) {
		v.note("no policy in this file names %s as an auditor", name(by))
	}
	tasks := of("task")
	if len(tasks) != 1 {
		return errors.New("the task is missing")
	}
	t, err := read[task](tasks[0])
	if err != nil {
		return errors.New("the task is unreadable")
	}
	if err := v.log(events, by, t); err != nil {
		return err
	}
	if err := v.mandate(tasks[0], t); err != nil {
		return err
	}
	v.decisions(of("request"), of("approval"), of("revoke"))
	v.recordings()
	v.calls()
	for _, m := range v.seal.Missing {
		v.note("not in this file: %s", m)
	}
	return nil
}

func name(n *node) string { return cmp.Or(n.User, n.Kind+":"+n.Name) }

// admins follows the list of admins from the first one, whose hash is the
// identity of the network.
func (v *verifier) admins(first, later []*envelope, network string) error {
	if len(first) != 1 || first[0].hash()[:32] != v.net {
		return errors.New("the network's first statement is missing or was changed")
	}
	switch {
	case network == "":
		v.note("the network calls itself %s. Compare that with its owner, or anybody could have made up a whole network. With --network ID this program does it", v.net)
	case network != v.net:
		return fmt.Errorf("this file is from another network: %s", v.net)
	default:
		v.good("from the network %s, as expected", v.net)
	}
	a, err := read[authority](first[0])
	if err != nil || !a.quorum(v.net, first[0]) {
		return errors.New("the first list of admins isn't signed")
	}
	v.chain = []*authority{a}
	prev := first[0].hash()
	for range later {
		i := slices.IndexFunc(later, func(e *envelope) bool {
			n, err := read[authority](e)
			return err == nil && n.Epoch == a.Epoch+1 && n.Prev == prev && a.quorum(v.net, e)
		})
		if i < 0 {
			return errors.New("a list of admins isn't signed by enough of the admins before")
		}
		a, _ = read[authority](later[i])
		v.chain, prev = append(v.chain, a), later[i].hash()
	}
	v.good("%s of the list of admins, each signed by the admins before", count(len(v.chain), "version"))
	return nil
}

func (v *verifier) members(policies, tokens, nodes []*envelope) error {
	// What only earlier admins have signed was good in its time.
	last, old := v.chain[len(v.chain)-1], map[string]int{}
	enough := func(e *envelope) bool {
		if last.admins(v.net, e) == 0 {
			old[e.Kind]++
		}
		return slices.ContainsFunc(v.chain, func(a *authority) bool { return a.quorum(v.net, e) })
	}
	one := func(e *envelope) bool {
		if last.admins(v.net, e) == 0 {
			old[e.Kind]++
		}
		return slices.ContainsFunc(v.chain, func(a *authority) bool { return a.admins(v.net, e) > 0 })
	}
	for _, e := range policies {
		p, err := read[policy](e)
		if err != nil {
			return errors.New("a policy is unreadable")
		}
		k := strconv.FormatInt(p.Epoch, 10)
		if !enough(e) {
			return fmt.Errorf("policy %s isn't signed by enough admins", k)
		}
		if v.policies[k] != nil {
			return fmt.Errorf("there are two versions of policy %s", k)
		}
		v.policies[k] = p
	}
	for _, e := range tokens {
		d, err := read[delegation](e)
		if err != nil || !(d.Kind == "gateway" || d.Kind == "relay") && !one(e) || (d.Kind == "gateway" || d.Kind == "relay") && !enough(e) {
			return errors.New("an invitation isn't signed by enough admins")
		}
		v.tokens[d.ID] = d
	}
	for _, e := range nodes {
		n, err := read[node](e)
		if err != nil {
			return errors.New("a device is unreadable")
		}
		h := sha256.Sum256([]byte("lockdown node " + n.SignKey))
		id := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(h[:10]))
		d := v.tokens[n.Delegation]
		switch {
		case n.ID != id:
			return fmt.Errorf("the identity of %s doesn't belong to its key", n.Name)
		case d == nil || !e.signedBy(v.net, d.Key) || !e.signedBy(v.net, n.SignKey):
			return fmt.Errorf("the identity of %s isn't backed by an admin's invitation", n.Name)
		case n.Kind != d.Kind || strings.ToLower(n.User) != strings.ToLower(d.User) || !slices.Equal(n.Tags, d.Tags) || n.ApproveKey != "" && n.Kind != "human":
			return fmt.Errorf("%s claims to be more than an admin has allowed", n.Name)
		}
		v.nodes[n.ID] = n
	}
	v.good("%s and %s, all backed by admins", count(len(v.policies), "policy"), count(len(v.nodes), "device"))
	if n := old["policy"] + old["delegation"]; n > 0 {
		v.note("%s and %s carry only signatures of people who aren't admins any more", count(old["policy"], "policy"), count(old["delegation"], "invitation"))
	}
	return nil
}

// log checks the events: each is signed by its gateway, and none is missing
// where the file holds the whole log.
func (v *verifier) log(envs []*envelope, by *node, t *task) error {
	last := map[string]*event{}
	begun := map[string]*event{} // first events that aren't the first of their log
	for _, e := range envs {
		ev, err := read[event](e)
		if err != nil || e.Kind != "audit" {
			return errors.New("an event is unreadable")
		}
		ev.hash = e.hash()
		g, l, p := v.nodes[ev.Emitter], v.seal.Logs[ev.Emitter], last[ev.Emitter]
		switch {
		case g == nil || g.Kind != "gateway" || l == nil:
			return fmt.Errorf("event %d comes from an unknown gateway", ev.Seq)
		case !e.signedBy(v.net, g.SignKey):
			return fmt.Errorf("event %d of %s was changed", ev.Seq, g.Name)
		case ev.Seq > l.Seq || p != nil && ev.Seq <= p.Seq:
			return fmt.Errorf("event %d of %s is out of order", ev.Seq, g.Name)
		case p != nil && ev.Seq == p.Seq+1 && ev.Prev != p.hash:
			return fmt.Errorf("event %d of %s doesn't follow the one before", ev.Seq, g.Name)
		case p != nil && l.Whole && ev.Seq != p.Seq+1:
			return fmt.Errorf("events of %s between %d and %d are missing", g.Name, p.Seq, ev.Seq)
		}
		if p == nil && l.Whole && ev.Seq != 1 {
			begun[ev.Emitter] = ev
		}
		last[ev.Emitter] = ev
		v.events = append(v.events, ev)
	}
	var whole, vouched []string
	for _, id := range slices.Sorted(maps.Keys(v.seal.Logs)) {
		l := v.seal.Logs[id]
		g, p := v.nodes[id], last[id]
		switch {
		case g == nil || p == nil:
			return errors.New("a log that the file names is missing")
		case p.Seq == l.Seq && p.hash != l.Hash:
			return fmt.Errorf("the last event of %s isn't the one that was there when the file was made", g.Name)
		case l.Whole && p.Seq != l.Seq:
			return fmt.Errorf("events of %s after %d are missing", g.Name, p.Seq)
		case begun[id] != nil && !begun[id].Time.Before(t.Created):
			return fmt.Errorf("the log of %s starts too late to show that nothing is missing", g.Name)
		case l.Whole:
			whole = append(whole, g.Name)
			v.good("the log of %s is complete from the start of the task to event %d", g.Name, l.Seq)
		default:
			vouched = append(vouched, g.Name)
		}
	}
	if len(vouched) > 0 {
		v.note("%s vouches that these are all events of this task at %s. A file made with --whole-log proves it", name(by), strings.Join(vouched, ", "))
	}
	if len(whole) > 0 {
		v.note("%s vouches that no other gateway than %s has served this task", name(by), strings.Join(whole, ", "))
	}
	v.good("%s, each with the signature of the gateway it comes from", count(len(v.events), "event"))
	return nil
}

func (v *verifier) keysOf(p *policy, user string) (out []securityKey) {
	if p != nil {
		for _, k := range p.SecurityKeys {
			if strings.EqualFold(k.User, user) && k.Phone == "" {
				out = append(out, k)
			}
		}
	}
	return out
}

func (v *verifier) mandate(env *envelope, t *task) error {
	if t.ID != v.seal.Task {
		return errors.New("the task is another one")
	}
	n := v.nodes[t.Node]
	if n == nil || n.Kind != "human" || n.ApproveKey == "" || !env.signedBy(v.net, n.ApproveKey) {
		return errors.New("nobody has signed the task")
	}
	v.Task, v.Who = t, n.User
	touched := ""
	for _, ev := range v.events {
		if ks := v.keysOf(v.policies[ev.Detail["policy"]], n.User); ev.Task == t.ID && ev.Outcome == "allow" && len(ks) > 0 {
			if !env.touched(v.net, ks, false) {
				return fmt.Errorf("the task isn't confirmed with a security key of %s, as policy %s asks", n.User, ev.Detail["policy"])
			}
			touched = " and a security key"
		}
	}
	v.good("the task is signed by %s with their own key%s", n.User, touched)
	return nil
}

func (v *verifier) decisions(requests, approvals, revocations []*envelope) {
	for _, e := range requests {
		v.requests[e.hash()] = e
	}
	for _, e := range approvals {
		a, err := read[approval](e)
		if err != nil {
			v.bad("an approval is unreadable")
			continue
		}
		a.env = e
		if len(a.Plan) == 0 {
			a.Plan = []step{{a.Request, a.RequestHash}}
		} else if a.Plan[0] != (step{a.Request, a.RequestHash}) {
			v.bad("approval %s contradicts itself", a.ID)
			continue
		}
		if a.Approve {
			v.yes = append(v.yes, a)
		} else {
			v.no = append(v.no, a)
		}
	}
	for _, e := range revocations {
		r, err := read[revocation](e)
		if err != nil {
			v.bad("a revocation is unreadable")
			continue
		}
		who := ""
		for _, a := range v.chain {
			for _, x := range a.Admins {
				if e.signedBy(v.net, x.Key) {
					who = "admin " + x.Name
				}
			}
		}
		for _, n := range v.nodes {
			if n.ApproveKey != "" && e.signedBy(v.net, n.ApproveKey) {
				who = n.User
			}
		}
		for _, p := range v.policies {
			for _, k := range p.SecurityKeys {
				if k.Phone != "" && k.ID == r.Key && e.touched(v.net, []securityKey{k}, false) {
					who = k.User
				}
			}
		}
		what := map[string]string{"task": "this task", "node": "a device", "agent": "agent " + r.Target, "user": r.Target, "approval": "an approval", "delegation": "an invitation"}[r.Kind]
		if n := v.nodes[r.Target]; r.Kind == "node" && n != nil {
			what = "device " + n.Name
		}
		if who == "" {
			v.note("%s was withdrawn on %s, signed by somebody who isn't in this file", what, r.At.Format(time.RFC3339))
			continue
		}
		v.revoked = append(v.revoked, r)
		v.note("%s was withdrawn on %s by %s: %s", what, r.At.Format(time.RFC3339), who, cmp.Or(r.Reason, "no reason given"))
	}
}

// decider names the person who signed a decision, under the policy that was in
// force when it was used.
func (v *verifier) decider(a *approval, p *policy) (string, error) {
	if a.Key != "" {
		for _, k := range p.SecurityKeys {
			if k.Phone != "" && k.ID == a.Key && a.env.touched(v.net, []securityKey{k}, false) {
				return strings.ToLower(k.User), nil
			}
		}
		return "", errors.New("the phone that signed it isn't in the policy")
	}
	n := v.nodes[a.Node]
	if n == nil || n.Kind != "human" || n.ApproveKey == "" || !a.env.signedBy(v.net, n.ApproveKey) {
		return "", errors.New("nobody has signed it")
	}
	if ks := v.keysOf(p, n.User); a.Approve && len(ks) > 0 && !a.env.touched(v.net, ks, false) {
		return "", fmt.Errorf("%s hasn't confirmed it with a security key", n.User)
	}
	return strings.ToLower(n.User), nil
}

// recordings compares what was recorded with the hash in the signed log.
func (v *verifier) recordings() {
	n := 0
	for id, text := range v.records {
		i := slices.IndexFunc(v.events, func(e *event) bool { return e.Type == "session.end" && e.Session == id })
		if i < 0 {
			v.bad("recording %s belongs to no session of this file", id)
			continue
		}
		h := sha256.Sum256([]byte(text))
		switch want := v.events[i].Detail["content_sha256"]; want {
		case "":
			v.note("recording %s was made by an older gateway, so nothing proves its content", id)
		case hex.EncodeToString(h[:]):
			n++
		default:
			v.bad("recording %s was changed", id)
		}
	}
	if n > 0 {
		v.good("%s, with exactly the content that the gateway signed", count(n, "recording"))
	}
}

// recorded returns the lines of one kind from a recording.
func (v *verifier) recorded(session, kind string) (out []string) {
	for l := range strings.Lines(v.records[session]) {
		var x []any
		if json.Unmarshal([]byte(l), &x) == nil && len(x) == 3 && x[1] == kind {
			if s, ok := x[2].(string); ok {
				out = append(out, s)
			}
		}
	}
	return out
}

func (v *verifier) calls() {
	t := v.Task
	mine, start, end, answer := map[string]bool{}, map[string]*event{}, map[string]*event{}, map[string]*event{}
	at := func(e *event, seq string) string { return e.Emitter + "/" + seq }
	for _, e := range v.events {
		if e.Task == t.ID && e.Session != "" {
			mine[e.Session] = true
		}
		switch e.Type {
		case "session.start":
			start[e.Session] = e
		case "session.end":
			end[e.Session] = e
		case "http.response":
			answer[at(e, e.Detail["answers"])] = e
		}
	}
	used := map[string]*event{} // by hash of the request
	seen := map[string]bool{}   // sessions
	allowed, rows := int64(0), int64(0)
	sorted := slices.Clone(v.events)
	slices.SortStableFunc(sorted, func(a, b *event) int { return a.Time.Compare(b.Time) })
	approved := 0
	for _, e := range sorted {
		if e.Task != t.ID && !mine[e.Session] {
			continue
		}
		g := v.nodes[e.Emitter].Name
		where := fmt.Sprintf("event %d of %s", e.Seq, g)
		if n := v.nodes[e.Node]; e.Task == t.ID && (n == nil || n.Kind != "agent" || n.Name != t.Agent || !strings.EqualFold(n.User, v.Who)) {
			v.bad("%s is about somebody else than the agent of this task", where)
			continue
		}
		if !strings.HasSuffix(e.Type, ".request") && e.Type != "plan.step" && e.Type != "session.terminate" && e.Type != "recording.expire" {
			continue
		}
		c := &Call{Ev: e, Gateway: g}
		v.Calls = append(v.Calls, c)
		if e.Outcome != "allow" || !strings.HasSuffix(e.Type, ".request") {
			continue
		}
		allowed++
		if e.Time.Before(t.Created.Add(-skew)) || e.Time.After(t.NotAfter.Add(skew)) {
			v.bad("%s was allowed outside the time of the task", where)
		}
		if !slices.Contains(t.Resources, e.Resource) {
			v.bad("%s was allowed on %s, which the task doesn't name", where, e.Resource)
		}
		p := v.policies[e.Detail["policy"]]
		for _, r := range v.revoked {
			n := v.nodes[e.Node]
			if n == nil {
				continue
			}
			hit := r.Kind == "task" && r.Target == t.ID || r.Kind == "agent" && r.Target == t.Agent || r.Kind == "node" && r.Target == n.ID || r.Kind == "delegation" && r.Target == n.Delegation || r.Kind == "user" && strings.EqualFold(r.Target, n.User)
			late := skew
			if p != nil {
				if d, err := time.ParseDuration(p.OfflineMax); err == nil {
					late += d
				}
			}
			if hit && e.Time.After(r.At.Add(late)) {
				v.bad("%s was allowed although access had been withdrawn", where)
			} else if hit && e.Time.After(r.At.Add(skew)) {
				v.note("%s was allowed after access had been withdrawn, by a gateway that may not have known yet", where)
			}
		}
		// The session that this opened starts with the next event of the gateway.
		for _, x := range v.events {
			if x.Type == "session.start" && x.Emitter == e.Emitter && x.Seq > e.Seq && x.Node == e.Node && x.Resource == e.Resource && x.Action == e.Action && !seen[x.Session] && x.Detail["request"] == e.Detail["request"] && x.Detail["op_sha256"] == e.Detail["op_sha256"] {
				c.session = x.Session
				seen[x.Session] = true
				break
			}
		}
		if x := end[c.session]; x != nil {
			if n, err := strconv.ParseInt(x.Detail["rows"], 10, 64); err == nil {
				rows += n
			}
			for _, k := range []string{"rows", "statements", "exit", "duration", "reason"} {
				if s := x.Detail[k]; s != "" && !(k == "reason" && s == "closed") && !(k == "rows" && s == "0") {
					c.Result += ", " + k + " " + s
				}
			}
		}
		if x := answer[at(e, strconv.FormatInt(e.Seq, 10))]; x != nil {
			c.Result = ", HTTP " + x.Detail["status"]
		}
		if rs := v.recorded(c.session, "r"); len(rs) > 0 && strings.HasPrefix(e.Action, "db:") {
			c.Result += ", answer " + strings.Join(rs, ", ")
		}
		c.Result = strings.TrimPrefix(c.Result, ", ")
		for _, k := range []string{"x", "q"} {
			c.Text += strings.Join(v.recorded(c.session, k), "\n")
		}
		if e.Detail["request"] == "" {
			continue
		}
		who, err := v.approved(e, c.session, p, used)
		if err != nil {
			v.bad("%s: %v", where, err)
			continue
		}
		c.Approved = who
		approved++
	}
	if t.Limits.Calls > 0 && allowed > t.Limits.Calls {
		v.bad("%d calls were allowed, the task has a limit of %d", allowed, t.Limits.Calls)
	}
	v.good("%s allowed within the task, %d of them after an approval, %s read", count(int(allowed), "call"), approved, count(int(rows), "row"))
}

// approved checks that the right people signed exactly this call before it ran.
func (v *verifier) approved(e *event, session string, p *policy, used map[string]*event) ([]string, error) {
	id, h := e.Detail["request"], e.Detail["request_sha256"]
	for _, s := range v.recorded(session, "request") {
		var x envelope
		if json.Unmarshal([]byte(s), &x) == nil && x.Kind == "request" {
			v.requests[x.hash()] = &x
		}
	}
	if h == "" {
		for k, x := range v.requests {
			if r, err := read[request](x); err == nil && r.ID == id {
				h = k
			}
		}
	}
	env := v.requests[h]
	if env == nil || p == nil {
		return nil, errors.New("what was asked for is not in this file, so the approval can't be checked")
	}
	r, err := read[request](env)
	if err != nil || r.ID != id || r.Node != e.Node || r.Resource != e.Resource || r.Action != e.Action {
		return nil, errors.New("the approval is for something else")
	}
	if f := v.nodes[cmp.Or(r.Via, r.Node)]; f == nil || r.Via != "" && f.Kind != "gateway" || !env.signedBy(v.net, f.SignKey) {
		return nil, errors.New("what was asked for isn't signed")
	}
	i := slices.IndexFunc(p.Resources, func(x resource) bool { return x.Name == e.Resource })
	if i < 0 {
		return nil, errors.New("the policy doesn't know the resource")
	}
	rule := p.Resources[i].Approval
	var who []string
	for _, a := range v.yes {
		n := slices.Index(a.Plan, step{id, h})
		if n < 0 {
			continue
		}
		user, err := v.decider(a, p)
		if err != nil {
			return nil, fmt.Errorf("approval %s doesn't count: %w", a.ID, err)
		}
		if e.Time.Before(a.Created.Add(-skew)) || e.Time.After(a.NotAfter.Add(skew)) || slices.Contains(who, user) {
			continue
		}
		member := slices.ContainsFunc(rule.By, func(b string) bool {
			g, ok := strings.CutPrefix(b, "group:")
			return ok && slices.ContainsFunc(p.Groups[g], func(u string) bool { return strings.EqualFold(u, user) }) || !ok && strings.EqualFold(b, user)
		})
		switch {
		case strings.EqualFold(user, v.Who) && rule.NoSponsor:
			return nil, fmt.Errorf("%s gave the task and approved it too, which the policy forbids", user)
		case rule.SecurityKey && a.Key == "" && len(v.keysOf(p, user)) == 0:
			return nil, fmt.Errorf("%s approved without the security key that the policy asks for", user)
		case !member:
			v.note("%s may approve on %s through a group of the identity provider, which this file can't prove", user, e.Resource)
		}
		if n > 0 && rule.PerRequest {
			if b := used[a.Plan[n-1].Hash]; b == nil || b.Time.After(e.Time.Add(skew)) {
				return nil, fmt.Errorf("step %d of the plan ran before step %d", n+1, n)
			}
		}
		who = append(who, user)
	}
	for _, a := range v.no {
		if slices.Contains(a.Plan, step{id, h}) && a.Created.Before(e.Time.Add(-skew)) {
			if user, err := v.decider(a, p); err == nil {
				return nil, fmt.Errorf("%s had refused it", user)
			}
		}
	}
	for _, u := range strings.Split(e.Detail["approved_by"], ",") {
		if u != "" && !slices.Contains(who, u) {
			return nil, fmt.Errorf("the log names %s, but there is no valid approval of theirs", u)
		}
	}
	if len(who) < max(1, rule.Count) {
		return nil, fmt.Errorf("%d approvals are needed, there are %d", max(1, rule.Count), len(who))
	}
	if !rule.PerRequest {
		return who, nil
	}
	if used[h] != nil {
		return nil, errors.New("the approval was used twice")
	}
	used[h] = e
	if r.Op == "" || r.Op != e.Detail["op_sha256"] {
		return nil, errors.New("the call isn't the one that was approved")
	}
	ops := v.recorded(session, "op")
	if len(ops) == 0 {
		v.note("the exact call of event %d isn't in this file, only its hash", e.Seq)
		return who, nil
	}
	var parts [][]byte
	d := sha256.New()
	if json.Unmarshal([]byte(ops[0]), &parts) != nil {
		return nil, errors.New("the recorded call is unreadable")
	}
	for _, x := range parts {
		fmt.Fprintf(d, "%d:%s,", len(x), x)
	}
	if hex.EncodeToString(d.Sum(nil)) != r.Op {
		return nil, errors.New("the recorded call isn't the one that was approved")
	}
	return who, nil
}

func count(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	if s, ok := strings.CutSuffix(what, "y"); ok {
		what = s + "ie"
	}
	return fmt.Sprint(n, " ", what, "s")
}

// clean keeps text from the file from playing with the reader's screen.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || unicode.IsPrint(r) {
			return r
		}
		return '�'
	}, s)
}

// block is text of several lines, each already marked as quoted.
type block string

// Print writes the report for people.
func (r *Report) Print(w io.Writer, full bool) {
	// A value stays on its line, so that none can look like a line of this report.
	p := func(f string, a ...any) {
		for i := range a {
			switch s := a[i].(type) {
			case string:
				a[i] = strings.NewReplacer("\n", "\ufffd", "\t", "\ufffd").Replace(s)
			case block:
				a[i] = string(s)
			}
		}
		fmt.Fprint(w, clean(fmt.Sprintf(f, a...)))
	}
	if len(r.Bad) > 0 {
		p("NOT VALID\n")
		for _, x := range r.Bad {
			p("  - %s\n", x)
		}
	} else {
		p("VALID\n")
	}
	if t := r.Task; t != nil {
		p("\nTask %s: %s\n  %s gave it to agent %s\n  on %s, from %s to %s\n", t.ID, t.Purpose, r.Who, t.Agent, strings.Join(t.Resources, ", "), t.Created.UTC().Format(time.RFC3339), t.NotAfter.UTC().Format(time.RFC3339))
		if l := t.Limits; l.Calls+l.Rows+l.Changes > 0 {
			p("  limits: %d calls, %d rows, %d changes (0 is no limit)\n", l.Calls, l.Rows, l.Changes)
		}
	}
	if len(r.Calls) > 0 {
		p("\nWhat happened\n")
	}
	planned := 0
	for i, c := range r.Calls {
		e := c.Ev
		if e.Type == "plan.step" {
			// Their content follows where they run, and it is compared there.
			if planned++; i+1 == len(r.Calls) || r.Calls[i+1].Ev.Type != "plan.step" {
				p("  %s  PLANNED  %s, one approval asked for\n", e.Time.UTC().Format("2006-01-02 15:04:05"), count(planned, "call"))
				planned = 0
			}
			continue
		}
		what := strings.TrimSpace(e.Action + " " + e.Detail["call"])
		out := map[string]string{"allow": "ALLOWED", "deny": "REFUSED", "approval": "WAITS FOR APPROVAL"}[e.Outcome]
		p("  %s  %s  %s on %s, at %s\n", e.Time.UTC().Format("2006-01-02 15:04:05"), cmp.Or(out, strings.ToUpper(e.Outcome)), what, e.Resource, c.Gateway)
		if len(c.Approved) > 0 {
			p("      approved by %s\n", strings.Join(c.Approved, ", "))
		}
		if len(e.Policies) > 0 {
			p("      rules %s of policy %s\n", strings.Join(e.Policies, ", "), cmp.Or(e.Detail["policy"], "?"))
		}
		if s := e.Detail["reason"]; s != "" {
			p("      reason: %s\n", s)
		}
		if c.Result != "" {
			p("      result: %s\n", c.Result)
		}
		if text := []rune(c.Text); len(text) > 0 {
			if !full && len(text) > 400 {
				text = append(text[:400:400], []rune(" ... (--full shows all)")...)
			}
			p("      | %s\n", block(strings.ReplaceAll(strings.TrimSpace(string(text)), "\n", "\n      | ")))
		}
	}
	p("\nChecked\n")
	for _, x := range r.Good {
		p("  - %s\n", x)
	}
	if len(r.Notes) > 0 {
		p("\nTo know\n")
		for _, x := range r.Notes {
			p("  - %s\n", x)
		}
	}
}
