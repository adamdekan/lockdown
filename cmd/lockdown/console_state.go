package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/adamdekan/lockdown/internal/mesh"
	"github.com/adamdekan/lockdown/internal/node"
	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
)

type uiTask struct {
	*trust.Task
	Withdrawn bool `json:"withdrawn,omitempty"`
}

type uiNode struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Kind      string    `json:"kind"`
	User      string    `json:"user,omitempty"`
	Tags      []string  `json:"tags"`
	IP4       string    `json:"ip4"`
	IP6       string    `json:"ip6"`
	Path      string    `json:"path"` // direct relay none, empty for a device with no contact to this one
	Endpoint  string    `json:"endpoint,omitempty"`
	Alive     bool      `json:"alive"`
	PQ        bool      `json:"pq"`
	Self      bool      `json:"self"`
	Mine      bool      `json:"mine"` // the person may revoke it with their own key
	OS        string    `json:"os,omitempty"`
	Version   string    `json:"version,omitempty"`
	Behind    bool      `json:"behind,omitempty"`
	Relay     string    `json:"relay,omitempty"`
	Endpoints []string  `json:"endpoints,omitempty"`
	SSO       time.Time `json:"sso,omitzero"`
	Token     string    `json:"token"` // the delegation it joined with
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	Dead      string    `json:"dead,omitempty"`
}

type uiSecret struct {
	Name     string      `json:"name"`
	Versions []uiVersion `json:"versions"`
	CutOff   bool        `json:"cut_off"` // a rotation has no known end
	Reveal   string      `json:"reveal"`  // what this person may do, by policy
	Rotate   string      `json:"rotate"`
}

type uiVersion struct {
	Version int64     `json:"version"`
	State   string    `json:"state"`
	By      string    `json:"by"`
	Created time.Time `json:"created"`
	Readers int       `json:"readers"`
}

type uiPending struct {
	Kind    string    `json:"kind"`
	ID      string    `json:"id"`
	Title   string    `json:"title"`
	Hash    string    `json:"hash"`             // what exactly is shown here
	Unseen  bool      `json:"unseen,omitempty"` // there is more in it than Before and After tell
	Signers []string  `json:"signers"`
	Need    int       `json:"need"`
	Mine    bool      `json:"mine"` // signed by the unlocked admin
	Created time.Time `json:"created"`
	Before  string    `json:"before,omitempty"`
	After   string    `json:"after,omitempty"`
}

type uiToken struct {
	ID       string    `json:"id"`
	Kind     string    `json:"kind"`
	User     string    `json:"user,omitempty"`
	Name     string    `json:"name,omitempty"`
	Tags     []string  `json:"tags"`
	MaxUses  int       `json:"max_uses"`
	Uses     int       `json:"uses"`
	NotAfter time.Time `json:"not_after"`
	Dead     string    `json:"dead,omitempty"`
}

type uiKey struct {
	Present bool      `json:"present"`
	Until   time.Time `json:"until,omitzero"` // zero when locked
	Name    string    `json:"name,omitempty"`
}

type uiFinding struct {
	Level   string `json:"level"` // high medium low
	Title   string `json:"title"`
	Detail  string `json:"detail"`
	To      string `json:"to"`
	Control string `json:"control"`
}

type uiState struct {
	Self      uiSelf              `json:"self"`
	Net       string              `json:"net"`
	NetID     string              `json:"net_id"`
	Domain    string              `json:"domain"`
	Version   string              `json:"version"`
	Online    bool                `json:"online"`
	LinkError string              `json:"link_error,omitempty"`
	IsAuditor bool                `json:"is_auditor"`
	Admin     uiKey               `json:"admin"`
	Auditor   uiKey               `json:"auditor"`
	Authority uiAuthority         `json:"authority"`
	Policy    *policy.Doc         `json:"policy"`
	Access    []uiAccess          `json:"access"`
	Requests  []requestRow        `json:"requests"`
	Nodes     []uiNode            `json:"nodes"`
	Tasks     []uiTask            `json:"tasks"`
	Secrets   []uiSecret          `json:"secrets"`
	Pending   []uiPending         `json:"pending"`
	KeyOffers []*trust.KeyOffer   `json:"key_offers"` // security keys that no admin has accepted yet
	Tokens    []uiToken           `json:"tokens"`
	Findings  []uiFinding         `json:"findings"`
	Problems  []string            `json:"problems"`
	Forwards  []uiForward         `json:"forwards"`
	Login     string              `json:"login_error,omitempty"`
	Services  map[string][]string `json:"services"` // gateway tag to live gateways
}

type uiSelf struct {
	Principal string    `json:"principal"`
	User      string    `json:"user"`
	Device    string    `json:"device"`
	Kind      string    `json:"kind"`
	Groups    []string  `json:"groups"`
	SSO       bool      `json:"sso"` // a fresh sign-on is recorded
	SSOAt     time.Time `json:"sso_at,omitzero"`
	NoNode    bool      `json:"no_node"` // only an admin key, no device in the network
}

type uiAccess struct {
	accessRow
	Cells []uiCell `json:"cells"`
}

// mayNow evaluates every action and login of a resource with what is true at
// this moment: the sign-on, running tasks and approvals.
func mayNow(st *trust.State, self *trust.Node, name string, sso bool) []uiCell {
	r := st.Policy.Resource(name)
	logins := r.Logins
	if len(logins) == 0 {
		logins = []string{""}
	}
	var out []uiCell
	for _, l := range logins {
		for _, a := range possible(r) {
			f := policy.Facts{Simple: true, Login: l, SSO: sso}
			if t := st.ActiveTask(self, name, time.Now()); t != nil && self.Kind == "agent" {
				f.Task, f.Purpose = true, t.Purpose
			}
			if g := st.Granted(self, name, a, "", time.Now()); g != nil {
				f.Approved, f.Approvals = true, len(g.Approvers)
			}
			out = append(out, survey(st.Engine, st.Principal(self), name, a, l, st.Engine.TargetFor(r), f))
		}
	}
	return out
}

type uiAuthority struct {
	Epoch     int64     `json:"epoch"`
	Threshold int       `json:"threshold"`
	Admins    []uiAdmin `json:"admins"`
}

type uiAdmin struct {
	Name         string               `json:"name"`
	Key          string               `json:"key"`
	SecurityKeys []policy.SecurityKey `json:"security_keys"`
	Me           bool                 `json:"me"`
}

// state answers at once, or, when the caller names the revision it already
// has, as soon as something changes.
func (c *console) state(ctx context.Context, q *consoleCall) (any, error) {
	since := q.get("rev")
	for end := time.Now().Add(10 * time.Second); ; {
		s, live, err := c.build(ctx)
		if err != nil {
			return nil, err
		}
		b, err := json.Marshal(s)
		if err != nil {
			return nil, err
		}
		h := sha256.Sum256(b)
		rev := hex.EncodeToString(h[:8])
		if rev != since || time.Now().After(end) {
			return map[string]any{"rev": rev, "now": time.Now(), "state": json.RawMessage(b), "live": live}, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(700 * time.Millisecond):
		}
	}
}

// uiLive holds numbers that change all the time and don't count as a change.
type uiLive struct {
	RTT      map[string]string `json:"rtt"`
	Tx       map[string]int64  `json:"tx"`
	Rx       map[string]int64  `json:"rx"`
	Direct   int64             `json:"direct"`
	Relayed  int64             `json:"relayed"`
	LastSeen time.Time         `json:"link_at"`
	Seen     map[string]int64  `json:"seen"` // seconds since a control server heard from the node
}

// watchSeen keeps the servers' view of who is online. It only feeds the screen.
func (c *console) watchSeen() {
	for {
		var m map[string]time.Time
		ctx, done := context.WithTimeout(c.ctx, 8*time.Second)
		err := c.l.Call(ctx, "GET", "/seen", nil, &m)
		done()
		c.seenMu.Lock()
		if err != nil {
			m = nil
		}
		c.seen = m
		c.seenMu.Unlock()
		select {
		case <-c.ctx.Done():
			return
		case <-time.After(15 * time.Second):
		}
	}
}

func (c *console) seenAgo() map[string]int64 {
	c.seenMu.Lock()
	defer c.seenMu.Unlock()
	out := map[string]int64{}
	for id, t := range c.seen {
		out[id] = int64(time.Since(t).Seconds())
	}
	return out
}

func short(key string) string { return key[:min(len(key), 12)] }

func (c *console) build(ctx context.Context) (*uiState, *uiLive, error) {
	st, self, err := c.ledger(ctx)
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	var s node.StatusReply
	if self != nil {
		if err := c.l.Call(ctx, "GET", "/status", nil, &s); err != nil {
			return nil, nil, err
		}
	}
	out := &uiState{Net: st.Authority.Name, NetID: st.Net, Domain: mesh.Domain(st), Version: mesh.Version, Online: self == nil || s.Link.OK, LinkError: s.Link.Error,
		Policy: st.Policy, Problems: append([]string{}, st.Problems...), Access: []uiAccess{}, Requests: []requestRow{}, Nodes: []uiNode{}, Tasks: []uiTask{}, Secrets: []uiSecret{},
		Pending: []uiPending{}, KeyOffers: []*trust.KeyOffer{}, Tokens: []uiToken{}, Forwards: c.forwardList(), Services: map[string][]string{},
		Authority: uiAuthority{Epoch: st.Authority.Epoch, Threshold: st.Authority.Threshold}}
	live := &uiLive{RTT: map[string]string{}, Tx: map[string]int64{}, Rx: map[string]int64{}, Direct: s.Mesh.DirectTx, Relayed: s.Mesh.RelayTx, LastSeen: s.Link.At, Seen: c.seenAgo()}
	for _, a := range st.Authority.Admins {
		out.Authority.Admins = append(out.Authority.Admins, uiAdmin{a.Name, short(a.Key), append([]policy.SecurityKey{}, a.SecurityKeys...), false})
	}
	c.loginMu.Lock()
	out.Login = c.loginErr
	c.loginMu.Unlock()

	c.mu.Lock()
	var ast *trust.State
	mine := ""
	if c.admin != nil {
		ast, mine = c.admin.st, c.admin.key.Public()
		for i, a := range st.Authority.Admins {
			out.Authority.Admins[i].Me = a.Key == mine
		}
		out.Admin.Until, out.Admin.Name = c.adminTill.Truncate(time.Second), c.admin.file.Name
	}
	if c.auditor != nil {
		out.Auditor.Until = c.audTill.Truncate(time.Second)
	}
	c.mu.Unlock()
	out.Admin.Present, out.Auditor.Present = exists(filepath.Join(c.adminDir, "admin.key")), exists(c.identity)

	if self == nil {
		out.Self = uiSelf{Principal: out.Admin.Name, Kind: "admin", NoNode: true, Groups: []string{}}
	} else {
		out.Self = uiSelf{Principal: st.Principal(self).String(), User: self.User, Device: self.Name, Kind: self.Kind, Groups: groupsOf(st, self.User)}
		if x := st.SSO[self.ID]; x != nil && st.Policy != nil && st.Policy.OIDC != nil && now.Sub(x.At) < st.Policy.OIDC.MaxAge.D() {
			out.Self.SSO, out.Self.SSOAt = true, x.At
		}
		out.IsAuditor = st.Auditor(self)
		for _, r := range access(st, self) {
			out.Access = append(out.Access, uiAccess{r, mayNow(st, self, r.Resource, out.Self.SSO)})
		}
		if st.Policy != nil {
			out.Requests = append(out.Requests, requestRows(ctx, c.l, st, self)...)
		}
	}

	peers := map[string]mesh.PeerStatus{}
	for _, p := range s.Mesh.Peers {
		peers[p.Name] = p
	}
	uses := map[string]int{}
	for _, n := range st.Nodes {
		uses[n.Delegation]++
		x := uiNode{ID: n.ID, Name: n.Name, Kind: n.Kind, User: n.User, Tags: append([]string{}, n.Tags...), IP4: n.IP4.String(), IP6: n.IP6.String(), Token: n.Delegation,
			NotBefore: n.NotBefore, NotAfter: n.NotAfter, Self: self != nil && n.ID == self.ID,
			Mine: self != nil && self.Kind == "human" && n.User != "" && strings.EqualFold(n.User, self.User)}
		if p := st.Presence[n.ID]; p != nil {
			x.OS, x.Version, x.Behind, x.Relay = p.OS, p.Version, p.Behind, p.Relay
			for _, e := range p.Endpoints {
				x.Endpoints = append(x.Endpoints, e.String())
			}
		}
		if p := st.SSO[n.ID]; p != nil {
			x.SSO = p.At
		}
		if err := st.Live(n, now); err != nil {
			x.Dead = err.Error()
		} else if p, ok := peers[n.Name]; ok {
			x.Path, x.Endpoint, x.Alive, x.PQ = p.Path, p.Addr, p.Alive, p.PQ
			live.RTT[n.ID], live.Tx[n.ID], live.Rx[n.ID] = p.RTT, p.Tx, p.Rx
		}
		if x.Dead == "" && n.Kind == "gateway" {
			for _, t := range n.Tags {
				out.Services[t] = append(out.Services[t], n.Name)
			}
		}
		out.Nodes = append(out.Nodes, x)
	}
	for _, v := range out.Services {
		slices.Sort(v)
	}
	slices.SortFunc(out.Nodes, func(a, b uiNode) int { return strings.Compare(a.Name+a.ID, b.Name+b.ID) })
	for i, ts := range [][]*trust.Task{slices.Collect(maps.Values(st.Tasks)), st.Withdrawn} {
		for _, t := range ts {
			if now.Sub(t.NotAfter) < 7*24*time.Hour {
				out.Tasks = append(out.Tasks, uiTask{t, i == 1})
			}
		}
	}
	sort.Slice(out.Tasks, func(i, j int) bool { return out.Tasks[i].Created.After(out.Tasks[j].Created) })

	for id, d := range st.Delegations {
		if now.Sub(d.NotAfter) > 7*24*time.Hour {
			continue
		}
		out.Tokens = append(out.Tokens, uiToken{ID: id, Kind: d.Kind, User: d.User, Name: d.Name, Tags: append([]string{}, d.Tags...), MaxUses: d.MaxUses, Uses: uses[id], NotAfter: d.NotAfter, Dead: st.Dead["delegation/"+id]})
	}
	sort.Slice(out.Tokens, func(i, j int) bool { return out.Tokens[i].NotAfter.After(out.Tokens[j].NotAfter) })

	if st.Policy != nil {
		for _, d := range st.Policy.Secrets {
			x := uiSecret{Name: d.Name, Versions: []uiVersion{}, Reveal: "deny", Rotate: "deny"}
			if self != nil {
				t := policy.Target{Type: "Secret", Name: d.Name, Kind: d.Kind, Tags: d.Tags}
				f := policy.Facts{SSO: out.Self.SSO}
				if self.Kind != "agent" {
					x.Reveal = verdict(st.Engine.Decide(st.Principal(self), "reveal", t, f))
				}
				x.Rotate = verdict(st.Engine.Decide(st.Principal(self), "rotate", t, f))
			}
			if ast != nil {
				x.CutOff = ast.CutOff(d.Name, now)
				for _, v := range ast.Secrets[d.Name] {
					by := "admin " + short(v.By)
					for _, a := range ast.Authority.Admins {
						if a.Key == v.By {
							by = a.Name
						}
					}
					if n := ast.Nodes[v.By]; n != nil {
						by = "gateway " + n.Name
					}
					x.Versions = append(x.Versions, uiVersion{v.Version, v.State, by, v.Created, len(v.Recipients)})
				}
			}
			out.Secrets = append(out.Secrets, x)
		}
	}
	c.ledMu.Lock()
	led := c.led
	c.ledMu.Unlock()
	out.Pending = pending(led, st, mine)
	for _, o := range st.KeyOffers {
		if st.Policy == nil || !slices.ContainsFunc(st.Policy.SecurityKeys, func(k policy.SecurityKey) bool { return k.ID == o.Key.ID }) {
			out.KeyOffers = append(out.KeyOffers, o)
		}
	}
	out.Findings = findings(st, ast, now)
	return out, live, nil
}

func verdict(v policy.Verdict) string {
	if len(v.Needs) > 0 {
		return "needs " + strings.Join(v.Needs, " and ")
	}
	return string(v.Outcome)
}

func groupsOf(st *trust.State, user string) []string {
	return append([]string{}, st.GroupsOf(user)...)
}

// pending lists changes that wait for the signatures of more admins.
func pending(l *trust.Ledger, st *trust.State, mine string) []uiPending {
	out := []uiPending{}
	add := func(kind string, it *trust.Item, title string, at time.Time) *uiPending {
		p := uiPending{Kind: kind, ID: it.ID, Title: trust.Printable(title), Hash: it.Env.Hash(), Signers: []string{}, Need: st.Authority.Threshold, Created: at, Mine: mine != "" && st.Authority.Signed(st.Net, it.Env, mine)}
		for _, a := range st.Authority.Admins {
			if st.Authority.Signed(st.Net, it.Env, a.Key) {
				p.Signers = append(p.Signers, a.Name)
			}
		}
		if len(p.Signers) == 0 || len(p.Signers) >= p.Need {
			return nil
		}
		out = append(out, p)
		return &out[len(out)-1]
	}
	for _, it := range l.All(trust.KPolicy) {
		if d, err := policy.ParseJSON(it.Env.Payload); err == nil && (st.Policy == nil || d.Epoch > st.Policy.Epoch) {
			if p := add(trust.KPolicy, it, fmt.Sprintf("Policy version %d", d.Epoch), d.Created); p != nil {
				p.After = yamlText(d)
				if st.Policy != nil {
					p.Before = yamlText(st.Policy)
				}
				p.Unseen = !allShown(d, p.After)
			}
		}
	}
	for _, it := range l.All(trust.KAuthority) {
		if a, err := trust.Decode[trust.Authority](it.Env); err == nil && a.Epoch == st.Authority.Epoch+1 {
			if p := add(trust.KAuthority, it, "Change of the admins", a.Created); p != nil {
				p.Before, p.After = authorityText(st.Authority), authorityText(a)
				p.Unseen = p.After == p.Before
			}
		}
	}
	for _, it := range l.All(trust.KDelegation) {
		if d, err := trust.Decode[trust.Delegation](it.Env); err == nil && st.Delegations[d.ID] == nil && time.Now().Before(d.NotAfter) {
			if p := add(trust.KDelegation, it, "New "+d.Kind+" "+d.Name, d.NotBefore); p != nil {
				p.After = delegationText(d)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return out
}

// inLine keeps a value from looking like further lines of the text around it.
func inLine(s string) string {
	if strings.ContainsAny(s, "\n\r\u0085\u2028\u2029") {
		return strconv.Quote(s)
	}
	return s
}

func authorityText(a *trust.Authority) string {
	s := fmt.Sprintf("network: %s\nsignatures needed: %d\nadmins:\n", inLine(a.Name), a.Threshold)
	for _, x := range a.Admins {
		s += "  - " + inLine(x.Name) + " (key " + short(x.Key) + ")\n    recovers secrets with: " + digest(x.Recipient) + "\n"
		for _, k := range x.SecurityKeys {
			s += "    signs only with security key: " + inLine(k.Name) + " (" + keyCode(k.Key) + ")\n"
		}
	}
	if a.Range4 != "" {
		s += "addresses: " + inLine(a.Range4) + "\n"
	}
	if a.Needs > 0 {
		s += fmt.Sprintf("needs programs with policy format: %d\n", a.Needs)
	}
	if a.PolicyMin > 0 {
		s += fmt.Sprintf("no policy older than version: %d\n", a.PolicyMin)
	}
	return s
}

func delegationText(d *trust.Delegation) string {
	or := func(v, empty string) string { return cmp.Or(inLine(v), empty) }
	uses, ends := "without limit", "with the longest life the network allows"
	if d.MaxUses > 0 {
		uses = fmt.Sprint(d.MaxUses)
	}
	if d.NodeTTL > 0 {
		ends = d.NodeTTL.String() + " after it joined"
	}
	return fmt.Sprintf("kind: %s\nname: %s\nperson: %s\ntags: %s\nuses: %s\nvalid from: %s\nvalid until: %s\nwhat joins with it ends: %s\nkey: %s\n", inLine(d.Kind), or(d.Name, "any"), or(d.User, "none"), or(strings.Join(d.Tags, ", "), "none"), uses,
		d.NotBefore.UTC().Format(time.RFC3339), d.NotAfter.UTC().Format(time.RFC3339), ends, short(d.Key))
}

func digest(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:8])
}

// keyCode is the code that the console and the phone show for a key.
func keyCode(key string) string {
	b, _ := base64.RawURLEncoding.DecodeString(key)
	h := sha256.Sum256(b)
	c := hex.EncodeToString(h[:10])
	return strings.Join([]string{c[:4], c[4:8], c[8:12], c[12:16], c[16:]}, " ")
}

// allShown tells whether a text holds everything that is in a policy.
func allShown(d *policy.Doc, text string) bool {
	o, err := policy.ParseYAML([]byte(text))
	if err != nil {
		return false
	}
	o.Epoch, o.Needs, o.Created = d.Epoch, d.Needs, d.Created
	a, _ := json.Marshal(o)
	b, _ := json.Marshal(d)
	return bytes.Equal(a, b)
}

func yamlText(d *policy.Doc) string {
	b, err := policy.ToYAML(d)
	if err != nil {
		return err.Error()
	}
	return string(b)
}

// findings compares the network with good practice. Every entry is computed
// from signed state, none is a general tip.
func findings(st, admin *trust.State, now time.Time) []uiFinding {
	out := []uiFinding{}
	add := func(level, title, detail, to, control string) {
		out = append(out, uiFinding{level, title, detail, to, control})
	}
	if st.Authority.Threshold < 2 {
		add("high", "One admin key can change everything", "A single stolen admin key and its passphrase are enough to change the policy. Add a second admin and require two signatures.", "/settings/admins", "ISO 27001 A.8.2, A.5.3")
	}
	var unkeyed []string
	for _, a := range st.Authority.Admins {
		if len(a.SecurityKeys) == 0 {
			unkeyed = append(unkeyed, a.Name)
		}
	}
	if len(unkeyed) > 0 {
		add("medium", "Admin keys without security keys", "The admin key file and its passphrase are enough to sign as "+strings.Join(unkeyed, ", ")+". With security keys, a stolen file can't change anything.", "/settings/admins", "ISO 27001 A.8.2, NIS2 Art. 21(2)(j)")
	}
	if len(unkeyed) < len(st.Authority.Admins) {
		if old := olderThan(st, trust.NeedsAdminKeys); len(old) > 0 {
			add("high", "Gateways that ignore the admins' security keys", strings.Join(old, ", ")+" still accept an admin key alone. Update them.", "/network", "ISO 27001 A.8.8")
		}
	}
	d := st.Policy
	if d == nil {
		add("high", "No policy is in force", "Nothing is allowed until the first policy is signed.", "/policy", "ISO 27001 A.5.15")
		return out
	}
	if len(d.Auditors) == 0 {
		add("high", "Nobody can read the audit log", "Add an auditor, so that events and recordings can be reviewed.", "/settings/network", "ISO 27001 A.8.15")
	}
	var open []string
	for _, r := range d.Resources {
		if r.Type == "mcp" && r.Tools == nil {
			open = append(open, r.Name)
		}
	}
	if len(open) > 0 {
		add("medium", "MCP servers can change their tools unnoticed", "A model follows the description of a tool. Read and accept the tools of "+strings.Join(open, ", ")+", then a changed one is blocked until you accept it again.", "/resources/"+open[0], "ISO 27001 A.5.21, A.8.32")
	}
	if d.OIDC == nil {
		add("medium", "No single sign-on", "Without an identity provider, access depends on device keys and passphrases alone.", "/settings/network", "ISO 27001 A.8.5, NIS2 Art. 21(2)(j)")
	}
	if len(d.Control) < 2 {
		add("medium", "Only one control server", "Open sessions survive an outage, but new devices and approvals wait until it is back.", "/settings/network", "ISO 27001 A.8.14")
	}
	if len(d.Tests) == 0 {
		add("low", "The policy has no tests", "Tests stop a change that opens or closes access by mistake.", "/policy", "ISO 27001 A.8.32")
	}
	gws := map[string]bool{}
	var plain, still []string
	for _, r := range d.Resources {
		gws[r.Gateway] = true
		if r.TLS.Mode == "off" {
			plain = append(plain, r.Name)
		}
	}
	for _, t := range slices.Sorted(maps.Keys(gws)) {
		switch len(st.Gateways(t)) {
		case 0:
			add("high", "No gateway serves "+t, "Resources behind this tag can't be reached.", "/network", "ISO 27001 A.8.14")
		case 1:
			add("medium", "One gateway serves "+t, "Resources behind this tag are lost with that machine. Add a second gateway.", "/network", "ISO 27001 A.8.14")
		}
	}
	soon := 0
	for _, n := range st.Nodes {
		if st.Live(n, now) == nil && n.Kind != "agent" && n.NotAfter.Sub(now) < 14*24*time.Hour {
			soon++
		}
	}
	if soon > 0 {
		add("medium", fmt.Sprintf("%d device(s) expire within 14 days", soon), "They lose access when their identity ends. Invite them again before that.", "/devices", "ISO 27001 A.5.16")
	}
	for _, s := range d.Stores {
		if s.Type != "azure" {
			continue
		}
		for _, n := range st.Gateways(s.Gateway) {
			if p := st.Presence[n.ID]; p != nil && len(p.Certs) > 1 {
				c, err := x509.ParseCertificate(p.Certs[1])
				if err == nil {
					add("medium", n.Name+" has a new certificate for "+s.Name, "The old one ends on "+c.NotAfter.Format("2 January 2006")+". Run the setup commands again before that. If you have, ignore this.", "/vault", "ISO 27001 A.8.24")
				}
			}
		}
	}
	for _, s := range d.Secrets {
		if s.From != nil {
			continue
		}
		if policy.Rotates(s.Kind) && s.RotateEvery == 0 {
			still = append(still, s.Name)
		}
		if admin != nil && len(admin.Secrets[s.Name]) == 0 {
			add("high", "No value stored for "+s.Name, "Resources that use this credential refuse every session.", "/vault", "ISO 27001 A.5.17")
		}
		if admin != nil && admin.CutOff(s.Name, now) {
			add("medium", "A rotation of "+s.Name+" was cut off", "The gateways try to find out which value the target accepts. Until then, reveal and break glass show both.", "/vault", "ISO 27001 A.5.17")
		}
	}
	if len(plain) > 0 {
		add("medium", "The last hop is not encrypted", "From the gateway to "+strings.Join(plain, ", ")+". Turn on TLS checking in the resource.", "/resources/"+plain[0], "ISO 27001 A.8.24")
	}
	bare := map[string]bool{}
	for _, n := range st.Nodes {
		if n.Kind != "human" || n.ApproveKey == "" || st.Live(n, now) != nil || len(d.KeysOf(n.User)) > 0 {
			continue
		}
		for _, r := range d.Resources {
			if st.InGroup(n.User, r.Approval.By) {
				bare[n.User] = true
			}
		}
	}
	if len(bare) > 0 {
		add("medium", "Approvers without a security key", strings.Join(slices.Sorted(maps.Keys(bare)), ", ")+" can approve with a passphrase alone. A security key keeps a stolen laptop from approving.", "/people", "ISO 27001 A.8.5, NIS2 Art. 21(2)(j)")
	}
	if len(still) > 0 {
		add("low", "Credentials without automatic rotation", strings.Join(still, ", ")+" can be rotated on a schedule.", "/vault", "ISO 27001 A.5.17")
	}
	rank := map[string]int{"high": 0, "medium": 1, "low": 2}
	sort.SliceStable(out, func(i, j int) bool { return rank[out[i].Level] < rank[out[j].Level] })
	return out
}
