package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/adamdekan/lockdown/internal/gateway"
	"github.com/adamdekan/lockdown/internal/mesh"
	"github.com/adamdekan/lockdown/internal/netx"
	"github.com/adamdekan/lockdown/internal/node"
	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

func cmdStatus(ctx context.Context, args []string) error {
	f := newFlags("status")
	dir := f.dir()
	js := f.Bool("json", false, "JSON output")
	if err := f.parse(args); err != nil {
		return err
	}
	l := node.NewLocal(*dir)
	b, err := l.Raw(ctx, "GET", "/status", nil)
	if err != nil {
		return err
	}
	if *js {
		os.Stdout.Write(b)
		return nil
	}
	var s node.StatusReply
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	n := s.Mesh.Self
	link := "connected"
	if !s.Link.OK {
		link = "UNREACHABLE, running on verified local state"
	}
	if s.Dead != "" {
		link = "NOT IN THE NETWORK ANY MORE: " + s.Dead
	}
	fmt.Printf("%s (%s) %s %s\ncontrol: %s   policy: %d   relay: %s\nnetwork: %s\n", n.Name, n.Kind, n.IP4, n.IP6, link, s.Policy, strings.SplitN(s.Mesh.Home, "#", 2)[0], s.Net)
	w := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(w, "PEER\tKIND\tPATH\tADDRESS\tRTT\tPOST-QUANTUM\tUSER")
	for _, p := range s.Mesh.Peers {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%v\t%s\n", p.Name, p.Kind, p.Path, p.Addr, p.RTT, p.PQ, p.User)
	}
	w.Flush()
	for _, p := range s.Problems {
		fmt.Println("problem:", p)
	}
	return nil
}

// possible lists the actions worth showing for a resource.
func possible(r *policy.Resource) []string {
	switch r.Type {
	case "ssh":
		return []string{"ssh:shell", "ssh:exec", "ssh:sftp"}
	case "postgres", "mysql":
		var out []string
		for p := range r.Profiles {
			out = append(out, "db:"+p)
		}
		sort.Strings(out)
		return out
	case "http":
		return []string{"http:read", "http:write"}
	case "rdp":
		return []string{"desktop:view", "desktop:control", "desktop:clipboard", "desktop:files"}
	case "vnc":
		return []string{"desktop:view", "desktop:control", "desktop:clipboard"}
	case "kubernetes":
		return []string{"k8s:read", "k8s:write", "k8s:exec", "k8s:connect", "k8s:secrets"}
	case "mcp":
		return []string{"mcp:list", "mcp:call", "mcp:read"}
	}
	return []string{"tcp:connect"}
}

type accessRow struct {
	Resource string            `json:"resource"`
	Type     string            `json:"type"`
	Address  string            `json:"address"`
	Logins   []string          `json:"logins,omitempty"`
	Database string            `json:"database,omitempty"`
	Actions  map[string]string `json:"actions"`
}

// access evaluates the signed policy locally. Where rules look at the call
// itself, such as its command or path, it says "with limits", and the gateway
// decides at that time.
func access(st *trust.State, self *trust.Node) []accessRow {
	var out []accessRow
	if st.Policy == nil {
		return out
	}
	for _, r := range st.Policy.Resources {
		row := accessRow{Resource: r.Name, Type: r.Type, Address: fmt.Sprintf("%s.%s:%d", r.Name, mesh.Domain(st), r.Port), Logins: r.Logins, Database: r.Database, Actions: map[string]string{}}
		any := false
		for _, a := range possible(r) {
			fa := policy.Facts{Simple: true}
			if len(r.Logins) > 0 {
				fa.Login = r.Logins[0]
			}
			if t := st.ActiveTask(self, r.Name, time.Now()); t != nil && self.Kind == "agent" {
				fa.Task, fa.Purpose = true, t.Purpose
			}
			if g := st.Granted(self, r.Name, a, "", time.Now()); g != nil {
				fa.Approved, fa.Approvals = true, len(g.Approvers)
			}
			x := survey(st.Engine, st.Principal(self), r.Name, a, fa.Login, st.Engine.TargetFor(r), fa)
			row.Actions[a] = x.text()
			any = any || x.Outcome != string(policy.Deny)
		}
		if any {
			out = append(out, row)
		}
	}
	return out
}

func cmdLs(ctx context.Context, args []string) error {
	f := newFlags("ls")
	dir := f.dir()
	js := f.Bool("json", false, "JSON output")
	if err := f.parse(args); err != nil {
		return err
	}
	led, self, err := node.NewLocal(*dir).Ledger(ctx)
	if err != nil {
		return err
	}
	rows := access(led.State(), self)
	if *js {
		return json.NewEncoder(os.Stdout).Encode(rows)
	}
	w := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(w, "RESOURCE\tTYPE\tADDRESS\tACTIONS")
	for _, r := range rows {
		var as []string
		for a, v := range r.Actions {
			as = append(as, a+" "+v)
		}
		sort.Strings(as)
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", r.Resource, r.Type, r.Address, strings.Join(as, ", "))
	}
	return w.Flush()
}

func fileRequest(ctx context.Context, l *node.Local, res, action, reason string, window time.Duration) (string, error) {
	var r struct {
		ID string `json:"id"`
	}
	err := l.Call(ctx, "POST", "/sign/request", map[string]any{"resource": res, "action": action, "reason": reason, "window": window,
		"summary": action + " as often as needed until the approval ends", "readers": approvers(ctx, l, res)}, &r)
	return r.ID, err
}

// approvers asks a gateway who else must be able to read a request. Who is in a
// group of the identity provider is known to gateways, not to every device.
func approvers(ctx context.Context, l *node.Local, res string) []string {
	led, _, err := l.Ledger(ctx)
	if err != nil {
		return nil
	}
	st := led.State()
	if !st.ProvidesApprovers(res) {
		return nil
	}
	for _, g := range st.Gateways(st.Policy.Resource(res).Gateway) {
		c, cancel := context.WithTimeout(ctx, 5*time.Second)
		b, err := gatewayCall(c, l, st, g, "GET", "/v1/approvers?resource="+url.QueryEscape(res), "")
		cancel()
		var out []string
		if err == nil && json.Unmarshal(b, &out) == nil {
			return out
		}
	}
	return nil // approvers named in the policy can still read it
}

func cmdRequest(ctx context.Context, args []string) error {
	f := newFlags("request")
	dir := f.dir()
	reason := f.String("reason", "", "why you need it")
	window := f.Duration("for", time.Hour, "how long")
	if err := f.parse(args); err != nil {
		return err
	}
	if len(f.pos) != 2 || *reason == "" {
		return errors.New("usage: lockdown request RESOURCE ACTION --reason TEXT [--for 1h]")
	}
	id, err := fileRequest(ctx, node.NewLocal(*dir), f.pos[0], f.pos[1], *reason, *window)
	if err == nil {
		fmt.Println(id)
	}
	return err
}

type requestRow struct {
	ID        string    `json:"id"`
	Who       string    `json:"who"`
	User      string    `json:"user"`
	Resource  string    `json:"resource"`
	Action    string    `json:"action"`
	Created   time.Time `json:"created"`
	Window    string    `json:"window"`
	State     string    `json:"state"`
	Have      int       `json:"have"`
	Need      int       `json:"need"`
	By        []string  `json:"by,omitempty"`
	Until     time.Time `json:"until,omitzero"`
	Exact     bool      `json:"exact"`
	Summary   string    `json:"summary,omitempty"`
	Reason    string    `json:"reason,omitempty"`
	Plan      string    `json:"plan,omitempty"`
	Step      int       `json:"step,omitempty"`
	Of        int       `json:"of,omitempty"`
	Title     string    `json:"title,omitempty"`
	CanDecide bool      `json:"can_decide"`
	Unread    bool      `json:"unread,omitempty"` // an exact call whose text can't be opened here
}

func requestRows(ctx context.Context, l *node.Local, st *trust.State, self *trust.Node) []requestRow {
	var out []requestRow
	for id, r := range st.Requests {
		n := st.Nodes[r.Node]
		row := requestRow{ID: id, Who: st.Principal(n).String(), User: n.User, Resource: r.Resource, Action: r.Action, Created: r.Created,
			Window: r.Window.String(), State: "waiting", Exact: r.Op != "", Plan: r.Plan, Step: r.Step, Of: r.Of, CanDecide: st.ApproverOK(r, self) == nil}
		if res := st.Policy.Resource(r.Resource); res != nil {
			row.Need = res.Approval.Count
			row.Window = min(r.Window, res.Approval.MaxWindow.D()).String()
		}
		for _, a := range st.Approvals[id] {
			if ap := st.Nodes[a.Node]; ap != nil {
				row.By = append(row.By, ap.User)
			} else if k := st.Policy.PhoneKey(a.Key); k != nil {
				row.By = append(row.By, k.User)
			}
			if !a.Approve {
				row.State = "denied"
				break
			}
			row.Have++
			row.State = "approved"
			if g := st.Granted(n, r.Resource, r.Action, r.Op, time.Now()); g == nil {
				row.State = "approved, expired or incomplete"
			} else {
				row.Until = g.Until
			}
		}
		if b, err := l.Raw(ctx, "POST", "/open", r.Sealed); err == nil {
			var t trust.RequestText
			if json.Unmarshal(b, &t) == nil {
				row.words(&t, r.Via != "")
			}
		}
		row.Unread = row.Exact && row.Summary == ""
		out = append(out, row)
	}
	sort.Slice(out, func(i, j int) bool {
		if a, b := out[i], out[j]; a.Plan != "" && a.Plan == b.Plan && a.Who == b.Who {
			return a.Step < b.Step
		}
		return out[i].Created.After(out[j].Created)
	})
	return out
}

// words takes over what the request says. Whoever wrote it may want it to look
// like something else, so nothing in it can turn or hide text.
func (r *requestRow) words(t *trust.RequestText, gateway bool) {
	r.Reason = trust.Printable(t.Reason)
	if gateway { // the gateway's words, not the requester's
		r.Summary, r.Title = trust.Printable(t.Summary), trust.Printable(t.Title)
	}
}

func cmdRequests(ctx context.Context, args []string) error {
	f := newFlags("requests")
	dir := f.dir()
	js := f.Bool("json", false, "JSON output")
	if err := f.parse(args); err != nil {
		return err
	}
	l := node.NewLocal(*dir)
	led, self, err := l.Ledger(ctx)
	if err != nil {
		return err
	}
	rows := requestRows(ctx, l, led.State(), self)
	if *js {
		return json.NewEncoder(os.Stdout).Encode(rows)
	}
	for _, r := range rows {
		fmt.Printf("%s  %s  %s wants %s on %s (%s)\n    %s\n", r.ID, r.State, r.Who, r.Action, r.Resource, r.Created.Local().Format("15:04"), strings.ReplaceAll(trust.Printable(r.Summary), "\n", "\n    "))
		if r.Reason != "" {
			fmt.Printf("    reason: %s\n", trust.Printable(r.Reason))
		}
		if r.Plan != "" {
			fmt.Printf("    step %d of %d of plan %s: %s\n", r.Step, r.Of, r.Plan, trust.Printable(r.Title))
		}
	}
	return nil
}

func approveKey(dir, passFile string) (*trust.Key, error) {
	pw, err := passphrase(passFile, "Approval passphrase", false)
	if err != nil {
		return nil, err
	}
	b, err := trust.UnlockFile(filepath.Join(dir, "approve.key"), pw)
	if err != nil {
		return nil, err
	}
	return trust.KeyFromSeed(b)
}

func decideRequest(ctx context.Context, l *node.Local, id string, yes bool, comment string, key func() (*trust.Key, error)) error {
	led, self, err := l.Ledger(ctx)
	if err != nil {
		return err
	}
	st := led.State()
	steps, err := decisionOf(st, self, id)
	if err != nil {
		return err
	}
	if yes {
		for _, r := range requestRows(ctx, l, st, self) {
			if r.Unread && slices.ContainsFunc(steps, func(s *trust.Request) bool { return s.ID == r.ID }) {
				return errors.New("the text of this call can't be opened with your keys, so nobody here knows what it does. Ask for it again, or refuse it")
			}
		}
	}
	k, err := key()
	if err != nil {
		return err
	}
	a := st.Approve(steps, yes, time.Now())
	a.Node, a.Comment = self.ID, comment
	e, err := trust.Sign(st.Net, trust.KApproval, a, k)
	if err == nil && yes { // refusing takes nothing but the approval key
		e, err = confirm(ctx, st, self.User, e)
	}
	if err != nil {
		return err
	}
	return l.Call(ctx, "POST", "/put", e, nil)
}

func decideCmd(ctx context.Context, name string, yes bool, args []string) error {
	f := newFlags(name)
	dir := f.dir()
	pass := f.String("passphrase-file", "", "file with your approval passphrase")
	comment := f.String("comment", "", "comment for the log")
	if err := f.parse(args); err != nil {
		return err
	}
	l := node.NewLocal(*dir)
	led, self, err := l.Ledger(ctx)
	// The request may have been filed a moment ago and still be on its way.
	known := func(st *trust.State) bool {
		_, err := decisionOf(st, self, f.arg(0))
		return st.Requests[f.arg(0)] != nil || err == nil
	}
	for i := 0; i < 15 && err == nil && !known(led.State()); i++ {
		time.Sleep(200 * time.Millisecond)
		led, self, err = l.Ledger(ctx)
	}
	if err != nil {
		return err
	}
	plan := f.arg(0)
	if r := led.State().Requests[plan]; r != nil && r.Plan != "" {
		plan = r.Plan
	}
	for _, r := range requestRows(ctx, l, led.State(), self) {
		if r.ID == f.arg(0) || r.Plan == plan {
			if r.Plan != "" {
				fmt.Printf("Step %d of %d of the plan %q: ", r.Step, r.Of, trust.Printable(r.Title))
			}
			fmt.Printf("%s (answers to %s) wants %s on %s\n%s\n", r.Who, r.User, r.Action, r.Resource, trust.Printable(r.Summary))
			if r.Reason != "" {
				fmt.Println("reason:", trust.Printable(r.Reason))
			}
		}
	}
	if err := decideRequest(ctx, l, f.arg(0), yes, *comment, func() (*trust.Key, error) { return approveKey(*dir, *pass) }); err != nil {
		return err
	}
	fmt.Println(map[bool]string{true: "approved", false: "denied"}[yes])
	return nil
}

func cmdApprove(ctx context.Context, a []string) error { return decideCmd(ctx, "approve", true, a) }
func cmdDeny(ctx context.Context, a []string) error    { return decideCmd(ctx, "deny", false, a) }

func cmdTask(ctx context.Context, args []string) error {
	f := newFlags("task")
	dir := f.dir()
	pass := f.String("passphrase-file", "", "file with your approval passphrase")
	purpose := f.String("purpose", "", "what the agent is supposed to do")
	res := f.String("resources", "", "comma separated resources")
	dur := f.Duration("for", time.Hour, "how long, at most 24h")
	var lim trust.TaskLimits
	f.Int64Var(&lim.Calls, "max-calls", 0, "most calls and database statements in total")
	f.Int64Var(&lim.Rows, "max-rows", 0, "most rows it may read from databases in total")
	f.Int64Var(&lim.Changes, "max-changes", 0, "most rows it may change in databases, plus calls that write to HTTP and Kubernetes APIs")
	if err := f.parse(args); err != nil {
		return err
	}
	if f.arg(0) == "" || *purpose == "" || *res == "" || *dur > 24*time.Hour {
		return errors.New("usage: lockdown task AGENT --purpose TEXT --resources A,B [--for 1h] [--max-calls N] [--max-rows N] [--max-changes N]")
	}
	id, err := giveTask(ctx, node.NewLocal(*dir), f.arg(0), *purpose, strings.Split(*res, ","), *dur, lim, func() (*trust.Key, error) { return approveKey(*dir, *pass) })
	if err == nil {
		fmt.Println(id)
	}
	return err
}

func giveTask(ctx context.Context, l *node.Local, agent, purpose string, resources []string, dur time.Duration, lim trust.TaskLimits, key func() (*trust.Key, error)) (string, error) {
	led, self, err := l.Ledger(ctx)
	if err != nil {
		return "", err
	}
	st := led.State()
	n := st.ByName(agent)
	if n == nil || n.Kind != "agent" || !strings.EqualFold(n.User, self.User) {
		return "", errors.New("you are not the sponsor of a live agent with this name")
	}
	if lim.Calls < 0 || lim.Rows < 0 || lim.Changes < 0 {
		return "", errors.New("a limit can't be negative")
	}
	if lim != (trust.TaskLimits{}) {
		if old := olderThan(st, trust.NeedsTaskLimits); len(old) > 0 {
			return "", fmt.Errorf("%s would ignore the limits. Update them first, or give a task without limits", strings.Join(old, ", "))
		}
	}
	k, err := key()
	if err != nil {
		return "", err
	}
	now := time.Now()
	t := trust.Task{ID: trust.NewID(), Agent: n.Name, Node: self.ID, Purpose: purpose, Resources: resources, Created: now, NotAfter: now.Add(dur)}
	if lim != (trust.TaskLimits{}) {
		t.Limits = &lim
	}
	e, err := trust.Sign(st.Net, trust.KTask, t, k)
	if err == nil {
		e, err = confirm(ctx, st, self.User, e)
	}
	if err != nil {
		return "", err
	}
	id, err := trust.ItemID(e)
	if err != nil {
		return "", err
	}
	return id, l.Call(ctx, "POST", "/put", e, nil)
}

func cmdKill(ctx context.Context, args []string) error {
	f := newFlags("kill")
	dir := f.dir()
	pass := f.String("passphrase-file", "", "file with your approval passphrase")
	reason := f.String("reason", "", "reason for the log")
	if err := f.parse(args); err != nil {
		return err
	}
	kind, target := f.arg(0), f.arg(1)
	if !slices.Contains([]string{"agent", "node", "task", "user"}, kind) || target == "" {
		return errors.New("usage: lockdown kill agent|node|task|user NAME")
	}
	if err := revoke(ctx, node.NewLocal(*dir), kind, target, *reason, func() (*trust.Key, error) { return approveKey(*dir, *pass) }); err != nil {
		return err
	}
	fmt.Println("revoked")
	return nil
}

func revoke(ctx context.Context, l *node.Local, kind, target, reason string, key func() (*trust.Key, error)) error {
	led, n, err := l.Ledger(ctx)
	if err != nil {
		return err
	}
	st := led.State()
	if kind == "node" {
		if n := st.ByName(target); n != nil {
			target = n.ID
		}
	}
	if err := st.Revocable(kind, target, n.User); err != nil {
		return err
	}
	k, err := key()
	if err != nil {
		return err
	}
	e, err := trust.Sign(st.Net, trust.KRevoke, trust.Revocation{ID: trust.NewID(), Kind: kind, Target: target, Reason: reason, At: time.Now()}, k)
	if err != nil {
		return err
	}
	return l.Call(ctx, "POST", "/put", e, nil)
}

func cmdLogin(ctx context.Context, args []string) error {
	f := newFlags("login")
	dir := f.dir()
	port := f.Int("port", 0, "local port for the redirect (default: the one in the policy, or any)")
	if err := f.parse(args); err != nil {
		return err
	}
	u, wait, err := startLogin(ctx, node.NewLocal(*dir), *port)
	if err != nil {
		return err
	}
	fmt.Println("Open this address to sign in:")
	fmt.Println(u)
	user, err := wait()
	if err == nil {
		fmt.Println("signed in as", user)
	}
	return err
}

// startLogin begins the OIDC code flow with PKCE and returns the address to
// open. The nonce commits to this device's key, which is what gateways check.
func startLogin(ctx context.Context, l *node.Local, port int) (string, func() (string, error), error) {
	led, self, err := l.Ledger(ctx)
	if err != nil {
		return "", nil, err
	}
	st := led.State()
	if st.Policy == nil || st.Policy.OIDC == nil {
		return "", nil, errors.New("this network has no single sign-on configured")
	}
	o := st.Policy.OIDC
	if port == 0 {
		port = o.Port
	}
	hc, err := gateway.OIDCClient(o)
	if err != nil {
		return "", nil, err
	}
	octx := oidc.ClientContext(ctx, hc)
	p, err := oidc.NewProvider(octx, o.Issuer)
	if err != nil {
		return "", nil, err
	}
	scopes := []string{"openid", "email", "profile"}
	var can struct {
		Scopes []string `json:"scopes_supported"`
	}
	if len(o.Groups) > 0 && p.Claims(&can) == nil && slices.Contains(can.Scopes, "groups") {
		scopes = append(scopes, "groups") // Entra ID has no such scope, there the app registration decides
	}
	ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		return "", nil, err
	}
	cfg := oauth2.Config{ClientID: o.ClientID, Endpoint: p.Endpoint(), Scopes: scopes,
		RedirectURL: fmt.Sprintf("http://127.0.0.1:%d/callback", ln.Addr().(*net.TCPAddr).Port)}
	b := make([]byte, 24)
	rand.Read(b)
	state, ver := base64.RawURLEncoding.EncodeToString(b), oauth2.GenerateVerifier()
	u := cfg.AuthCodeURL(state, oidc.Nonce(trust.SSONonce(st.Net, self.SignKey)), oauth2.S256ChallengeOption(ver), oauth2.SetAuthURLParam("prompt", "login"))
	done := make(chan error, 1)
	s := netx.LocalServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/callback" || r.URL.Query().Get("state") != state {
			http.Error(w, "unexpected request", http.StatusBadRequest)
			return
		}
		err := func() error {
			if e := r.URL.Query().Get("error"); e != "" {
				return errors.New(e)
			}
			t, err := cfg.Exchange(octx, r.URL.Query().Get("code"), oauth2.VerifierOption(ver))
			if err != nil {
				return err
			}
			raw, _ := t.Extra("id_token").(string)
			if _, err := gateway.VerifySSO(octx, st, self, raw); err != nil {
				return err
			}
			return l.Call(ctx, "POST", "/sign/sso", map[string]string{"id_token": raw}, nil)
		}()
		if err != nil {
			http.Error(w, "sign-in failed, it was not accepted", http.StatusForbidden)
		} else {
			io.WriteString(w, "Signed in. You can close this window.\n")
		}
		select {
		case done <- err:
		default:
		}
	}))
	go s.Serve(ln)
	return u, func() (string, error) {
		defer s.Close()
		select {
		case err := <-done:
			time.Sleep(200 * time.Millisecond) // lets the browser get its answer
			return self.User, err
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(5 * time.Minute):
			return "", errors.New("timed out")
		}
	}, nil
}

func self() string {
	p, err := os.Executable()
	if err != nil {
		return "lockdown"
	}
	return p
}

func runChild(c *exec.Cmd) error {
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	err := c.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return exitCode(ee.ExitCode())
	}
	return err
}

func hostKeys(st *trust.State, r *policy.Resource) []string {
	var out []string
	for _, g := range st.Gateways(r.Gateway) {
		out = append(out, g.SSHHostKey)
	}
	return out
}

func cmdSSH(ctx context.Context, args []string) error {
	dir := defaultDir("")
	for len(args) >= 2 && args[0] == "--dir" {
		dir, args = args[1], args[2:]
	}
	var opts []string
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		opts, args = append(opts, args[0]), args[1:]
	}
	if len(args) == 0 {
		return errors.New("usage: lockdown ssh [--dir DIR] [-t] LOGIN@RESOURCE [COMMAND]")
	}
	login, res, ok := strings.Cut(args[0], "@")
	if !ok {
		login, res = "", args[0]
	}
	led, _, err := node.NewLocal(dir).Ledger(ctx)
	if err != nil {
		return err
	}
	st := led.State()
	if st.Policy == nil || st.Policy.Resource(res) == nil || st.Policy.Resource(res).Type != "ssh" {
		return fmt.Errorf("%s is not an SSH resource", res)
	}
	r := st.Policy.Resource(res)
	if login == "" {
		login = r.Logins[0]
	}
	kh, err := os.CreateTemp("", "lockdown-hosts-")
	if err != nil {
		return err
	}
	defer os.Remove(kh.Name())
	for _, k := range hostKeys(st, r) {
		fmt.Fprintf(kh, "%s %s\n", res, k)
	}
	kh.Close()
	a := append(opts, "-F", "/dev/null", "-o", "UserKnownHostsFile="+kh.Name(), "-o", "GlobalKnownHostsFile=/dev/null", "-o", "StrictHostKeyChecking=yes",
		"-o", "HostKeyAlias="+res, "-o", "PreferredAuthentications=none", "-o", "LogLevel=ERROR",
		"-o", fmt.Sprintf("ProxyCommand='%s' nc --dir '%s' %s %d", self(), dir, res, r.Port), login+"@"+res)
	return runChild(exec.CommandContext(ctx, "ssh", append(a, args[1:]...)...))
}

func cmdNC(ctx context.Context, args []string) error {
	f := newFlags("nc")
	dir := f.dir()
	if err := f.parse(args); err != nil {
		return err
	}
	if len(f.pos) != 2 {
		return errors.New("usage: lockdown nc HOST PORT")
	}
	c, err := node.NewLocal(*dir).Dial(ctx, net.JoinHostPort(f.pos[0], f.pos[1]))
	if err != nil {
		return err
	}
	defer c.Close()
	go func() {
		io.Copy(c, os.Stdin)
		if w, ok := c.(interface{ CloseWrite() error }); ok {
			w.CloseWrite()
		}
	}()
	_, err = io.Copy(os.Stdout, c)
	return err
}

func forwardTo(ctx context.Context, l *node.Local, ln net.Listener, addr string) {
	context.AfterFunc(ctx, func() { ln.Close() })
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			up, err := l.Dial(ctx, addr)
			if err != nil {
				fmt.Fprintln(os.Stderr, "lockdown:", err)
				c.Close()
				return
			}
			node.Pipe(c, up)
		}()
	}
}

func cmdForward(ctx context.Context, args []string) error {
	f := newFlags("forward")
	dir := f.dir()
	listen := f.String("listen", "127.0.0.1:0", "local address, or unix:PATH")
	if err := f.parse(args); err != nil {
		return err
	}
	var ln net.Listener
	var err error
	if p, ok := strings.CutPrefix(*listen, "unix:"); ok {
		ln, err = net.Listen("unix", p)
		if err == nil {
			err = os.Chmod(p, 0o600)
		}
	} else {
		ln, err = net.Listen("tcp", *listen)
		fmt.Fprintln(os.Stderr, "note: every program on this computer can use a TCP forward with your identity, unix:PATH is private to you")
	}
	if err != nil {
		return err
	}
	fmt.Println("listening on", ln.Addr())
	forwardTo(ctx, node.NewLocal(*dir), ln, f.arg(0))
	return nil
}

// cmdSQL starts the usual client on a private socket that leads to the gateway.
func cmdSQL(typ string) func(context.Context, []string) error {
	return func(ctx context.Context, args []string) error {
		name := map[string]string{"postgres": "psql", "mysql": "mysql"}[typ]
		f := newFlags(name)
		dir := f.dir()
		profile := f.String("profile", "read", "profile to use")
		if err := f.parse(args); err != nil {
			return err
		}
		l := node.NewLocal(*dir)
		led, _, err := l.Ledger(ctx)
		if err != nil {
			return err
		}
		st := led.State()
		if st.Policy == nil || st.Policy.Resource(f.arg(0)) == nil || st.Policy.Resource(f.arg(0)).Type != typ {
			return fmt.Errorf("usage: lockdown %s RESOURCE [--profile NAME] [-- OPTIONS OF %s], for a %s resource", name, strings.ToUpper(name), typ)
		}
		r := st.Policy.Resource(f.arg(0))
		tmp, err := os.MkdirTemp("", "lockdown-db-") // mode 0700
		if err != nil {
			return err
		}
		defer os.RemoveAll(tmp)
		sock := filepath.Join(tmp, ".s.PGSQL.5432")
		a := []string{"-X", "-h", tmp, "-U", *profile, "-d", r.Database}
		if typ == "mysql" {
			a = []string{"--no-defaults", "--socket=" + sock, "--user=" + *profile, "--database=" + r.Database}
			if _, err := exec.LookPath(name); err != nil {
				name = "mariadb"
			}
		}
		ln, err := net.Listen("unix", sock)
		if err != nil {
			return err
		}
		fctx, cancel := context.WithCancel(ctx)
		defer cancel()
		go forwardTo(fctx, l, ln, fmt.Sprintf("%s:%d", r.Name, r.Port))
		return runChild(exec.CommandContext(ctx, name, append(a, f.pos[1:]...)...))
	}
}

func cmdRun(ctx context.Context, args []string) error {
	f := newFlags("run")
	dir := f.dir()
	addr := f.String("proxy", "127.0.0.1:1080", "address the daemon was started with (--proxy)")
	if err := f.parse(args); err != nil {
		return err
	}
	if len(f.pos) == 0 {
		return errors.New("usage: lockdown run -- COMMAND")
	}
	env, err := proxyEnv(*dir, *addr)
	if err != nil {
		return fmt.Errorf("start the daemon with --proxy first: %w", err)
	}
	c := exec.CommandContext(ctx, f.pos[0], f.pos[1:]...)
	c.Env = append(os.Environ(), env...)
	return runChild(c)
}

// proxyEnv points programs to the local proxy.
func proxyEnv(dir, addr string) ([]string, error) {
	b, err := os.ReadFile(filepath.Join(dir, "proxy.cred"))
	if err != nil {
		return nil, err
	}
	h := "http://lockdown:" + string(b) + "@" + addr
	return []string{"http_proxy=" + h, "HTTP_PROXY=" + h, "https_proxy=" + h, "HTTPS_PROXY=" + h, "ALL_PROXY=socks5h://lockdown:" + string(b) + "@" + addr, "no_proxy=", "NO_PROXY="}, nil
}

// gatewayCall uses the vault API of a gateway that serves the secret.
func gatewayCall(ctx context.Context, l *node.Local, st *trust.State, gw *trust.Node, method, path string, body string) ([]byte, error) {
	hc := &http.Client{Timeout: 70 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return l.Dial(ctx, fmt.Sprintf("%s:%d", gw.Name, mesh.GatewayPort))
	}}}
	q, err := http.NewRequestWithContext(ctx, method, "http://"+gw.Name+path, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	r, err := hc.Do(q)
	if err != nil {
		return nil, err
	}
	defer r.Body.Close()
	b, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if r.StatusCode != http.StatusOK {
		var e struct {
			Message string `json:"message"`
		}
		json.Unmarshal(b, &e)
		return nil, &refused{trust.Printable(e.Message)}
	}
	return b, nil
}

type refused struct{ msg string }

func (r *refused) Error() string { return r.msg }

func cmdSecret(ctx context.Context, args []string) error {
	f := newFlags("secret")
	dir := f.dir()
	field := f.String("field", "", "print only this field")
	if err := f.parse(args); err != nil {
		return err
	}
	op, name := f.arg(0), f.arg(1)
	if (op != "reveal" && op != "rotate") || name == "" {
		return errors.New("usage: lockdown secret reveal|rotate NAME")
	}
	l := node.NewLocal(*dir)
	led, _, err := l.Ledger(ctx)
	if err != nil {
		return err
	}
	st := led.State()
	if st.Policy == nil || st.Policy.Secret(name) == nil {
		return errors.New("no such secret")
	}
	body, _ := json.Marshal(map[string]string{"name": name})
	b, err := anyGateway(ctx, l, st, st.Policy.Secret(name).Gateway, "/v1/secret/"+op, string(body))
	if err != nil {
		return err
	}
	var m map[string]string
	json.Unmarshal(b, &m)
	if op == "reveal" && m["warning"] != "" {
		fmt.Fprintln(os.Stderr, "Warning:", m["warning"])
	}
	if *field != "" {
		fmt.Println(m[*field])
		return nil
	}
	fmt.Println(strings.TrimSpace(string(b)))
	return nil
}
