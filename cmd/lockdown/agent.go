package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/adamdekan/lockdown/internal/audit"
	"github.com/adamdekan/lockdown/internal/cage"
	"github.com/adamdekan/lockdown/internal/mesh"
	"github.com/adamdekan/lockdown/internal/netx"
	"github.com/adamdekan/lockdown/internal/node"
	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
)

type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(s string) error { *l = append(*l, s); return nil }

// passed are variables without secrets that programs need to behave well.
var passed = []string{"TERM", "COLORTERM", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "NO_COLOR", "COLUMNS", "LINES"}

func cmdAgent(ctx context.Context, args []string) error {
	if len(args) > 0 && args[0] == "serve" {
		return cmdAgentServe(ctx, args[1:])
	}
	if len(args) == 0 || args[0] != "run" {
		return errors.New("usage: lockdown " + commands["agent"].usage)
	}
	f := newFlags("agent")
	dir := f.String("dir", defaultDir("-agent"), "state directory of the agent's own node, not of yours")
	token := f.String("token-file", "", "file with the agent's join token, for the first start")
	project := f.String("project", ".", "folder the agent works in")
	var rw, ro, hide, env list
	f.Var(&rw, "rw", "one more folder it may change (can be repeated)")
	f.Var(&ro, "ro", "one more folder it may read, for example with tools (can be repeated)")
	f.Var(&hide, "hide", "file names that look empty inside, for example '*.pem' (can be repeated)")
	f.Var(&env, "env", "pass on this variable (can be repeated). Better let a gateway add the credential")
	verbose := f.Bool("v", false, "show refused connections")
	if err := f.parse(args[1:]); err != nil {
		return err
	}
	if len(f.pos) == 0 {
		return errors.New("usage: lockdown agent run [--project DIR] -- COMMAND")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(*dir, "home"), 0o700); err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	s := &cage.Spec{Command: f.pos, Project: *project, RW: rw, RO: ro, Hide: append(list{".env", ".env.*", "*.pem", "*.p12", "*.pfx", "id_rsa", "id_ed25519", "id_ecdsa", "*.key", "*.jks", "*.keystore", ".pypirc", ".credentials.json", "credentials.toml"}, hide...)}
	if s.Home, err = filepath.EvalSymlinks(filepath.Join(*dir, "home")); err != nil {
		return err
	}
	if s.Self, err = filepath.EvalSymlinks(self); err != nil {
		return err
	}
	if err := s.Check(home, *dir, defaultDir("")); err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// Ctrl-C belongs to the program inside, this one ends when that one does.
	signal.Ignore(syscall.SIGINT, syscall.SIGQUIT)
	l := node.NewLocal(*dir)
	var id trust.Node
	if l.Call(ctx, "GET", "/self", nil, &id) != nil { // not running yet
		me, err := enrolled(ctx, *dir, "", *token, "", func() (string, error) { return "", nil })
		if err != nil {
			return err
		}
		if me.Node.Kind != "agent" {
			return fmt.Errorf("%s is the state of a %s, an agent needs an identity of its own: lockdown admin invite --kind agent", *dir, me.Node.Kind)
		}
		log, err := os.OpenFile(filepath.Join(*dir, "agent.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return err
		}
		defer log.Close()
		ended := make(chan error, 1)
		go func() {
			ended <- node.Run(ctx, node.Options{Dir: *dir, Userspace: true, Log: slog.New(slog.NewTextHandler(log, nil))}, me)
		}()
		defer func() { // the last events have to leave
			cancel()
			select {
			case <-ended:
			case <-time.After(5 * time.Second):
			}
		}()
		for i := 0; ; i++ {
			if err := l.Call(ctx, "GET", "/self", nil, &id); err == nil {
				break
			} else if i > 100 {
				return err
			}
			select {
			case err := <-ended:
				return fmt.Errorf("the agent's node stopped: %w", err)
			case <-time.After(100 * time.Millisecond):
			}
		}
	}
	if id.Kind != "agent" {
		return fmt.Errorf("%s is the state of a %s, an agent needs an identity of its own: lockdown admin invite --kind agent", *dir, id.Kind)
	}

	if s.Socks, err = os.MkdirTemp("", "lockdown-agent-"); err != nil {
		return err
	}
	defer os.RemoveAll(s.Socks)
	run := trust.NewID()
	tell := func(e audit.Event) error {
		e.Session = run
		return l.Call(context.WithoutCancel(ctx), "POST", "/audit/agent", e, nil)
	}
	d := &wayOut{l: l, name: id.Name, tell: tell, said: map[string]time.Time{}, loud: *verbose}
	pl, err := net.Listen("unix", filepath.Join(s.Socks, "proxy.sock"))
	if err != nil {
		return err
	}
	node.ServeProxy(ctx, pl, "", d.dial)
	if err := d.api(ctx, filepath.Join(s.Socks, "lockdown.sock"), *dir); err != nil {
		return err
	}
	h := "http://" + cage.ProxyAddr
	s.Env = []string{"PATH=" + cage.Dir + "/bin:" + insidePath(s.RO, s.RW), "HOME=" + cage.Home, "USER=agent", "LOGNAME=agent", "SHELL=/bin/sh", "TMPDIR=/tmp", "LOCKDOWN_DIR=" + cage.Dir, "LOCKDOWN_AGENT=" + id.Name,
		"http_proxy=" + h, "HTTP_PROXY=" + h, "https_proxy=" + h, "HTTPS_PROXY=" + h, "ALL_PROXY=socks5h://" + cage.ProxyAddr, "all_proxy=socks5h://" + cage.ProxyAddr,
		"no_proxy=localhost,127.0.0.1", "NO_PROXY=localhost,127.0.0.1", "NODE_USE_ENV_PROXY=1"}
	for _, k := range append(slices.Clone(passed), env...) {
		if v, ok := os.LookupEnv(k); ok {
			s.Env = append(s.Env, k+"="+v)
		} else if slices.Contains(env, k) {
			return fmt.Errorf("%s is not set", k)
		}
	}
	folders := append([]string{s.Project}, s.RW...)
	before := cage.Runners(folders...)
	if err := tell(audit.Event{Type: "agent.start", Outcome: "ok", Detail: map[string]string{"command": trust.Printable(filepath.Base(f.pos[0])), "project": filepath.Base(s.Project), "env": strings.Join(env, " ")}}); err != nil {
		return fmt.Errorf("the start can't be recorded: %w", err)
	}
	t := time.Now()
	code, err := cage.Run(ctx, s)
	d.mu.Lock()
	refusals := d.refused
	d.mu.Unlock()
	out := audit.Event{Type: "agent.end", Outcome: "ok", Detail: map[string]string{"exit": fmt.Sprint(code), "seconds": fmt.Sprint(int(time.Since(t).Seconds())), "refused": fmt.Sprint(refusals)}}
	if err != nil {
		out.Outcome, out.Detail["error"] = "error", err.Error()
	}
	var changed []string
	for p, now := range cage.Runners(folders...) {
		if was, ok := before[p]; !ok || was != now {
			changed = append(changed, p)
		}
	}
	if sort.Strings(changed); len(changed) > 0 {
		out.Detail["runs_later"] = strings.Join(changed[:min(len(changed), 20)], " ")
		fmt.Fprintln(os.Stderr, "\nlockdown: the agent changed files that other programs run on their own later. Read them before you do anything in this folder:")
		for _, p := range changed {
			fmt.Fprintln(os.Stderr, "  "+trust.Printable(p))
		}
	}
	tell(out)
	if err == nil && code != 0 {
		return exitCode(code)
	}
	return err
}

// insidePath keeps the folders of PATH that exist inside.
func insidePath(more ...[]string) string {
	var out []string
	for _, p := range filepath.SplitList(os.Getenv("PATH")) {
		r, err := filepath.EvalSymlinks(p)
		if err != nil {
			continue
		}
		for _, b := range slices.Concat(append([][]string{{"/usr", "/bin", "/sbin", "/nix/store"}}, more...)...) {
			if (r == b || strings.HasPrefix(r, b+"/")) && !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	if !slices.Contains(out, "/usr/bin") {
		out = append(out, "/usr/local/bin", "/usr/bin", "/bin")
	}
	return strings.Join(out, ":")
}

// wayOut is the only one an agent has: names of the network under its own
// identity, and the outside hosts that the signed policy names.
type wayOut struct {
	l       *node.Local
	name    string
	tell    func(audit.Event) error
	loud    bool
	mu      sync.Mutex
	said    map[string]time.Time
	refused int
}

func (d *wayOut) dial(ctx context.Context, _, addr string) (net.Conn, error) {
	if len(addr) > 253+6 { // no name is longer
		return nil, errors.New("this isn't a name")
	}
	led, _, err := d.l.Ledger(ctx)
	if err != nil {
		return nil, err
	}
	st := led.State()
	if st.Policy != nil && st.Unread == "" && st.LiveNode(d.self(st)) != nil {
		if ok, exact := cage.Allowed(st.Policy.HostsOf(d.name), addr); ok {
			c, err := outside(ctx, addr, exact)
			d.note(addr, err)
			return c, err
		}
	}
	host, _, _ := net.SplitHostPort(addr)
	if ip, e := netip.ParseAddr(host); e == nil && !onNetwork(st, ip.Unmap()) || e != nil && mesh.Resolve(st, host) == nil {
		err := errors.New("neither on this network nor in agent_hosts of the policy for this agent")
		d.note(addr, err)
		return nil, err
	}
	c, err := d.l.Dial(ctx, addr)
	if err != nil {
		d.note(addr, err)
	}
	return c, err
}

// onNetwork tells addresses that the network could carry from all others,
// which would only be waited for in vain.
func onNetwork(st *trust.State, ip netip.Addr) bool {
	if ip.Is6() && ip.IsPrivate() || st.Addrs().Range.Contains(ip) {
		return true
	}
	return st.Policy != nil && slices.ContainsFunc(st.Policy.Routes, func(r *policy.Route) bool { return !r.Exit() && r.CIDR.Contains(ip) })
}

func (d *wayOut) self(st *trust.State) string {
	for id, n := range st.Nodes {
		if n.Kind == "agent" && n.Name == d.name && st.LiveNode(id) != nil {
			return id
		}
	}
	return ""
}

// maxSaid is how many different addresses an hour count as many.
const maxSaid = 2000

// note writes each address once an hour, a loop must not fill the log.
func (d *wayOut) note(addr string, err error) {
	o := "allow"
	if err != nil {
		o = "deny"
	}
	addr = trust.Printable(addr)
	d.mu.Lock()
	if err != nil {
		d.refused++
	}
	if len(d.said) >= maxSaid {
		maps.DeleteFunc(d.said, func(_ string, t time.Time) bool { return time.Since(t) > time.Hour })
	}
	// What was reached is always noted, refused names must not use up the room.
	seen := time.Since(d.said[o+addr]) < time.Hour || err != nil && len(d.said) >= maxSaid
	if !seen {
		d.said[o+addr] = time.Now()
	}
	d.mu.Unlock()
	if seen {
		return
	}
	e := audit.Event{Type: "agent.egress", Outcome: o, Action: "connect", Detail: map[string]string{"to": addr}}
	if err != nil {
		e.Detail["reason"] = err.Error()
		if d.loud {
			fmt.Fprintf(os.Stderr, "lockdown: no connection to %s: %v\n", addr, err)
		}
	}
	d.tell(e)
}

// outside connects to a host on the internet. A name that leads to this
// computer or to the cloud's metadata is refused, one that leads into the
// local network only passes when the policy names exactly this host.
func outside(ctx context.Context, addr string, exact bool) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, errors.New("the name can't be resolved")
	}
	var last error = errors.New("this name leads to an address that agents may not reach")
	for _, ip := range ips {
		if ip = ip.Unmap(); !public(ip, exact) {
			continue
		}
		var nd net.Dialer
		c, err := nd.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
		if err == nil {
			return c, nil
		}
		last = err
	}
	return nil, last
}

func public(ip netip.Addr, exact bool) bool {
	if !ip.IsValid() || ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast() {
		return false
	}
	for _, own := range localAddrs() {
		if ip == own {
			return false
		}
	}
	inner := ip.IsPrivate() || trust.OldAddrs.Range.Contains(ip) || netip.MustParsePrefix(trust.DefaultRange).Contains(ip) || netip.MustParsePrefix("0.0.0.0/8").Contains(ip) || netip.MustParsePrefix("64:ff9b::/96").Contains(ip)
	return exact || !inner
}

func localAddrs() (out []netip.Addr) {
	as, _ := net.InterfaceAddrs()
	for _, a := range as {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok {
				out = append(out, ip.Unmap())
			}
		}
	}
	return out
}

// api offers the agent's own lockdown commands inside what they need from its
// node, and nothing more. The keys stay outside.
func (d *wayOut) api(ctx context.Context, path, dir string) error {
	ln, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	u, _ := url.Parse("http://local")
	p := httputil.NewSingleHostReverseProxy(u)
	p.Transport = &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var nd net.Dialer
		return nd.DialContext(ctx, "unix", node.SocketPath(dir))
	}, IdleConnTimeout: 30 * time.Second}
	p.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, 0)
	m := http.NewServeMux()
	for _, x := range []string{"GET /status", "GET /ledger", "GET /self", "GET /seen", "POST /sign/request", "POST /open"} {
		m.Handle(x, p)
	}
	m.HandleFunc("GET /dial", func(w http.ResponseWriter, r *http.Request) {
		c, err := d.l.Dial(r.Context(), r.URL.Query().Get("addr"))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprintf(w, `{"error":%q}`, err.Error())
			return
		}
		lc, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			c.Close()
			return
		}
		io.WriteString(lc, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
		node.Pipe(lc, c)
	})
	s := netx.LocalServer(m)
	context.AfterFunc(ctx, func() { s.Close() })
	go s.Serve(ln)
	return nil
}
