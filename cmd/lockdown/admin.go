package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/adamdekan/lockdown/internal/control"
	"github.com/adamdekan/lockdown/internal/gateway"
	"github.com/adamdekan/lockdown/internal/netx"
	"github.com/adamdekan/lockdown/internal/node"
	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
)

type adminFile struct {
	Net     string   `json:"net"`
	Control []string `json:"control"`
	Name    string   `json:"name"`
}

type adminKey struct {
	Sign []byte `json:"sign"`
	Age  string `json:"age"`
}

const starterPolicy = `# Lockdown policy. Nothing is allowed unless a rule below permits it.
# Check with:  lockdown admin policy check policy.yaml
# Apply with:  lockdown admin policy apply policy.yaml
control:
  - %[1]s
relays:
  - url: %[1]s
    stun: %[2]s
groups:
  admins: [%[3]s]
auditors: []      # - {user: someone@example.com, recipient: age1pq1...}  from: lockdown keygen
resources: []
secrets: []
cedar: |
  // Humans may reach machines tagged tag:shared over SSH and HTTPS.
  @id("shared-machines")
  permit (principal in Group::"admins", action == Action::"connect", resource in Tag::"tag:shared")
  when { context.port == 22 || context.port == 443 };
tests: []
`

func newAdmin(dir, name, pass string) (*trust.Key, *age.HybridIdentity, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, err
	}
	kp := filepath.Join(dir, "admin.key")
	if _, err := os.Stat(kp); err == nil {
		return nil, nil, fmt.Errorf("%s already exists", kp)
	}
	k := trust.NewKey()
	a, err := age.GenerateHybridIdentity()
	if err != nil {
		return nil, nil, err
	}
	b, _ := json.Marshal(adminKey{k.Seed(), a.String()})
	return k, a, trust.LockFile(kp, pass, b)
}

func cmdInit(ctx context.Context, args []string) error {
	f := newFlags("init")
	dir := f.String("dir", ".", "directory to create admin/ and server/ in")
	name := f.String("name", "", "network name, also its DNS zone NAME.internal")
	admin := f.String("admin", "", "email address of the first admin")
	u := f.String("url", "", "public URL of the control server, https://HOST:PORT")
	ipRange := f.String("range", trust.DefaultRange, "IPv4 addresses of devices, a /8 to /20 that nothing else in your networks uses. It can't be changed later. Tailscale occupies 100.64.0.0/10")
	stunPort := f.String("stun-port", "3478", "UDP port for STUN on the same host")
	passFile := f.String("passphrase-file", "", "file with the admin passphrase")
	if err := f.parse(args); err != nil {
		return err
	}
	if !policy.ValidName(*name) || *u == "" || *admin == "" {
		return errors.New("--name (lower case letters, digits, dashes), --admin and --url are required")
	}
	if _, err := netx.ParseEndpoint(*u); err != nil {
		return err
	}
	pw, err := passphrase(*passFile, "Admin passphrase (12 characters or more)", true)
	if err != nil {
		return err
	}
	ad, sd := filepath.Join(*dir, "admin"), filepath.Join(*dir, "server")
	k, a, err := newAdmin(ad, *admin, pw)
	if err != nil {
		return err
	}
	if _, err := trust.ParseRange(*ipRange); err != nil {
		return err
	}
	g, err := trust.Sign("", trust.KGenesis, trust.Authority{Name: *name, Threshold: 1, Created: time.Now().UTC(), Nonce: trust.NewID(), Range4: *ipRange,
		Admins: []trust.Admin{{Name: *admin, Key: k.Public(), Recipient: a.Recipient().String()}}})
	if err != nil {
		return err
	}
	id := trust.NetID(g)
	g.AddSig(id, k)
	if err := os.MkdirAll(sd, 0o700); err != nil {
		return err
	}
	b, _ := json.Marshal(g)
	if err := trust.WriteFile(filepath.Join(sd, "genesis.json"), b); err != nil {
		return err
	}
	_, pin, err := netx.ServerCert(sd)
	if err != nil {
		return err
	}
	full := strings.TrimRight(*u, "/") + "#" + pin
	b, _ = json.MarshalIndent(adminFile{id, []string{full}, *admin}, "", "  ")
	if err := trust.WriteFile(filepath.Join(ad, "admin.json"), b); err != nil {
		return err
	}
	pu, _ := url.Parse(*u)
	pf := filepath.Join(*dir, "policy.yaml")
	if _, err := os.Stat(pf); errors.Is(err, os.ErrNotExist) {
		stun := pu.Hostname() + ":" + *stunPort
		if strings.Contains(pu.Hostname(), ":") {
			stun = "[" + pu.Hostname() + "]:" + *stunPort
		}
		if err := os.WriteFile(pf, fmt.Appendf(nil, starterPolicy, full, stun, *admin), 0o600); err != nil {
			return err
		}
	}
	fmt.Printf(`Network %s created.

  %s  admin key. Keep it offline, back it up. It is the root of all trust.
  %s  copy to every control server and run: lockdown control --dir server
  %s  edit, then run: lockdown admin policy apply policy.yaml

Control URL: %s
`, id, ad, sd, pf, full)
	return nil
}

type adminCtx struct {
	file adminFile
	key  *trust.Key
	age  *age.HybridIdentity
	cl   *control.Client
	led  *trust.Ledger
	st   *trust.State
	rev  int64

	seeds map[string]*trust.Key // of tokens that wait for a security key
}

func openAdmin(ctx context.Context, dir, passFile string) (*adminCtx, error) {
	pw, err := passphrase(passFile, "Admin passphrase", false)
	if err != nil {
		return nil, err
	}
	return unlockAdmin(ctx, dir, pw)
}

func unlockAdmin(ctx context.Context, dir, pw string) (*adminCtx, error) {
	a := &adminCtx{}
	b, err := os.ReadFile(filepath.Join(dir, "admin.json"))
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &a.file); err != nil {
		return nil, err
	}
	b, err = trust.UnlockFile(filepath.Join(dir, "admin.key"), pw)
	if err != nil {
		return nil, err
	}
	var k adminKey
	if err := json.Unmarshal(b, &k); err != nil {
		return nil, err
	}
	if a.key, err = trust.KeyFromSeed(k.Sign); err != nil {
		return nil, err
	}
	if a.age, err = age.ParseHybridIdentity(k.Age); err != nil {
		return nil, err
	}
	if a.cl, err = control.NewClient(a.file.Net, a.key, a.file.Control); err != nil {
		return nil, err
	}
	a.led = trust.NewLedger(a.file.Net)
	return a, a.refresh(ctx)
}

// refresh fetches what is new since the last call.
func (a *adminCtx) refresh(ctx context.Context) error {
	rev, _, err := a.cl.SyncOnce(ctx, a.led, a.rev, 0, slog.New(slog.DiscardHandler))
	if err != nil {
		return err
	}
	a.rev, a.st = rev, a.led.State()
	if a.st.Authority == nil {
		return errors.New("the server did not return a valid genesis for this network")
	}
	return nil
}

// put signs and publishes. what tells the person at the security key what it is.
func (a *adminCtx) put(ctx context.Context, what, kind string, v any) error {
	e, err := trust.Sign(a.st.Net, kind, v, a.key)
	if err != nil {
		return err
	}
	_, err = a.publish(ctx, what, e)
	return err
}

func (a *adminCtx) publish(ctx context.Context, what string, e *trust.Envelope) (*trust.Envelope, error) {
	if e.Kind != trust.KRevoke { // stopping works without the hardware
		out, err := a.confirm(ctx, what, e)
		if err != nil {
			return nil, err
		}
		e = out[0]
	}
	_, err := a.cl.Put(ctx, e)
	return e, err
}

func cmdAdmin(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: lockdown " + commands["admin"].usage)
	}
	sub := args[0]
	f := newFlags("admin")
	dir := f.String("admin-dir", "admin", "directory with admin.json and admin.key")
	pass := f.String("passphrase-file", "", "file with the admin passphrase")
	kind := f.String("kind", "human", "human, agent, service, gateway or relay")
	user := f.String("user", "", "email of the person, or of the sponsor of an agent")
	name := f.String("name", "", "node name, may end in *")
	tags := f.String("tags", "", "comma separated tags, for example tag:gw")
	uses := f.Int("uses", 1, "how many nodes may join with the token, 0 for any number of agents")
	valid := f.Duration("valid", 24*time.Hour, "how long the token can be used")
	ttl := f.Duration("ttl", 0, "lifetime of the node identity (default 180 days, agents 7 days)")
	reason := f.String("reason", "", "reason, kept in the log")
	fields := f.String("fields-file", "", "JSON file with the credential fields")
	username := f.String("username", "", "user name of the credential")
	valFile := f.String("value-file", "", "file with the password, token or private key (- for standard input)")
	add := f.String("add", "", "file with the public part of a new admin")
	remove := f.String("remove", "", "name of the admin to remove")
	threshold := f.Int("threshold", 0, "how many admins must sign")
	offline := f.String("backup", "", "ledger file to work on without any server (breakglass)")
	yes := f.Bool("yes", false, "do not ask")
	force := f.Bool("force", false, "change the authority although nodes would lose their standing, or publish a policy although a gateway or this program is too old for it")
	if err := f.parse(args[1:]); err != nil {
		return err
	}
	if sub == "policy" && f.arg(0) == "check" {
		_, err := loadPolicy(f.arg(1))
		if err == nil {
			fmt.Println("policy is valid and all its tests pass")
		}
		return err
	}
	if sub == "kube-setup" && f.arg(0) != "" {
		d, err := loadPolicy(f.arg(0))
		if err == nil {
			fmt.Print(gateway.KubeSetup(d))
		}
		return err
	}
	if sub == "new" { // key for an additional admin, no network needed
		pw, err := passphrase(*pass, "Admin passphrase (12 characters or more)", true)
		if err != nil {
			return err
		}
		k, a, err := newAdmin(*dir, *name, pw)
		if err != nil {
			return err
		}
		b, _ := json.Marshal(trust.Admin{Name: *name, Key: k.Public(), Recipient: a.Recipient().String()})
		p := filepath.Join(*dir, "admin.pub")
		fmt.Printf("give %s to an existing admin, and get their admin.json\n", p)
		return trust.WriteFile(p, b)
	}
	if sub == "breakglass" && *offline != "" {
		return breakglass(*dir, *pass, *offline, f.arg(0))
	}
	a, err := openAdmin(ctx, *dir, *pass)
	if err != nil {
		return err
	}
	st := a.st
	switch sub {
	case "kube-setup":
		if st.Policy == nil {
			return errors.New("no policy yet")
		}
		fmt.Print(gateway.KubeSetup(st.Policy))
	case "store-setup":
		if st.Policy == nil {
			return errors.New("no policy yet")
		}
		s, err := gateway.StoreSetup(st, f.arg(0))
		if err != nil {
			return err
		}
		fmt.Print(s)
	case "policy":
		if f.arg(0) == "show" {
			if st.Policy == nil {
				return errors.New("no policy yet")
			}
			b, err := policy.ToYAML(st.Policy)
			if err != nil {
				return err
			}
			_, err = os.Stdout.Write(b)
			return err
		}
		if f.arg(0) != "apply" {
			return errors.New("usage: lockdown admin policy show, or check|apply FILE")
		}
		d, err := loadPolicy(f.arg(1))
		if err != nil {
			return err
		}
		need, err := a.applyPolicy(ctx, d, *force)
		if err != nil {
			return err
		}
		if need > 0 {
			fmt.Printf("policy %d proposed, %d more admin(s) must run: lockdown admin cosign policy %010d\n", d.Epoch, need, d.Epoch)
			return nil
		}
		fmt.Printf("policy %d is in force\n", d.Epoch)
	case "cosign":
		it := a.led.Get(f.arg(0), f.arg(1))
		if it == nil {
			return fmt.Errorf("no %s %s", f.arg(0), f.arg(1))
		}
		var v any
		json.Unmarshal(it.Env.Payload, &v)
		b, _ := json.MarshalIndent(v, "", "  ")
		fmt.Printf("%s\n", b)
		if !*yes {
			fmt.Print("Sign this? Type yes: ")
			var s string
			fmt.Scanln(&s)
			if s != "yes" {
				return errors.New("not signed")
			}
		}
		n, err := a.cosign(ctx, it)
		if err == nil {
			fmt.Printf("signed, %d of %d\n", n, st.Authority.Threshold)
		}
		return err
	case "invite":
		t, id, err := a.invite(ctx, *kind, *user, *name, strings.Split(*tags, ","), *uses, *valid, *ttl)
		if err != nil {
			return err
		}
		fmt.Println(t)
		if (*kind == "gateway" || *kind == "relay") && st.Authority.Threshold > 1 {
			fmt.Fprintf(os.Stderr, "%d more admin(s) must run: lockdown admin cosign delegation %s\n", st.Authority.Threshold-1, id)
		}
	case "revoke":
		if err := a.revoke(ctx, f.arg(0), f.arg(1), *reason); err != nil {
			return err
		}
		fmt.Printf("%s %s revoked\n", f.arg(0), f.arg(1))
		if n := cmp.Or(st.ByName(f.arg(1)), st.Nodes[f.arg(1)]); f.arg(0) == "node" && n != nil && n.Kind == "gateway" && st.Policy != nil {
			for _, s := range st.Policy.Stores {
				if n.HasTag(s.Gateway) && s.Auth == "managed" {
					fmt.Printf("%s still accepts the managed identity of its machine. Take it away in Azure\n", s.Name)
				} else if n.HasTag(s.Gateway) {
					fmt.Printf("%s still accepts its key. Remove it there now: lockdown admin store-setup %s\n", s.Name, s.Name)
				}
			}
		}
	case "secret":
		return a.secret(ctx, f, *fields, *username, *valFile)
	case "nodes":
		ns := make([]*trust.Node, 0, len(st.Nodes))
		for _, n := range st.Nodes {
			ns = append(ns, n)
		}
		sort.Slice(ns, func(i, j int) bool { return ns[i].Name < ns[j].Name })
		for _, n := range ns {
			s := "live until " + n.NotAfter.Format("2006-01-02")
			if err := st.Live(n, time.Now()); err != nil {
				s = err.Error()
			}
			fmt.Printf("%-20s %-8s %-28s %s  %s\n", n.Name, n.Kind, n.User, n.ID, s)
		}
		for _, p := range st.Problems {
			fmt.Println("problem:", p)
		}
	case "authority":
		var x *trust.Admin
		if *add != "" {
			b, err := os.ReadFile(*add)
			if err != nil {
				return err
			}
			x = &trust.Admin{}
			if err := json.Unmarshal(b, x); err != nil {
				return err
			}
		}
		n, err := a.changeAuthority(ctx, x, *remove, *threshold, *force)
		if err != nil {
			return err
		}
		fmt.Printf("authority %d submitted: %d admins, %d must sign\n", n.Epoch, len(n.Admins), n.Threshold)
		if st.Authority.Threshold > 1 {
			fmt.Printf("%d more admin(s) must run: lockdown admin cosign authority %010d\n", st.Authority.Threshold-1, n.Epoch)
		}
	case "resign":
		done, err := a.resign(ctx)
		for _, x := range done {
			fmt.Println("signed", x)
		}
		if err != nil {
			return err
		}
		fmt.Printf("%d statements signed\n", len(done))
	case "backup":
		if err := a.led.Save(f.arg(0)); err != nil {
			return err
		}
		fmt.Println("saved. Secrets inside stay encrypted to the gateways and the admins' recovery keys.")
	case "breakglass":
		return showSecret(st, a.age, f.arg(0))
	default:
		return fmt.Errorf("unknown admin command %q", sub)
	}
	return nil
}

// tooOld names the gateways and routers that couldn't read d. They would refuse
// all access, and those of version 0.1.1 or older would even keep the policy
// before, without what is new in this one.
func tooOld(st *trust.State, d *policy.Doc) error {
	need, why := d.Needed()
	if old := olderThan(st, need); len(old) > 0 {
		return fmt.Errorf("%q in this policy is too new for %s. Update them first, or revoke those that are gone", why, strings.Join(old, ", "))
	}
	return nil
}

func olderThan(st *trust.State, need int) (old []string) {
	for _, n := range st.Nodes {
		if n.Kind != "gateway" && n.Kind != "service" || st.LiveNode(n.ID) == nil {
			continue
		}
		reads, version := 1, "version unknown"
		if p := st.Presence[n.ID]; p != nil {
			reads, version = max(p.Reads, 1), p.Version
		}
		if reads < need {
			old = append(old, n.Name+" ("+version+")")
		}
	}
	slices.Sort(old)
	return old
}

// applyPolicy signs d as the next epoch and returns how many more admins must
// sign before it is in force.
func (a *adminCtx) applyPolicy(ctx context.Context, d *policy.Doc, force bool) (int, error) {
	if a.st.Unread != "" && !force {
		return 0, fmt.Errorf("%s. Update this program first, or what the newer policy restricts would be lost", a.st.Unread)
	}
	if err := tooOld(a.st, d); err != nil && !force {
		return 0, err
	}
	d.Needs = 0
	if n, _ := d.Needed(); n > 1 {
		d.Needs = n
	}
	d.Epoch = 1
	for _, it := range a.led.All(trust.KPolicy) {
		if p, err := trust.Decode[struct {
			Epoch int64 `json:"epoch"`
		}](it.Env); err == nil && p.Epoch >= d.Epoch && it.Env.CountSigners(a.st.Net, a.st.EverAdmin) > 0 {
			d.Epoch = p.Epoch + 1
		}
	}
	d.Created = time.Now().UTC()
	if err := d.AssignVIPs(a.st.Policy, a.st.Addrs().VIPs, func(s string) netip.Addr { return trust.VIP6(a.st.Net, s) }); err != nil {
		return 0, err
	}
	return a.st.Authority.Threshold - 1, a.put(ctx, fmt.Sprintf("policy version %d", d.Epoch), trust.KPolicy, d)
}

// cosign adds this admin's signature and returns how many there are now.
func (a *adminCtx) cosign(ctx context.Context, it *trust.Item) (int, error) {
	e := it.Env.Clone()
	e.AddSig(a.st.Net, a.key)
	e, err := a.publish(ctx, it.Kind+" "+strings.TrimLeft(it.ID, "0"), e)
	if err != nil {
		return 0, err
	}
	return a.st.Authority.Count(a.st.Net, e), nil
}

func (a *adminCtx) revoke(ctx context.Context, kind, target, reason string) error {
	if kind == "node" {
		if n := a.st.ByName(target); n != nil {
			target = n.ID
		}
		if a.st.Nodes[target] == nil {
			return errors.New("no such node")
		}
	} else if !slices.Contains([]string{"user", "agent", "delegation", "task", "login"}, kind) || target == "" {
		return errors.New("usage: lockdown admin revoke node|user|agent|delegation|task|login NAME")
	}
	if err := a.st.Revocable(kind, target, ""); err != nil {
		return err
	}
	return a.put(ctx, "", trust.KRevoke, trust.Revocation{ID: trust.NewID(), Kind: kind, Target: target, Reason: reason, At: time.Now()})
}

func (a *adminCtx) changeAuthority(ctx context.Context, add *trust.Admin, remove string, threshold int, force bool) (*trust.Authority, error) {
	n := a.nextAuthority()
	if add != nil {
		if _, err := age.ParseHybridRecipient(add.Recipient); err != nil || add.Name == "" {
			return nil, errors.New("this is not the admin.pub file of a new admin")
		}
		add.SecurityKeys = nil // they register their own later
		n.Admins = append(n.Admins, *add)
	}
	if remove != "" {
		n.Admins = slices.DeleteFunc(n.Admins, func(x trust.Admin) bool { return x.Name == remove })
	}
	if threshold > 0 {
		n.Threshold = threshold
	}
	if n.Threshold < 1 || n.Threshold > len(n.Admins) {
		return nil, errors.New("the threshold does not fit the number of admins")
	}
	if weak := underSigned(a.led, a.st, n, nil); len(weak) > 0 && !force {
		return nil, fmt.Errorf("this change would cut off the network, because these don't carry %d signature(s) of the new admins yet: %s\nadd the admin first, let every admin run: lockdown admin resign, then change the threshold or remove an admin (--force overrides)",
			n.Threshold, strings.Join(weak, ", "))
	}
	if err := a.checkKeys(n); err != nil && !force {
		return nil, err
	}
	return n, a.put(ctx, fmt.Sprintf("a change of the admins: %d admins, %d must sign", len(n.Admins), n.Threshold), trust.KAuthority, n)
}

// resign adds this admin's signature to everything the current admins rely on.
func (a *adminCtx) resign(ctx context.Context) (done []string, err error) {
	st := a.st
	var envs []*trust.Envelope
	for _, it := range a.relied() {
		// What only a removed admin signed stays without effect: it may be
		// the reason for the removal.
		if st.Authority.Count(st.Net, it.Env) == 0 || st.Authority.Signed(st.Net, it.Env, a.key.Public()) {
			continue
		}
		e := it.Env.Clone()
		e.AddSig(st.Net, a.key)
		envs = append(envs, e)
	}
	if envs, err = a.confirm(ctx, fmt.Sprintf("%d existing statements", len(envs)), envs...); err != nil {
		return nil, err
	}
	for _, e := range envs {
		if _, err := a.cl.Put(ctx, e); err != nil {
			return done, err
		}
		id, _ := trust.ItemID(e)
		done = append(done, e.Kind+" "+id)
	}
	return done, nil
}

// underSigned lists what would lose its quorum under a new authority. Those in
// again are about to get one more signature.
func underSigned(l *trust.Ledger, st *trust.State, n *trust.Authority, again map[string]bool) (out []string) {
	count := func(e *trust.Envelope) int {
		c := n.Count(st.Net, e)
		if again[e.Hash()] {
			c++
		}
		return c
	}
	now := time.Now()
	for _, it := range l.All(trust.KPolicy) {
		if it.Env.Hash() == st.PolicyHash && count(it.Env) < n.Threshold {
			out = append(out, "policy "+it.ID)
		}
	}
	for _, x := range st.Nodes {
		if st.Live(x, now) != nil {
			continue
		}
		need := 1
		if x.Kind == "gateway" || x.Kind == "relay" {
			need = n.Threshold
		}
		if it := l.Get(trust.KDelegation, x.Delegation); it != nil && count(it.Env) < need {
			out = append(out, x.Kind+" "+x.Name)
		}
	}
	slices.Sort(out)
	return out
}

func loadPolicy(path string) (*policy.Doc, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	d, err := policy.ParseYAML(b)
	if err != nil {
		return nil, err
	}
	_, err = checkPolicy(d)
	return d, err
}

// checkPolicy fills defaults and runs every check a policy must pass before it
// can be signed. The engine is returned as soon as the rules compile.
func checkPolicy(d *policy.Doc) (*policy.Engine, error) {
	if err := d.Normalize(); err != nil {
		return nil, err
	}
	for _, a := range d.Auditors {
		if _, err := age.ParseHybridRecipient(a.Recipient); err != nil {
			return nil, fmt.Errorf("auditor %s: recipient must be a post-quantum key from lockdown keygen: %w", a.User, err)
		}
	}
	en, err := policy.Compile(d)
	if err != nil {
		return nil, err
	}
	return en, en.RunTests()
}

func (a *adminCtx) invite(ctx context.Context, kind, user, name string, tags []string, uses int, valid, ttl time.Duration) (token, id string, err error) {
	if !slices.Contains([]string{"human", "agent", "service", "gateway", "relay"}, kind) {
		return "", "", errors.New("--kind must be human, agent, service, gateway or relay")
	}
	if (kind == "human" || kind == "agent") && !strings.Contains(user, "@") {
		return "", "", errors.New("--user is required: the person, or the human who answers for the agent")
	}
	if kind == "agent" && name == "" {
		return "", "", errors.New("--name is required for agents")
	}
	if ttl == 0 {
		ttl = 180 * 24 * time.Hour
		if kind == "agent" {
			ttl = 7 * 24 * time.Hour
		}
	}
	var tl []string
	for _, t := range tags {
		if t == "" {
			continue
		}
		if !policy.ValidTag(t) {
			return "", "", fmt.Errorf("bad tag %q", t)
		}
		tl = append(tl, t)
	}
	k := trust.NewKey()
	now := time.Now()
	d := trust.Delegation{ID: kind[:1] + "-" + trust.NewID(), Key: k.Public(), Kind: kind, User: strings.ToLower(user), Name: name, Tags: tl,
		MaxUses: uses, NodeTTL: ttl, NotBefore: now, NotAfter: now.Add(valid)}
	if uses < 0 || uses == 0 && kind != "agent" {
		return "", "", errors.New("--uses must be 1 or more. 0 means any number, for agents only")
	}
	what := kind + " " + name
	if name == "" {
		what = kind + " of " + user
	}
	if len(tl) > 0 {
		what += " with " + strings.Join(tl, ", ")
	}
	an := fmt.Sprintf("an invitation for %d %s", uses, what)
	if uses == 0 {
		an = "an invitation for any number of " + what
	}
	e, err := trust.Sign(a.st.Net, trust.KDelegation, d, a.key)
	if err != nil {
		return "", "", err
	}
	if a.seeds == nil {
		a.seeds = map[string]*trust.Key{}
	}
	a.seeds[k.Public()] = k // a security key confirms the first call, the second publishes it
	if e, err = a.publish(ctx, an, e); err != nil {
		return "", "", err
	}
	x, err := trust.Decode[trust.Delegation](e)
	if err != nil {
		return "", "", err
	}
	if d, k = *x, a.seeds[x.Key]; k == nil {
		return "", "", errors.New("this took too long, try again")
	}
	clear(a.seeds)
	ctl := a.file.Control
	if a.st.Policy != nil && len(a.st.Policy.Control) > 0 {
		ctl = a.st.Policy.Control
	}
	t := node.Token{Net: a.st.Net, Control: ctl, Delegation: d.ID, Seed: k.Seed()}
	return t.String(), d.ID, nil
}

func readValue(path string) (string, error) {
	var b []byte
	var err error
	if path == "-" {
		b, err = io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
	} else {
		b, err = os.ReadFile(path)
	}
	return string(b), err
}

func (a *adminCtx) secret(ctx context.Context, f *flags, fields, username, valFile string) error {
	name := f.arg(1)
	if f.arg(0) != "put" || name == "" || a.st.Policy == nil {
		return errors.New("usage: lockdown admin secret put NAME [--username U] --value-file FILE")
	}
	d := a.st.Policy.Secret(name)
	if d == nil {
		return fmt.Errorf("secret %q is not declared in the policy", name)
	}
	m := map[string]string{}
	if fields != "" {
		s, err := readValue(fields)
		if err != nil {
			return err
		}
		if err := json.Unmarshal([]byte(s), &m); err != nil {
			return err
		}
	} else {
		v, err := readValue(valFile)
		if err != nil {
			return err
		}
		switch d.Kind {
		case "ssh-ca", "ssh-key":
			m["private_key"] = v
		case "token":
			m["token"] = strings.TrimSpace(v)
		default:
			m["password"] = strings.TrimRight(v, "\r\n")
		}
		if username != "" {
			m["username"] = username
		}
	}
	v, n, err := a.putSecret(ctx, d, m)
	if err != nil {
		return err
	}
	fmt.Printf("%s version %d stored, readable by %d gateway(s) and the recovery keys only\n", name, v, n)
	return nil
}

// putSecret stores a new version and returns its number and how many gateways
// can read it.
func (a *adminCtx) putSecret(ctx context.Context, d *policy.Secret, m map[string]string) (int64, int, error) {
	if d.From != nil {
		return 0, 0, fmt.Errorf("%s stays in %s, store it there", d.Name, d.From.Store)
	}
	gws := len(a.st.Gateways(d.Gateway))
	if gws == 0 {
		return 0, 0, fmt.Errorf("no gateway with %s has joined yet, nobody could use the secret", d.Gateway)
	}
	if (d.Kind == "postgres" || d.Kind == "mysql") && (m["username"] == "" || m["password"] == "") {
		return 0, 0, errors.New("database credentials need a user name and a password")
	}
	v := int64(1)
	for _, it := range a.led.All(trust.KSecret) {
		if s, err := trust.Decode[trust.Secret](it.Env); err == nil && s.Name == d.Name && s.Version >= v && a.led.Backed(it.Env) {
			v = s.Version + 1
		}
	}
	e, err := gateway.SealSecret(a.st, d, v, "active", m, nil, a.key.Public(), a.key)
	if err != nil {
		return 0, 0, err
	}
	_, err = a.publish(ctx, "a new value for "+d.Name, e)
	return v, gws, err
}

// showSecret prints a line for each value that the target may accept.
func showSecret(st *trust.State, id age.Identity, name string) error {
	if st.Policy != nil {
		if d := st.Policy.Secret(name); d != nil && d.From != nil {
			return fmt.Errorf("%s isn't in Lockdown. Read it with: %s", name, st.Policy.Store(d.From.Store).Command(d.From))
		}
	}
	vs, err := st.OpenSecret(name, id)
	if err != nil {
		return err
	}
	for _, v := range vs {
		out := map[string]any{"name": name, "version": v.Version, "fields": v.Fields}
		if !v.Confirmed {
			out["unconfirmed"] = true
		}
		if v.Fields == nil {
			out["error"] = "this key can't open it"
		}
		b, _ := json.Marshal(out)
		fmt.Println(string(b))
	}
	if len(vs) > 1 {
		fmt.Fprintln(os.Stderr, "Warning:", gateway.Unconfirmed)
	}
	return nil
}

// breakglass opens a secret from a backup file, with no server and no gateway.
func breakglass(dir, passFile, file, name string) error {
	b, err := os.ReadFile(filepath.Join(dir, "admin.json"))
	if err != nil {
		return err
	}
	var af adminFile
	if err := json.Unmarshal(b, &af); err != nil {
		return err
	}
	pw, err := passphrase(passFile, "Admin passphrase", false)
	if err != nil {
		return err
	}
	if b, err = trust.UnlockFile(filepath.Join(dir, "admin.key"), pw); err != nil {
		return err
	}
	var k adminKey
	if err := json.Unmarshal(b, &k); err != nil {
		return err
	}
	id, err := age.ParseHybridIdentity(k.Age)
	if err != nil {
		return err
	}
	l := trust.NewLedger(af.Net)
	if err := l.Load(file); err != nil {
		return err
	}
	return showSecret(l.State(), id, name)
}

func cmdKeygen(ctx context.Context, args []string) error {
	f := newFlags("keygen")
	out := f.String("out", "auditor.key", "file for the locked private key")
	pass := f.String("passphrase-file", "", "file with the passphrase")
	if err := f.parse(args); err != nil {
		return err
	}
	if _, err := os.Stat(*out); err == nil {
		return fmt.Errorf("%s already exists", *out)
	}
	pw, err := passphrase(*pass, "Passphrase (12 characters or more)", true)
	if err != nil {
		return err
	}
	a, err := age.GenerateHybridIdentity()
	if err != nil {
		return err
	}
	if err := trust.LockFile(*out, pw, []byte(a.String())); err != nil {
		return err
	}
	fmt.Println(a.Recipient())
	return nil
}
