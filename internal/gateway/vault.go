package gateway

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/adamdekan/lockdown/internal/audit"
	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
	"golang.org/x/crypto/ssh"
)

// Recipients lists who must be able to open a secret: every live gateway with
// its tag, and the admins' offline recovery keys.
func Recipients(st *trust.State, decl *policy.Secret) (ids, recipients []string) {
	for _, n := range st.Gateways(decl.Gateway) {
		ids = append(ids, n.ID)
		recipients = append(recipients, n.Recipient)
	}
	for _, a := range st.Authority.Admins {
		if a.Recipient != "" {
			ids = append(ids, "admin:"+a.Key)
			recipients = append(recipients, a.Recipient)
		}
	}
	return ids, recipients
}

// SealSecret builds a signed, encrypted secret version.
func SealSecret(st *trust.State, decl *policy.Secret, version int64, state string, fields map[string]string, unconfirmed []map[string]string, by string, key *trust.Key) (*trust.Envelope, error) {
	ids, to := Recipients(st, decl)
	pt, _ := json.Marshal(trust.SecretData{Name: decl.Name, Version: version, Fields: fields, Unconfirmed: unconfirmed})
	var meta map[string]string
	if len(unconfirmed) > 0 {
		meta = map[string]string{trust.MetaUnconfirmed: fmt.Sprint(len(unconfirmed))}
	}
	ct, err := trust.Seal(pt, to)
	if err != nil {
		return nil, err
	}
	return trust.Sign(st.Net, trust.KSecret, &trust.Secret{Name: decl.Name, Version: version, State: state, Meta: meta,
		Ciphertext: ct, Recipients: ids, By: by, Created: time.Now()}, key)
}

// fields opens the active version of a secret. Versions only move forward: if
// the control server presents an older one than was used before, it is refused.
func (g *Gateway) fields(name string) (map[string]string, error) {
	st := g.Ledger.State()
	if st.Policy == nil {
		return nil, errors.New("no policy yet")
	}
	if d := st.Policy.Secret(name); d != nil && d.From != nil {
		return g.fromStore(d, st.Policy.Store(d.From.Store))
	}
	s := st.ActiveSecret(name)
	if s == nil {
		return nil, fmt.Errorf("no credential stored for %q", name)
	}
	g.mu.Lock()
	seen := g.seen[name]
	if s.Version > seen {
		g.seen[name] = s.Version
		b, _ := json.Marshal(g.seen)
		if err := trust.WriteFile(filepath.Join(g.Dir, "secrets.seen"), b); err != nil {
			g.mu.Unlock()
			return nil, err
		}
	}
	g.mu.Unlock()
	if s.Version < seen {
		return nil, fmt.Errorf("credential %q was rolled back, refusing", name)
	}
	sum := sha256.Sum256(s.Ciphertext)
	g.mu.Lock()
	o := g.opened[name]
	g.mu.Unlock()
	if o.sum == sum && time.Since(o.at) < openFor {
		return o.fields, nil
	}
	d, err := s.Open(g.Identity)
	if err != nil {
		return nil, err
	}
	g.mu.Lock()
	g.opened[name] = opened{sum, d.Fields, time.Now()}
	g.mu.Unlock()
	return d.Fields, nil
}

// opened is a credential that was just used. Opening one takes longer than all
// other work for a call. The key that opens them is in the same memory.
type opened struct {
	sum    [32]byte // of what it was opened from, a new value has another
	fields map[string]string
	at     time.Time
}

const openFor = time.Minute

func (g *Gateway) forget() {
	g.mu.Lock()
	maps.DeleteFunc(g.opened, func(_ string, o opened) bool { return time.Since(o.at) > openFor })
	g.mu.Unlock()
}

// values also returns what a rotation left behind whose end is unknown: the
// password may already have changed while its record is still pending.
func (g *Gateway) values(name string) ([]trust.SecretValue, error) {
	f, err := g.fields(name) // refuses older versions
	if err != nil {
		return nil, err
	}
	st := g.Ledger.State()
	if d := st.Policy.Secret(name); d != nil && d.From != nil {
		return []trust.SecretValue{{Confirmed: true, Fields: f}}, nil
	}
	vs, err := st.OpenSecret(name, g.Identity)
	return slices.DeleteFunc(vs, func(v trust.SecretValue) bool { return v.Fields == nil }), err
}

func (g *Gateway) candidates(name string) ([]map[string]string, error) {
	vs, err := g.values(name)
	if err != nil {
		return nil, err
	}
	out := make([]map[string]string, len(vs))
	for i, v := range vs {
		out[i] = v.Fields
	}
	return out, nil
}

// Reveal shows the confirmed value and, after a rotation that was cut off, the
// others that the target may have by now. Everything is text, so that older
// programs show it too.
func Reveal(vs []trust.SecretValue) map[string]string {
	out, n := map[string]string{}, 0
	for i, v := range vs {
		suffix := ""
		if i > 0 {
			if n++; n > 1 {
				suffix = fmt.Sprint("_", n)
			}
			suffix = "_unconfirmed" + suffix
		}
		for k, x := range v.Fields {
			if i == 0 || x != vs[0].Fields[k] {
				out[k+suffix] = x
			}
		}
	}
	if n > 0 {
		out["warning"] = Unconfirmed
	}
	return out
}

const Unconfirmed = "A rotation was cut off, so it isn't known which value the target accepts. If the first one fails, try the unconfirmed one."

func (g *Gateway) putSecret(ctx context.Context, decl *policy.Secret, version int64, state string, fields map[string]string, unconfirmed ...map[string]string) error {
	st := g.Ledger.State()
	env, err := SealSecret(st, decl, version, state, fields, unconfirmed, g.Self.ID, g.Key)
	if err != nil {
		return err
	}
	if _, err := g.Ctl.Put(ctx, env); err != nil {
		return err
	}
	return g.Ledger.Put(&trust.Item{Kind: trust.KSecret, ID: trust.SecretID(decl.Name, version), Env: env})
}

const (
	rotateMax  = time.Minute // what one rotation may take
	vaultAgain = time.Minute // first pause after a failure, then twice as long each time
)

type pause struct {
	until time.Time
	next  time.Duration
}

func (g *Gateway) vaultLoop(ctx context.Context) {
	// Wrong passwords can lock an account, so nothing is tried in a loop.
	wait := map[string]pause{}
	try := func(name, what string, f func() error) {
		p := wait[name]
		if time.Now().Before(p.until) {
			return
		}
		err := f()
		if err == nil {
			delete(wait, name)
			return
		}
		p.next = min(max(2*p.next, vaultAgain), time.Hour)
		p.until = time.Now().Add(p.next)
		wait[name] = p
		g.Log.Error(what, "secret", name, "err", err, "again", p.next)
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(3 * time.Second):
		}
		g.stores.sweep()
		g.forget()
		st := g.Ledger.State()
		if st.Policy == nil || st.Unread != "" || st.LiveNode(g.Self.ID) == nil {
			continue
		}
		g.showAzureCerts(st)
		for _, d := range st.Policy.Secrets {
			if !g.Self.HasTag(d.Gateway) || d.From != nil {
				continue
			}
			s := st.ActiveSecret(d.Name)
			if s == nil {
				continue
			}
			if st.Unsettled(d.Name) {
				if !st.CutOff(d.Name, time.Now()) {
					continue
				}
				try(d.Name, "a rotation was cut off, and no stored value works", func() error { return g.settle(ctx, d.Name) })
				if st = g.Ledger.State(); !st.Unsettled(d.Name) {
					continue
				}
			} else if d.RotateEvery > 0 && time.Since(s.Created) > d.RotateEvery.D() {
				try(d.Name, "rotation failed", func() error { return g.Rotate(ctx, d.Name, "schedule") })
				continue
			}
			g.rewrap(ctx, d)
		}
	}
}

// rewrap re-encrypts a secret when the set of gateways or admins changed, and
// takes over authorship from the admin who first stored it.
func (g *Gateway) rewrap(ctx context.Context, d *policy.Secret) {
	due := func(st *trust.State) *trust.Secret {
		s := st.ActiveSecret(d.Name)
		if s == nil || !slices.Contains(s.Recipients, g.Self.ID) {
			return nil
		}
		want, _ := Recipients(st, d)
		slices.Sort(want)
		for _, v := range append([]*trust.Secret{s}, st.PendingSecrets(d.Name)...) {
			have := slices.Clone(v.Recipients)
			slices.Sort(have)
			if !slices.Equal(want, have) || v == s && st.LiveNode(s.By) == nil {
				return s
			}
		}
		return nil
	}
	if due(g.Ledger.State()) == nil {
		return
	}
	if ok, err := g.lockSecret(ctx, d.Name, time.Minute); err != nil || !ok {
		return
	}
	defer g.unlockSecret(d.Name)
	st := g.Ledger.State()
	if due(st) == nil || len(st.PendingSecrets(d.Name)) > 0 && !st.CutOff(d.Name, time.Now()) {
		return
	}
	var want []string
	version := st.Secrets[d.Name][0].Version + 1
	vs, err := st.OpenSecret(d.Name, g.Identity)
	if err == nil && slices.ContainsFunc(vs, func(v trust.SecretValue) bool { return v.Fields == nil }) {
		err = errors.New("this gateway can't open every version")
	}
	if err == nil {
		_, err = g.fields(d.Name)
	}
	if err == nil {
		var more []map[string]string
		for _, v := range vs[1:] {
			more = append(more, v.Fields)
		}
		want, _ = Recipients(st, d)
		err = g.putSecret(ctx, d, version, "active", vs[0].Fields, more...) // one record, so that no value is lost in between
	}
	if err != nil {
		g.Log.Warn("rewrap", "secret", d.Name, "err", err)
		return
	}
	g.Audit.Write(audit.Event{Type: "secret.rewrap", Outcome: "ok", Principal: "gateway:" + g.Self.Name, Node: g.Self.ID, Resource: d.Name,
		Detail: map[string]string{"version": fmt.Sprint(version), "recipients": fmt.Sprint(len(want))}})
}

// lockSecret keeps two gateways from changing one credential at the same time.
func (g *Gateway) lockSecret(ctx context.Context, name string, ttl time.Duration) (bool, error) {
	return g.Ctl.Claim(ctx, "secret/"+name, ttl)
}

// unlockSecret shortens the claim instead of dropping it, so that the new
// version reaches the other gateways before one of them can take it.
func (g *Gateway) unlockSecret(name string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	g.Ctl.Claim(ctx, "secret/"+name, 3*time.Second)
}

func randomPassword() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// rotator is how one kind of credential changes on its target.
type rotator struct {
	apply func(ctx context.Context, res *policy.Resource, old, next map[string]string) error
	test  func(ctx context.Context, res *policy.Resource, f map[string]string) error
	drop  func(ctx context.Context, res *policy.Resource, keep, old map[string]string) error // nil if a new value replaces the old one
	fresh func(map[string]string) (map[string]string, error)
}

func (g *Gateway) rotator(kind string) (*rotator, error) {
	password := func(o map[string]string) (map[string]string, error) {
		return map[string]string{"username": o["username"], "password": randomPassword()}, nil
	}
	switch kind {
	case "postgres":
		return &rotator{apply: g.pgSetPassword, test: g.pgTest, fresh: password}, nil
	case "mysql":
		return &rotator{apply: g.mySetPassword, test: g.myTest, fresh: password}, nil
	case "ssh-key":
		return &rotator{apply: g.sshSetKey, test: g.sshTest, drop: g.sshDropKey, fresh: func(map[string]string) (map[string]string, error) {
			_, k, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				return nil, err
			}
			b, err := ssh.MarshalPrivateKey(k, "lockdown")
			if err != nil {
				return nil, err
			}
			return map[string]string{"private_key": string(pem.EncodeToMemory(b))}, nil
		}}, nil
	}
	return nil, fmt.Errorf("%s credentials cannot be rotated", kind)
}

// working returns the stored value that the target accepts and the others. Of
// two that work, as with SSH keys, the later one counts.
func (r *rotator) working(ctx context.Context, res *policy.Resource, all []map[string]string) (cur map[string]string, rest []map[string]string, err error) {
	var errs []error
	for _, f := range append(slices.Clone(all[1:]), all[0]) {
		if cur != nil {
			rest = append(rest, f)
		} else if e := r.test(ctx, res, f); e == nil {
			cur = f
		} else {
			rest, errs = append(rest, f), append(errs, e)
		}
	}
	if cur == nil {
		return nil, nil, fmt.Errorf("no stored credential works: %w", errors.Join(errs...))
	}
	return cur, rest, nil
}

// clean takes away what a rotation that was cut off may have left on the target.
func (r *rotator) clean(ctx context.Context, res *policy.Resource, keep map[string]string, old []map[string]string) error {
	if r.drop == nil {
		return nil
	}
	for _, f := range old {
		if err := r.drop(ctx, res, keep, f); err != nil {
			return err
		}
	}
	return nil
}

// change runs f while no other gateway works on the credential.
func (g *Gateway) change(ctx context.Context, name, event, why string, f func(ctx context.Context, st *trust.State, d *policy.Secret, r *rotator) (int64, error)) (err error) {
	ctx, cancel := context.WithTimeout(ctx, rotateMax)
	defer cancel()
	for try := 0; ; try++ {
		ok, err := g.lockSecret(ctx, name, 2*time.Minute)
		if err != nil {
			return err
		}
		if ok {
			break
		}
		if try == 10 {
			return errors.New("another gateway is working on this credential")
		}
		time.Sleep(time.Second)
	}
	defer g.unlockSecret(name)
	st := g.Ledger.State()
	d := st.Policy.Secret(name)
	if d == nil || !g.Self.HasTag(d.Gateway) {
		return errors.New("unknown secret")
	}
	if d.From != nil {
		return fmt.Errorf("the value stays in %s, rotate it there", d.From.Store)
	}
	var version int64
	defer func() {
		ev := audit.Event{Type: event, Outcome: "ok", Principal: "gateway:" + g.Self.Name, Node: g.Self.ID, Resource: name,
			Detail: map[string]string{"why": why, "version": fmt.Sprint(version)}}
		if err != nil {
			ev.Outcome, ev.Detail["error"] = "error", err.Error()
		}
		g.Audit.Write(ev)
	}()
	r, err := g.rotator(d.Kind)
	if err != nil {
		return err
	}
	version, err = f(ctx, st, d, r)
	return err
}

// settle finds out how a rotation ended that was cut off, and records it.
func (g *Gateway) settle(ctx context.Context, name string) error {
	return g.change(ctx, name, "secret.settle", "a rotation was cut off", func(ctx context.Context, st *trust.State, d *policy.Secret, r *rotator) (int64, error) {
		version := st.Secrets[name][0].Version
		if !st.Unsettled(name) {
			return version, nil // another gateway was faster
		}
		all, err := g.candidates(name)
		if err != nil {
			return version, err
		}
		res := st.Policy.Resource(d.Resource)
		cur, rest, err := r.working(ctx, res, all)
		if err != nil {
			return version, err
		}
		if err := r.clean(ctx, res, cur, rest); err != nil {
			return version, err
		}
		return version + 1, g.putSecret(ctx, d, version+1, "active", cur)
	})
}

// Rotate replaces a credential on the target. The new value is stored as
// pending before the target changes, so a crash at any point leaves at least
// one working, recorded credential.
func (g *Gateway) Rotate(ctx context.Context, name, why string) error {
	return g.change(ctx, name, "secret.rotate", why, func(ctx context.Context, st *trust.State, d *policy.Secret, r *rotator) (version int64, err error) {
		res := st.Policy.Resource(d.Resource)
		all, err := g.candidates(name)
		if err != nil {
			return 0, err
		}
		cur, rest, err := r.working(ctx, res, all)
		if err != nil {
			return 0, err
		}
		next, err := r.fresh(cur)
		if err != nil {
			return 0, err
		}
		version = st.Secrets[name][0].Version + 1
		if err := g.putSecret(ctx, d, version, "pending", next); err != nil {
			return version, err
		}
		if err := r.apply(ctx, res, cur, next); err != nil {
			return version, fmt.Errorf("apply: %w", err)
		}
		if err := r.test(ctx, res, next); err != nil {
			return version, fmt.Errorf("new credential does not work: %w", err)
		}
		if err := r.clean(ctx, res, next, rest); err != nil {
			return version, fmt.Errorf("take the old ones away: %w", err)
		}
		version++
		return version, g.putSecret(ctx, d, version, "active", next)
	})
}

func basic(f map[string]string) string {
	return base64.StdEncoding.EncodeToString([]byte(f["username"] + ":" + f["password"]))
}

// secretValues lists every form in which a credential could show up in output.
func secretValues(f map[string]string) []string {
	var out []string
	for k, v := range f {
		if k == "username" || len(v) < 6 {
			continue
		}
		j, _ := json.Marshal(v)
		for _, x := range []string{v, strings.Trim(string(j), `"`), url.QueryEscape(v), url.PathEscape(v), base64.StdEncoding.EncodeToString([]byte(v)), hex.EncodeToString([]byte(v))} {
			if !slices.Contains(out, x) {
				out = append(out, x)
			}
		}
	}
	if f["username"] != "" && f["password"] != "" {
		out = append(out, strings.TrimRight(basic(f), "="))
	}
	return out
}
