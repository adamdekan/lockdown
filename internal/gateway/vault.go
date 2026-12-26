package gateway

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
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
func SealSecret(st *trust.State, decl *policy.Secret, version int64, state string, fields map[string]string, by string, key *trust.Key) (*trust.Envelope, error) {
	ids, to := Recipients(st, decl)
	pt, _ := json.Marshal(trust.SecretData{Name: decl.Name, Version: version, Fields: fields})
	ct, err := trust.Seal(pt, to)
	if err != nil {
		return nil, err
	}
	return trust.Sign(st.Net, trust.KSecret, &trust.Secret{Name: decl.Name, Version: version, State: state,
		Ciphertext: ct, Recipients: ids, By: by, Created: time.Now()}, key)
}

func (g *Gateway) decrypt(s *trust.Secret) (map[string]string, error) {
	pt, err := trust.Open(s.Ciphertext, g.Identity)
	if err != nil {
		return nil, err
	}
	var d trust.SecretData
	if err := json.Unmarshal(pt, &d); err != nil || d.Name != s.Name || d.Version != s.Version {
		return nil, errors.New("secret content does not match its record")
	}
	return d.Fields, nil
}

// fields opens the active version of a secret. Versions only move forward: if
// the control server presents an older one than was used before, it is refused.
func (g *Gateway) fields(name string) (map[string]string, error) {
	s := g.Ledger.State().ActiveSecret(name)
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
	return g.decrypt(s)
}

// candidates also returns a newer pending version. During a rotation the
// password may already have changed while its record is still pending.
func (g *Gateway) candidates(name string) ([]map[string]string, error) {
	f, err := g.fields(name)
	if err != nil {
		return nil, err
	}
	out := []map[string]string{f}
	st := g.Ledger.State()
	if vs := st.Secrets[name]; len(vs) > 0 && vs[0].State == "pending" {
		if p, err := g.decrypt(vs[0]); err == nil {
			out = append(out, p)
		}
	}
	return out, nil
}

func (g *Gateway) putSecret(ctx context.Context, decl *policy.Secret, version int64, state string, fields map[string]string) error {
	st := g.Ledger.State()
	env, err := SealSecret(st, decl, version, state, fields, g.Self.ID, g.Key)
	if err != nil {
		return err
	}
	if _, err := g.Ctl.Put(ctx, env); err != nil {
		return err
	}
	return g.Ledger.Put(&trust.Item{Kind: trust.KSecret, ID: trust.SecretID(decl.Name, version), Env: env})
}

func (g *Gateway) vaultLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(3 * time.Second):
		}
		st := g.Ledger.State()
		if st.Policy == nil || st.Unread != "" || st.LiveNode(g.Self.ID) == nil {
			continue
		}
		for _, d := range st.Policy.Secrets {
			if !g.Self.HasTag(d.Gateway) {
				continue
			}
			s := st.ActiveSecret(d.Name)
			if s == nil {
				continue
			}
			if d.RotateEvery > 0 && time.Since(s.Created) > d.RotateEvery.D() {
				if err := g.Rotate(ctx, d.Name, "schedule"); err != nil {
					g.Log.Error("rotation failed", "secret", d.Name, "err", err)
				}
				continue
			}
			g.rewrap(ctx, st, d, s)
		}
	}
}

// rewrap re-encrypts a secret when the set of gateways or admins changed, and
// takes over authorship from the admin who first stored it.
func (g *Gateway) rewrap(ctx context.Context, st *trust.State, d *policy.Secret, s *trust.Secret) {
	want, _ := Recipients(st, d)
	have := slices.Clone(s.Recipients)
	slices.Sort(want)
	slices.Sort(have)
	if slices.Equal(want, have) && st.LiveNode(s.By) != nil {
		return
	}
	if !slices.Contains(have, g.Self.ID) || st.Secrets[d.Name][0] != s {
		return
	}
	if ok, err := g.lockSecret(ctx, d.Name, time.Minute); err != nil || !ok {
		return
	}
	defer g.unlockSecret(d.Name)
	f, err := g.fields(d.Name)
	if err == nil {
		err = g.putSecret(ctx, d, s.Version+1, "active", f)
	}
	if err != nil {
		g.Log.Warn("rewrap", "secret", d.Name, "err", err)
		return
	}
	g.Audit.Write(audit.Event{Type: "secret.rewrap", Outcome: "ok", Principal: "gateway:" + g.Self.Name, Node: g.Self.ID, Resource: d.Name,
		Detail: map[string]string{"version": fmt.Sprint(s.Version + 1), "recipients": fmt.Sprint(len(want))}})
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

// Rotate replaces a credential on the target. The new value is stored as
// pending before the target changes, so a crash at any point leaves at least
// one working, recorded credential.
func (g *Gateway) Rotate(ctx context.Context, name, why string) (err error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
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
	var version int64
	defer func() {
		ev := audit.Event{Type: "secret.rotate", Outcome: "ok", Principal: "gateway:" + g.Self.Name, Node: g.Self.ID, Resource: name,
			Detail: map[string]string{"why": why, "version": fmt.Sprint(version)}}
		if err != nil {
			ev.Outcome, ev.Detail["error"] = "error", err.Error()
		}
		g.Audit.Write(ev)
	}()
	var apply func(ctx context.Context, res *policy.Resource, old, next map[string]string) error
	var test func(ctx context.Context, res *policy.Resource, f map[string]string) error
	var fresh func(map[string]string) (map[string]string, error)
	switch d.Kind {
	case "postgres", "mysql":
		apply, test = g.pgSetPassword, g.pgTest
		if d.Kind == "mysql" {
			apply, test = g.mySetPassword, g.myTest
		}
		fresh = func(o map[string]string) (map[string]string, error) {
			return map[string]string{"username": o["username"], "password": randomPassword()}, nil
		}
	case "ssh-key":
		apply, test, fresh = g.sshSetKey, g.sshTest, func(map[string]string) (map[string]string, error) {
			_, k, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				return nil, err
			}
			b, err := ssh.MarshalPrivateKey(k, "lockdown")
			if err != nil {
				return nil, err
			}
			return map[string]string{"private_key": string(pem.EncodeToMemory(b))}, nil
		}
	default:
		return fmt.Errorf("%s credentials cannot be rotated", d.Kind)
	}
	res := st.Policy.Resource(d.Resource)
	all, err := g.candidates(name)
	if err != nil {
		return err
	}
	var cur map[string]string
	var errs []error
	for _, f := range all {
		if e := test(ctx, res, f); e == nil {
			cur = f
			break
		} else {
			errs = append(errs, e)
		}
	}
	if cur == nil {
		return fmt.Errorf("no stored credential works: %w", errors.Join(errs...))
	}
	next, err := fresh(cur)
	if err != nil {
		return err
	}
	version = st.Secrets[name][0].Version + 1
	if err := g.putSecret(ctx, d, version, "pending", next); err != nil {
		return err
	}
	if err := apply(ctx, res, cur, next); err != nil {
		return fmt.Errorf("apply: %w", err)
	}
	if err := test(ctx, res, next); err != nil {
		return fmt.Errorf("new credential does not work: %w", err)
	}
	version++
	return g.putSecret(ctx, d, version, "active", next)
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
