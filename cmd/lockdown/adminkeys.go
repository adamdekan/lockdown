package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
)

// me is this admin's entry in the authority, or nil when it is not in there.
func (a *adminCtx) me() *trust.Admin {
	for i := range a.st.Authority.Admins {
		if a.st.Authority.Admins[i].Key == a.key.Public() {
			return &a.st.Authority.Admins[i]
		}
	}
	return nil
}

// confirm has the admin's security key sign, if there is one. The statements
// that come back are the ones to publish.
func (a *adminCtx) confirm(ctx context.Context, what string, envs ...*trust.Envelope) ([]*trust.Envelope, error) {
	me := a.me()
	if me == nil || len(me.SecurityKeys) == 0 || len(envs) == 0 {
		return envs, nil
	}
	return a.touch(ctx, me.SecurityKeys, what, envs)
}

func (a *adminCtx) touch(ctx context.Context, keys []policy.SecurityKey, what string, envs []*trust.Envelope) ([]*trust.Envelope, error) {
	f, _ := ctx.Value(touchKey{}).(func(ask) ([]*trust.Envelope, error))
	if f == nil {
		return nil, fmt.Errorf("the admin key of %s is protected by security keys, use lockdown console for this. Only revoking works here", a.file.Name)
	}
	return f(ask{st: a.st, keys: keys, envs: envs, what: what, hard: true})
}

// protect sets the security keys of this admin. One touch signs the change and,
// again, everything in force that this admin has signed, because from then on
// the admin key alone doesn't count.
func (a *adminCtx) protect(ctx context.Context, keys []policy.SecurityKey) (*trust.Authority, error) {
	me := a.me()
	if me == nil {
		return nil, errors.New("you are not an admin of this network any more")
	}
	for i := range keys {
		keys[i].User, keys[i].Name, keys[i].Phone = strings.ToLower(me.Name), strings.TrimSpace(keys[i].Name), ""
	}
	n := a.nextAuthority()
	for i := range n.Admins {
		if n.Admins[i].Key == me.Key {
			n.Admins[i].SecurityKeys = keys
		}
	}
	if err := a.checkKeys(n); err != nil {
		return nil, err
	}
	// The touch has to count before the change and after it.
	use := keys
	if len(me.SecurityKeys) > 0 && len(keys) > 0 {
		use = slices.DeleteFunc(slices.Clone(keys), func(k policy.SecurityKey) bool {
			return !slices.ContainsFunc(me.SecurityKeys, func(o policy.SecurityKey) bool { return o.ID == k.ID && o.Key == k.Key })
		})
		if len(use) == 0 {
			return nil, errors.New("keep one of the keys you have now, and remove it in a second step")
		}
	} else if len(keys) == 0 {
		use = me.SecurityKeys
	}
	if len(use) == 0 {
		return nil, errors.New("you have no security keys")
	}
	var envs []*trust.Envelope
	again := map[string]bool{}
	for _, it := range a.relied() {
		if a.st.Authority.Signed(a.st.Net, it.Env, me.Key) && !n.Signed(a.st.Net, it.Env, me.Key) {
			envs = append(envs, it.Env.Clone())
			again[it.Env.Hash()] = true
		}
	}
	if weak := underSigned(a.led, a.st, n, again); len(weak) > 0 {
		return nil, fmt.Errorf("these don't carry enough signatures: %s. Every admin has to sign the existing statements first", strings.Join(weak, ", "))
	}
	e, err := trust.Sign(a.st.Net, trust.KAuthority, n, a.key)
	if err != nil {
		return nil, err
	}
	what := "the keys that protect your admin key"
	if len(envs) > 0 {
		what += fmt.Sprintf(", and again %d statements you signed before", len(envs))
	}
	// The change comes last, so that nothing loses its effect in between.
	if envs, err = a.touch(ctx, use, what, append(envs, e)); err != nil {
		return nil, err
	}
	for _, x := range envs {
		if _, err := a.cl.Put(ctx, x); err != nil {
			return nil, err
		}
	}
	return n, nil
}

// unprotect takes the security keys from another admin who has lost them.
func (a *adminCtx) unprotect(ctx context.Context, name string) (*trust.Authority, error) {
	n, found := a.nextAuthority(), false
	for i := range n.Admins {
		if n.Admins[i].Name == name && len(n.Admins[i].SecurityKeys) > 0 {
			n.Admins[i].SecurityKeys, found = nil, true
		}
	}
	if !found {
		return nil, fmt.Errorf("no admin %q with security keys", name)
	}
	if err := a.checkKeys(n); err != nil {
		return nil, err
	}
	return n, a.put(ctx, "that "+name+" signs without a security key", trust.KAuthority, n)
}

func (a *adminCtx) nextAuthority() *trust.Authority {
	n := *a.st.Authority
	n.Epoch, n.Prev, n.Created, n.Nonce = n.Epoch+1, a.st.AuthHash, time.Now().UTC(), ""
	if a.st.Policy != nil {
		n.PolicyMin = a.st.Policy.Epoch
	}
	n.Admins = slices.Clone(n.Admins)
	return &n
}

// checkKeys finishes an authority: it says which nodes can read it, and refuses
// it while there are gateways that would ignore the security keys.
func (a *adminCtx) checkKeys(n *trust.Authority) error {
	n.Needs = 0
	if slices.ContainsFunc(n.Admins, func(x trust.Admin) bool { return len(x.SecurityKeys) > 0 }) {
		n.Needs = trust.NeedsAdminKeys
		if old := olderThan(a.st, n.Needs); len(old) > 0 {
			return fmt.Errorf("%s would still accept an admin key alone. Update them first, or revoke those that are gone", strings.Join(old, ", "))
		}
	}
	return n.Check()
}

// relied lists the statements that need the signatures of admins: the policy in
// force and all join tokens in force.
func (a *adminCtx) relied() []*trust.Item {
	var out []*trust.Item
	for _, it := range a.led.All(trust.KDelegation) {
		// One that still waits for signatures is a new decision, and nobody
		// makes it by the way.
		if a.st.Delegations[it.ID] != nil {
			out = append(out, it)
		}
	}
	for _, it := range a.led.All(trust.KPolicy) {
		if it.Env.Hash() == a.st.PolicyHash {
			out = append(out, it)
		}
	}
	return out
}
