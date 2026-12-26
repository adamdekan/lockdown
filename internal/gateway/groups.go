package gateway

import (
	"context"
	"log/slog"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
)

// ProvidedGroups keeps the groups that people have at the identity provider. It
// takes them from their signed logins, which it verifies itself. A gateway sees
// the logins of everybody, a device only its own.
type ProvidedGroups struct {
	Ledger  *trust.Ledger
	Log     *slog.Logger
	Changed func()

	seen map[string]*proof
	last map[string][]string
}

type proof struct {
	node   *trust.Node
	groups []string // the provider's
	at     time.Time
	ok     bool
	tried  time.Time
	warned bool
}

func (w *ProvidedGroups) Run(ctx context.Context) {
	w.seen = map[string]*proof{}
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		w.round(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (w *ProvidedGroups) round(ctx context.Context) {
	st := w.Ledger.State()
	if st.Policy == nil || st.Policy.OIDC == nil || len(st.Policy.OIDC.Groups) == 0 {
		w.seen = map[string]*proof{}
		w.set(map[string][]string{})
		return
	}
	o, cur := st.Policy.OIDC, map[string]*proof{}
	var todo []func()
	for id, p := range st.SSO {
		n := st.LiveNode(id)
		if n == nil || n.Kind != "human" {
			continue
		}
		key := policy.Digest(o.Issuer, o.ClientID, o.Claim, o.GroupsClaim, id, p.IDToken)
		x := w.seen[key]
		if x == nil {
			x = &proof{node: n}
		}
		cur[key] = x
		if x.ok || time.Since(x.tried) < 10*time.Second {
			continue
		}
		x.tried = time.Now()
		todo = append(todo, func() {
			c, cancel := context.WithTimeout(ctx, 8*time.Second)
			defer cancel()
			l, err := VerifySSO(c, st, n, p.IDToken)
			if err != nil {
				if !x.warned {
					x.warned = true
					w.Log.Warn("no groups from this login, the person has to sign in again if this stays", "node", n.Name, "err", err)
				}
				return
			}
			if l.Overflow {
				w.Log.Warn("the identity provider lists no groups, because this person has too many; let it send only those assigned to the application", "user", n.User)
			}
			x.at, x.groups, x.ok = l.At, l.Groups, true
		})
	}
	w.seen = cur
	w.set(w.current(st)) // what ends does not wait for a slow provider
	if len(todo) == 0 {
		return
	}
	var wg sync.WaitGroup
	slots := make(chan struct{}, 8)
	for _, f := range todo {
		slots <- struct{}{}
		wg.Go(func() { defer func() { <-slots }(); f() })
	}
	wg.Wait()
	w.set(w.current(w.Ledger.State()))
}

// current takes the newest login of each person, on whatever device: a group
// that is missing there is gone, also if an older login still shows it.
func (w *ProvidedGroups) current(st *trust.State) map[string][]string {
	m, newest := map[string][]string{}, map[string]*proof{}
	if st.Policy == nil || st.Policy.OIDC == nil {
		return m
	}
	for _, x := range w.seen {
		u := strings.ToLower(x.node.User)
		if x.ok && x.at.After(st.SignInAfter[u]) && st.LiveNode(x.node.ID) != nil && (newest[u] == nil || x.at.After(newest[u].at)) {
			newest[u] = x
		}
	}
	for u, x := range newest {
		if g := st.Policy.OIDC.ProvidedGroups(x.groups); len(g) > 0 && time.Since(x.at) < st.Policy.OIDC.GroupsFor() {
			m[u] = g
		}
	}
	return m
}

func (w *ProvidedGroups) set(m map[string][]string) {
	if len(m) == 0 && len(w.last) == 0 || reflect.DeepEqual(m, w.last) {
		return
	}
	w.last = m
	w.Ledger.SetGroups(m)
	w.Changed()
}
