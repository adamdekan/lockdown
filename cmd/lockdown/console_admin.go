package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
)

// adminRoutes change the network. Each needs the unlocked admin key.
func (c *console) adminRoutes(api func(string, func(context.Context, *consoleCall) (any, error)), raw func(string, http.HandlerFunc)) {
	api("POST /api/admin/publish", func(ctx context.Context, q *consoleCall) (any, error) {
		d, err := q.doc()
		if err != nil {
			return nil, err
		}
		if _, err := checkPolicy(d); err != nil {
			return nil, err
		}
		ctx = c.withTouch(ctx, q)
		return c.asAdmin(ctx, func(a *adminCtx) (any, error) {
			if a.st.Policy != nil && a.st.Policy.Epoch != q.Epoch {
				return nil, fmt.Errorf("policy %d was published meanwhile, your draft is based on %d. Review the difference first", a.st.Policy.Epoch, q.Epoch)
			}
			need, err := a.applyPolicy(ctx, d, false)
			return map[string]any{"epoch": d.Epoch, "need": need}, err
		})
	})
	api("POST /api/admin/invite", func(ctx context.Context, q *consoleCall) (any, error) {
		if q.Uses < 1 || q.Uses > 1000 || q.Hours < 1 || q.Hours > 24*30 || q.Days < 0 || q.Days > 3650 {
			return nil, errors.New("a token works 1 to 1000 times, for up to 30 days")
		}
		ctx = c.withTouch(ctx, q)
		return c.asAdmin(ctx, func(a *adminCtx) (any, error) {
			t, id, err := a.invite(ctx, q.Kind, q.User, q.Name, q.Tags, q.Uses, time.Duration(q.Hours)*time.Hour, time.Duration(q.Days)*24*time.Hour)
			need := 0
			if q.Kind == "gateway" || q.Kind == "relay" {
				need = a.st.Authority.Threshold - 1
			}
			return map[string]any{"token": t, "id": id, "need": need}, err
		})
	})
	api("POST /api/admin/revoke", func(ctx context.Context, q *consoleCall) (any, error) {
		return c.asAdmin(ctx, func(a *adminCtx) (any, error) { return nil, a.revoke(ctx, q.Kind, q.Name, q.Reason) })
	})
	api("POST /api/admin/secret", func(ctx context.Context, q *consoleCall) (any, error) {
		ctx = c.withTouch(ctx, q)
		return c.asAdmin(ctx, func(a *adminCtx) (any, error) {
			if a.st.Policy == nil || a.st.Policy.Secret(q.Name) == nil {
				return nil, errors.New("this secret is not in the policy that is in force")
			}
			d := a.st.Policy.Secret(q.Name)
			want := map[string][]string{"postgres": {"username", "password"}, "mysql": {"username", "password"}, "password": {"password"}, "token": {"token"}, "ssh-ca": {"private_key"}, "ssh-key": {"private_key"}}[d.Kind]
			for _, f := range want {
				if strings.TrimSpace(q.Fields[f]) == "" {
					return nil, fmt.Errorf("%s is missing", strings.ReplaceAll(f, "_", " "))
				}
			}
			v, n, err := a.putSecret(ctx, d, q.Fields)
			return map[string]any{"version": v, "gateways": n}, err
		})
	})
	api("POST /api/admin/cosign", func(ctx context.Context, q *consoleCall) (any, error) {
		ctx = c.withTouch(ctx, q)
		return c.asAdmin(ctx, func(a *adminCtx) (any, error) {
			if !slices.Contains([]string{trust.KPolicy, trust.KAuthority, trust.KDelegation}, q.Kind) {
				return nil, errors.New("this can't be cosigned")
			}
			it := a.led.Get(q.Kind, q.ID)
			if it == nil {
				return nil, errors.New("this change is gone")
			}
			if it.Env.Hash() != q.Hash { // only what was on the screen gets a signature
				return nil, errors.New("this change isn't the one you looked at any more. Open it again")
			}
			n, err := a.cosign(ctx, it)
			return map[string]int{"have": n, "need": a.st.Authority.Threshold}, err
		})
	})
	api("POST /api/admin/authority", func(ctx context.Context, q *consoleCall) (any, error) {
		var add *trust.Admin
		if strings.TrimSpace(q.Admin) != "" {
			add = &trust.Admin{}
			if err := json.Unmarshal([]byte(q.Admin), add); err != nil {
				return nil, errors.New("this is not the admin.pub file of a new admin")
			}
		}
		ctx = c.withTouch(ctx, q)
		return c.asAdmin(ctx, func(a *adminCtx) (any, error) {
			need := a.st.Authority.Threshold - 1
			n, err := a.changeAuthority(ctx, add, q.Name, q.Threshold, false)
			if err != nil {
				return nil, err
			}
			return map[string]any{"epoch": n.Epoch, "need": need}, nil
		})
	})
	api("POST /api/admin/resign", func(ctx context.Context, q *consoleCall) (any, error) {
		ctx = c.withTouch(ctx, q)
		return c.asAdmin(ctx, func(a *adminCtx) (any, error) {
			done, err := a.resign(ctx)
			return map[string]int{"signed": len(done)}, err
		})
	})
	api("POST /api/admin/keys", func(ctx context.Context, q *consoleCall) (any, error) {
		ctx = c.withTouch(ctx, q)
		return c.asAdmin(ctx, func(a *adminCtx) (any, error) {
			need := a.st.Authority.Threshold - 1
			var err error
			if q.Name != "" {
				_, err = a.unprotect(ctx, q.Name)
			} else {
				_, err = a.protect(ctx, q.Keys)
			}
			return map[string]any{"need": need}, err
		})
	})
	raw("POST /api/admin/backup", func(w http.ResponseWriter, r *http.Request) {
		b, err := c.asAdmin(r.Context(), func(a *adminCtx) (any, error) {
			d, err := os.MkdirTemp("", "lockdown-backup-") // mode 0700
			if err != nil {
				return nil, err
			}
			defer os.RemoveAll(d)
			p := filepath.Join(d, "ledger")
			if err := a.led.Save(p); err != nil {
				return nil, err
			}
			return os.ReadFile(p)
		})
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnprocessableEntity)
			var l *lockedError
			out := map[string]string{"error": err.Error()}
			if errors.As(err, &l) {
				out["locked"] = l.kind
			}
			json.NewEncoder(w).Encode(out)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Write(b.([]byte))
	})
}

func (q *consoleCall) doc() (*policy.Doc, error) {
	if len(q.Doc) > 0 {
		return policy.ParseJSON(q.Doc)
	}
	return policy.ParseYAML([]byte(q.YAML))
}

// policyCheck tells everything about a draft: its text, whether it can be
// signed, and who would gain or lose what compared with the policy in force.
func (c *console) policyCheck(ctx context.Context, q *consoleCall) (any, error) {
	st, _, err := c.ledger(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"base": "", "rules": []policy.Rule{}, "impact": []uiChange{}}
	if st.Policy != nil {
		out["base"], out["epoch"] = yamlText(st.Policy), st.Policy.Epoch
	}
	d, err := q.doc()
	if err != nil {
		out["error"] = err.Error()
		return out, nil
	}
	// The draft as written, before defaults are filled in.
	out["yaml"] = yamlText(d)
	if rs, err := policy.Rules(d.Cedar); err == nil {
		out["rules"] = rs
	}
	out["doc"] = d
	en, err := checkPolicy(d)
	if err != nil {
		out["error"] = err.Error()
	} else {
		out["yaml"] = yamlText(d)
		if err := tooOld(st, d); err != nil {
			out["error"] = err.Error()
		}
	}
	if en != nil {
		out["tests"] = len(d.Tests)
		out["impact"] = impact(st, en)
	}
	return out, nil
}

type uiCell struct {
	Resource string   `json:"resource"`
	Action   string   `json:"action"`
	Login    string   `json:"login,omitempty"`
	Outcome  string   `json:"outcome"`
	Limited  bool     `json:"limited,omitempty"` // a rule about the call itself, such as its command, decides too
	Rules    []string `json:"rules,omitempty"`
}

func survey(en *policy.Engine, p policy.Principal, resource, action, login string, t policy.Target, f policy.Facts) uiCell {
	v, limited, err := en.Survey(p, action, t, f)
	if err != nil {
		return uiCell{Resource: resource, Action: action, Login: login, Outcome: "error"}
	}
	return uiCell{resource, action, login, verdict(v), limited, v.Policies}
}

type uiChange struct {
	Who    string `json:"who"`
	What   string `json:"what"`
	Action string `json:"action"`
	Before string `json:"before"`
	After  string `json:"after"`
	More   bool   `json:"more"` // access becomes easier
}

// principals lists everyone a policy could mean: the people in its groups, and
// the owners, agents and services that are in the network.
func principals(st *trust.State, d *policy.Doc) []policy.Principal {
	users := map[string]bool{}
	var out []policy.Principal
	if d != nil {
		for _, g := range d.Groups {
			for _, u := range g {
				users[strings.ToLower(u)] = true
			}
		}
	}
	now := time.Now()
	for _, n := range st.Nodes {
		if st.Live(n, now) != nil {
			continue
		}
		switch n.Kind {
		case "human":
			users[strings.ToLower(n.User)] = true
		case "agent", "service":
			out = append(out, st.Principal(n))
		}
	}
	for u := range users {
		out = append(out, policy.Principal{Kind: "human", User: u})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Kind+out[i].String() < out[j].Kind+out[j].String() })
	return out
}

// cells evaluates everything one principal could do.
func cells(en *policy.Engine, p policy.Principal) []uiCell {
	var out []uiCell
	if en == nil {
		return out
	}
	f := policy.Facts{Simple: true, SSO: en.Doc.OIDC == nil}
	for _, r := range en.Doc.Resources {
		logins := r.Logins
		if len(logins) == 0 {
			logins = []string{""}
		}
		for _, l := range logins {
			f.Login = l
			for _, a := range possible(r) {
				out = append(out, survey(en, p, r.Name, a, l, en.TargetFor(r), f))
			}
		}
	}
	f.Login = ""
	for _, s := range en.Doc.Secrets {
		for _, a := range []string{"reveal", "rotate"} {
			x := uiCell{Resource: "secret " + s.Name, Action: a, Outcome: string(policy.Deny)}
			if a != "reveal" || p.Kind != "agent" { // agents never see a value, see the gateway
				x = survey(en, p, x.Resource, a, "", policy.Target{Type: "Secret", Name: s.Name, Kind: s.Kind, Tags: s.Tags}, f)
			}
			out = append(out, x)
		}
	}
	return out
}

func (x uiCell) text() string {
	if x.Limited {
		return x.Outcome + ", with limits"
	}
	return x.Outcome
}

func impact(st *trust.State, next *policy.Engine) []uiChange {
	out := []uiChange{}
	who := map[string]policy.Principal{}
	for _, d := range []*policy.Doc{st.Policy, next.Doc} {
		for _, p := range principals(st, d) {
			who[p.Kind+p.String()] = p
		}
	}
	rank := func(s string) int { // how much stands between a person and the access
		s, limited := strings.CutSuffix(s, ", with limits")
		switch {
		case s == "allow" && limited:
			return 1
		case s == "allow":
			return 0
		case s == "deny":
			return 9
		}
		return 2 + strings.Count(s, " and ")
	}
	for _, k := range slices.Sorted(maps.Keys(who)) {
		p := who[k]
		key := func(x uiCell) string { return x.Resource + "\x00" + x.Action + "\x00" + x.Login }
		old := map[string]uiCell{}
		for _, x := range cells(st.Engine, p) {
			old[key(x)] = x
		}
		add := func(x uiCell, before, after string) {
			if before != after {
				a := x.Action
				if x.Login != "" {
					a += " as " + x.Login
				}
				out = append(out, uiChange{p.String(), x.Resource, a, before, after, rank(after) < rank(before)})
			}
		}
		for _, x := range cells(next, p) {
			b := "deny"
			if o, ok := old[key(x)]; ok {
				b = o.text()
				delete(old, key(x))
			}
			add(x, b, x.text())
		}
		for _, k := range slices.Sorted(maps.Keys(old)) {
			add(old[k], old[k].text(), "deny")
		}
	}
	return out
}

// matrix shows who can reach what under the policy in force.
func (c *console) matrix(ctx context.Context, _ *consoleCall) (any, error) {
	st, _, err := c.ledger(ctx)
	if err != nil {
		return nil, err
	}
	type row struct {
		Who   string   `json:"who"`
		Kind  string   `json:"kind"`
		User  string   `json:"user"`
		Cells []uiCell `json:"cells"`
	}
	out := []row{}
	for _, p := range principals(st, st.Policy) {
		out = append(out, row{p.String(), p.Kind, p.User, cells(st.Engine, p)})
	}
	return out, nil
}

// simulate answers "could X do Y", on the policy in force or on a draft.
func (c *console) simulate(ctx context.Context, q *consoleCall) (any, error) {
	st, _, err := c.ledger(ctx)
	if err != nil {
		return nil, err
	}
	en := st.Engine
	if q.YAML != "" || len(q.Doc) > 0 {
		d, err := q.doc()
		if err != nil {
			return nil, err
		}
		if err := d.Normalize(); err != nil {
			return nil, err
		}
		if en, err = policy.Compile(d); err != nil {
			return nil, err
		}
	}
	if en == nil {
		return nil, errors.New("no policy yet")
	}
	v, err := en.Try(policy.Test{As: q.As, Tags: q.Tags, Action: q.Action, Resource: q.Resource, With: q.With})
	if err != nil {
		return nil, err
	}
	return map[string]any{"outcome": string(v.Outcome), "needs": v.Needs, "rules": v.Policies, "errors": v.Errors}, nil
}

// history lists the signed versions of the policy.
func (c *console) history(ctx context.Context, _ *consoleCall) (any, error) {
	st, _, err := c.ledger(ctx)
	if err != nil {
		return nil, err
	}
	c.ledMu.Lock()
	led := c.led
	c.ledMu.Unlock()
	type version struct {
		Epoch   int64     `json:"epoch"`
		Created time.Time `json:"created"`
		Signers []string  `json:"signers"`
		Active  bool      `json:"active"`
		YAML    string    `json:"yaml"`
	}
	out := []version{}
	for _, it := range led.All(trust.KPolicy) {
		d, err := policy.ParseJSON(it.Env.Payload)
		if err != nil {
			continue
		}
		v := version{Epoch: d.Epoch, Created: d.Created, Signers: []string{}, Active: it.Env.Hash() == st.PolicyHash, YAML: yamlText(d)}
		for _, a := range st.Authority.Admins {
			if st.Authority.Signed(st.Net, it.Env, a.Key) {
				v.Signers = append(v.Signers, a.Name)
			}
		}
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Epoch > out[j].Epoch })
	return out, nil
}
