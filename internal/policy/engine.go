package policy

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/cedar-policy/cedar-go"
	"github.com/cedar-policy/cedar-go/types"
)

// Principal is who is asking. For agents, User is the accountable human sponsor.
type Principal struct {
	Kind string // human agent service
	Name string // node or agent name
	User string
	Tags []string
	// Groups come from the identity provider, on top of those in the policy. For
	// an agent they are those of the person who answers for it.
	Groups []string
}

func (p Principal) String() string {
	switch p.Kind {
	case "human":
		return p.User
	case "agent":
		return "agent:" + p.Name
	}
	return "service:" + p.Name
}

// Target is what is being accessed.
type Target struct {
	Type string // Resource Host Route Secret
	Name string
	Kind string
	Tags []string
}

// Facts are the request attributes a policy can test. Every field is always
// present in the Cedar context, so a policy can never fail on a missing one.
type Facts struct {
	Port      int
	Proto     string
	Approved  bool
	Approvals int
	SSO       bool
	Task      bool
	Purpose   string
	Login     string
	Command   string
	Simple    bool // command has no shell metacharacters
	Method    string
	Path      string
	Tool      string
	Namespace string // Kubernetes
	Kind      string // with the subresource, for example pods/log
	Object    string
	Verb      string
	Now       time.Time
}

type Outcome string

const (
	Allow         Outcome = "allow"
	Deny          Outcome = "deny"
	NeedsApproval Outcome = "approval"
	NeedsSSO      Outcome = "sso"
	NeedsTask     Outcome = "task"
)

// Verdict is a decision plus the policies that produced it.
type Verdict struct {
	Outcome  Outcome
	Needs    []string // everything still missing when not a plain deny
	Policies []string
	Errors   []string
}

type Engine struct {
	Doc *Doc
	ps  *cedar.PolicySet
	survey
	closed bool
}

// Closed is an engine that refuses everything, whatever the document says.
func Closed(d *Doc) *Engine { return &Engine{Doc: d, ps: cedar.NewPolicySet(), closed: true} }

func Compile(d *Doc) (*Engine, error) {
	list, err := cedar.NewPolicyListFromBytes("policy.cedar", []byte(d.Cedar))
	if err != nil {
		return nil, fmt.Errorf("cedar: %w", err)
	}
	ps := cedar.NewPolicySet()
	for i, p := range list {
		id := fmt.Sprintf("policy%d", i)
		if a, ok := p.Annotations()["id"]; ok {
			id = string(a)
		}
		if !ps.Add(cedar.PolicyID(id), p) {
			return nil, fmt.Errorf("cedar: duplicate policy id %q", id)
		}
	}
	return &Engine{Doc: d, ps: ps}, nil
}

func uid(t, id string) types.EntityUID {
	return types.NewEntityUID(types.EntityType(t), types.String(id))
}

func parents(t string, ids []string) types.EntityUIDSet {
	u := make([]types.EntityUID, len(ids))
	for i, id := range ids {
		u[i] = uid(t, id)
	}
	return types.NewEntityUIDSet(u...)
}

func (e *Engine) userEntity(user string, more []string) types.Entity {
	gs := slices.Clone(more)
	for g, us := range e.Doc.Groups {
		if slices.Contains(us, strings.ToLower(user)) {
			gs = append(gs, g)
		}
	}
	return types.Entity{UID: uid("User", strings.ToLower(user)), Parents: parents("Group", gs)}
}

func (e *Engine) eval(p Principal, asSponsor bool, action string, t Target, f Facts) (bool, []string, []string) {
	ents := types.EntityMap{}
	var pe types.Entity
	switch {
	case p.Kind == "human" || asSponsor:
		pe = e.userEntity(p.User, p.Groups)
	case p.Kind == "agent":
		su := e.userEntity(p.User, p.Groups)
		ents[su.UID] = su
		pe = types.Entity{UID: uid("Agent", p.Name), Parents: parents("Tag", p.Tags),
			Attributes: types.NewRecord(types.RecordMap{"sponsor": su.UID})}
	default:
		pe = types.Entity{UID: uid("Service", p.Name), Parents: parents("Tag", p.Tags)}
	}
	ents[pe.UID] = pe
	te := types.Entity{UID: uid(t.Type, t.Name), Parents: parents("Tag", t.Tags),
		Attributes: types.NewRecord(types.RecordMap{"kind": types.String(t.Kind)})}
	ents[te.UID] = te
	ae := types.Entity{UID: uid("Action", action)}
	if i := strings.IndexByte(action, ':'); i > 0 {
		ae.Parents = parents("Action", []string{action[:i]})
	}
	ents[ae.UID] = ae
	now := f.Now
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC()
	agent := ""
	if p.Kind == "agent" {
		agent = p.Name
	}
	ctx := types.NewRecord(types.RecordMap{
		"port": types.Long(f.Port), "proto": types.String(f.Proto),
		"approved": types.Boolean(f.Approved), "approvals": types.Long(f.Approvals),
		"sso": types.Boolean(f.SSO), "task": types.Boolean(f.Task), "purpose": types.String(f.Purpose),
		"login": types.String(f.Login), "command": types.String(f.Command), "simple": types.Boolean(f.Simple),
		"method": types.String(f.Method), "path": types.String(f.Path), "tool": types.String(f.Tool),
		"namespace": types.String(f.Namespace), "kind": types.String(f.Kind), "object": types.String(f.Object), "verb": types.String(f.Verb),
		"hour": types.Long(now.Hour()), "weekday": types.Long(int64(now.Weekday())), "now": types.NewDatetime(now),
		"on_behalf": types.Boolean(asSponsor), "agent": types.String(agent),
	})
	dec, diag := cedar.Authorize(e.ps, ents, cedar.Request{Principal: pe.UID, Action: ae.UID, Resource: te.UID, Context: ctx})
	var why, errs []string
	for _, r := range diag.Reasons {
		why = append(why, string(r.PolicyID))
	}
	for _, r := range diag.Errors {
		errs = append(errs, string(r.PolicyID)+": "+r.Message)
	}
	// Cedar skips policies that fail to evaluate. A skipped forbid would fail
	// open, so any evaluation error denies.
	return dec == cedar.Allow && len(errs) == 0, why, errs
}

func (e *Engine) both(p Principal, action string, t Target, f Facts) (bool, []string, []string) {
	ok, why, errs := e.eval(p, false, action, t, f)
	if !ok || p.Kind != "agent" {
		return ok, why, errs
	}
	// An agent never exceeds the human who answers for it. A live task is
	// signed with the sponsor's approval key, which stands in for their login.
	f.SSO = f.SSO || f.Task
	ok2, why2, errs2 := e.eval(p, true, action, t, f)
	for _, w := range why2 {
		why = append(why, "sponsor/"+w)
	}
	if !ok2 && len(why2) == 0 {
		why = []string{"sponsor-lacks-access"}
	}
	return ok2, why, append(errs, errs2...)
}

// Decide evaluates a request. When it is denied only because a fact is missing
// that the caller could still obtain, the verdict says which one.
func (e *Engine) Decide(p Principal, action string, t Target, f Facts) Verdict {
	if e.closed {
		return Verdict{Outcome: Deny, Policies: []string{"builtin-policy-unreadable"}}
	}
	ok, why, errs := e.both(p, action, t, f)
	if ok {
		return Verdict{Outcome: Allow, Policies: why}
	}
	v := Verdict{Outcome: Deny, Policies: why, Errors: errs}
	if len(errs) > 0 {
		return v
	}
	type fact struct {
		out Outcome
		set func(*Facts)
	}
	var missing []fact
	if !f.Task && p.Kind == "agent" {
		missing = append(missing, fact{NeedsTask, func(f *Facts) { f.Task = true }})
	}
	if !f.SSO && p.Kind == "human" && e.Doc.OIDC != nil {
		missing = append(missing, fact{NeedsSSO, func(f *Facts) { f.SSO = true }})
	}
	if !f.Approved {
		missing = append(missing, fact{NeedsApproval, func(f *Facts) { f.Approved = true; f.Approvals = 99 }})
	}
	best := 0
	for m := 1; m < 1<<len(missing); m++ {
		g := f
		n := 0
		var needs []string
		for i, x := range missing {
			if m&(1<<i) != 0 {
				x.set(&g)
				n++
				needs = append(needs, string(x.out))
			}
		}
		if best != 0 && n >= best {
			continue
		}
		if ok, _, errs := e.both(p, action, t, g); ok && len(errs) == 0 {
			best = n
			v.Outcome, v.Needs = Outcome(needs[0]), needs
		}
	}
	return v
}

func (e *Engine) TargetFor(r *Resource) Target {
	return Target{Type: "Resource", Name: r.Name, Kind: r.Type, Tags: r.Tags}
}

// RunTests checks the assertions embedded in the document.
func (e *Engine) RunTests() error {
	var errs []error
	for i, t := range e.Doc.Tests {
		if got, err := e.Try(t); err != nil {
			errs = append(errs, fmt.Errorf("test %d: %w", i+1, err))
		} else if string(got.Outcome) != t.Expect {
			errs = append(errs, fmt.Errorf("test %d: %s %s on %s: want %s, got %s %v", i+1, t.As, t.Action, t.Resource, t.Expect, got.Outcome, got.Errors))
		}
	}
	return errors.Join(errs...)
}

// Try decides the case a test describes.
func (e *Engine) Try(t Test) (Verdict, error) {
	p := Principal{Kind: "human", User: t.As, Tags: t.Tags}
	if s, ok := strings.CutPrefix(t.As, "agent:"); ok {
		name, sponsor, ok := strings.Cut(s, "@")
		if !ok {
			return Verdict{}, errors.New("use agent:name@sponsor")
		}
		p = Principal{Kind: "agent", Name: name, User: sponsor, Tags: t.Tags}
	} else if s, ok := strings.CutPrefix(t.As, "service:"); ok {
		p = Principal{Kind: "service", Name: s, Tags: t.Tags}
	}
	var tgt Target
	if r := e.Doc.Resource(t.Resource); r != nil {
		tgt = e.TargetFor(r)
	} else if s := e.Doc.Secret(t.Resource); s != nil {
		tgt = Target{Type: "Secret", Name: s.Name, Kind: s.Kind, Tags: s.Tags}
	} else {
		return Verdict{}, fmt.Errorf("unknown resource %q", t.Resource)
	}
	f := Facts{Now: time.Now()}
	for k, v := range t.With {
		s, _ := v.(string)
		b, _ := v.(bool)
		switch k {
		case "approved":
			f.Approved = b
		case "sso":
			f.SSO = b
		case "task":
			f.Task = b
		case "simple":
			f.Simple = b
		case "login":
			f.Login = s
		case "command":
			f.Command = s
		case "method":
			f.Method = s
		case "path":
			f.Path = s
		case "tool":
			f.Tool = s
		case "namespace":
			f.Namespace = s
		case "kind":
			f.Kind = s
		case "object":
			f.Object = s
		case "verb":
			f.Verb = s
		default:
			return Verdict{}, fmt.Errorf("unknown fact %q", k)
		}
	}
	return e.Decide(p, t.Action, tgt, f), nil
}
