package policy

import (
	"encoding/json"
	"fmt"
	"sync"

	"github.com/cedar-policy/cedar-go"
)

// Survey answers "what could this principal do" without a concrete call. Some
// conditions only make sense for a call: its command, path, tool or time. The
// plain engine would see them empty and answer deny, which would hide access
// from a review. Survey decides twice, once as if every such condition went in
// the caller's favour and once as if none did. It returns the favourable
// verdict, and limited is true when a concrete call may do worse.
func (e *Engine) Survey(p Principal, action string, t Target, f Facts) (v Verdict, limited bool, err error) {
	if e.closed {
		return e.Decide(p, action, t, f), false, nil
	}
	e.surveyOnce.Do(func() {
		if e.loose, e.surveyErr = e.bound(true); e.surveyErr == nil {
			e.tight, e.surveyErr = e.bound(false)
		}
	})
	if e.surveyErr != nil {
		return Verdict{Outcome: Deny}, false, e.surveyErr
	}
	v = e.loose.Decide(p, action, t, f)
	w := e.tight.Decide(p, action, t, f)
	if len(v.Needs) > 0 { // name the rules that would then allow it
		g := f
		for _, n := range v.Needs {
			switch Outcome(n) {
			case NeedsTask:
				g.Task = true
			case NeedsSSO:
				g.SSO = true
			case NeedsApproval:
				g.Approved, g.Approvals = true, 99
			}
		}
		_, v.Policies, _ = e.loose.both(p, action, t, g)
	}
	return v, v.Outcome != w.Outcome || len(v.Needs) != len(w.Needs), nil
}

type survey struct {
	surveyOnce   sync.Once
	loose, tight *Engine
	surveyErr    error
}

// Attributes a person can know before the call.
var before = map[string]bool{"approved": true, "approvals": true, "sso": true, "task": true, "login": true, "on_behalf": true, "agent": true}

// bound returns an engine whose policies have every condition about the call
// replaced, in favour of the caller or against.
func (e *Engine) bound(favour bool) (*Engine, error) {
	ps := cedar.NewPolicySet()
	for id, p := range e.ps.All() {
		b, err := p.MarshalJSON()
		if err != nil {
			return nil, err
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			return nil, err
		}
		conds, _ := m["conditions"].([]any)
		for _, c := range conds {
			c := c.(map[string]any)
			apply := favour == (m["effect"] == "permit") // should the policy apply?
			c["body"] = settle(c["body"], apply == (c["kind"] == "when"))
		}
		if b, err = json.Marshal(m); err != nil {
			return nil, err
		}
		q := &cedar.Policy{}
		if err := q.UnmarshalJSON(b); err != nil {
			return nil, fmt.Errorf("%s: %w", id, err)
		}
		ps.Add(id, q)
	}
	return &Engine{Doc: e.Doc, ps: ps}, nil
}

// settle replaces the parts of an expression that depend on the call so that
// the whole leans towards want.
func settle(x any, want bool) any {
	m, ok := x.(map[string]any)
	if !ok || !aboutCall(x) {
		return x
	}
	for _, op := range []string{"&&", "||"} {
		if a, ok := m[op].(map[string]any); ok {
			return map[string]any{op: map[string]any{"left": settle(a["left"], want), "right": settle(a["right"], want)}}
		}
	}
	if a, ok := m["!"].(map[string]any); ok {
		return map[string]any{"!": map[string]any{"arg": settle(a["arg"], !want)}}
	}
	return map[string]any{"Value": want}
}

func aboutCall(x any) bool {
	switch x := x.(type) {
	case []any:
		for _, y := range x {
			if aboutCall(y) {
				return true
			}
		}
	case map[string]any:
		if x["Var"] == "context" {
			return true // the record as a whole
		}
		for _, op := range []string{".", "has"} {
			if a, ok := x[op].(map[string]any); ok {
				if l, _ := a["left"].(map[string]any); l["Var"] == "context" {
					s, _ := a["attr"].(string)
					return !before[s]
				}
			}
		}
		for _, y := range x {
			if aboutCall(y) {
				return true
			}
		}
	}
	return false
}
