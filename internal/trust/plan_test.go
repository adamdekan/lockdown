package trust

import (
	"slices"
	"testing"
)

func TestPlanCoversExactlyItsSteps(t *testing.T) {
	st := &State{Requests: map[string]*Request{}, ReqHash: map[string]string{}}
	for i, id := range []string{"a", "b", "c"} {
		st.Requests[id] = &Request{ID: id, Node: "n", Via: "gw", Op: "op" + id, Plan: "p", Step: i + 1, Of: 3}
		st.ReqHash[id] = "h" + id
	}
	st.Requests["x"], st.ReqHash["x"] = &Request{ID: "x", Node: "other", Via: "gw", Op: "o"}, "hx"
	ids := func() (out []string) {
		for _, r := range st.PlanOf(st.Requests["b"]) {
			out = append(out, r.ID)
		}
		return out
	}
	if !slices.Equal(ids(), []string{"a", "b", "c"}) {
		t.Fatal(ids())
	}
	good := []PlanStep{{"a", "ha"}, {"b", "hb"}, {"c", "hc"}}
	for name, x := range map[string]struct {
		plan []PlanStep
		ok   bool
	}{
		"whole":            {good, true},
		"a step differs":   {[]PlanStep{{"a", "ha"}, {"b", "other"}, {"c", "hc"}}, false},
		"a step is gone":   {[]PlanStep{{"a", "ha"}, {"z", "hz"}}, false},
		"a step twice":     {[]PlanStep{{"a", "ha"}, {"b", "hb"}, {"b", "hb"}}, false},
		"of another agent": {[]PlanStep{{"a", "ha"}, {"x", "hx"}}, false},
		"first is another": {[]PlanStep{{"b", "hb"}, {"a", "ha"}}, false},
	} {
		if st.covers(&Approval{Request: "a", RequestHash: "ha", Plan: x.plan}) != x.ok {
			t.Error(name)
		}
	}
	st.Requests["b"].Via = "" // the agent's own words
	if ids() != nil {
		t.Error("a step that no gateway has seen is part of the plan")
	}
	st.Requests["b"].Via = "gw"
	st.Requests["y"] = &Request{ID: "y", Node: "n", Via: "gw", Op: "o", Plan: "p", Step: 2, Of: 3}
	if ids() != nil {
		t.Error("two calls claim to be the same step")
	}
	delete(st.Requests, "y")
	delete(st.Requests, "c")
	if ids() != nil {
		t.Error("an incomplete plan can be approved")
	}
}
