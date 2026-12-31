package scim

import (
	"fmt"
	"strings"
	"testing"
)

// Entra ID renames people, sometimes in the same breath as it says they left.
func TestRenamedLeaver(t *testing.T) {
	r := setup(t, "ann.old@x.test")
	id := r.add("ann.old@x.test")
	r.call(200, "PATCH", "/Users/"+id, `{"Operations":[{"op":"replace","path":"userName","value":"ann.new@x.test"}]}`)
	r.call(200, "PATCH", "/Users/"+id, `{"Operations":[{"op":"replace","path":"active","value":false}]}`)
	r.want("user ann.old@x.test")
}

// The old name can belong to somebody else by now, who must stay.
func TestNameWasGivenAway(t *testing.T) {
	r := setup(t, "ann@x.test")
	id := r.add("ann@x.test")
	r.call(200, "PATCH", "/Users/"+id, `{"Operations":[{"op":"replace","value":{"userName":"ann.b@x.test"}}]}`)
	r.add("ann@x.test")
	r.call(204, "DELETE", "/Users/"+id, "")
	r.want()
}

func TestLeaverWithoutDevicesIsLogged(t *testing.T) {
	r := setup(t)
	id := r.add("bob@x.test")
	r.call(204, "DELETE", "/Users/"+id, "")
	if len(r.events) != 1 || r.events[0].Outcome != "nothing" || r.events[0].User != "bob@x.test" {
		t.Errorf("%+v", r.events)
	}
}

// Taking people out of a group and putting them back must not fill the history.
func TestGroupLosesAreBounded(t *testing.T) {
	r := setup(t, "ann@x.test")
	id := r.add("ann@x.test")
	g := r.call(201, "POST", "/Groups", fmt.Sprintf(`{"displayName":"0000-sre","members":[{"value":%q}]}`, id))["id"].(string)
	for i := range maxAgain + 1 {
		want := 200
		if i == maxAgain {
			want = 429
		}
		r.call(want, "PATCH", "/Groups/"+g, `{"Operations":[{"op":"remove","path":"members"}]}`)
		if want == 200 {
			r.call(200, "PATCH", "/Groups/"+g, fmt.Sprintf(`{"Operations":[{"op":"add","path":"members","value":[{"value":%q}]}]}`, id))
		}
	}
	if len(r.signed) != maxAgain {
		t.Error(len(r.signed))
	}
}

// A large group is worked off over several hours, and everybody only once.
func TestLargeGroupLoses(t *testing.T) {
	var us, ms []string
	for i := range maxAgain + 50 {
		us = append(us, fmt.Sprintf("u%04d@x.test", i))
	}
	r := setup(t, us...)
	for _, u := range us {
		ms = append(ms, fmt.Sprintf(`{"value":%q}`, r.add(u)))
	}
	g := r.call(201, "POST", "/Groups", `{"displayName":"0000-sre","members":[`+strings.Join(ms, ",")+`]}`)["id"].(string)
	for _, code := range []int{429, 200} {
		r.call(code, "PATCH", "/Groups/"+g, `{"Operations":[{"op":"remove","path":"members"}]}`)
		r.s.again = nil // an hour later
	}
	seen := map[string]bool{}
	for _, v := range r.signed {
		seen[v.Target] = true
	}
	if len(seen) != len(us) || len(r.signed) != len(us) {
		t.Errorf("%d revocations for %d of %d people", len(r.signed), len(seen), len(us))
	}
}
