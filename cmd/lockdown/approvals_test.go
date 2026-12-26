package main

import (
	"testing"
	"time"

	"github.com/adamdekan/lockdown/internal/audit"
)

func TestApprovalSpeed(t *testing.T) {
	now := time.Now()
	var evs []audit.Event
	add := func(who, secs, req string, more ...string) {
		d := map[string]string{"approved_by": who, "decided_after": secs, "request": req}
		for i := 0; i+1 < len(more); i += 2 {
			d[more[i]] = more[i+1]
		}
		evs = append(evs, audit.Event{Time: now, Resource: "db", Detail: d})
	}
	for _, r := range []string{"1", "2", "3", "4", "5"} {
		add("fast@x.test", "2", r)
		add("fast@x.test", "2", r) // the session that follows names it again
	}
	add("slow@x.test,fast@x.test", "90,60", "6")
	// 20 steps in 30 seconds are quick, although one step in 30 seconds isn't.
	add("slow@x.test", "30", "7", "plan", "p", "step", "1 of 20")
	add("slow@x.test", "30", "8", "plan", "p", "step", "2 of 20")
	r := approvalSpeed([][]audit.Event{evs}, now.Add(-time.Hour))
	if len(r) != 2 || r[0].Who != "fast@x.test" || r[0].Decisions != 6 || r[0].Quick != 5 || !r[0].Rubber || r[0].Median != 2 {
		t.Errorf("%+v", r)
	}
	if r[1].Decisions != 2 || r[1].Quick != 1 || r[1].Rubber {
		t.Errorf("%+v", r[1])
	}
	if r := approvalSpeed([][]audit.Event{evs}, now.Add(time.Hour)); len(r) != 0 {
		t.Error("older than asked for", r)
	}
}
