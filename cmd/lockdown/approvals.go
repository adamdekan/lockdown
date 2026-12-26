package main

import (
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/adamdekan/lockdown/internal/audit"
)

// approverRow says how fast one person decides. Whoever approves within
// seconds, time after time, has probably stopped reading.
type approverRow struct {
	Who       string   `json:"who"`
	Decisions int      `json:"decisions"`
	Median    int      `json:"median"` // seconds from the request to the approval
	Quick     int      `json:"quick"`  // decided within quickSeconds per call
	Resources []string `json:"resources"`
	Rubber    bool     `json:"rubber"` // most decisions were quick
}

const quickSeconds = 5

// approvalSpeed reads approvals from the log. Only approvals that were used are
// there, with the time that the gateway worked out from signed statements.
func approvalSpeed(logs [][]audit.Event, since time.Time) []approverRow {
	type acc struct {
		secs          []int
		quick         int
		seen, seenRes map[string]bool
	}
	all := map[string]*acc{}
	for _, evs := range logs {
		for i := range evs {
			e := &evs[i]
			if e.Detail["decided_after"] == "" || e.Time.Before(since) {
				continue
			}
			whos, secs := strings.Split(e.Detail["approved_by"], ","), strings.Split(e.Detail["decided_after"], ",")
			if len(whos) != len(secs) {
				continue
			}
			for k, who := range whos {
				a := all[who]
				if a == nil {
					a = &acc{seen: map[string]bool{}, seenRes: map[string]bool{}}
					all[who] = a
				}
				a.seenRes[e.Resource] = true
				// One signature for a plan is one decision, with more to read.
				id, steps := e.Detail["request"], 1
				if p := e.Detail["plan"]; p != "" {
					id = p
					if _, of, ok := strings.Cut(e.Detail["step"], " of "); ok {
						steps, _ = strconv.Atoi(of)
					}
				}
				n, err := strconv.Atoi(secs[k])
				if a.seen[id] || err != nil {
					continue
				}
				a.seen[id] = true
				a.secs = append(a.secs, max(n, 0))
				if n < quickSeconds*max(steps, 1) {
					a.quick++
				}
			}
		}
	}
	out := []approverRow{}
	for who, a := range all {
		if len(a.secs) == 0 {
			continue
		}
		slices.Sort(a.secs)
		r := approverRow{Who: who, Decisions: len(a.secs), Median: a.secs[len(a.secs)/2], Quick: a.quick, Rubber: len(a.secs) >= 5 && a.quick*2 > len(a.secs)}
		for x := range a.seenRes {
			r.Resources = append(r.Resources, x)
		}
		slices.Sort(r.Resources)
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Quick > out[j].Quick || out[i].Quick == out[j].Quick && out[i].Who < out[j].Who
	})
	return out
}
