package main

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/adamdekan/lockdown/internal/audit"
	"github.com/adamdekan/lockdown/internal/node"
	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/store"
	"github.com/adamdekan/lockdown/internal/trust"
)

// expired finds the signed record about the deletion of a recording.
func expired(evs map[string][]audit.Event, session string) *audit.Event {
	for _, es := range evs {
		for i := range es {
			if es[i].Type == "recording.expire" && es[i].Session == session {
				return &es[i]
			}
		}
	}
	return nil
}

func expiredText(e *audit.Event) string {
	return fmt.Sprintf("this recording was kept for %s and then deleted, as policy %s says; signed record: event %d of %s, %s",
		days(e.Detail["keep"]), e.Detail["policy"], e.Seq, e.Emitter, e.Time.Format(time.RFC3339))
}

func days(s string) string {
	if d, err := time.ParseDuration(s); err == nil && d%(24*time.Hour) == 0 {
		return fmt.Sprintf("%d days", d/(24*time.Hour))
	}
	return s
}

// checkRecordings compares the signed log with what is stored: every recording
// is there, or a gateway signed that its time was over. That time has to agree
// with the policy which the record names.
func checkRecordings(ctx context.Context, l *node.Local, led *trust.Ledger, evs map[string][]audit.Event) (summary string, bad []string, err error) {
	have := map[string]*store.Recording{}
	for after := ""; ; {
		var page []*store.Recording
		if err := l.Call(ctx, "GET", "/control/v1/rec?after="+url.QueryEscape(after), nil, &page); err != nil {
			return "", nil, err
		}
		for _, r := range page {
			have[r.ID], after = r, r.ID
		}
		if len(page) == 0 {
			break
		}
	}
	policies := map[string]*policy.Doc{}
	for _, it := range led.All(trust.KPolicy) {
		if d, err := policy.ParseJSON(it.Env.Payload); err == nil {
			policies[strconv.FormatInt(d.Epoch, 10)] = d
		}
	}
	gone := map[string]*audit.Event{}
	for _, es := range evs {
		for i := range es {
			if e := &es[i]; e.Type == "recording.expire" && gone[e.Session] == nil {
				gone[e.Session] = e
			}
		}
	}
	stored, over := 0, 0
	for _, es := range evs {
		for i := range es {
			e := &es[i]
			want, _ := strconv.ParseInt(e.Detail["recording_chunks"], 10, 64)
			if e.Type != "session.end" || want == 0 {
				continue
			}
			r, x := have[e.Session], gone[e.Session]
			if x != nil {
				keep, limited := time.Duration(0), false
				if p := policies[x.Detail["policy"]]; p != nil {
					keep, limited = p.KeepRecording(e.Session, e.Resource)
				}
				if !limited || x.Time.Before(e.Time.Add(keep)) {
					bad = append(bad, fmt.Sprintf("recording %s was deleted before its time", e.Session))
					continue
				}
			}
			switch {
			case r != nil && r.Gone.IsZero() && r.Chunks >= want:
				stored++
			case x != nil:
				over++
			case time.Since(e.Time) < time.Minute: // still on its way
			default:
				bad = append(bad, fmt.Sprintf("recording %s is missing and nobody signed that its time was over", e.Session))
			}
		}
	}
	slices.Sort(bad)
	return fmt.Sprintf("%d stored, %d deleted after their time with a signed record", stored, over), bad, nil
}
