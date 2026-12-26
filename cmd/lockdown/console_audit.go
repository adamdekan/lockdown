package main

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/adamdekan/lockdown/internal/audit"
	"github.com/adamdekan/lockdown/internal/gateway"
	"github.com/adamdekan/lockdown/internal/trust"
)

// chain is the verified part of one emitter's log. Only new events are
// fetched and checked, from the last one that was good.
type chain struct {
	events []audit.Event
	prev   string
	bad    string
}

type uiChain struct {
	Node   string    `json:"node"`
	Kind   string    `json:"kind"`
	Events int       `json:"events"`
	Last   time.Time `json:"last,omitzero"`
	Error  string    `json:"error,omitempty"`
}

var errNotAuditor = errors.New("only auditors can read the log")

// refreshLogs returns the checked logs of all nodes. The slices only grow, so readers need no lock
// after this returns.
func (c *console) refreshLogs(ctx context.Context) (*trust.State, map[string]chain, error) {
	st, self, err := c.ledger(ctx)
	if err != nil {
		return nil, nil, err
	}
	if !st.Auditor(self) {
		return nil, nil, errNotAuditor
	}
	c.logMu.Lock()
	defer c.logMu.Unlock()
	if time.Since(c.logsAt) > time.Second {
		var heads map[string]int64
		if err := c.l.Call(ctx, "GET", "/control/v1/audit/heads", nil, &heads); err != nil {
			return nil, nil, err
		}
		for id, head := range heads {
			x := c.logs[id]
			if x == nil {
				x = &chain{}
				c.logs[id] = x
			}
			n := st.Nodes[id]
			if n == nil {
				x.bad = "events from an unknown node"
				continue
			}
			if head < int64(len(x.events)) {
				x.bad = fmt.Sprintf("the server now shows %d events, but %d were already there", head, len(x.events))
				continue
			}
			for x.bad == "" && head > int64(len(x.events)) {
				var page []*trust.Envelope
				if err := c.l.Call(ctx, "GET", fmt.Sprintf("/control/v1/audit?emitter=%s&after=%d", id, len(x.events)), nil, &page); err != nil {
					return nil, nil, err
				}
				if len(page) == 0 {
					break
				}
				evs, err := audit.VerifyFrom(st.Net, n, int64(len(x.events)), x.prev, page)
				x.events = append(x.events, evs...)
				if err != nil {
					x.bad = err.Error()
					break
				}
				x.prev = page[len(page)-1].Hash()
			}
		}
		c.logsAt = time.Now()
	}
	out := make(map[string]chain, len(c.logs))
	for id, x := range c.logs {
		out[id] = *x
	}
	return st, out, nil
}

func nodeName(st *trust.State, id string) string {
	if n := st.Nodes[id]; n != nil {
		return n.Name
	}
	return id
}

// filter keeps events that match every word and field of the query.
func (q *consoleCall) filter(st *trust.State) (func(e *audit.Event) bool, error) {
	var from, to time.Time
	for k, t := range map[string]*time.Time{"from": &from, "to": &to} {
		if v := q.get(k); v != "" {
			var err error
			if *t, err = time.Parse(time.RFC3339, v); err != nil {
				return nil, fmt.Errorf("%s: not a time", k)
			}
		}
	}
	words := strings.Fields(strings.ToLower(q.get("q")))
	typ, outcome, who, res := q.get("type"), q.get("outcome"), q.get("who"), q.get("resource")
	return func(e *audit.Event) bool {
		if (typ == "-flow" && e.Type == "flow") || (typ != "" && typ != "-flow" && e.Type != typ && !strings.HasPrefix(e.Type, typ+".")) || (outcome != "" && e.Outcome != outcome) ||
			(who != "" && e.Principal != who && e.User != who) || (res != "" && e.Resource != res) ||
			(!from.IsZero() && e.Time.Before(from)) || (!to.IsZero() && e.Time.After(to)) {
			return false
		}
		if len(words) == 0 {
			return true
		}
		b, _ := json.Marshal(e)
		s := strings.ToLower(string(b)) + " " + strings.ToLower(nodeName(st, e.Emitter)+" "+nodeName(st, e.Node))
		for _, w := range words {
			if !strings.Contains(s, w) {
				return false
			}
		}
		return true
	}, nil
}

type uiEvent struct {
	audit.Event
	EmitterName string `json:"emitter_name"`
	NodeName    string `json:"node_name,omitempty"`
}

func (c *console) search(ctx context.Context, q *consoleCall) (*trust.State, map[string]chain, []uiEvent, error) {
	st, logs, err := c.refreshLogs(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	keep, err := q.filter(st)
	if err != nil {
		return nil, nil, nil, err
	}
	out := []uiEvent{}
	for _, x := range logs {
		for i := range x.events {
			if e := &x.events[i]; keep(e) {
				out = append(out, uiEvent{Event: *e, EmitterName: nodeName(st, e.Emitter), NodeName: nodeName(st, e.Node)})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Time.After(out[j].Time) })
	return st, logs, out, nil
}

func (c *console) audit(ctx context.Context, q *consoleCall) (any, error) {
	st, logs, evs, err := c.search(ctx, q)
	if err != nil {
		return nil, err
	}
	chains := []uiChain{}
	types := map[string]int{}
	for id, x := range logs {
		u := uiChain{Node: nodeName(st, id), Events: len(x.events), Error: x.bad}
		if n := st.Nodes[id]; n != nil {
			u.Kind = n.Kind
		}
		if k := len(x.events); k > 0 {
			u.Last = x.events[k-1].Time
		}
		for i := range x.events {
			types[x.events[i].Type]++
		}
		chains = append(chains, u)
	}
	sort.Slice(chains, func(i, j int) bool { return chains[i].Node < chains[j].Node })
	off, _ := strconv.Atoi(q.get("offset"))
	n, _ := strconv.Atoi(q.get("limit"))
	if n < 1 || n > 500 {
		n = 100
	}
	off = min(max(off, 0), len(evs))
	return map[string]any{"total": len(evs), "events": evs[off:min(off+n, len(evs))], "chains": chains, "types": slices.Sorted(maps.Keys(types))}, nil
}

func (c *console) export(w http.ResponseWriter, r *http.Request) {
	q := &consoleCall{query: r.URL.Query()}
	_, _, evs, err := c.search(r.Context(), q)
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	if q.get("format") == "json" {
		w.Header().Set("Content-Type", "application/x-ndjson")
		e := json.NewEncoder(w)
		for i := range evs {
			e.Encode(evs[i])
		}
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	o := csv.NewWriter(w)
	o.Write([]string{"time", "type", "outcome", "principal", "user", "device", "resource", "action", "session", "task", "purpose", "rules", "detail", "emitter", "seq"})
	for i := range evs {
		e := &evs[i]
		d, _ := json.Marshal(e.Detail)
		row := []string{e.Time.UTC().Format(time.RFC3339Nano), e.Type, e.Outcome, e.Principal, e.User, e.NodeName, e.Resource, e.Action, e.Session, e.Task, e.Purpose,
			strings.Join(e.Policies, " "), string(d), e.EmitterName, fmt.Sprint(e.Seq)}
		for k, v := range row {
			// A spreadsheet would run a cell that starts like a formula.
			if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
				row[k] = "'" + v
			}
		}
		o.Write(row)
	}
	o.Flush()
}

type uiSession struct {
	gateway.LiveSession
	Live      bool      `json:"live"`
	Ended     time.Time `json:"ended,omitzero"`
	Reason    string    `json:"reason,omitempty"`
	Approvers string    `json:"approvers,omitempty"`
	Task      string    `json:"task,omitempty"`
	Purpose   string    `json:"purpose,omitempty"`
	Rules     []string  `json:"rules,omitempty"`
	Expired   string    `json:"expired,omitempty"` // why the recording isn't there any more
}

// sessions joins what is open now with what the audit log says about the past.
func (c *console) sessions(ctx context.Context, q *consoleCall) (any, error) {
	live, silent, err := c.liveSessions(ctx)
	if err != nil {
		return nil, err
	}
	all := map[string]*uiSession{}
	for _, l := range live {
		all[l.ID] = &uiSession{LiveSession: l, Live: true}
	}
	st, logs, err := c.refreshLogs(ctx)
	full := err == nil
	if err != nil && !errors.Is(err, errNotAuditor) {
		return nil, err
	}
	for id, x := range logs {
		for i := range x.events {
			e := &x.events[i]
			switch e.Type {
			case "session.start":
				s := all[e.Session]
				if s == nil {
					s = &uiSession{LiveSession: gateway.LiveSession{ID: e.Session, Gateway: nodeName(st, id), Principal: e.Principal, User: e.User, Node: nodeName(st, e.Node),
						Resource: e.Resource, Action: e.Action, Login: e.Detail["login"], Started: e.Time, Recorded: true}}
					if r := st.Policy.Resource(e.Resource); r != nil {
						s.Type = r.Type
					}
					all[e.Session] = s
				}
				s.Approvers, s.Task, s.Purpose, s.Rules = e.Detail["approved_by"], e.Task, e.Purpose, e.Policies
			case "session.end":
				if s := all[e.Session]; s != nil {
					s.Live, s.Ended, s.Reason, s.Detail = false, e.Time, e.Detail["reason"], e.Detail
					s.Recorded = e.Detail["recording_chunks"] != "" || e.Detail["recording"] != ""
				}
			}
		}
	}
	for _, x := range logs {
		for i := range x.events {
			if e := &x.events[i]; e.Type == "recording.expire" && all[e.Session] != nil {
				all[e.Session].Expired = expiredText(e)
			}
		}
	}
	out := make([]*uiSession, 0, len(all))
	for _, s := range all {
		if !s.Live && s.Ended.IsZero() {
			s.Reason = "no end recorded, the gateway stopped"
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Live != out[j].Live {
			return out[i].Live
		}
		return out[i].Started.After(out[j].Started)
	})
	total := len(out)
	return map[string]any{"sessions": out[:min(total, 1000)], "total": total, "full": full, "silent": silent}, nil
}

type uiCount struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// approvals reports how fast people decide.
func (c *console) approvals(ctx context.Context, q *consoleCall) (any, error) {
	_, logs, err := c.refreshLogs(ctx)
	if err != nil {
		return nil, err
	}
	days, _ := strconv.Atoi(q.get("days"))
	if days < 1 || days > 366 {
		days = 30
	}
	var all [][]audit.Event
	for _, x := range logs {
		all = append(all, x.events)
	}
	return approvalSpeed(all, time.Now().AddDate(0, 0, -days)), nil
}

// insights counts what happened, for the overview.
func (c *console) insights(ctx context.Context, q *consoleCall) (any, error) {
	_, logs, err := c.refreshLogs(ctx)
	if err != nil {
		return nil, err
	}
	hours, _ := strconv.Atoi(q.get("hours"))
	if hours < 1 || hours > 24*90 {
		hours = 24
	}
	const bars = 24
	now := time.Now()
	from := now.Add(-time.Duration(hours) * time.Hour)
	step := now.Sub(from) / bars
	type bucket struct {
		At     time.Time `json:"at"`
		Allow  int       `json:"allow"`
		Deny   int       `json:"deny"`
		Waited int       `json:"waited"`
	}
	bs := make([]bucket, bars)
	for i := range bs {
		bs[i].At = from.Add(step * time.Duration(i))
	}
	denied, res, who, sess, rotated := map[string]int{}, map[string]int{}, map[string]int{}, 0, 0
	humans, agents := 0, 0
	for _, x := range logs {
		for i := range x.events {
			e := &x.events[i]
			if e.Time.Before(from) || e.Time.After(now) {
				continue
			}
			b := &bs[min(int(e.Time.Sub(from)/step), bars-1)]
			switch e.Type {
			case "session.start":
				sess++
				res[e.Resource]++
				continue
			case "secret.rotate":
				if e.Outcome == "ok" {
					rotated++
				}
				continue
			case "session.request", "http.request", "secret.reveal.request", "secret.rotate.request", "flow":
			default:
				continue
			}
			if e.Type == "http.request" {
				res[e.Resource]++
			}
			switch e.Outcome {
			case "allow":
				b.Allow++
			case "deny":
				b.Deny++
				denied[e.Principal+" on "+e.Resource+" ("+e.Action+")"]++
			default:
				b.Waited++
			}
			who[e.Principal]++
			if strings.HasPrefix(e.Principal, "agent:") {
				agents++
			} else {
				humans++
			}
		}
	}
	top := func(m map[string]int) []uiCount {
		out := []uiCount{}
		for k, v := range m {
			out = append(out, uiCount{k, v})
		}
		sort.Slice(out, func(i, j int) bool {
			return out[i].Count > out[j].Count || (out[i].Count == out[j].Count && out[i].Name < out[j].Name)
		})
		return out[:min(len(out), 6)]
	}
	return map[string]any{"hours": hours, "buckets": bs, "denied": top(denied), "resources": top(res), "principals": top(who), "sessions": sess, "rotated": rotated,
		"by_agents": agents, "by_people": humans}, nil
}

// replay decrypts a recording on this device. For a session that is still
// open it returns what is there so far.
func (c *console) replay(ctx context.Context, q *consoleCall) (any, error) {
	c.mu.Lock()
	id := c.auditor
	if id != nil {
		c.audTill = time.Now().Add(keyIdle)
	}
	c.mu.Unlock()
	if id == nil {
		return nil, &lockedError{"auditor"}
	}
	_, logs, err := c.refreshLogs(ctx)
	if err != nil {
		return nil, err
	}
	var chunks [][]byte
	for i := 0; ; i++ {
		b, err := c.l.Raw(ctx, "GET", fmt.Sprintf("/control/v1/rec/%s/%d", q.Session, i), nil)
		if err != nil {
			if strings.Contains(err.Error(), "no such chunk") {
				break
			}
			return nil, err
		}
		chunks = append(chunks, b)
	}
	if len(chunks) == 0 {
		evs := map[string][]audit.Event{}
		for id, x := range logs {
			evs[id] = x.events
		}
		if e := expired(evs, q.Session); e != nil {
			return nil, errors.New(expiredText(e))
		}
		return nil, errors.New("no recording for this session")
	}
	sum, ended := "", false
	gw, _, _ := strings.Cut(q.Session, "-")
	for i := range logs[gw].events {
		if e := &logs[gw].events[i]; e.Session == q.Session && e.Type == "session.end" {
			sum, ended = e.Detail["recording_sha256"], true
		}
	}
	rec, err := gateway.OpenRecording(q.Session, chunks, id, sum)
	if err != nil {
		return nil, err
	}
	type frame struct {
		At   float64 `json:"at"`
		Kind string  `json:"kind"`
		Text string  `json:"text"`
	}
	lines := bytes.Split(bytes.TrimSpace(rec), []byte("\n"))
	frames := make([]frame, 0, len(lines))
	bgr := false
	var head struct {
		Type string `json:"type"`
	}
	json.Unmarshal(lines[0], &head)
	if head.Type == "rdp" || head.Type == "vnc" {
		f, times, err := newFilm(head.Type, lines[1:])
		if err != nil {
			return nil, err
		}
		c.deskMu.Lock()
		c.films[q.Session] = f
		c.deskMu.Unlock()
		lines, bgr = lines[:1], f.bgr
		for _, t := range times {
			frames = append(frames, frame{t, "d", ""})
		}
	}
	for _, line := range lines[1:] {
		var ev []any
		if json.Unmarshal(line, &ev) != nil || len(ev) != 3 {
			continue
		}
		at, _ := ev[0].(float64)
		k, t := fmt.Sprint(ev[1]), fmt.Sprint(ev[2])
		if k != "o" { // terminal output goes to a terminal, the rest is shown as text
			t = trust.Printable(t)
		}
		frames = append(frames, frame{at, k, t})
	}
	return map[string]any{"header": json.RawMessage(lines[0]), "frames": frames, "ended": ended, "bgr": bgr, "verified": ended && logs[gw].bad == "", "sha256": sum, "chunks": len(chunks)}, nil
}
