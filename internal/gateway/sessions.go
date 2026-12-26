package gateway

import (
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
)

// LiveSession is what a gateway says about a session that is open now.
type LiveSession struct {
	ID        string            `json:"id"`
	Gateway   string            `json:"gateway"`
	Principal string            `json:"principal"`
	User      string            `json:"user"`
	Node      string            `json:"node"`
	Resource  string            `json:"resource"`
	Type      string            `json:"type"`
	Action    string            `json:"action"`
	Login     string            `json:"login,omitempty"`
	Summary   string            `json:"summary,omitempty"`
	Started   time.Time         `json:"started"`
	Ends      time.Time         `json:"ends"`
	Recorded  bool              `json:"recorded"`
	CanEnd    bool              `json:"can_end"`
	Detail    map[string]string `json:"detail,omitempty"`
}

// mayEnd says who can cut a session: the person who owns it or answers for the
// agent, and whoever the policy gives session:end on the resource.
func (g *Gateway) mayEnd(st *trust.State, n *trust.Node, a *Access) bool {
	if n.Kind != "human" {
		return false
	}
	if a.Node.User != "" && strings.EqualFold(a.Node.User, n.User) {
		return true
	}
	r := st.Policy.Resource(a.Resource)
	return r != nil && st.Engine.Decide(st.Principal(n), "session:end", st.Engine.TargetFor(r), policy.Facts{SSO: g.ssoFresh(st, n, time.Now(), false)}).Outcome == policy.Allow
}

func (g *Gateway) caller(w http.ResponseWriter, r *http.Request) (*trust.Node, *trust.State) {
	n, st := g.Mesh.WhoIs(httpAddr(r.RemoteAddr)), g.Ledger.State()
	if n == nil || st.Policy == nil || st.LiveNode(n.ID) == nil || st.LiveNode(g.Self.ID) == nil {
		refuse(w, 403, "denied", "unknown caller", "")
		return nil, nil
	}
	return n, st
}

func (g *Gateway) listSessions(w http.ResponseWriter, r *http.Request) {
	n, st := g.caller(w, r)
	if n == nil {
		return
	}
	auditor := n.Kind == "human" && st.Policy.IsAuditor(n.User)
	g.mu.Lock()
	all := make([]*Session, 0, len(g.sessions))
	for _, s := range g.sessions {
		all = append(all, s)
	}
	g.mu.Unlock()
	out := []LiveSession{}
	for _, s := range all {
		a := s.Access
		end := g.mayEnd(st, n, a)
		if !end && !auditor && a.Node.ID != n.ID {
			continue
		}
		x := LiveSession{ID: s.ID, Gateway: g.Self.Name, Principal: st.Principal(a.Node).String(), User: a.Node.User, Node: a.Node.Name, Resource: a.Resource,
			Action: a.Action, Login: a.Facts.Login, Summary: a.Summary, Started: s.Started, Ends: s.Started.Add(s.max), Recorded: s.Rec != nil, CanEnd: end}
		if res := st.Policy.Resource(a.Resource); res != nil {
			x.Type = res.Type
		}
		out = append(out, x)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Started.After(out[j].Started) })
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}

func (g *Gateway) endSession(w http.ResponseWriter, r *http.Request) {
	n, st := g.caller(w, r)
	if n == nil {
		return
	}
	var q struct {
		ID     string `json:"id"`
		Reason string `json:"reason"`
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if err != nil || json.Unmarshal(b, &q) != nil {
		refuse(w, 400, "bad_request", "bad request", "")
		return
	}
	g.mu.Lock()
	s := g.sessions[q.ID]
	g.mu.Unlock()
	if s == nil {
		refuse(w, 404, "gone", "this session is not open any more", "")
		return
	}
	a := &Access{Node: n, Resource: s.Access.Resource, Action: "session:end"}
	v := policy.Verdict{Outcome: policy.Deny}
	if g.mayEnd(st, n, s.Access) {
		v.Outcome = policy.Allow
	}
	ev := g.event("session.terminate", a, &authz{v: v})
	ev.Session, ev.Detail["reason"] = s.ID, q.Reason
	// Ending a session only takes access away, so it goes ahead even if the
	// log can't be written.
	if err := g.Audit.Write(ev); err != nil {
		g.Log.Error("audit", "err", err)
	}
	if v.Outcome != policy.Allow {
		refuse(w, 403, "denied", "you may not end this session", "")
		return
	}
	why := "ended by " + st.Principal(n).String()
	if q.Reason != "" {
		why += ": " + q.Reason
	}
	s.End(why)
	w.Header().Set("Content-Type", "application/json")
	io.WriteString(w, "{}")
}
