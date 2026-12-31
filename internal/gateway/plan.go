package gateway

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
)

// A plan is a list of exact calls that somebody approves with one signature. An
// agent announces each step here. The gateway writes down what the call would
// do, so an approver never reads the agent's own words about it.

type plan struct {
	ID, Title string
	Step, Of  int
}

// has tells whether an open request can stand for this one. A call that isn't
// part of a plan may wait for the decision about the plan.
func (p *plan) has(r *trust.Request) bool {
	return p == nil || r.Plan == p.ID && r.Step == p.Step && r.Of == p.Of
}

// Call is one call that isn't made yet.
type Call struct {
	Resource string `json:"resource"`
	// HTTP and Kubernetes
	Method  string            `json:"method,omitempty"`
	Path    string            `json:"path,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
	// Databases
	Profile string `json:"profile,omitempty"`
	SQL     string `json:"sql,omitempty"`
	// SSH
	Login   string `json:"login,omitempty"`
	Command string `json:"command,omitempty"`
	// MCP
	Tool      string         `json:"tool,omitempty"`
	Arguments map[string]any `json:"arguments,omitempty"`
}

// PlanStep is what an agent sends to the gateway of each step.
type PlanStep struct {
	Call
	Plan  string `json:"plan,omitempty"` // empty: only ask what the call needs
	Title string `json:"title,omitempty"`
	Step  int    `json:"step,omitempty"`
	Of    int    `json:"of,omitempty"`
}

// PlanReply names the request, or says that nobody has to approve the call.
type PlanReply struct {
	Request string `json:"request,omitempty"`
	Allowed bool   `json:"allowed,omitempty"`
}

// access turns the description into the same Access that the call itself gets.
func (q *Call) access(n *trust.Node, st *trust.State, res *policy.Resource) (*Access, error) {
	req := func(method, path, body string) (*http.Request, error) {
		if !strings.HasPrefix(path, "/") {
			return nil, errors.New("path must start with /")
		}
		r, err := http.NewRequest(strings.ToUpper(method), "http://"+res.Name+path, strings.NewReader(body))
		if err != nil {
			return nil, err
		}
		for k, v := range q.Headers {
			r.Header.Set(k, v)
		}
		if !cleanPath(r.URL) {
			return nil, errors.New("ambiguous path")
		}
		return r, plainRequest(r)
	}
	switch res.Type {
	case "http":
		r, err := req(q.Method, q.Path, q.Body)
		if err != nil {
			return nil, err
		}
		return httpAccess(n, res, r, []byte(q.Body)), nil
	case "kubernetes":
		r, err := req(q.Method, q.Path, q.Body)
		if err != nil {
			return nil, err
		}
		k, err := parseKube(r.Method, r.URL, []byte(q.Body))
		if err != nil {
			return nil, err
		}
		if r.Method == http.MethodPatch && r.Header.Get("Content-Type") == "" {
			return nil, errors.New("the Content-Type of a patch says how it is applied, so name it under headers")
		}
		if k.unread && st.Policy.NamesObjects() {
			return nil, errForm
		}
		if k.action == "" {
			return nil, errors.New("this only looks around, it needs no step")
		}
		return kubeAccess(n, res.Name, k, r, []byte(q.Body)), nil
	case "mcp":
		args := q.Arguments
		if args == nil {
			args = map[string]any{}
		}
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": q.Tool, "arguments": args}})
		a := &Access{Node: n, Resource: res.Name}
		r, err := req("POST", "/", "")
		if err != nil {
			return nil, err
		}
		_, err = mcpAccess(a, res, r, b)
		return a, err
	case "postgres", "mysql":
		if _, ok := res.Profiles[q.Profile]; !ok || strings.TrimSpace(q.SQL) == "" {
			return nil, errors.New("a statement and one of the profiles of the database are needed")
		}
		return statement(n, res, q.Profile, q.SQL), nil
	case "ssh":
		if !slices.Contains(res.Logins, q.Login) || q.Command == "" {
			return nil, errors.New("a command and one of the logins of the server are needed")
		}
		a := &Access{Node: n, Resource: res.Name, Facts: policy.Facts{Login: q.Login}}
		a.command(q.Login, q.Command)
		return a, nil
	}
	return nil, errors.New("calls to a resource of the type " + res.Type + " can't be planned")
}

func (g *Gateway) planStep(w http.ResponseWriter, r *http.Request) {
	n, st := g.Mesh.WhoIs(httpAddr(r.RemoteAddr)), g.Ledger.State()
	if n == nil || st.Policy == nil {
		refuse(w, 403, "denied", "unknown caller", "")
		return
	}
	body, done, code, err := g.readBody(w, r, n.ID)
	defer done()
	if err != nil {
		refuse(w, code, "bad_request", err.Error(), "")
		return
	}
	var q PlanStep
	if err := json.Unmarshal(body, &q); err != nil {
		refuse(w, 400, "bad_request", "not valid JSON", "")
		return
	}
	res := st.Policy.Resource(q.Resource)
	if res == nil || !g.Self.HasTag(res.Gateway) {
		refuse(w, 403, "denied", errGone.Error(), "")
		return
	}
	if q.Plan != "" && (len(q.Plan) != len(trust.NewID()) || q.Step < 1 || q.Step > q.Of || q.Of > trust.MaxOpenRequests || len(q.Title) > 500) {
		refuse(w, 400, "bad_request", "a plan has up to 30 steps that need an approval", "")
		return
	}
	a, err := q.access(n, st, res)
	if err != nil {
		refuse(w, 400, "bad_request", err.Error(), "")
		return
	}
	z, err := g.authorize(a)
	if err != nil {
		refuse(w, 403, "denied", err.Error(), "")
		return
	}
	// An approval that is there already belongs to another wish.
	waits := z.v.Outcome == policy.NeedsApproval || z.v.Outcome == policy.Allow && z.grant != nil && res.Approval.PerRequest
	switch {
	case waits && !res.Approval.PerRequest:
		refuse(w, 409, "denied", "approvals for "+res.Name+" cover a time and not an exact call, so ask for access to it instead", "")
	case waits && a.cut:
		refuse(w, 409, "denied", "the call is too long to be shown to an approver", "")
	case waits && q.Plan == "":
		json.NewEncoder(w).Encode(PlanReply{})
	case waits:
		a.plan = &plan{q.Plan, q.Title, q.Step, q.Of}
		id, err := g.fileRequest(r.Context(), a, res)
		if err != nil {
			refuse(w, 502, "denied", err.Error(), "")
			return
		}
		ev := g.event("plan.step", a, &z)
		ev.Outcome = string(policy.NeedsApproval)
		ev.Detail["request"], ev.Detail["plan"] = id, q.Plan
		g.Audit.Write(ev)
		json.NewEncoder(w).Encode(PlanReply{Request: id})
	case z.v.Outcome == policy.Allow:
		json.NewEncoder(w).Encode(PlanReply{Allowed: true})
	case z.v.Outcome == policy.NeedsTask:
		refuse(w, 403, "task_required", "this agent has no active task for "+res.Name+", its sponsor must start one", "")
	case z.v.Outcome == policy.NeedsSSO:
		refuse(w, 403, "sso_required", "a fresh single sign-on is required, run: lockdown login", "")
	default:
		refuse(w, 403, "denied", "denied by policy: "+a.Action+" on "+res.Name, "")
	}
}
