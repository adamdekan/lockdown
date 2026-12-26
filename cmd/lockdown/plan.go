package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/adamdekan/lockdown/internal/gateway"
	"github.com/adamdekan/lockdown/internal/node"
	"github.com/adamdekan/lockdown/internal/trust"
	"go.yaml.in/yaml/v3"
)

type plannedStep struct {
	Step    int    `json:"step"`
	Request string `json:"request,omitempty"`
	Needs   string `json:"needs"` // approval or nothing
}

// proposePlan announces exact calls that somebody approves with one signature.
// It asks about all of them before it files the first, so a plan with a step
// that can't work bothers nobody.
func proposePlan(ctx context.Context, l *node.Local, title string, calls []gateway.Call) (id string, steps []plannedStep, err error) {
	if title == "" || len(calls) == 0 {
		return "", nil, errors.New("a plan needs a title and at least one step")
	}
	led, _, err := l.Ledger(ctx)
	if err != nil {
		return "", nil, err
	}
	st := led.State()
	ask := func(q gateway.PlanStep) (r gateway.PlanReply, err error) {
		if st.Policy == nil || st.Policy.Resource(q.Resource) == nil {
			return r, errors.New("no such resource")
		}
		body, _ := json.Marshal(q)
		b, err := anyGateway(ctx, l, st, st.Policy.Resource(q.Resource).Gateway, "/v1/plan", string(body))
		if err == nil {
			err = json.Unmarshal(b, &r)
		}
		return r, err
	}
	var wait []int
	for i, c := range calls {
		r, err := ask(gateway.PlanStep{Call: c})
		if err != nil {
			return "", nil, fmt.Errorf("step %d: %w", i+1, err)
		}
		x := plannedStep{Step: i + 1, Needs: "approval"}
		if r.Allowed {
			x.Needs = "nothing"
		} else {
			wait = append(wait, i)
		}
		steps = append(steps, x)
	}
	if len(wait) == 0 {
		return "", steps, nil
	}
	if len(wait) > trust.MaxOpenRequests {
		return "", nil, fmt.Errorf("a plan can have up to %d steps that need an approval", trust.MaxOpenRequests)
	}
	id = trust.NewID()
	for k, i := range wait {
		r, err := ask(gateway.PlanStep{Call: calls[i], Plan: id, Title: title, Step: k + 1, Of: len(wait)})
		if err != nil {
			return "", nil, fmt.Errorf("step %d: %w", i+1, err)
		}
		steps[i].Request = r.Request
	}
	return id, steps, nil
}

// decisionOf finds what a decision about a request or a plan covers.
func decisionOf(st *trust.State, self *trust.Node, id string) ([]*trust.Request, error) {
	r := st.Requests[id]
	for _, x := range st.Requests {
		if r != nil && r.ID == id {
			break
		}
		if x.Plan == id {
			if r != nil && r.Node != x.Node {
				return nil, errors.New("two plans have this name, use the number of a request instead")
			}
			r = x
		}
	}
	if r == nil {
		return nil, errors.New("no such request")
	}
	steps := []*trust.Request{r}
	if r.Plan != "" {
		if steps = st.PlanOf(r); steps == nil {
			return nil, errors.New("this plan isn't complete, some of its steps are missing")
		}
	}
	for _, x := range steps {
		if err := st.ApproverOK(x, self); err != nil {
			if len(steps) > 1 {
				return nil, fmt.Errorf("step %d of the plan: %w", x.Step, err)
			}
			return nil, err
		}
	}
	return steps, nil
}

// planState sums up a plan for the agent that waits for it.
func planState(st *trust.State, self *trust.Node, id string) (string, bool) {
	for _, r := range st.Requests {
		if r.Plan != id || r.Node != self.ID {
			continue
		}
		steps := st.PlanOf(r)
		if steps == nil {
			return "incomplete", true
		}
		all := "approved"
		for _, x := range steps {
			for _, a := range st.Approvals[x.ID] {
				if !a.Approve {
					return "denied", true
				}
			}
			if st.Granted(self, x.Resource, x.Action, x.Op, time.Now()) == nil {
				all = "waiting"
			}
		}
		return all, true
	}
	return "", false
}

// cmdPlan announces the calls in a file, for people and for agents without MCP.
func cmdPlan(ctx context.Context, args []string) error {
	f := newFlags("plan")
	dir := f.dir()
	if err := f.parse(args); err != nil {
		return err
	}
	if len(f.pos) != 1 {
		return errors.New("usage: lockdown plan FILE, see deploy/plan.example.yaml")
	}
	b, err := os.ReadFile(f.pos[0])
	if err != nil {
		return err
	}
	var v any
	if err := yaml.Unmarshal(b, &v); err != nil {
		return err
	}
	var p struct {
		Title string         `json:"title"`
		Steps []gateway.Call `json:"steps"`
	}
	b, err = json.Marshal(v)
	if err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&p); err != nil {
		return fmt.Errorf("%s: %w", f.pos[0], err)
	}
	id, steps, err := proposePlan(ctx, node.NewLocal(*dir), p.Title, p.Steps)
	if err != nil {
		return err
	}
	for _, s := range steps {
		fmt.Printf("step %d needs %s %s\n", s.Step, s.Needs, s.Request)
	}
	if id != "" {
		fmt.Printf("plan %s waits for an approval. Then make the same calls in this order.\n", id)
	}
	return nil
}
