package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/adamdekan/lockdown/internal/gateway"
	"github.com/adamdekan/lockdown/internal/node"
	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
)

// toolsFrom asks a gateway for the tools of an MCP server. The digests are
// computed here again, so that an admin accepts what the page shows.
func toolsFrom(ctx context.Context, l *node.Local, st *trust.State, resource string) (r gateway.ToolsReply, err error) {
	if st.Policy == nil || st.Policy.Resource(resource) == nil || st.Policy.Resource(resource).Type != "mcp" {
		return r, errors.New("no MCP server with this name in the policy in force")
	}
	res := st.Policy.Resource(resource)
	body, _ := json.Marshal(map[string]string{"resource": resource})
	b, err := anyGateway(ctx, l, st, res.Gateway, "/v1/tools", string(body))
	if err != nil {
		return r, err
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return r, err
	}
	if r.Resource != resource || r.Upstream != gateway.MCPAddress(res.Upstream) { // both stand in the lines an admin puts into the policy
		return r, errors.New("the gateway speaks of another server, it may have another policy still")
	}
	missing := false
	for i, t := range r.Tools {
		if t.Now != nil {
			if name, _, digest, err := policy.CleanTool(t.Now); err != nil || name != t.Name || digest != t.Digest {
				return r, fmt.Errorf("the gateway names a wrong digest for %q", t.Name)
			}
		}
		if t.Before != nil && !isTool(t.Before, res.Tools[t.Name]) {
			r.Tools[i].Before = nil
		}
		missing = missing || r.Tools[i].Before == nil && (t.State == "changed" || t.State == "gone")
	}
	if !missing {
		return r, nil
	}
	// A server can change a tool before this gateway has seen the accepted
	// version. Another gateway may have it, and the digest says if it is right.
	for _, g := range st.Gateways(res.Gateway) {
		cc, cancel := context.WithTimeout(ctx, 20*time.Second)
		b, err := gatewayCall(cc, l, st, g, "POST", "/v1/tools", string(body))
		cancel()
		var o gateway.ToolsReply
		if err != nil || json.Unmarshal(b, &o) != nil {
			continue
		}
		for i, t := range r.Tools {
			k := slices.IndexFunc(o.Tools, func(x gateway.Tool) bool { return x.Name == t.Name })
			if t.Before == nil && k >= 0 && isTool(o.Tools[k].Before, res.Tools[t.Name]) {
				r.Tools[i].Before = o.Tools[k].Before
			}
		}
	}
	return r, nil
}

func isTool(def json.RawMessage, digest string) bool {
	if def == nil || digest == "" {
		return false
	}
	_, _, is, err := policy.CleanTool(def)
	return err == nil && is == digest
}

// What the page shows are texts, because an admin must see what a model reads.
type uiTool struct {
	Name   string `json:"name"`
	State  string `json:"state"`
	Digest string `json:"digest,omitempty"`
	Now    string `json:"now,omitempty"`
	Before string `json:"before,omitempty"`
}

type uiTools struct {
	Upstream string   `json:"upstream"`
	Pinned   bool     `json:"pinned"`
	Tools    []uiTool `json:"tools"`
}

func cmdTools(ctx context.Context, args []string) error {
	f := newFlags("tools")
	dir := f.dir()
	asYAML := f.Bool("yaml", false, "print the lines for the policy that accept every tool as it is now")
	if err := f.parse(args); err != nil {
		return err
	}
	if len(f.pos) != 1 {
		return errors.New("usage: lockdown tools RESOURCE [--yaml]")
	}
	l := node.NewLocal(*dir)
	led, _, err := l.Ledger(ctx)
	if err != nil {
		return err
	}
	r, err := toolsFrom(ctx, l, led.State(), f.arg(0))
	if err != nil {
		return err
	}
	if *asYAML {
		fmt.Printf("    upstream: %s\n    tools:\n", r.Upstream)
		for _, t := range r.Tools {
			if t.Now != nil {
				name, _ := json.Marshal(t.Name)
				fmt.Printf("      %s: %s\n", name, t.Digest)
			}
		}
		return nil
	}
	if !r.Pinned {
		fmt.Printf("%s accepts every tool that the rules allow, also when the server changes it.\n", r.Resource)
	}
	for _, t := range r.Tools {
		fmt.Printf("\n%s: %s\n", trust.Printable(t.Name), map[string]string{"accepted": "accepted", "changed": "CHANGED since it was accepted, blocked", "new": "new, blocked until it is accepted",
			"gone": "accepted, but the server doesn't offer it any more", "open": "not checked"}[t.State])
		switch {
		case t.State == "changed" && t.Before != nil:
			fmt.Print(lineDiff(readable(t.Before), readable(t.Now)))
		case t.State != "accepted" && t.Now != nil:
			fmt.Println(" " + strings.ReplaceAll(readable(t.Now), "\n", "\n "))
		}
	}
	return nil
}

// readable prints a definition so that nothing in it can hide or move text.
func readable(def []byte) string {
	var b bytes.Buffer
	json.Indent(&b, def, "", "  ")
	out := strings.Split(b.String(), "\n")
	for i := range out {
		out[i] = trust.Printable(out[i])
	}
	return strings.Join(out, "\n")
}

// lineDiff marks lines that are only in a or only in b.
func lineDiff(a, b string) string {
	x, y := strings.Split(a, "\n"), strings.Split(b, "\n")
	if len(x)*len(y) > 4e6 {
		return b + "\n"
	}
	n := make([][]int, len(x)+1) // longest common part from here on
	for i := range n {
		n[i] = make([]int, len(y)+1)
	}
	for i, s := range slices.Backward(x) {
		for j, t := range slices.Backward(y) {
			if s == t {
				n[i][j] = n[i+1][j+1] + 1
			} else {
				n[i][j] = max(n[i+1][j], n[i][j+1])
			}
		}
	}
	var out strings.Builder
	i, j := 0, 0
	for i < len(x) || j < len(y) {
		switch {
		case i < len(x) && j < len(y) && x[i] == y[j]:
			fmt.Fprintln(&out, " "+x[i])
			i, j = i+1, j+1
		case j == len(y) || i < len(x) && n[i+1][j] >= n[i][j+1]:
			fmt.Fprintln(&out, "-"+x[i])
			i++
		default:
			fmt.Fprintln(&out, "+"+y[j])
			j++
		}
	}
	return out.String()
}
