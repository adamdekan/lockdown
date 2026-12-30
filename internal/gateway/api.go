package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/adamdekan/lockdown/internal/mesh"
	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
)

// serveAPI offers vault operations on the gateway's own mesh address.
func (g *Gateway) serveAPI(ctx context.Context) error {
	m := http.NewServeMux()
	m.HandleFunc("POST /v1/secret/reveal", g.vaultCall("reveal", func(ctx context.Context, n *trust.Node, name string) (any, error) {
		vs, err := g.values(name)
		if err != nil {
			return nil, err
		}
		return Reveal(vs), nil
	}))
	m.HandleFunc("POST /v1/secret/rotate", g.vaultCall("rotate", func(ctx context.Context, n *trust.Node, name string) (any, error) {
		return map[string]string{"status": "rotated"}, g.Rotate(ctx, name, "requested by "+g.Ledger.State().Principal(n).String())
	}))
	m.HandleFunc("POST /v1/plan", g.planStep)
	m.HandleFunc("POST /v1/tools", g.showTools)
	m.HandleFunc("GET /v1/sessions", g.listSessions)
	m.HandleFunc("POST /v1/session/end", g.endSession)
	m.HandleFunc("GET /v1/whoami", func(w http.ResponseWriter, r *http.Request) {
		n := g.Mesh.WhoIs(httpAddr(r.RemoteAddr))
		if n == nil {
			refuse(w, 403, "denied", "unknown caller", "")
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"principal": g.Ledger.State().Principal(n).String(), "node": n.Name, "gateway": g.Self.Name})
	})
	// Only gateways know who is in a group of the identity provider. A device
	// asks before it encrypts the reason of a request to those people.
	m.HandleFunc("GET /v1/approvers", func(w http.ResponseWriter, r *http.Request) {
		n, st, res := g.Mesh.WhoIs(httpAddr(r.RemoteAddr)), g.Ledger.State(), r.URL.Query().Get("resource")
		if n == nil || st.Policy == nil || st.Policy.Resource(res) == nil {
			refuse(w, 403, "denied", "unknown caller or resource", "")
			return
		}
		json.NewEncoder(w).Encode(st.Approvers(&trust.Request{Node: n.ID, Resource: res}))
	})
	// Auditors compare this with what the control server shows them, so a
	// server that hides the newest events is caught.
	m.HandleFunc("GET /v1/audit/head", func(w http.ResponseWriter, r *http.Request) {
		n, st := g.Mesh.WhoIs(httpAddr(r.RemoteAddr)), g.Ledger.State()
		if !st.Auditor(n) {
			refuse(w, 403, "denied", "auditors only", "")
			return
		}
		seq, hash := g.Audit.Head()
		json.NewEncoder(w).Encode(map[string]any{"seq": seq, "hash": hash})
	})
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		err := fromPage(r, names(mesh.Domain(g.Ledger.State()), g.Self.Name), g.Self.IP4, g.Self.IP6)
		if err == nil && r.Header.Get("Origin") != "" {
			err = errors.New("web pages have no business here")
		}
		if err != nil {
			refuse(w, 403, "denied", err.Error(), "")
			return
		}
		m.ServeHTTP(w, r)
	})
	for _, a := range mesh.Usable(g.Stack, g.Self.IP6, g.Self.IP4) {
		ln, err := g.Stack.ListenTCP(netip.AddrPortFrom(a, mesh.GatewayPort))
		if err != nil {
			return err
		}
		s := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 64 << 10}
		context.AfterFunc(ctx, func() { s.Close() })
		go s.Serve(g.fair(ln))
	}
	return nil
}

func (g *Gateway) vaultCall(action string, f func(context.Context, *trust.Node, string) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			Name string `json:"name"`
		}
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		n := g.Mesh.WhoIs(httpAddr(r.RemoteAddr))
		st := g.Ledger.State()
		if err != nil || json.Unmarshal(b, &q) != nil || n == nil || st.Policy == nil {
			refuse(w, 400, "bad_request", "bad request", "")
			return
		}
		d := st.Policy.Secret(q.Name)
		a := &Access{Node: n, Resource: q.Name, Action: action}
		v := policy.Verdict{Outcome: policy.Deny}
		if d != nil && g.Self.HasTag(d.Gateway) && st.LiveNode(n.ID) != nil && st.LiveNode(g.Self.ID) != nil && g.fresh(st) == nil {
			v = st.Engine.Decide(st.Principal(n), action, policy.Target{Type: "Secret", Name: d.Name, Kind: d.Kind, Tags: d.Tags},
				policy.Facts{SSO: g.ssoFresh(st, n, time.Now(), true)})
			if n.Kind == "agent" && action == "reveal" {
				// Not configurable: agents use credentials, they never hold them.
				v = policy.Verdict{Outcome: policy.Deny, Policies: []string{"builtin-agents-never-see-secrets"}}
			}
		}
		ev := g.event("secret."+action+".request", a, &authz{v: v})
		if err := g.Audit.Write(ev); err != nil || v.Outcome != policy.Allow {
			msg := "denied by policy: " + action + " on " + q.Name
			if st.Unread != "" {
				msg = errUnread.Error()
			}
			if v.Outcome == policy.NeedsSSO {
				msg = "a fresh single sign-on is required, run: lockdown login"
			}
			refuse(w, 403, "denied", msg, "")
			return
		}
		out, err := f(r.Context(), n, q.Name)
		if err != nil {
			g.Log.Warn("vault call", "action", action, "err", err)
			refuse(w, 502, "failed", err.Error(), "")
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(out)
	}
}

var _ net.Addr = httpAddr("")
