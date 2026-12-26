package node

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"

	"github.com/adamdekan/lockdown/internal/mesh"
	"github.com/adamdekan/lockdown/internal/netx"
)

func (n *Node) serveMetrics(ctx context.Context) error {
	if n.Opt.Metrics == "" {
		return nil
	}
	ln, err := net.Listen("tcp", n.Opt.Metrics)
	if err != nil {
		return err
	}
	s := netx.LocalServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		n.writeMetrics(w)
	}))
	context.AfterFunc(ctx, func() { s.Close() })
	go s.Serve(ln)
	return nil
}

// writeMetrics holds numbers only, no names of people or resources.
func (n *Node) writeMetrics(w io.Writer) {
	st, m := n.Ledger.State(), n.Mesh.Status()
	num := func(name, typ, help string, v any) {
		fmt.Fprintf(w, "# HELP lockdown_%s %s\n# TYPE lockdown_%s %s\nlockdown_%s %v\n", name, help, name, typ, name, v)
	}
	flag := func(b bool) int {
		if b {
			return 1
		}
		return 0
	}
	fmt.Fprintf(w, "# HELP lockdown_build_info Version of this program.\n# TYPE lockdown_build_info gauge\nlockdown_build_info{version=%q,kind=%q} 1\n", mesh.Version, n.ID.Node.Kind)
	n.mu.Lock()
	at := n.linkAt
	n.mu.Unlock()
	if at.IsZero() {
		at = n.lastLink()
	}
	contact := int64(0)
	if !at.IsZero() {
		contact = at.Unix()
	}
	num("control_last_contact_timestamp_seconds", "gauge", "Last answer from a control server.", contact)
	epoch := int64(0)
	if st.Policy != nil {
		epoch = st.Policy.Epoch
	}
	num("policy_epoch", "gauge", "Number of the policy in force here.", epoch)
	num("policy_unreadable", "gauge", "1 while the newest policy can't be read and all access is refused.", flag(st.Unread != ""))
	num("identity_expires_timestamp_seconds", "gauge", "End of this node's identity.", n.ID.Node.NotAfter.Unix())
	direct, relayed, silent := 0, 0, 0
	for _, p := range m.Peers {
		switch {
		case !p.Alive:
			silent++
		case p.Path == "direct":
			direct++
		default:
			relayed++
		}
	}
	fmt.Fprintf(w, "# HELP lockdown_peers Other nodes by how they are reached.\n# TYPE lockdown_peers gauge\nlockdown_peers{path=\"direct\"} %d\nlockdown_peers{path=\"relay\"} %d\nlockdown_peers{path=\"none\"} %d\n", direct, relayed, silent)
	num("packets_dropped_total", "counter", "Packets that no rule allows.", m.Dropped)
	seq, _ := n.Audit.Head()
	num("audit_events_total", "counter", "Events in this node's log.", seq)
	num("audit_waiting", "gauge", "Events that no control server has yet.", n.Audit.Waiting())
	if n.GW != nil {
		n.GW.Metrics(w)
	}
}
