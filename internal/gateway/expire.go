package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/adamdekan/lockdown/internal/audit"
	"github.com/adamdekan/lockdown/internal/control"
	"github.com/adamdekan/lockdown/internal/trust"
)

// keeper knows which recordings exist and when each of them ended. It learns
// that from the signed log itself, not from what a server says, so nobody can
// talk a gateway into deleting one early. It also looks after the recordings of
// gateways that are gone.
type keeper struct {
	Logs map[string]*place `json:"logs"` // by node
	Recs map[string]*rec   `json:"recs"` // by session
	// Open are sessions without an end so far.
	Open map[string]*audit.Event `json:"open"`

	path string
	head int64 // of our own log when this gateway started
}

// A restored server can bring back what was deleted after its backup, so the
// gateway remembers for a while what it has to delete again.
const forgetAfter = 90 * 24 * time.Hour

type place struct {
	Seq  int64  `json:"seq"`
	Hash string `json:"hash"`
	Bad  bool   `json:"bad,omitempty"`
}

type rec struct {
	Owner    string    `json:"owner"`
	Seq      int64     `json:"seq"` // of the event that proves the end
	End      time.Time `json:"end"`
	Resource string    `json:"resource"`
	Who      string    `json:"who,omitempty"`
	User     string    `json:"user,omitempty"`
	Chunks   string    `json:"chunks,omitempty"`
	Sum      string    `json:"sum,omitempty"`
	Record   int64     `json:"record,omitempty"` // of our signed event about the deletion
	By       string    `json:"by,omitempty"`     // whose event that is
	Done     bool      `json:"done,omitempty"`
}

func (g *Gateway) newKeeper() *keeper {
	k := &keeper{path: filepath.Join(g.Dir, "recordings.json")}
	if b, err := os.ReadFile(k.path); err != nil || json.Unmarshal(b, k) != nil {
		*k = keeper{path: k.path} // the log has it all
	}
	if k.Logs == nil || k.Recs == nil || k.Open == nil {
		k.Logs, k.Recs, k.Open = map[string]*place{}, map[string]*rec{}, map[string]*audit.Event{}
	}
	k.head, _ = g.Audit.Head()
	return k
}

// expireLoop deletes recordings whose time is over.
func (g *Gateway) expireLoop(ctx context.Context) {
	k := g.newKeeper()
	for first := true; ; first = false {
		wait := time.Minute
		if d, ok := g.keepAtLeast(); first || ok && d < time.Hour {
			wait = 5 * time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		if g.redo.Swap(false) { // a restored server may have some of them again
			for _, r := range k.Recs {
				r.Done = false
			}
		}
		if err := g.expire(ctx, k); err != nil && ctx.Err() == nil {
			g.Log.Warn("old recordings are not deleted yet", "err", err)
		}
		if b, err := json.Marshal(k); err == nil {
			trust.WriteFile(k.path, b)
		}
	}
}

func (g *Gateway) keepAtLeast() (time.Duration, bool) {
	p := g.Ledger.State().Policy
	if p == nil {
		return 0, false
	}
	return p.KeepAtLeast()
}

func (g *Gateway) expire(ctx context.Context, k *keeper) error {
	st := g.Ledger.State()
	for _, id := range g.tended(st) {
		if err := g.learn(ctx, k, st.Nodes[id]); err != nil {
			return err
		}
	}
	g.closeOrphans(k)
	if st.Unread != "" || st.Policy == nil {
		return nil
	}
	var first error
	overdue := 0
	defer func() { g.overdue.Store(int64(overdue)) }()
	for _, id := range slices.Sorted(maps.Keys(k.Recs)) {
		r := k.Recs[id]
		keep, ok := st.Policy.KeepRecording(id, r.Resource)
		if r.Done && time.Since(r.End) > keep+forgetAfter {
			delete(k.Recs, id)
		}
		if r.Done || !ok || time.Since(r.End) < keep {
			continue
		}
		if err := g.expireOne(ctx, st, id, r, keep); err != nil {
			first = errors.Join(first, fmt.Errorf("%s: %w", id, err))
			overdue++
			if ctx.Err() != nil {
				break
			}
		}
	}
	return first
}

// tended lists the logs this gateway looks after: its own, and those of
// gateways with a common tag that will not come back. Of several gateways that
// could do the latter, one does.
func (g *Gateway) tended(st *trust.State) []string {
	out := []string{g.Self.ID}
	for id, o := range st.Nodes {
		if o.Kind != "gateway" || st.LiveNode(id) != nil {
			continue
		}
		heir := ""
		for _, t := range o.Tags {
			for _, n := range st.Gateways(t) {
				if heir == "" || n.ID < heir {
					heir = n.ID
				}
			}
		}
		if heir == g.Self.ID {
			out = append(out, id)
		}
	}
	return out
}

// learn reads what is new in a log and verifies it.
func (g *Gateway) learn(ctx context.Context, k *keeper, n *trust.Node) error {
	p := k.Logs[n.ID]
	if p == nil {
		p = &place{}
		k.Logs[n.ID] = p
	}
	for !p.Bad {
		envs, err := g.Ctl.Audit(ctx, n.ID, p.Seq, 1000)
		if err != nil {
			return err
		}
		evs, err := audit.VerifyFrom(g.Net(), n, p.Seq, p.Hash, envs)
		for i := range evs {
			k.see(&evs[i])
			p.Seq, p.Hash = evs[i].Seq, envs[i].Hash()
		}
		if err != nil {
			// What comes after a gap can't be trusted to be complete, but each
			// event is signed. Go on behind it, the auditors see the gap too.
			g.Log.Error("the stored log is damaged", "node", n.Name, "err", err)
			i := len(evs)
			var ev audit.Event
			if envs[i] == nil || !envs[i].SignedBy(g.Net(), n.SignKey) || json.Unmarshal(envs[i].Payload, &ev) != nil || ev.Emitter != n.ID || ev.Seq <= p.Seq {
				p.Bad = n.ID != g.Self.ID
				return nil
			}
			k.see(&ev)
			p.Seq, p.Hash = ev.Seq, envs[i].Hash()
			continue
		}
		if len(envs) < 1000 {
			return nil
		}
	}
	return nil
}

func (g *Gateway) Net() string { return g.Ledger.Net }

func (k *keeper) see(e *audit.Event) {
	switch e.Type {
	case "session.start":
		k.Open[e.Session] = e
	case "session.end":
		delete(k.Open, e.Session)
		if e.Detail["recording_chunks"] != "" || e.Detail["recording"] != "" {
			k.Recs[e.Session] = &rec{Owner: e.Emitter, Seq: e.Seq, End: e.Time, Resource: e.Resource, Who: e.Principal, User: e.User,
				Chunks: e.Detail["recording_chunks"], Sum: e.Detail["recording_sha256"]}
		}
	case "recording.expire":
		if r := k.Recs[e.Session]; r != nil && r.Record == 0 {
			r.Record, r.By = e.Seq, e.Emitter
		}
	}
}

// closeOrphans writes the missing end of sessions that this gateway was serving
// when it was killed, and gives the end of those of a gateway that is gone.
func (g *Gateway) closeOrphans(k *keeper) {
	mine := k.Logs[g.Self.ID]
	for id, e := range k.Open {
		if e.Emitter != g.Self.ID {
			if e.Action != "tcp:connect" { // which is not recorded
				k.Recs[id] = &rec{Owner: e.Emitter, Seq: e.Seq, End: e.Time, Resource: e.Resource, Who: e.Principal, User: e.User}
			}
			delete(k.Open, id)
			continue
		}
		if e.Seq > k.head || mine == nil || mine.Seq < k.head {
			continue
		}
		ev := audit.Event{Type: "session.end", Principal: e.Principal, User: e.User, Node: e.Node, Resource: e.Resource, Action: e.Action,
			Session: id, Task: e.Task, Purpose: e.Purpose, Detail: map[string]string{"reason": "the gateway stopped without closing it"}}
		if n, sum := g.localSum(id); n > 0 {
			ev.Detail["recording_chunks"], ev.Detail["recording_sha256"] = fmt.Sprint(n), sum
		} else if e.Action != "tcp:connect" {
			ev.Detail["recording"] = "completeness unknown"
		}
		if g.Audit.Write(ev) == nil {
			delete(k.Open, id)
		}
	}
}

// localSum hashes a recording from the chunks that are still here.
func (g *Gateway) localSum(id string) (int, string) {
	var sum []byte
	for n := 0; ; n++ {
		name := fmt.Sprintf("%s.%08d", id, n)
		b, err := os.ReadFile(filepath.Join(g.Dir, "rec", name))
		if err != nil {
			b, err = os.ReadFile(filepath.Join(g.Dir, "rec-sent", name))
		}
		if err != nil {
			return n, hex.EncodeToString(sum)
		}
		s := sha256.Sum256(append(sum, b...))
		sum = s[:]
	}
}

func (g *Gateway) expireOne(ctx context.Context, st *trust.State, id string, r *rec, keep time.Duration) error {
	proof, err := g.eventAt(ctx, r.Owner, r.Seq)
	if err != nil {
		return err
	}
	if r.By != g.Self.ID || r.Record == 0 {
		ev := audit.Event{Type: "recording.expire", Outcome: "expired", Principal: r.Who, User: r.User, Resource: r.Resource, Session: id,
			Detail: map[string]string{"ended": r.End.UTC().Format(time.RFC3339Nano), "keep": keep.String(), "policy": fmt.Sprint(st.Policy.Epoch), "ended_event": fmt.Sprintf("%s/%d", r.Owner, r.Seq)}}
		if r.Sum != "" {
			ev.Detail["recording_chunks"], ev.Detail["recording_sha256"] = r.Chunks, r.Sum
		}
		if err := g.Audit.Append(&ev); err != nil {
			return err
		}
		r.Record, r.By = ev.Seq, g.Self.ID
	}
	record, err := g.eventAt(ctx, g.Self.ID, r.Record)
	if err != nil {
		return err
	}
	if err := g.Ctl.Expire(ctx, id, &control.Expiry{Proof: proof, Record: record}); err != nil {
		var ae *control.APIError
		if errors.As(err, &ae) && ae.Code == http.StatusForbidden && strings.Contains(ae.Msg, "is kept until") {
			g.Log.Debug("the server keeps it a little longer", "session", id, "why", ae.Msg)
			return nil
		}
		return err
	}
	for _, d := range []string{"rec", "rec-sent"} {
		es, _ := os.ReadDir(filepath.Join(g.Dir, d))
		for _, e := range es {
			if strings.HasPrefix(e.Name(), id+".") {
				os.Remove(filepath.Join(g.Dir, d, e.Name()))
			}
		}
	}
	r.Done = true
	g.Log.Info("recording deleted, its time is over", "session", id)
	return nil
}

// eventAt fetches one event of a log. The server checks what it says.
func (g *Gateway) eventAt(ctx context.Context, node string, seq int64) (*trust.Envelope, error) {
	envs, err := g.Ctl.Audit(ctx, node, seq-1, 1)
	if err != nil {
		return nil, err
	}
	var ev audit.Event
	if len(envs) != 1 || envs[0] == nil || json.Unmarshal(envs[0].Payload, &ev) != nil || ev.Seq != seq {
		return nil, fmt.Errorf("event %d of %s is not stored yet", seq, node)
	}
	return envs[0], nil
}
