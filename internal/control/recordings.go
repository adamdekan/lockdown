package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/adamdekan/lockdown/internal/audit"
	"github.com/adamdekan/lockdown/internal/store"
	"github.com/adamdekan/lockdown/internal/trust"
)

// tends tells whether a gateway looks after the log and recordings of another
// one: its own, and those of a gateway with a common tag that is gone for good.
func tends(st *trust.State, me *trust.Node, owner string) bool {
	if me == nil || me.Kind != "gateway" {
		return false
	}
	if me.ID == owner {
		return true
	}
	o := st.Nodes[owner]
	return o != nil && o.Kind == "gateway" && st.LiveNode(owner) == nil && slices.ContainsFunc(o.Tags, me.HasTag)
}

func (s *Server) recPut(ctx context.Context, c *Caller, r *http.Request, body []byte) (any, int, error) {
	if c.Node == nil || c.Node.Kind != "gateway" {
		return forbidden("gateways only")
	}
	n, err := strconv.ParseInt(r.PathValue("n"), 10, 64)
	if err != nil || n < 0 || !strings.HasPrefix(r.PathValue("id"), c.Node.ID+"-") {
		return forbidden("not your recording")
	}
	var keep time.Time
	if p := s.Ledger.State().Policy; p != nil {
		if d, ok := p.KeepAtLeast(); ok {
			keep = time.Now().Add(d)
		}
	}
	if err := s.Store.PutChunk(ctx, r.PathValue("id"), n, body, keep); errors.Is(err, store.ErrConflict) {
		return nil, http.StatusConflict, err
	} else if err != nil {
		return internal(err)
	}
	return map[string]bool{"ok": true}, 0, nil
}

func (s *Server) recGet(ctx context.Context, c *Caller, r *http.Request, _ []byte) (any, int, error) {
	if !c.auditor(s.Ledger.State()) {
		return forbidden("auditors only")
	}
	n, _ := strconv.ParseInt(r.PathValue("n"), 10, 64)
	b, err := s.Store.Chunk(ctx, r.PathValue("id"), n)
	if err != nil {
		return internal(err)
	}
	if b == nil {
		return nil, http.StatusNotFound, errors.New("no such chunk")
	}
	return b, 0, nil
}

func (s *Server) recList(ctx context.Context, c *Caller, r *http.Request, _ []byte) (any, int, error) {
	if !c.auditor(s.Ledger.State()) {
		return forbidden("auditors only")
	}
	rs, err := s.Store.Recordings(ctx, r.URL.Query().Get("after"), 1000)
	if err != nil {
		return internal(err)
	}
	return rs, 0, nil
}

// Expiry asks to delete a recording. Proof is the owner's signed event about
// the end of the session. Record is the caller's signed event about the
// deletion, which stays in the log.
type Expiry struct {
	Proof  *trust.Envelope `json:"proof"`
	Record *trust.Envelope `json:"record"`
}

// recDelete deletes a recording whose time is over. The gateway has checked
// that already. The server checks again on its own clock, so that a captured
// gateway can't remove the traces.
func (s *Server) recDelete(ctx context.Context, c *Caller, r *http.Request, body []byte) (any, int, error) {
	id := r.PathValue("id")
	owner, _, _ := strings.Cut(id, "-")
	st := s.Ledger.State()
	if !tends(st, c.Node, owner) {
		return forbidden("not your recording")
	}
	if st.Unread != "" || st.Policy == nil {
		return forbidden("the policy can't be read here")
	}
	var x Expiry
	if err := json.Unmarshal(body, &x); err != nil {
		return nil, 0, err
	}
	end, err := signedEvent(st, x.Proof, owner)
	if err != nil || end.Session != id || end.Type != "session.end" && !(end.Type == "session.start" && c.Node.ID != owner) {
		return forbidden("no signed proof of when this session was")
	}
	// Whoever holds the key of a gateway can sign another story later. What
	// counts is what the log has had since then.
	if log, err := s.Store.Audit(ctx, owner, end.Seq-1, 1); err != nil {
		return internal(err)
	} else if len(log) == 0 || log[0].Seq != end.Seq || !sameEvent(log[0].Data, x.Proof) {
		return forbidden("the proof isn't what the log says about this session")
	}
	rec, err := signedEvent(st, x.Record, c.Node.ID)
	if err != nil || rec.Session != id || rec.Type != "recording.expire" {
		return forbidden("a deletion needs a signed record")
	}
	keep, ok := st.Policy.KeepRecording(id, end.Resource)
	if !ok {
		return forbidden("this recording is kept without end")
	}
	have, err := s.Store.Recording(ctx, id)
	if err != nil {
		return internal(err)
	}
	if have == nil || !have.Gone.IsZero() {
		return map[string]bool{"ok": true}, 0, nil
	}
	due := end.Time
	if have.Stored.After(due) {
		due = have.Stored
	}
	if due = due.Add(keep); time.Now().Before(due) {
		return forbidden(fmt.Sprintf("this recording is kept until %s", due.UTC().Format(time.RFC3339)))
	}
	if err := s.Store.DeleteRecording(ctx, id); err != nil {
		return internal(err)
	}
	s.Log.Info("recording deleted, its time is over", "session", id, "by", c.id(), "record", rec.Seq)
	return map[string]bool{"ok": true}, 0, nil
}

func sameEvent(stored []byte, e *trust.Envelope) bool {
	var have trust.Envelope
	return json.Unmarshal(stored, &have) == nil && have.Hash() == e.Hash()
}

func signedEvent(st *trust.State, e *trust.Envelope, by string) (*audit.Event, error) {
	n := st.Nodes[by]
	if n == nil || e == nil || e.Kind != audit.Kind || !e.SignedBy(st.Net, n.SignKey) {
		return nil, errors.New("not signed by this node")
	}
	ev := &audit.Event{}
	if err := json.Unmarshal(e.Payload, ev); err != nil || ev.Emitter != by {
		return nil, errors.New("not an event of this node")
	}
	return ev, nil
}

// Expire has a recording deleted.
func (c *Client) Expire(ctx context.Context, session string, x *Expiry) error {
	return c.call(ctx, "DELETE", "/v1/rec/"+session, x, nil)
}
