package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"slices"
	"time"

	"github.com/adamdekan/lockdown/internal/store"
	"github.com/adamdekan/lockdown/internal/trust"
)

// A backup is always a little old. What was signed after it is not lost,
// because the nodes keep every statement they have seen: once a server comes
// back from a backup, they hand it what it lacks. Otherwise a new node would
// not learn of a revocation, and a rotated password would be gone.

const returnFor = 30 * 24 * time.Hour

// Kinds that nodes return, in the order in which one builds on the other.
var returned = []string{trust.KAuthority, trust.KPolicy, trust.KDelegation, trust.KNode, trust.KRevoke, trust.KSecret,
	trust.KRequest, trust.KApproval, trust.KTask, trust.KKeyOffer, trust.KSSO}

// returning tells whether this caller may hand over what a restore has lost.
func (s *Server) returning(c *Caller) bool {
	return !s.Store.Restored.IsZero() && time.Since(s.Store.Restored) <= returnFor && c.Node != nil && c.Node.Kind == "gateway"
}

// giveBack takes a statement that was accepted before the restore. Limits that
// only hold at the time of signing, such as the life of a join token, have been
// checked back then, so the gateways vouch for them.
func (s *Server) giveBack(ctx context.Context, c *Caller, r *http.Request, body []byte) (any, int, error) {
	if s.Store.Restored.IsZero() || time.Since(s.Store.Restored) > returnFor {
		return forbidden("this server was not restored")
	}
	e := &trust.Envelope{}
	if err := json.Unmarshal(body, e); err != nil {
		return nil, 0, err
	}
	if len(e.Sigs) > trust.MaxSent {
		return nil, 0, errors.New("too many signatures")
	}
	if err := s.catchUp(ctx); err != nil {
		return internal(err)
	}
	id, err := trust.ItemID(e)
	if err != nil {
		return nil, 0, err
	}
	if s.Ledger.Get(e.Kind, id) != nil || !s.returning(c) {
		return s.put(ctx, c, r, body)
	}
	if e.Kind == trust.KGenesis || e.Kind == trust.KPresence || !s.Ledger.Backed(e) {
		return nil, http.StatusConflict, errors.New("signature does not authorize this statement")
	}
	b, _ := json.Marshal(e)
	rev, err := s.Store.Put(ctx, e.Kind, id, b, true)
	if errors.Is(err, store.ErrConflict) {
		return nil, http.StatusConflict, err
	} else if err != nil {
		return internal(err)
	}
	if err := s.catchUp(ctx); err != nil {
		return internal(err)
	}
	s.Log.Info("returned after the restore", "kind", e.Kind, "id", id, "by", c.id())
	return map[string]int64{"rev": rev}, 0, nil
}

// GiveBack compares a node's own copy with the server's and hands over what the
// server lacks. It returns how much that was.
func (c *Client) GiveBack(ctx context.Context, l *trust.Ledger, self string, log *slog.Logger) (int, error) {
	theirs, err := c.Pull(ctx)
	if err != nil {
		return 0, err
	}
	n := 0
	// First the signatures that were added to what the server has. A later list
	// of admins can ask for them, and without them this node itself, whose
	// invitation is among it, would be out before it has returned the rest.
	for i, k := range slices.Concat([]string{trust.KPolicy, trust.KDelegation}, returned) {
		for _, it := range l.All(k) {
			if k == trust.KSSO && it.ID != self {
				continue
			}
			o := theirs.Get(k, it.ID)
			if o != nil && o.Env.Hash() == it.Env.Hash() && len(o.Env.Sigs) >= len(it.Env.Sigs) {
				continue
			}
			known := o != nil && o.Env.Hash() == it.Env.Hash()
			if i < 2 && !known || i >= 2 && known && (k == trust.KPolicy || k == trust.KDelegation) {
				continue
			}
			err := c.call(ctx, "POST", "/v1/return", it.Env, nil)
			var ae *APIError
			if errors.As(err, &ae) && ae.Code == http.StatusTooManyRequests {
				time.Sleep(time.Second)
				err = c.call(ctx, "POST", "/v1/return", it.Env, nil)
			}
			if errors.As(err, &ae) && ae.Code < 500 {
				log.Debug("the restored server does not take this back", "kind", k, "id", it.ID, "err", err)
				continue
			} else if err != nil {
				return n, fmt.Errorf("return %s: %w", k, err)
			}
			n++
		}
	}
	return n, nil
}

// AuditHead asks how much of this node's log the server has stored.
func (c *Client) AuditHead(ctx context.Context) (int64, error) {
	var r struct {
		Seq int64 `json:"seq"`
	}
	err := c.call(ctx, "GET", "/v1/audit/mine", nil, &r)
	var ae *APIError
	if errors.As(err, &ae) && ae.Code == http.StatusNotFound { // a server before 0.1.2
		return math.MaxInt64, nil
	}
	return r.Seq, err
}
