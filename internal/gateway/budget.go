package gateway

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/adamdekan/lockdown/internal/trust"
)

// A task can limit how much an agent does in total. Several gateways may serve
// one task, so they share out each limit in parts: whoever claims a part first
// at the control server may use it. What a gateway holds and doesn't use is
// lost, so the total can be less than the limit but never more.

const budgetParts = 16

// budget is what this gateway holds of one limit of one task.
type budget struct {
	mu   sync.Mutex
	left int64
	next int64 // part to claim next
}

// spend uses up n, or fails when the task has no more. With n = 0 it only makes
// sure that something is left.
func (g *Gateway) spend(ctx context.Context, t *trust.Task, kind string, n int64) error {
	limit := t.Limit(kind)
	if limit <= 0 {
		return nil
	}
	g.mu.Lock()
	b := g.budgets[t.ID+"/"+kind]
	if b == nil {
		b = &budget{}
		g.budgets[t.ID+"/"+kind] = b
	}
	g.mu.Unlock()
	b.mu.Lock()
	defer b.mu.Unlock()
	size := max(1, limit/budgetParts)
	for b.left < max(n, 1) {
		from := b.next * size
		if from >= limit {
			b.left = 0
			return fmt.Errorf("the task's limit of %d %s is reached", limit, kind)
		}
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		ok, err := g.Ctl.Claim(ctx, fmt.Sprintf("task/%s/%s/%d", t.ID, kind, b.next), 0)
		cancel()
		if err != nil {
			return errors.New("the task has a limit, and it can't be counted while no control server is reachable")
		}
		b.next++
		if ok {
			b.left += min(size, limit-from)
		}
	}
	b.left -= n
	return nil
}

// spendCall counts an admitted call.
func (g *Gateway) spendCall(ctx context.Context, t *trust.Task, a *Access) error {
	if t == nil || t.Limits == nil {
		return nil
	}
	if err := g.spend(ctx, t, "calls", 1); err != nil {
		return err
	}
	switch {
	case strings.HasPrefix(a.Action, "db:"): // how much it changes shows later
		return g.spend(ctx, t, "changes", 0)
	case a.Action == "http:write", a.Action == "k8s:write", a.Action == "k8s:exec",
		a.Action == "k8s:secrets" && !slices.Contains([]string{"get", "list", "watch"}, a.Facts.Verb):
		return g.spend(ctx, t, "changes", 1)
	}
	return nil
}

// spent counts what an open session does.
func (s *Session) spent(kind string, n int64) error {
	if s.task == nil || n == 0 {
		return nil
	}
	return s.g.spend(s.Ctx, s.task, kind, n)
}

// pgChanges reads from the answer of PostgreSQL how much a statement changed.
// A COPY to the client changes nothing.
func pgChanges(tag string, out bool) int64 {
	word, rest, _ := strings.Cut(tag, " ")
	switch word {
	case "INSERT", "UPDATE", "DELETE", "MERGE", "COPY":
		if out {
			return 0
		}
		n, err := strconv.ParseInt(rest[strings.LastIndexByte(rest, ' ')+1:], 10, 64)
		if err != nil {
			return 1
		}
		return n
	case "SELECT", "SHOW", "SET", "RESET", "BEGIN", "START", "COMMIT", "ROLLBACK", "SAVEPOINT", "RELEASE", "FETCH", "MOVE", "DECLARE", "CLOSE", "EXPLAIN",
		"PREPARE", "DEALLOCATE", "DISCARD", "LISTEN", "UNLISTEN", "LOCK", "VALUES", "TABLE", "":
		return 0
	}
	return 1 // it changes what the database consists of
}
