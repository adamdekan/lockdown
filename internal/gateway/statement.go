package gateway

import (
	"context"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
	"github.com/jackc/pgx/v5/pgproto3"
)

// Where a database asks for an approval of every single call, a person approves
// one exact statement. It runs alone, on a connection and with a role of its
// own: anything that ran before it could give it another meaning, such as a
// search path, a temporary table or a prepared name.

// byStatement tells whether this access works one statement at a time.
func (g *Gateway) byStatement(a *Access) bool {
	z, err := g.authorize(a)
	return err == nil && z.v.Outcome == policy.NeedsApproval && z.res.Approval.PerRequest
}

// statement describes one statement to policies, approvers and the log.
func statement(n *trust.Node, res *policy.Resource, profile, sql string) *Access {
	a := &Access{Node: n, Resource: res.Name, Action: "db:" + profile}
	a.exact("sql", res.Database, profile, sql)
	a.describe(fmt.Sprintf("on %s with profile %s:\n%s", res.Database, profile, sql))
	return a
}

const oneByOne = "every statement needs an approval of its own here"

// pgStatements talks to a client that has just named itself.
func (g *Gateway) pgStatements(ctx context.Context, c net.Conn, be *pgproto3.Backend, n *trust.Node, res *policy.Resource, profile string, pid uint32, key []byte) {
	adm, _, err := g.pgAdmin(ctx, res)
	if err != nil {
		g.Log.Warn("postgres upstream", "resource", res.Name, "err", err)
		pgFatal(be, "08001", "the database cannot be reached or refused the gateway")
		return
	}
	be.SetMaxBodyLen(1 << 20) // nobody could approve more
	be.Send(&pgproto3.AuthenticationOk{})
	for _, k := range []string{"server_version", "server_encoding", "client_encoding", "DateStyle", "IntervalStyle", "TimeZone", "integer_datetimes", "standard_conforming_strings"} {
		if v := adm.ParameterStatus(k); v != "" {
			be.Send(&pgproto3.ParameterStatus{Name: k, Value: v})
		}
	}
	adm.Close(ctx)
	be.Send(&pgproto3.BackendKeyData{ProcessID: pid, SecretKey: key})
	ready := func() error {
		be.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
		return be.Flush()
	}
	refuse := func(code, msg string) {
		be.Send(&pgproto3.ErrorResponse{Severity: "ERROR", SeverityUnlocalized: "ERROR", Code: code, Message: "lockdown: " + msg})
	}
	if ready() != nil {
		return
	}
	skip := false // until the client's Sync
	for {
		c.SetReadDeadline(time.Now().Add(res.Limits.MaxSession.D()))
		m, err := be.Receive()
		if err != nil {
			return
		}
		switch m := m.(type) {
		case *pgproto3.Terminate:
			return
		case *pgproto3.Query:
			if strings.TrimSpace(m.String) == "" {
				be.Send(&pgproto3.EmptyQueryResponse{})
			} else if err := g.pgOne(ctx, c, be, n, res, profile, m.String, uint64(pid)<<32|uint64(keyOf(key)), refuse); err != nil {
				return
			}
			if ready() != nil {
				return
			}
		case *pgproto3.Sync:
			skip = false
			if ready() != nil {
				return
			}
		case *pgproto3.CopyData, *pgproto3.CopyDone, *pgproto3.CopyFail: // of a COPY that was refused
		default:
			if !skip {
				skip = true
				refuse("0A000", oneByOne+", so prepared statements don't work. Set your client to the simple query protocol")
				if be.Flush() != nil {
					return
				}
			}
		}
	}
}

// pgOne runs one approved statement. The error is for a client that is gone.
func (g *Gateway) pgOne(ctx context.Context, c net.Conn, be *pgproto3.Backend, n *trust.Node, res *policy.Resource, profile, sql string, ck uint64, refuse func(code, msg string)) error {
	a := statement(n, res, profile, sql)
	if err := g.uncounted(a, sql, false); err != nil {
		refuse("54000", err.Error())
		return nil
	}
	s, z, err := g.open(ctx, a, map[string]any{"type": "postgres", "database": res.Database, "profile": profile, "timestamp": time.Now().Unix()})
	if err != nil {
		refuse("28000", err.Error())
		return nil
	}
	defer s.End("closed")
	res = z.res
	fail := func(why string, err error) error {
		g.Log.Warn("postgres upstream", "resource", res.Name, "err", err)
		s.End("upstream failed: " + err.Error())
		refuse("08001", why)
		return nil
	}
	user, pass, err := g.pgRole(s.Ctx, res, profile, time.Now().Add(s.max))
	if err != nil {
		return fail("the database cannot be reached or refused the gateway", err)
	}
	s.Note("db_role", user)
	defer g.pgDropRole(res, user)
	up, err := pgConnect(s.Ctx, res, user, pass)
	if err != nil {
		return fail("the database refused the session role", err)
	}
	stop := func() {
		cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		up.CancelRequest(cctx)
	}
	hj, err := up.Hijack()
	if err != nil {
		return fail("the database refused the session role", err)
	}
	defer hj.Conn.Close()
	g.mu.Lock()
	g.cancels[ck] = stop
	g.mu.Unlock()
	defer func() { g.mu.Lock(); delete(g.cancels, ck); g.mu.Unlock() }()
	defer context.AfterFunc(s.Ctx, func() { hj.Conn.SetDeadline(time.Now()) })()

	fe := hj.Frontend
	fe.SetMaxBodyLen(maxMessage)
	s.Rec.Add("q", sql)
	fe.Send(&pgproto3.Query{String: sql})
	if err := fe.Flush(); err != nil {
		return fail("the connection to the database broke", err)
	}
	s.Note("statements", "1")
	var rows int64
	out := false // rows of a COPY go to the client
	s.spent("changes", pgDefines(sql))
	defer func() { s.Note("rows", fmt.Sprint(rows)) }()
	for {
		m, err := fe.Receive()
		if err != nil {
			why := "the connection to the database broke, the statement may have run"
			if s.Ctx.Err() != nil {
				why = "session ended: " + s.Reason()
			}
			refuse("57P01", why)
			return nil
		}
		switch m := m.(type) {
		case *pgproto3.ReadyForQuery:
			if m.TxStatus != 'I' {
				be.Send(&pgproto3.NoticeResponse{Severity: "WARNING", SeverityUnlocalized: "WARNING", Code: "25P01", Message: "lockdown: " + oneByOne + ", the open transaction was rolled back"})
			}
			return nil
		case *pgproto3.CopyInResponse, *pgproto3.CopyBothResponse:
			// Nobody has seen the data that would follow.
			fe.Send(&pgproto3.CopyFail{Message: "lockdown: data from the client isn't part of what was approved"})
			if err := fe.Flush(); err != nil {
				return fail("the connection to the database broke", err)
			}
			continue
		case *pgproto3.CopyOutResponse:
			out = true
		case *pgproto3.DataRow, *pgproto3.CopyData:
			if rows++; res.Limits.Rows > 0 && rows > res.Limits.Rows {
				why := fmt.Sprintf("row limit of %d reached", res.Limits.Rows)
				s.End(why)
				refuse("57P01", "session ended: "+why)
				return nil
			}
			if err := s.spent("rows", 1); err != nil {
				s.End(err.Error())
				refuse("57P01", "session ended: "+err.Error())
				return nil
			}
		case *pgproto3.CommandComplete:
			s.Rec.Add("r", string(m.CommandTag))
			s.spent("changes", pgChanges(string(m.CommandTag), out)) // the next one is refused
			out = false
		case *pgproto3.ErrorResponse:
			s.Rec.Add("e", m.Code+" "+m.Message)
		case *pgproto3.ParameterStatus:
			continue // it ends with this connection
		}
		be.Send(m)
		if fe.ReadBufferLen() == 0 {
			c.SetWriteDeadline(time.Now().Add(time.Minute))
			if err := be.Flush(); err != nil {
				return err
			}
		}
	}
}

// Clients of MySQL ask this on their own. It isn't worth anybody's time.
var myChatter = regexp.MustCompile(`(?is)^\s*select\s+(@@version_comment\s+limit\s+1|\$\$)\s*$`)

// myStatements talks to a client after its sign-in.
func (g *Gateway) myStatements(ctx context.Context, cl *myConn, n *trust.Node, res *policy.Resource, h *myHello, thread uint32) {
	cl.most = 1 << 20 // far more than an approver can be shown
	for {
		cl.c.SetReadDeadline(time.Now().Add(res.Limits.MaxSession.D()))
		cl.seq = 0
		b, err := cl.read()
		if err != nil || len(b) == 0 {
			return
		}
		switch b[0] {
		case 1:
			return
		case 14: // ping
			err = cl.send(myOK)
		case 2: // the database that is open already
			if string(b[1:]) == res.Database {
				err = cl.send(myOK)
			} else {
				err = cl.send(myErr(1044, "42000", "this resource offers only the database "+res.Database))
			}
		case 24, 25: // no answer
		case 3:
			if q := string(b[1:]); myChatter.MatchString(q) {
				err = cl.send(myErr(1235, "42000", oneByOne))
			} else {
				err = g.myOne(ctx, cl, n, res, h, q, thread)
			}
		default:
			err = cl.send(myErr(1235, "42000", oneByOne+", so prepared statements don't work"))
		}
		if err != nil {
			return
		}
	}
}

// myOne runs one approved statement. The error is for a client that is gone.
func (g *Gateway) myOne(ctx context.Context, cl *myConn, n *trust.Node, res *policy.Resource, h *myHello, q string, shown uint32) error {
	refuse := func(code uint16, state, msg string) error { return cl.send(myErr(code, state, msg)) }
	a := statement(n, res, h.user, q)
	if err := g.uncounted(a, q, true); err != nil {
		return refuse(1235, "42000", err.Error())
	}
	s, z, err := g.open(ctx, a, map[string]any{"type": "mysql", "database": res.Database, "profile": h.user, "timestamp": time.Now().Unix()})
	if err != nil {
		return refuse(1045, "28000", err.Error())
	}
	defer s.End("closed")
	res = z.res
	user, pass, err := g.myUser(s.Ctx, res, h.user, time.Now().Add(s.max))
	if err != nil {
		g.Log.Warn("mysql upstream", "resource", res.Name, "err", err)
		s.End("upstream failed: " + err.Error())
		return refuse(2003, "HY000", "the database cannot be reached or refused the gateway")
	}
	s.Note("db_role", user)
	defer g.myDropUser(res, user)
	up, thread, err := myConnect(s.Ctx, res, user, pass, h)
	if err != nil {
		s.End("upstream failed: " + err.Error())
		return refuse(2003, "HY000", "the database refused the session account")
	}
	defer up.c.Close()
	defer g.myKillable(n, res, thread, shown)()
	defer context.AfterFunc(s.Ctx, func() { up.c.SetDeadline(time.Now()) })()

	r := &myRelay{g: g, s: s, res: res, node: n, name: res.Name, cl: cl, up: up, prepared: map[uint32]myStmt{}, long: map[uint32]*bulk{}}
	s.Rec.Add("q", q)
	s.Note("statements", "1")
	defer func() { s.Note("rows", fmt.Sprint(r.rows)) }()
	up.seq = 0
	if err = up.send(append([]byte{3}, q...)); err == nil {
		if err = r.answer(3, q); err == nil {
			return r.flush()
		}
	}
	why := "the connection to the database broke, the statement may have run"
	var lim myStop
	if errors.As(err, &lim) {
		why = string(lim)
		s.End(why)
	} else if s.Ctx.Err() != nil {
		why = s.Reason()
	}
	if r.torn {
		return err
	}
	// Rows may be on their way already, so this connection can't go on.
	refuse(1053, "08S01", "session ended: "+why)
	return err
}

// myKillable lets the client's own KILL reach the connection at the database.
func (g *Gateway) myKillable(n *trust.Node, res *policy.Resource, thread, shown uint32) (done func()) {
	k := myKill{n.ID, func(whole bool) {
		kctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if a, err := g.myAdmin(kctx, res); err == nil {
			defer a.Close()
			a.exec(kctx, fmt.Sprintf("KILL %s%d", map[bool]string{false: "QUERY "}[whole], thread))
		}
	}}
	ids := []string{fmt.Sprintf("%s/%d", res.Name, shown), fmt.Sprintf("%s/%d", res.Name, thread)}
	g.mu.Lock()
	for _, id := range ids {
		g.kills[id] = k
	}
	g.mu.Unlock()
	return func() {
		g.mu.Lock()
		for _, id := range ids {
			delete(g.kills, id)
		}
		g.mu.Unlock()
	}
}
