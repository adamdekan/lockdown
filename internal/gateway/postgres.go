package gateway

import (
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"github.com/adamdekan/lockdown/internal/netx"
	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"
)

// scramVerifier precomputes what PostgreSQL stores, so that a password never
// appears in a statement or in the server's log.
func scramVerifier(password string) string {
	salt := make([]byte, 16)
	rand.Read(salt)
	const iter = 4096
	salted, err := pbkdf2.Key(sha256.New, password, salt, iter, 32)
	if err != nil {
		panic(err)
	}
	mac := func(m string) []byte { h := hmac.New(sha256.New, salted); h.Write([]byte(m)); return h.Sum(nil) }
	ck := sha256.Sum256(mac("Client Key"))
	e := base64.StdEncoding.EncodeToString
	return fmt.Sprintf("SCRAM-SHA-256$%d:%s$%s:%s", iter, e(salt), e(ck[:]), e(mac("Server Key")))
}

func pgConfig(res *policy.Resource, user, pass, db string) (*pgconn.Config, error) {
	host, port, err := net.SplitHostPort(res.Upstream)
	if err != nil {
		return nil, err
	}
	c, err := pgconn.ParseConfig("sslmode=disable host=" + host + " port=" + port)
	if err != nil {
		return nil, err
	}
	c.User, c.Password, c.Database, c.ConnectTimeout = user, pass, db, 10*time.Second
	c.DialFunc = netx.Dial
	c.Fallbacks = nil
	c.RuntimeParams = map[string]string{"application_name": "lockdown"}
	if res.TLS.Mode == "verify" {
		if c.TLSConfig, err = tlsConfig(res.TLS, host); err != nil {
			return nil, err
		}
	}
	return c, nil
}

func pgConnect(ctx context.Context, res *policy.Resource, user, pass string) (*pgconn.PgConn, error) {
	c, err := pgConfig(res, user, pass, res.Database)
	if err != nil {
		return nil, err
	}
	return pgconn.ConnectConfig(ctx, c)
}

// pgAdmin connects with the vaulted credential.
func (g *Gateway) pgAdmin(ctx context.Context, res *policy.Resource) (*pgconn.PgConn, string, error) {
	fs, err := g.candidates(res.Secret)
	if err != nil {
		return nil, "", err
	}
	var last error
	for _, f := range fs {
		c, err := pgConnect(ctx, res, f["username"], f["password"])
		if err == nil {
			return c, f["username"], nil
		}
		last = err
	}
	return nil, "", last
}

func (g *Gateway) pgTest(ctx context.Context, res *policy.Resource, f map[string]string) error {
	c, err := pgConnect(ctx, res, f["username"], f["password"])
	if err != nil {
		return err
	}
	return c.Close(ctx)
}

func (g *Gateway) pgSetPassword(ctx context.Context, res *policy.Resource, old, next map[string]string) error {
	c, err := pgConnect(ctx, res, old["username"], old["password"])
	if err != nil {
		return err
	}
	defer c.Close(ctx)
	_, err = c.Exec(ctx, fmt.Sprintf("ALTER ROLE %s PASSWORD '%s'", ident(old["username"]), scramVerifier(next["password"]))).ReadAll()
	return err
}

func ident(s string) string { return pgx.Identifier{s}.Sanitize() }

const rolePrefix = "ld_"

// pgRole creates a login role that exists for one session only.
func (g *Gateway) pgRole(ctx context.Context, res *policy.Resource, profile string, until time.Time) (user, pass string, err error) {
	c, _, err := g.pgAdmin(ctx, res)
	if err != nil {
		return "", "", err
	}
	defer c.Close(context.Background())
	g.pgSweep(ctx, c)
	user, pass = rolePrefix+trust.NewID(), randomPassword()
	sql := []string{"BEGIN", fmt.Sprintf("CREATE ROLE %s LOGIN NOCREATEDB NOCREATEROLE CONNECTION LIMIT 2 PASSWORD '%s' VALID UNTIL '%s'",
		ident(user), scramVerifier(pass), until.UTC().Format(time.RFC3339)),
		// Lets an admin role that is not a superuser clean up afterwards.
		"GRANT " + ident(user) + " TO CURRENT_USER"}
	for _, gr := range res.Profiles[profile].Grants {
		sql = append(sql, strings.ReplaceAll(gr, "{{role}}", ident(user)))
	}
	sql = append(sql, "COMMIT")
	for _, q := range sql {
		if _, err := c.Exec(ctx, q).ReadAll(); err != nil {
			return "", "", fmt.Errorf("create session role: %w", err)
		}
	}
	return user, pass, nil
}

func pgDrop(ctx context.Context, c *pgconn.PgConn, admin, user string) error {
	u := ident(user)
	for _, q := range []string{
		"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = '" + user + "'",
		"REASSIGN OWNED BY " + u + " TO " + ident(admin),
		"DROP OWNED BY " + u,
		"DROP ROLE " + u,
	} {
		if _, err := c.Exec(ctx, q).ReadAll(); err != nil {
			return err
		}
	}
	return nil
}

func (g *Gateway) pgDropRole(res *policy.Resource, user string) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	c, admin, err := g.pgAdmin(ctx, res)
	if err == nil {
		defer c.Close(ctx)
		for range 5 { // a backend may need a moment to exit
			if err = pgDrop(ctx, c, admin, user); err == nil {
				return
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	g.Log.Warn("session role left behind, it is expired and will be swept", "role", user, "err", err)
}

// pgSweep removes roles a crashed gateway could not drop. They are already
// useless: expired, and nobody knows the password.
func (g *Gateway) pgSweep(ctx context.Context, c *pgconn.PgConn) {
	r, err := c.Exec(ctx, "SELECT rolname, current_user FROM pg_roles WHERE rolname LIKE 'ld\\_%' AND rolvaliduntil < now()").ReadAll()
	if err != nil || len(r) == 0 {
		return
	}
	for _, row := range r[0].Rows {
		pgDrop(ctx, c, string(row[1]), string(row[0]))
	}
}

func pgFatal(b *pgproto3.Backend, code, msg string) {
	b.Send(&pgproto3.ErrorResponse{Severity: "FATAL", SeverityUnlocalized: "FATAL", Code: code, Message: "lockdown: " + msg})
	b.Flush()
}

func (g *Gateway) servePostgres(ctx context.Context, c net.Conn, n *trust.Node, name string) {
	be := pgproto3.NewBackend(c, c)
	c.SetDeadline(time.Now().Add(20 * time.Second))
	var start *pgproto3.StartupMessage
	for start == nil {
		m, err := be.ReceiveStartupMessage()
		if err != nil {
			return
		}
		switch m := m.(type) {
		case *pgproto3.SSLRequest, *pgproto3.GSSEncRequest:
			c.Write([]byte{'N'}) // the mesh already encrypts end to end
		case *pgproto3.CancelRequest:
			g.mu.Lock()
			f := g.cancels[uint64(m.ProcessID)<<32|uint64(keyOf(m.SecretKey))]
			g.mu.Unlock()
			if f != nil {
				f()
			}
			return
		case *pgproto3.StartupMessage:
			start = m
		}
	}
	c.SetDeadline(time.Time{})
	res := g.Ledger.State().Policy.Resource(name)
	profile := start.Parameters["user"]
	if res == nil {
		return
	}
	if _, ok := res.Profiles[profile]; !ok {
		var ps []string
		for p := range res.Profiles {
			ps = append(ps, p)
		}
		pgFatal(be, "28000", "connect with one of these profiles as user name: "+strings.Join(ps, ", "))
		return
	}
	if db := start.Parameters["database"]; db != "" && db != res.Database && db != profile {
		pgFatal(be, "3D000", "this resource offers only the database "+res.Database)
		return
	}
	a := &Access{Node: n, Resource: name, Action: "db:" + profile, Summary: "database session on " + res.Database + " with profile " + profile}
	s, z, err := g.open(ctx, a, map[string]any{"type": "postgres", "database": res.Database, "profile": profile, "timestamp": time.Now().Unix()})
	if err != nil {
		pgFatal(be, "28000", err.Error())
		return
	}
	defer s.End("closed")
	res = z.res
	user, pass, err := g.pgRole(s.Ctx, res, profile, time.Now().Add(s.max))
	if err != nil {
		g.Log.Warn("postgres upstream", "resource", name, "err", err)
		pgFatal(be, "08001", "the database cannot be reached or refused the gateway")
		s.End("upstream failed: " + err.Error())
		return
	}
	s.Note("db_role", user)
	defer g.pgDropRole(res, user)
	up, err := pgConnect(s.Ctx, res, user, pass)
	if err != nil {
		pgFatal(be, "08001", "the database refused the session role")
		s.End("upstream failed: " + err.Error())
		return
	}
	cancelReq := func() {
		cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		up.CancelRequest(cctx)
	}
	hj, err := up.Hijack()
	if err != nil {
		return
	}
	defer hj.Conn.Close()
	fe := hj.Frontend

	var kb [8]byte
	rand.Read(kb[:])
	pid, key := binary.BigEndian.Uint32(kb[:4])&0x7fffffff, kb[4:]
	ck := uint64(pid)<<32 | uint64(keyOf(key))
	g.mu.Lock()
	g.cancels[ck] = cancelReq
	g.mu.Unlock()
	defer func() { g.mu.Lock(); delete(g.cancels, ck); g.mu.Unlock() }()

	be.Send(&pgproto3.AuthenticationOk{})
	for k, v := range hj.ParameterStatuses {
		be.Send(&pgproto3.ParameterStatus{Name: k, Value: v})
	}
	be.Send(&pgproto3.BackendKeyData{ProcessID: pid, SecretKey: key})
	be.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
	if be.Flush() != nil {
		return
	}
	defer context.AfterFunc(s.Ctx, func() {
		c.SetDeadline(time.Now().Add(time.Second)) // unblocks both directions
		hj.Conn.SetDeadline(time.Now())
	})()

	var rows, stmts atomic.Int64
	done := make(chan error, 2)
	go func() {
		done <- func() error {
			for {
				m, err := be.Receive()
				if err != nil {
					return err
				}
				sql := ""
				switch m := m.(type) {
				case *pgproto3.Query:
					sql = m.String
				case *pgproto3.Parse:
					sql = m.Query
				case *pgproto3.Terminate:
					return nil
				}
				if sql != "" {
					stmts.Add(1)
					s.Rec.Add("q", sql)
					if !g.rateOK(res, n) {
						return errors.New("rate limit reached")
					}
				}
				fe.Send(m)
				if err := fe.Flush(); err != nil {
					return err
				}
			}
		}()
	}()
	go func() {
		done <- func() error {
			for {
				m, err := fe.Receive()
				if err != nil {
					return err
				}
				switch m := m.(type) {
				case *pgproto3.DataRow, *pgproto3.CopyData:
					if k := rows.Add(1); res.Limits.Rows > 0 && k > res.Limits.Rows {
						return fmt.Errorf("row limit of %d reached", res.Limits.Rows)
					}
				case *pgproto3.CommandComplete:
					s.Rec.Add("r", string(m.CommandTag))
				case *pgproto3.ErrorResponse:
					s.Rec.Add("e", m.Code+" "+m.Message)
				}
				be.Send(m)
				if fe.ReadBufferLen() == 0 {
					if err := be.Flush(); err != nil {
						return err
					}
				}
			}
		}()
	}()
	err = <-done
	hj.Conn.SetDeadline(time.Now())
	why := "closed"
	if s.Ctx.Err() != nil {
		why = s.Reason()
	} else if err != nil && (strings.Contains(err.Error(), "limit")) {
		why = err.Error()
	}
	if why != "closed" {
		c.SetWriteDeadline(time.Now().Add(2 * time.Second))
		c.SetReadDeadline(time.Now())
		select {
		case <-done:
		case <-time.After(time.Second):
		}
		pgFatal(be, "57P01", "session ended: "+why)
	}
	s.Note("rows", fmt.Sprint(rows.Load()))
	s.Note("statements", fmt.Sprint(stmts.Load()))
	s.End(why)
}

func keyOf(b []byte) uint32 {
	h := sha256.Sum256(b)
	return binary.BigEndian.Uint32(h[:])
}
