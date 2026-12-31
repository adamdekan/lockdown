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
	"hash"
	"net"
	"regexp"
	"slices"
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

// pgSessionRole matches names that this program made. Others are left alone.
var pgSessionRole = regexp.MustCompile(`^ld_[a-z2-7]{16}$`)

// maxMessage bounds one protocol message in either direction.
const maxMessage = 64 << 20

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
	// In one go, so that a distant database costs one round trip and not six.
	// The first error ends all of it, and closing the connection undoes it.
	if _, err := c.Exec(ctx, strings.Join(append(sql, "COMMIT"), "\n;")).ReadAll(); err != nil {
		return "", "", fmt.Errorf("create session role: %w", err)
	}
	return user, pass, nil
}

// pgOwner takes over what a session leaves behind. It can't log in and has no
// rights: a function or view runs with the rights of its owner, so an object
// that somebody plants must never end up with the gateway's own account.
const pgOwner = "lockdown_objects"

// pgDrop locks a session role at once, ends what it still runs, hands its
// objects over and removes it.
func pgDrop(ctx context.Context, c *pgconn.PgConn, user string) error {
	if !pgSessionRole.MatchString(user) {
		return fmt.Errorf("%q is not a session role", user)
	}
	u, owner := ident(user), ident(pgOwner)
	run := func(q string) ([][][]byte, error) {
		r, err := c.Exec(ctx, q).ReadAll()
		if err != nil || len(r) == 0 {
			return nil, err
		}
		return r[0].Rows, nil
	}
	// Whoever knows the search path can't make this connection run their code.
	// The person may have set a password of their own during the session.
	for _, q := range []string{"SET search_path = pg_catalog", "ALTER ROLE " + u + " NOLOGIN PASSWORD NULL",
		"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = '" + user + "'"} {
		if _, err := run(q); err != nil {
			return err
		}
	}
	owns, err := run("SELECT 1 FROM pg_shdepend WHERE refobjid = '" + user + "'::regrole AND deptype = 'o' LIMIT 1")
	if err != nil {
		return err
	}
	if len(owns) > 0 {
		if r, err := run("SELECT rolcanlogin OR rolsuper OR rolcreaterole OR rolbypassrls FROM pg_roles WHERE rolname = '" + pgOwner + "'"); err != nil {
			return err
		} else if len(r) == 0 {
			if _, err := run("CREATE ROLE " + owner + " NOLOGIN"); err != nil {
				return err
			}
		} else if string(r[0][0]) != "f" {
			return errors.New("the role " + pgOwner + " must not have any rights")
		}
		if _, err := run("GRANT " + owner + " TO CURRENT_USER"); err != nil {
			return err
		}
		// A view keeps working for those who may read the tables below it.
		// Servers before version 15 don't know this, the view fails there.
		views, err := run("SELECT oid::regclass::text FROM pg_class WHERE relkind = 'v' AND relowner = '" + user + "'::regrole")
		if err != nil {
			return err
		}
		for _, v := range views {
			run("ALTER VIEW " + string(v[0]) + " SET (security_invoker = true)")
		}
		// A function that ran with the rights of its owner could now reach what
		// other sessions left behind.
		fns, err := run("SELECT p.oid::regprocedure::text FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner WHERE p.prosecdef AND r.rolname IN ('" + user + "', '" + pgOwner + "')")
		if err != nil {
			return err
		}
		for _, x := range fns {
			run("ALTER ROUTINE " + string(x[0]) + " SECURITY INVOKER")
		}
		// Unless the gateway's account is a superuser, the new owner of a function
		// must be allowed to create in its schema.
		schemas, err := run("SELECT DISTINCT pronamespace::regnamespace::text FROM pg_proc WHERE proowner = '" + user + "'::regrole")
		if err != nil {
			return err
		}
		for _, x := range schemas {
			run("GRANT CREATE ON SCHEMA " + string(x[0]) + " TO " + owner)
		}
		_, err = run("REASSIGN OWNED BY " + u + " TO " + owner)
		for _, x := range schemas {
			run("REVOKE CREATE ON SCHEMA " + string(x[0]) + " FROM " + owner)
		}
		if err != nil {
			return err
		}
	}
	for _, q := range []string{"DROP OWNED BY " + u, "DROP ROLE " + u} {
		if _, err := run(q); err != nil {
			return err
		}
	}
	return nil
}

func (g *Gateway) pgDropRole(res *policy.Resource, user string) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	c, _, err := g.pgAdmin(ctx, res)
	if err == nil {
		defer c.Close(ctx)
		for range 5 { // a backend may need a moment to exit
			if err = pgDrop(ctx, c, user); err == nil {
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
	r, err := c.Exec(ctx, "SELECT rolname FROM pg_catalog.pg_roles WHERE rolname LIKE 'ld\\_%' AND rolvaliduntil < now()").ReadAll()
	if err != nil || len(r) == 0 {
		return
	}
	for _, row := range r[0].Rows {
		pgDrop(ctx, c, string(row[0]))
	}
	c.Exec(ctx, "RESET search_path").ReadAll() // the grants of a profile may rely on it
}

func pgFatal(b *pgproto3.Backend, code, msg string) {
	b.Send(&pgproto3.ErrorResponse{Severity: "FATAL", SeverityUnlocalized: "FATAL", Code: code, Message: "lockdown: " + msg})
	b.Flush()
}

func (g *Gateway) servePostgres(ctx context.Context, c net.Conn, n *trust.Node, name string) {
	be := pgproto3.NewBackend(c, c)
	be.SetMaxBodyLen(maxMessage)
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
	var kb [8]byte
	rand.Read(kb[:])
	pid, key := binary.BigEndian.Uint32(kb[:4])&0x7fffffff, kb[4:]
	if g.byStatement(a) {
		g.pgStatements(ctx, c, be, n, res, profile, pid, key)
		return
	}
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
	fe.SetMaxBodyLen(maxMessage)

	ck := uint64(pid)<<32 | uint64(keyOf(key))
	g.mu.Lock()
	g.cancels[ck] = cancelReq
	g.mu.Unlock()
	defer func() { g.mu.Lock(); delete(g.cancels, ck); g.mu.Unlock() }()

	// With a limit on changes the text of statements is read here, so the
	// database must read it the same way.
	odd := func(k, v string) error {
		if s.counts() && (k == "standard_conforming_strings" && v != "on" || k == "client_encoding" && !slices.Contains([]string{"UTF8", "LATIN1", "SQL_ASCII"}, v)) {
			return errHidden
		}
		return nil
	}
	be.Send(&pgproto3.AuthenticationOk{})
	for k, v := range hj.ParameterStatuses {
		if err := odd(k, v); err != nil {
			s.End(err.Error())
			pgFatal(be, "57P01", err.Error())
			return
		}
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
			data := bulk{rec: s.Rec}
			for {
				m, err := be.Receive()
				if err != nil {
					return err
				}
				runs := false
				switch m := m.(type) {
				case *pgproto3.Query:
					s.Rec.Add("q", m.String)
					if err := errors.Join(s.countable(m.String, false), s.spent("changes", pgDefines(m.String))); err != nil {
						return err
					}
					runs = true
				case *pgproto3.Parse:
					s.Rec.Add("q", m.Query)
					if err := errors.Join(s.countable(m.Query, false), s.spent("changes", pgDefines(m.Query))); err != nil {
						return err
					}
				case *pgproto3.Bind:
					if len(m.Parameters) > 0 {
						s.Rec.Add("q", "-- values: "+recordValues(m.Parameters))
					}
				case *pgproto3.Execute:
					if runs = true; s.counts() {
						m.MaxRows = 0 // a change that is fetched in parts reports no count
					}
				case *pgproto3.CopyData:
					data.add(m.Data)
				case *pgproto3.CopyDone, *pgproto3.CopyFail:
					data.end()
				case *pgproto3.FunctionCall:
					return errors.New("the function call protocol is off limits, it would leave no trace")
				case *pgproto3.Terminate:
					return nil
				}
				if runs {
					if stmts.Add(1) > 1 { // opening the session was the first call
						if err := s.spent("calls", 1); err != nil {
							return err
						}
					}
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
			out := false // rows of a COPY go to the client
			for {
				m, err := fe.Receive()
				if err != nil {
					return err
				}
				var over error
				switch m := m.(type) {
				case *pgproto3.CopyOutResponse:
					out = true
				case *pgproto3.DataRow, *pgproto3.CopyData:
					if k := rows.Add(1); res.Limits.Rows > 0 && k > res.Limits.Rows {
						return fmt.Errorf("row limit of %d reached", res.Limits.Rows)
					}
					if err := s.spent("rows", 1); err != nil {
						return err
					}
				case *pgproto3.CommandComplete:
					s.Rec.Add("r", string(m.CommandTag))
					over = s.spent("changes", pgChanges(string(m.CommandTag), out))
					out = false
				case *pgproto3.ErrorResponse:
					s.Rec.Add("e", m.Code+" "+m.Message)
				case *pgproto3.ParameterStatus:
					over = odd(m.Name, m.Value)
				}
				be.Send(m)
				if fe.ReadBufferLen() == 0 || over != nil {
					if err := be.Flush(); err != nil {
						return err
					}
				}
				if over != nil {
					return over // after the answer: it has happened
				}
			}
		}()
	}()
	err = <-done
	hj.Conn.SetDeadline(time.Now())
	why := "closed"
	if s.Ctx.Err() != nil {
		why = s.Reason()
	} else if err != nil && (errors.Is(err, errHidden) || strings.Contains(err.Error(), "limit")) {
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

// recordValues writes the values of a statement for the recording.
func recordValues(vs [][]byte) string {
	const each, all = 1 << 10, 16 << 10
	var b strings.Builder
	for i, v := range vs {
		if b.Len() > all {
			fmt.Fprintf(&b, ", and %d more", len(vs)-i)
			break
		}
		if i > 0 {
			b.WriteString(", ")
		}
		switch {
		case v == nil:
			b.WriteString("NULL")
		case len(v) > each:
			fmt.Fprintf(&b, "%q and %d more bytes", v[:each], len(v)-each)
		default:
			fmt.Fprintf(&b, "%q", v)
		}
	}
	return b.String()
}

// bulk records data that a client sends in bulk: the start of it, and size and
// hash of the whole.
type bulk struct {
	rec *Recorder
	n   int64
	sum hash.Hash
}

const bulkShown = 64 << 10

func (d *bulk) add(b []byte) {
	if d.sum == nil {
		d.sum = sha256.New()
	}
	if left := bulkShown - d.n; left > 0 {
		d.rec.Add("q", fmt.Sprintf("-- data: %q", b[:min(left, int64(len(b)))]))
	}
	d.n += int64(len(b))
	d.sum.Write(b)
}

func (d *bulk) end() {
	if d.sum != nil {
		d.rec.Add("q", fmt.Sprintf("-- data ends: %d bytes, sha256 %x", d.n, d.sum.Sum(nil)))
	}
	d.n, d.sum = 0, nil
}

func keyOf(b []byte) uint32 {
	h := sha256.Sum256(b)
	return binary.BigEndian.Uint32(h[:])
}
