package gateway

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/adamdekan/lockdown/internal/netx"
	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
	"github.com/go-sql-driver/mysql"
)

// myAdmin connects with the vaulted credential, for account management only.
type myAdmin struct {
	*sql.Conn
	db      *sql.DB
	version string // as the server prints it
	host    string // where the server sees this gateway
	account string // the account in use, quoted
}

func (a *myAdmin) Close() { a.Conn.Close(); a.db.Close() }

func (a *myAdmin) exec(ctx context.Context, q string) error {
	_, err := a.ExecContext(ctx, q)
	return err
}

func (g *Gateway) myLogin(ctx context.Context, res *policy.Resource, f map[string]string) (*myAdmin, error) {
	host, _, err := net.SplitHostPort(res.Upstream)
	if err != nil {
		return nil, err
	}
	c := mysql.NewConfig()
	c.User, c.Passwd, c.Net, c.Addr = f["username"], f["password"], "tcp", res.Upstream
	c.DialFunc, c.Timeout, c.Logger = netx.Dial, 10*time.Second, nopLog{}
	if res.TLS.Mode == "verify" {
		if c.TLS, err = tlsConfig(res.TLS, host); err != nil {
			return nil, err
		}
	}
	cn, err := mysql.NewConnector(c)
	if err != nil {
		return nil, err
	}
	a := &myAdmin{db: sql.OpenDB(cn)}
	if a.Conn, err = a.db.Conn(ctx); err != nil {
		a.db.Close()
		return nil, err
	}
	var seen, me string
	if err := a.QueryRowContext(ctx, "SELECT VERSION(), USER(), CURRENT_USER()").Scan(&a.version, &seen, &me); err != nil {
		a.Close()
		return nil, err
	}
	a.host = seen[strings.LastIndexByte(seen, '@')+1:]
	i := strings.LastIndexByte(me, '@')
	a.account = myQuote(me[:i]) + "@" + myQuote(me[i+1:])
	return a, nil
}

type nopLog struct{}

func (nopLog) Print(...any) {}

func (g *Gateway) myAdmin(ctx context.Context, res *policy.Resource) (*myAdmin, error) {
	fs, err := g.candidates(res.Secret)
	if err != nil {
		return nil, err
	}
	for _, f := range fs {
		var a *myAdmin
		if a, err = g.myLogin(ctx, res, f); err == nil {
			g.mu.Lock()
			g.versions[res.Upstream] = a.version
			g.mu.Unlock()
			return a, nil
		}
	}
	return nil, err
}

func (g *Gateway) myTest(ctx context.Context, res *policy.Resource, f map[string]string) error {
	a, err := g.myLogin(ctx, res, f)
	if err == nil {
		a.Close()
	}
	return err
}

func (g *Gateway) mySetPassword(ctx context.Context, res *policy.Resource, old, next map[string]string) error {
	a, err := g.myLogin(ctx, res, old)
	if err != nil {
		return err
	}
	defer a.Close()
	return a.exec(ctx, "ALTER USER "+a.account+" "+myIdentified(a.version, next["password"]))
}

func myQuote(s string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `''`, "\x00", "").Replace(s) + "'"
}

func isMaria(version string) bool { return strings.Contains(strings.ToLower(version), "mariadb") }

// myIdentified sends the stored form of a password, so that the password
// itself never appears in a statement or in the server's log.
func myIdentified(version, password string) string {
	major, _ := strconv.Atoi(strings.SplitN(version, ".", 2)[0])
	if isMaria(version) || major < 8 {
		a := sha1.Sum([]byte(password))
		b := sha1.Sum(a[:])
		h := fmt.Sprintf("'*%X'", b)
		if isMaria(version) {
			return "IDENTIFIED VIA mysql_native_password USING " + h
		}
		return "IDENTIFIED WITH mysql_native_password AS " + h
	}
	salt := rand.Text()[:20]
	return "IDENTIFIED WITH caching_sha2_password AS '$A$005$" + salt + sha256Crypt(password, salt, 5000) + "'"
}

// sha256Crypt is the digest of SHA-crypt as MySQL stores it. MySQL uses all 20
// bytes of the salt, common libraries cut it at 16.
func sha256Crypt(password, salt string, rounds int) string {
	p, s := []byte(password), []byte(salt)
	sum := func(parts ...[]byte) []byte {
		h := sha256.New()
		for _, x := range parts {
			h.Write(x)
		}
		return h.Sum(nil)
	}
	fill := func(b []byte, n int) []byte {
		out := make([]byte, 0, n+len(b))
		for len(out) < n {
			out = append(out, b...)
		}
		return out[:n]
	}
	b := sum(p, s, p)
	a := append(append(append([]byte{}, p...), s...), fill(b, len(p))...)
	for i := len(p); i > 0; i >>= 1 {
		if i&1 != 0 {
			a = append(a, b...)
		} else {
			a = append(a, p...)
		}
	}
	d := sum(a)
	var dp, ds []byte
	for range p {
		dp = append(dp, p...)
	}
	for range 16 + int(d[0]) {
		ds = append(ds, s...)
	}
	P, S := fill(sum(dp), len(p)), fill(sum(ds), len(s))
	for i := range rounds {
		var x []byte
		if i&1 != 0 {
			x = append(x, P...)
		} else {
			x = append(x, d...)
		}
		if i%3 != 0 {
			x = append(x, S...)
		}
		if i%7 != 0 {
			x = append(x, P...)
		}
		if i&1 != 0 {
			x = append(x, d...)
		} else {
			x = append(x, P...)
		}
		d = sum(x)
	}
	const abc = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	var out []byte
	enc := func(x, y, z byte, n int) {
		for v := uint(x)<<16 | uint(y)<<8 | uint(z); n > 0; n-- {
			out = append(out, abc[v&63])
			v >>= 6
		}
	}
	for i, k := 0, [3]int{0, 10, 20}; i < 10; i++ {
		enc(d[k[0]], d[k[1]], d[k[2]], 4)
		k = [3]int{(k[2] + 1) % 30, (k[0] + 1) % 30, (k[1] + 1) % 30}
	}
	enc(0, d[31], d[30], 3)
	return string(out)
}

// myUser creates an account that exists for one session only. Its name carries
// the end time, because MySQL has no expiry for accounts.
func (g *Gateway) myUser(ctx context.Context, res *policy.Resource, profile string, until time.Time) (user, pass string, err error) {
	a, err := g.myAdmin(ctx, res)
	if err != nil {
		return "", "", err
	}
	defer a.Close()
	a.sweep(ctx)
	user, pass = fmt.Sprintf("%s%s_%x", rolePrefix, trust.NewID(), until.Unix()), randomPassword()
	acc := myQuote(user) + "@" + myQuote(a.host)
	if err := a.exec(ctx, "CREATE USER "+acc+" "+myIdentified(a.version, pass)+" WITH MAX_USER_CONNECTIONS 2"); err != nil {
		return "", "", fmt.Errorf("create session account: %w", err)
	}
	for _, gr := range res.Profiles[profile].Grants {
		if err := a.exec(ctx, strings.ReplaceAll(gr, "{{role}}", acc)); err != nil {
			a.drop(context.WithoutCancel(ctx), user, a.host)
			return "", "", fmt.Errorf("create session account: %w", err)
		}
	}
	return user, pass, nil
}

// drop ends what the account still runs and removes it. An account that can't
// be removed, for example because it owns a view, stays locked and without rights.
func (a *myAdmin) drop(ctx context.Context, user, host string) error {
	acc := myQuote(user) + "@" + myQuote(host)
	// Locked first: the person may have set a password of their own.
	a.exec(ctx, "ALTER USER "+acc+" ACCOUNT LOCK")
	rows, err := a.QueryContext(ctx, "SELECT id FROM information_schema.processlist WHERE user = ?", user)
	if err == nil {
		var ids []int64
		for rows.Next() {
			var id int64
			if rows.Scan(&id) == nil {
				ids = append(ids, id)
			}
		}
		rows.Close()
		for _, id := range ids {
			a.exec(ctx, fmt.Sprintf("KILL %d", id))
		}
	}
	if err = a.exec(ctx, "DROP USER "+acc); err != nil {
		// What it leaves behind runs with its rights, so it keeps none.
		if e := a.exec(ctx, "REVOKE ALL PRIVILEGES, GRANT OPTION FROM "+acc); e != nil {
			return errors.Join(err, e)
		}
	}
	return err
}

func (g *Gateway) myDropUser(res *policy.Resource, user string) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	a, err := g.myAdmin(ctx, res)
	if err == nil {
		defer a.Close()
		err = a.drop(ctx, user, a.host)
	}
	if err != nil {
		g.Log.Warn("session account left behind, it will be swept", "account", user, "err", err)
	}
}

// sweep removes accounts that a crashed gateway could not drop. Nobody knows
// their passwords any more.
func (a *myAdmin) sweep(ctx context.Context) {
	rows, err := a.QueryContext(ctx, `SELECT user, host FROM mysql.user WHERE user LIKE 'ld\_%'`)
	if err != nil {
		return
	}
	var old [][2]string
	for rows.Next() {
		var u, h string
		if rows.Scan(&u, &h) != nil {
			continue
		}
		if t, err := strconv.ParseInt(u[strings.LastIndexByte(u, '_')+1:], 16, 64); err == nil && len(u) == 28 && time.Now().Unix() > t {
			old = append(old, [2]string{u, h})
		}
	}
	rows.Close()
	for _, x := range old {
		a.drop(ctx, x[0], x[1])
	}
}

// The wire protocol.

const (
	capMySQL        = 1 << 0 // set, so a MariaDB client does not look for extensions
	capWithDB       = 1 << 3
	cap41           = 1 << 9
	capSSL          = 1 << 11
	capSecure       = 1 << 15
	capPluginAuth   = 1 << 19
	capAttrs        = 1 << 20
	capLenencAuth   = 1 << 21
	capSessionTrack = 1 << 23

	// What the gateway relays. Left out on purpose: compression (it hides the
	// content from the recording), LOCAL INFILE (it lets a server read files
	// of the client) and newer framing that the parser below does not know.
	capRelay = capMySQL | 1<<1 | 1<<2 | capWithDB | 1<<4 | 1<<6 | 1<<8 | cap41 | 1<<10 | 1<<13 | capSecure |
		1<<16 | 1<<17 | 1<<18 | capPluginAuth | capAttrs | capLenencAuth | capSessionTrack

	statusMore   = 0x0008
	statusCursor = 0x0040

	maxChunk = 1<<24 - 1
)

type myConn struct {
	c    net.Conn
	r    *bufio.Reader
	w    *bufio.Writer
	seq  byte
	most int // longest packet to accept, 0 for any
}

func newMyConn(c net.Conn) *myConn {
	return &myConn{c: c, r: bufio.NewReaderSize(c, 32<<10), w: bufio.NewWriterSize(c, 32<<10)}
}

func (m *myConn) read() ([]byte, error) {
	var h [4]byte
	if _, err := io.ReadFull(m.r, h[:]); err != nil {
		return nil, err
	}
	m.seq = h[3] + 1
	n := int(h[0]) | int(h[1])<<8 | int(h[2])<<16
	if m.most > 0 && n > m.most {
		return nil, errors.New("the message is too long")
	}
	b := make([]byte, n)
	_, err := io.ReadFull(m.r, b)
	return b, err
}

func (m *myConn) write(b []byte) error {
	m.w.Write([]byte{byte(len(b)), byte(len(b) >> 8), byte(len(b) >> 16), m.seq})
	m.seq++
	_, err := m.w.Write(b)
	return err
}

func (m *myConn) send(b []byte) error {
	if err := m.write(b); err != nil {
		return err
	}
	return m.w.Flush()
}

func myErr(code uint16, state, msg string) []byte {
	return append([]byte{0xff, byte(code), byte(code >> 8), '#'}, state+"lockdown: "+msg...)
}

func lenenc(b []byte) (v uint64, rest []byte, ok bool) {
	if len(b) == 0 {
		return 0, nil, false
	}
	n := map[byte]int{0xfc: 2, 0xfd: 3, 0xfe: 8}[b[0]]
	if n == 0 {
		return uint64(b[0]), b[1:], b[0] < 0xfb
	}
	if len(b) < 1+n {
		return 0, nil, false
	}
	for i := n; i > 0; i-- {
		v = v<<8 | uint64(b[i])
	}
	return v, b[1+n:], true
}

func cstr(b []byte) (string, []byte, bool) {
	for i, c := range b {
		if c == 0 {
			return string(b[:i]), b[i+1:], true
		}
	}
	return "", nil, false
}

type myGreeting struct {
	version, plugin string
	thread          uint32
	caps            uint32
	charset         byte
	salt            []byte
}

func (h *myGreeting) encode() []byte {
	b := append([]byte{10}, h.version+"\x00"...)
	b = binary.LittleEndian.AppendUint32(b, h.thread)
	b = append(append(b, h.salt[:8]...), 0)
	b = binary.LittleEndian.AppendUint16(b, uint16(h.caps))
	b = append(b, h.charset, 2, 0)
	b = binary.LittleEndian.AppendUint16(b, uint16(h.caps>>16))
	b = append(append(b, 21), make([]byte, 10)...)
	b = append(append(b, h.salt[8:20]...), 0)
	return append(b, h.plugin+"\x00"...)
}

func parseGreeting(b []byte) (*myGreeting, error) {
	bad := errors.New("unexpected greeting from the database")
	if len(b) > 3 && b[0] == 0xff {
		return nil, errors.New(string(b[3:]))
	}
	if len(b) == 0 || b[0] != 10 {
		return nil, bad
	}
	h := &myGreeting{}
	var ok bool
	if h.version, b, ok = cstr(b[1:]); !ok || len(b) < 31 {
		return nil, bad
	}
	h.thread, h.salt = binary.LittleEndian.Uint32(b), append([]byte{}, b[4:12]...)
	h.caps, h.charset = uint32(binary.LittleEndian.Uint16(b[13:]))|uint32(binary.LittleEndian.Uint16(b[18:]))<<16, b[15]
	n := max(12, int(b[20])-9)
	if b = b[31:]; len(b) < n {
		return nil, bad
	}
	h.salt = append(h.salt, b[:n]...)
	if h.caps&capPluginAuth != 0 {
		b = b[n:]
		if len(b) > 0 && b[0] == 0 {
			b = b[1:]
		}
		h.plugin = strings.TrimRight(string(b), "\x00")
	}
	return h, nil
}

type myHello struct {
	caps      uint32
	charset   byte
	user, db  string
	plugin    string
	attrs     []byte // as sent, with its length
	hasPasswd bool
}

func parseHello(b []byte) (*myHello, error) {
	bad := errors.New("unexpected sign-in message")
	if len(b) < 32 {
		return nil, bad
	}
	h := &myHello{caps: binary.LittleEndian.Uint32(b), charset: b[8]}
	if h.caps&cap41 == 0 {
		return nil, errors.New("this client is too old")
	}
	if h.caps&capSSL != 0 {
		return nil, errors.New("turn TLS off in the client, the network already encrypts this connection end to end")
	}
	var ok bool
	if h.user, b, ok = cstr(b[32:]); !ok {
		return nil, bad
	}
	var n uint64
	switch {
	case h.caps&capLenencAuth != 0:
		n, b, ok = lenenc(b)
	case len(b) > 0:
		n, b = uint64(b[0]), b[1:]
	default:
		ok = false
	}
	if !ok || n > uint64(len(b)) {
		return nil, bad
	}
	h.hasPasswd, b = n > 1, b[n:] // without a password some clients send one zero byte
	if h.caps&capWithDB != 0 && len(b) > 0 {
		if h.db, b, ok = cstr(b); !ok {
			return nil, bad
		}
	}
	if h.caps&capPluginAuth != 0 && len(b) > 0 {
		if h.plugin, b, ok = cstr(b); !ok {
			return nil, bad
		}
	}
	if h.caps&capAttrs != 0 {
		if n, rest, ok := lenenc(b); ok && n <= uint64(len(rest)) {
			h.attrs = b[:len(b)-len(rest)+int(n)]
		}
	}
	return h, nil
}

func myScramble(plugin, pass string, salt []byte) []byte {
	xor := func(a, b []byte) []byte {
		for i := range a {
			a[i] ^= b[i]
		}
		return a
	}
	switch plugin {
	case "mysql_native_password":
		a := sha1.Sum([]byte(pass))
		b := sha1.Sum(a[:])
		c := sha1.Sum(append(append([]byte{}, salt[:20]...), b[:]...))
		return xor(a[:], c[:])
	case "caching_sha2_password":
		a := sha256.Sum256([]byte(pass))
		b := sha256.Sum256(a[:])
		c := sha256.Sum256(append(b[:], salt[:20]...))
		return xor(a[:], c[:])
	}
	return nil
}

// myConnect signs in to the database with what the client negotiated and leaves
// the connection ready for commands.
func myConnect(ctx context.Context, res *policy.Resource, user, pass string, cl *myHello) (*myConn, uint32, error) {
	c, err := netx.Dial(ctx, "tcp", res.Upstream)
	if err != nil {
		return nil, 0, err
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	m, id, err := mySignIn(ctx, c, res, user, pass, cl)
	if err != nil {
		c.Close()
		return nil, 0, err
	}
	m.c.SetDeadline(time.Time{})
	return m, id, nil
}

func mySignIn(ctx context.Context, c net.Conn, res *policy.Resource, user, pass string, cl *myHello) (*myConn, uint32, error) {
	m := newMyConn(c)
	b, err := m.read()
	if err != nil {
		return nil, 0, err
	}
	g, err := parseGreeting(b)
	if err != nil {
		return nil, 0, err
	}
	caps := cl.caps&g.caps&capRelay | capMySQL | cap41 | capSecure | capPluginAuth | capWithDB
	caps &^= capLenencAuth
	if cl.attrs == nil {
		caps &^= capAttrs
	}
	head := func(caps uint32) []byte {
		b := binary.LittleEndian.AppendUint32(nil, caps)
		b = binary.LittleEndian.AppendUint32(b, 1<<24)
		return append(append(b, cl.charset), make([]byte, 23)...)
	}
	if res.TLS.Mode == "verify" {
		if g.caps&capSSL == 0 {
			return nil, 0, errors.New("the database does not offer TLS")
		}
		host, _, _ := net.SplitHostPort(res.Upstream)
		tc, err := tlsConfig(res.TLS, host)
		if err != nil {
			return nil, 0, err
		}
		caps |= capSSL
		if err := m.send(head(caps)); err != nil {
			return nil, 0, err
		}
		t := tls.Client(c, tc)
		if err := t.HandshakeContext(ctx); err != nil {
			return nil, 0, err
		}
		seq := m.seq
		m = newMyConn(t)
		m.seq = seq
	}
	plugin, salt := g.plugin, g.salt
	if myScramble(plugin, pass, salt) == nil {
		plugin = "mysql_native_password"
	}
	auth := myScramble(plugin, pass, salt)
	b = append(head(caps), user+"\x00"...)
	b = append(append(b, byte(len(auth))), auth...)
	b = append(b, res.Database+"\x00"+plugin+"\x00"...)
	if caps&capAttrs != 0 {
		b = append(b, cl.attrs...)
	}
	if err := m.send(b); err != nil {
		return nil, 0, err
	}
	for {
		b, err := m.read()
		if err != nil {
			return nil, 0, err
		}
		switch {
		case len(b) == 0:
			return nil, 0, errors.New("empty answer")
		case b[0] == 0x00:
			return m, g.thread, nil
		case b[0] == 0xff:
			return nil, 0, errors.New(string(b[min(3, len(b)):]))
		case b[0] == 0xfe:
			var ok bool
			if plugin, b, ok = cstr(b[1:]); !ok || len(b) < 20 {
				return nil, 0, errors.New("the database asks for an unknown way to sign in")
			}
			salt = b[:20]
			if auth = myScramble(plugin, pass, salt); auth == nil {
				return nil, 0, fmt.Errorf("the database asks for %s, which is not supported", plugin)
			}
			err = m.send(auth)
		case b[0] == 0x01 && len(b) == 2 && b[1] == 3: // the server knows the password already
		case b[0] == 0x01 && len(b) == 2 && b[1] == 4: // it needs the password itself
			if _, ok := m.c.(*tls.Conn); ok {
				err = m.send([]byte(pass + "\x00"))
				break
			}
			if err = m.send([]byte{2}); err != nil {
				break
			}
			if b, err = m.read(); err != nil {
				break
			}
			p, _ := pem.Decode(b[1:])
			if p == nil {
				return nil, 0, errors.New("the database sent no public key")
			}
			k, e := x509.ParsePKIXPublicKey(p.Bytes)
			pk, ok := k.(*rsa.PublicKey)
			if e != nil || !ok {
				return nil, 0, errors.New("the database sent no usable public key")
			}
			x := []byte(pass + "\x00")
			for i := range x {
				x[i] ^= salt[i%20]
			}
			if x, err = rsa.EncryptOAEP(sha1.New(), rand.Reader, pk, x, nil); err == nil {
				err = m.send(x)
			}
		default:
			return nil, 0, errors.New("unexpected answer during sign-in")
		}
		if err != nil {
			return nil, 0, err
		}
	}
}

// Collations of big5, sjis, gbk, cp932 and gb18030. In these a backslash or a
// quote can be the second half of a letter.
var myOddCharsets = []byte{1, 84, 13, 88, 28, 87, 95, 96, 248, 249, 250}

type myKill struct {
	node string
	kill func(whole bool)
}

var killRE = regexp.MustCompile(`(?is)^\s*KILL\s+(?:HARD\s+|SOFT\s+)?(QUERY\s+|CONNECTION\s+)?(\d+)\s*;?\s*$`)

func (g *Gateway) serveMySQL(ctx context.Context, c net.Conn, n *trust.Node, name string) {
	cl := newMyConn(c)
	refuse := func(code uint16, state, msg string) { cl.send(myErr(code, state, msg)) }
	res := g.Ledger.State().Policy.Resource(name)
	if res == nil {
		return
	}
	c.SetDeadline(time.Now().Add(20 * time.Second))
	g.mu.Lock()
	version := g.versions[res.Upstream]
	g.mu.Unlock()
	if version == "" {
		a, err := g.myAdmin(ctx, res)
		if err != nil {
			g.Log.Warn("mysql upstream", "resource", name, "err", err)
			// Before the greeting an error has no SQL state.
			cl.send(append([]byte{0xff, 0xd3, 0x07}, "lockdown: the database cannot be reached or refused the gateway"...))
			return
		}
		version = a.version
		a.Close()
	}
	var rb [24]byte
	rand.Read(rb[:])
	hi := &myGreeting{version: version, plugin: "caching_sha2_password", caps: capRelay, charset: 45, salt: rb[4:], thread: binary.LittleEndian.Uint32(rb[:]) & 0x7fffffff}
	for i := range hi.salt {
		hi.salt[i] = hi.salt[i]&0x3f + 0x21
	}
	if isMaria(version) {
		hi.plugin = "mysql_native_password"
	}
	if cl.send(hi.encode()) != nil {
		return
	}
	cl.most = 64 << 10 // nobody has been let in yet
	b, err := cl.read()
	cl.most = 0
	if err != nil {
		return
	}
	h, err := parseHello(b)
	if err != nil {
		refuse(1043, "08S01", err.Error())
		return
	}
	if _, ok := res.Profiles[h.user]; !ok {
		var ps []string
		for p := range res.Profiles {
			ps = append(ps, p)
		}
		refuse(1045, "28000", "connect with one of these profiles as user name: "+strings.Join(ps, ", "))
		return
	}
	if h.db != "" && h.db != res.Database {
		refuse(1044, "42000", "this resource starts in the database "+res.Database)
		return
	}
	a := &Access{Node: n, Resource: name, Action: "db:" + h.user, Summary: "database session on " + res.Database + " with profile " + h.user}
	welcome := func() error {
		if h.plugin == "caching_sha2_password" && h.hasPasswd {
			cl.write([]byte{1, 3})
		}
		return cl.send(myOK)
	}
	if g.byStatement(a) {
		if slices.Contains(myOddCharsets, h.charset) {
			refuse(1115, "42000", "in the character set of this client a statement can read differently than what an approver sees. Set it to utf8mb4")
			return
		}
		if c.SetDeadline(time.Time{}); welcome() == nil {
			g.myStatements(ctx, cl, n, res, h, hi.thread)
		}
		return
	}
	s, z, err := g.open(ctx, a, map[string]any{"type": "mysql", "database": res.Database, "profile": h.user, "timestamp": time.Now().Unix()})
	if err != nil {
		refuse(1045, "28000", err.Error())
		return
	}
	defer s.End("closed")
	res = z.res
	user, pass, err := g.myUser(s.Ctx, res, h.user, time.Now().Add(s.max))
	if err != nil {
		g.Log.Warn("mysql upstream", "resource", name, "err", err)
		refuse(2003, "HY000", "the database cannot be reached or refused the gateway")
		s.End("upstream failed: " + err.Error())
		return
	}
	s.Note("db_role", user)
	defer g.myDropUser(res, user)
	up, thread, err := myConnect(s.Ctx, res, user, pass, h)
	if err != nil {
		refuse(2003, "HY000", "the database refused the session account")
		s.End("upstream failed: " + err.Error())
		return
	}
	defer up.c.Close()
	c.SetDeadline(time.Time{})

	defer g.myKillable(n, res, thread, hi.thread)()

	if welcome() != nil {
		return
	}
	defer context.AfterFunc(s.Ctx, func() {
		c.SetReadDeadline(time.Now())
		c.SetWriteDeadline(time.Now().Add(time.Second))
		up.c.SetDeadline(time.Now())
	})()
	r := &myRelay{g: g, s: s, res: res, node: n, name: name, cl: cl, up: up, prepared: map[uint32]myStmt{}, long: map[uint32]*bulk{}}
	err = r.run()
	why := "closed"
	var lim myStop
	if s.Ctx.Err() != nil {
		why = s.Reason()
	} else if errors.As(err, &lim) {
		why = string(lim)
	}
	if why != "closed" && !r.torn {
		c.SetWriteDeadline(time.Now().Add(2 * time.Second))
		refuse(1053, "08S01", "session ended: "+why)
		// Read what is still on its way, or the client may never see the reason.
		c.SetReadDeadline(time.Now().Add(time.Second))
		io.CopyN(io.Discard, cl.r, 64<<20)
	}
	s.Note("rows", fmt.Sprint(r.rows))
	s.Note("statements", fmt.Sprint(r.stmts))
	s.End(why)
}

var myOK = []byte{0, 0, 0, 2, 0, 0, 0}

type myStop string

func (e myStop) Error() string { return string(e) }

// myStmt is a prepared statement.
type myStmt struct {
	text      string // the start of it
	defines   int64
	returning bool
}

const (
	maxPrepared     = 4096
	statusNoEscapes = 0x200
)

// myRelay passes commands one at a time and follows every answer to its end.
type myRelay struct {
	g           *Gateway
	s           *Session
	res         *policy.Resource
	node        *trust.Node
	name        string
	cl, up      *myConn
	prepared    map[uint32]myStmt
	runs        myStmt // what is executed now
	long        map[uint32]*bulk
	rows, stmts int64
	over        error
	torn        bool // a packet to the client is incomplete
}

func (r *myRelay) run() error {
	for {
		r.cl.seq = 0
		b, err := r.cl.read()
		if err != nil {
			return err
		}
		if len(b) == 0 {
			return errors.New("empty command")
		}
		cmd, text := b[0], ""
		switch cmd {
		case 1: // quit
			return nil
		case 3, 22: // query, prepare
			if len(b) == maxChunk {
				return myStop("statements over 16 MB are not supported")
			}
			if cmd == 22 && len(r.prepared) >= maxPrepared {
				if err := r.cl.send(myErr(1461, "42000", fmt.Sprintf("more than %d prepared statements at once", maxPrepared))); err != nil {
					return err
				}
				continue
			}
			text = string(b[1:])
			if err := r.s.countable(text, true); err != nil {
				return myStop(err.Error())
			}
			if done, err := r.intercept(text); err != nil {
				return err
			} else if done {
				continue
			}
		case 23: // execute
			if len(b) >= 5 {
				r.runs = r.prepared[binary.LittleEndian.Uint32(b[1:])]
				text = executes + r.runs.text
				if d := r.long[binary.LittleEndian.Uint32(b[1:])]; d != nil {
					d.end()
				}
				if len(b) > 10 {
					text += "\n-- values: " + recordValues([][]byte{b[10:]})
				}
			}
		case 24: // a long value in parts
			if len(b) >= 7 {
				id := binary.LittleEndian.Uint32(b[1:])
				if r.long[id] == nil && r.prepared[id].text != "" {
					r.long[id] = &bulk{rec: r.s.Rec}
				}
				if d := r.long[id]; d != nil {
					d.add(b[7:])
				}
			}
		case 12: // process kill
			if len(b) == 5 && r.kill(fmt.Sprint(binary.LittleEndian.Uint32(b[1:])), true) {
				if err := r.cl.send(myOK); err != nil {
					return err
				}
				continue
			}
		case 2, 4, 9, 14, 25, 26, 27, 28, 31:
		default: // change user, replication, shutdown and whatever comes next
			if err := r.cl.send(myErr(1047, "08S01", fmt.Sprintf("command %d is not allowed through this gateway", cmd))); err != nil {
				return err
			}
			continue
		}
		if text != "" {
			if r.stmts++; r.stmts > 1 { // opening the session was the first call
				if err := r.s.spent("calls", 1); err != nil {
					return myStop(err.Error())
				}
			}
			r.s.Rec.Add("q", text)
			if !r.g.rateOK(r.res, r.node) {
				return myStop("rate limit reached")
			}
		}
		if cmd == 25 && len(b) == 5 {
			delete(r.prepared, binary.LittleEndian.Uint32(b[1:]))
			delete(r.long, binary.LittleEndian.Uint32(b[1:]))
		}
		r.up.seq = 0
		for {
			if err := r.up.write(b); err != nil {
				return err
			}
			if len(b) < maxChunk {
				break
			}
			if b, err = r.cl.read(); err != nil {
				return err
			}
		}
		if err := r.up.w.Flush(); err != nil {
			return err
		}
		if err := r.answer(cmd, text); err != nil {
			return err
		}
		if err := r.flush(); err != nil {
			return err
		}
		if r.over != nil {
			return myStop(r.over.Error())
		}
	}
}

// intercept handles KILL for a thread number the gateway gave out. The client
// sends it over a second connection when somebody presses Ctrl-C.
func (r *myRelay) intercept(q string) (bool, error) {
	m := killRE.FindStringSubmatch(q)
	if m == nil || !r.kill(m[2], !strings.HasPrefix(strings.ToUpper(m[1]), "QUERY")) {
		return false, nil
	}
	r.s.Rec.Add("q", q)
	return true, r.cl.send(myOK)
}

func (r *myRelay) kill(id string, whole bool) bool {
	r.g.mu.Lock()
	k, ok := r.g.kills[r.name+"/"+id]
	r.g.mu.Unlock()
	if !ok || k.node != r.node.ID {
		return false
	}
	k.kill(whole)
	return true
}

func (r *myRelay) flush() error {
	err := r.cl.w.Flush()
	r.torn = r.torn || err != nil
	return err
}

// next relays one packet to the client and returns its first part.
func (r *myRelay) next() ([]byte, error) {
	if r.up.r.Buffered() == 0 {
		if err := r.flush(); err != nil {
			return nil, err
		}
	}
	b, err := r.up.read()
	if err != nil {
		return nil, err
	}
	if len(b) > 0 && b[0] != 0xff && r.rows > r.res.Limits.Rows && r.res.Limits.Rows > 0 {
		return nil, myStop(fmt.Sprintf("row limit of %d reached", r.res.Limits.Rows))
	}
	first := b
	for {
		if err := r.cl.write(b); err != nil {
			r.torn = true
			return nil, err
		}
		if len(b) < maxChunk {
			return first, nil
		}
		if b, err = r.up.read(); err != nil {
			r.torn = true
			return nil, err
		}
	}
}

func isEOF(b []byte) bool { return len(b) < 9 && len(b) > 0 && b[0] == 0xfe }

func eofStatus(b []byte) uint16 {
	if len(b) < 5 {
		return 0
	}
	return binary.LittleEndian.Uint16(b[3:])
}

func (r *myRelay) failed(b []byte) bool {
	if len(b) < 3 || b[0] != 0xff {
		return false
	}
	msg := string(b[3:])
	if len(msg) > 6 && msg[0] == '#' {
		msg = msg[1:6] + " " + msg[6:]
	}
	r.s.Rec.Add("e", msg)
	return true
}

// skip relays definitions up to and with the EOF packet.
func (r *myRelay) skip() (status uint16, failed bool, err error) {
	for {
		b, err := r.next()
		if err != nil {
			return 0, false, err
		}
		if r.failed(b) {
			return 0, true, nil
		}
		if isEOF(b) {
			return eofStatus(b), false, nil
		}
	}
}

// data relays rows up to and with the EOF packet.
func (r *myRelay) data() (status uint16, failed bool, err error) {
	from := r.rows
	for {
		if r.up.r.Buffered() == 0 {
			if err := r.flush(); err != nil {
				return 0, false, err
			}
		}
		// Counted before it is relayed, so the row over the limit stays here.
		if p, err := r.up.r.Peek(5); err == nil {
			n := int(p[0]) | int(p[1])<<8 | int(p[2])<<16
			if !(p[4] == 0xff || p[4] == 0xfe && n < 9) || n == 0 {
				r.rows++
				if err := r.s.spent("rows", 1); err != nil {
					return 0, false, myStop(err.Error())
				}
			}
		}
		b, err := r.next()
		if err != nil {
			return 0, false, err
		}
		if r.failed(b) {
			return 0, true, nil
		}
		if isEOF(b) {
			r.s.Rec.Add("r", fmt.Sprintf("%d rows", r.rows-from))
			return eofStatus(b), false, nil
		}
	}
}

func (r *myRelay) answer(cmd byte, text string) error {
	switch cmd {
	case 24, 25: // long data, close: no answer
		return nil
	case 4: // field list
		_, _, err := r.skip()
		return err
	case 28: // fetch
		_, _, err := r.data()
		return err
	case 22:
		b, err := r.next()
		if err != nil || r.failed(b) {
			return err
		}
		if len(b) < 9 {
			return errors.New("unexpected answer")
		}
		// Its length could be 16 MB, and this stays for the whole session.
		r.prepared[binary.LittleEndian.Uint32(b[1:])] = myStmt{strings.Clone(text[:min(len(text), 4<<10)]), myDefines(text), myReturning(text)}
		for _, n := range []uint16{binary.LittleEndian.Uint16(b[7:]), binary.LittleEndian.Uint16(b[5:])} {
			if n > 0 {
				if _, _, err := r.skip(); err != nil {
					return err
				}
			}
		}
		return nil
	case 3, 23:
		q := r.runs
		if cmd == 3 {
			q = myStmt{defines: myDefines(text), returning: myReturning(text)}
		}
		for {
			b, err := r.next()
			if err != nil || r.failed(b) {
				return err
			}
			if len(b) == 0 {
				return errors.New("unexpected answer")
			}
			var status uint16
			switch b[0] {
			case 0x00:
				n, rest, _ := lenenc(b[1:])
				if _, rest, _ = lenenc(rest); len(rest) >= 2 {
					status = binary.LittleEndian.Uint16(rest)
				}
				r.s.Rec.Add("r", fmt.Sprintf("OK, %d rows changed", n))
				if err := r.s.spent("changes", max(int64(n), q.defines)); err != nil {
					r.over = err // it has happened, so the client gets its answer
				}
			case 0xfb:
				return errors.New("the database asked for a file of the client")
			default:
				var failed bool
				if status, failed, err = r.skip(); err != nil || failed {
					return err
				}
				if cmd == 23 && status&statusCursor != 0 {
					return nil // rows come with fetch
				}
				before := r.rows
				if status, failed, err = r.data(); err != nil || failed {
					return err
				}
				if n := r.rows - before; n > 0 && q.returning { // MariaDB
					if err := r.s.spent("changes", n); err != nil {
						r.over = err
					}
				}
			}
			if status&statusNoEscapes != 0 && r.s.counts() {
				r.over = errHidden // \' ends a text there, and not here
			}
			if status&statusMore == 0 {
				return nil
			}
		}
	default: // one packet
		b, err := r.next()
		if err == nil {
			r.failed(b)
		}
		return err
	}
}
