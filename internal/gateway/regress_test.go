package gateway

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/adamdekan/lockdown/internal/audit"
	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
)

// What the audits found stays fixed.

// fix is a whole gateway with a network of one administrator, one person and
// one agent.
type fix struct {
	g            *Gateway
	alice, agent *trust.Node
	put          func(kind string, v any, keys ...*trust.Key)
	admin        *trust.Key
	doc          *policy.Doc
	appr         *trust.Key
}

func fixture(t testing.TB, d *policy.Doc, secret map[string]string) *fix {
	id, _ := age.GenerateHybridIdentity()
	aud, _ := age.GenerateHybridIdentity()
	admin := trust.NewKey()
	env, _ := trust.Sign("", trust.KGenesis, trust.Authority{Name: "t", Threshold: 1, Admins: []trust.Admin{{Name: "root", Key: admin.Public(), Recipient: aud.Recipient().String()}}, Nonce: trust.NewID()})
	netID := trust.NetID(env)
	env.AddSig(netID, admin)
	l := trust.NewLedger(netID)
	put := func(kind string, v any, keys ...*trust.Key) {
		t.Helper()
		e := env
		if x, ok := v.(*trust.Envelope); ok {
			e = x
		} else if kind != trust.KGenesis {
			var err error
			if e, err = trust.Sign(netID, kind, v, keys...); err != nil {
				t.Fatal(err)
			}
		}
		iid, err := trust.ItemID(e)
		if err == nil {
			err = l.Put(&trust.Item{Kind: kind, ID: iid, Env: e})
		}
		if err != nil {
			t.Fatal(kind, err)
		}
	}
	put(trust.KGenesis, nil)
	appr := trust.NewKey()
	node := func(kind, name, user string, tags ...string) (*trust.Node, *trust.Key) {
		dk, nk, wg := trust.NewKey(), trust.NewKey(), trust.NewKey()
		now := time.Now()
		nid := trust.NodeID(nk.Public())
		dl := trust.Delegation{ID: trust.NewID(), Key: dk.Public(), Kind: kind, User: user, Tags: tags, MaxUses: 1, NodeTTL: time.Hour, NotBefore: now, NotAfter: now.Add(time.Hour)}
		n := &trust.Node{ID: nid, Name: name, Kind: kind, User: user, Tags: tags, SignKey: nk.Public(), WGKey: base64.RawURLEncoding.EncodeToString(wg.Seed()), Recipient: id.Recipient().String(), IP4: trust.OldAddrs.Pick(nid, 0), IP6: trust.NodeIP6(netID, nid),
			Delegation: dl.ID, NotBefore: now, NotAfter: now.Add(time.Hour)}
		if kind == "human" {
			n.ApproveKey = appr.Public()
		}
		for i := 1; trust.OldAddrs.VIPs.Contains(n.IP4) || n.IP4 == trust.OldAddrs.DNS; i++ {
			n.IP4 = trust.OldAddrs.Pick(nid, i)
		}
		put(trust.KDelegation, dl, admin)
		put(trust.KNode, n, dk, nk)
		return n, nk
	}
	self, gk := node("gateway", "gw1", "", "tag:gw")
	alice, _ := node("human", "alice-pc", "alice@x.test")
	agent, _ := node("agent", "bot", "alice@x.test")
	d.Epoch = 1
	d.Auditors = []policy.Auditor{{User: "alice@x.test", Recipient: aud.Recipient().String()}}
	d.AssignVIPs(nil, trust.OldAddrs.VIPs, func(s string) netip.Addr { return trust.VIP6(netID, s) })
	if d.OfflineMax == 0 {
		d.OfflineMax = policy.Duration(time.Hour)
	}
	put(trust.KPolicy, d, admin)
	if l.State().Policy == nil {
		t.Fatal("no policy", l.State().Problems)
	}
	g := &Gateway{Self: self, Key: gk, Identity: id, Ledger: l, Dir: t.TempDir(), Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if err := g.Init(); err != nil {
		t.Fatal(err)
	}
	a, err := audit.Open(g.Dir, netID, gk, g.Log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	g.Audit = a
	g.Linked()
	if secret != nil {
		e, err := SealSecret(l.State(), d.Secrets[0], 1, "active", secret, nil, "root", admin)
		if err != nil {
			t.Fatal(err)
		}
		s, err := trust.Decode[trust.Secret](e)
		if err != nil {
			t.Fatal(err)
		}
		s.By = admin.Public()
		put(trust.KSecret, s, admin)
	}
	return &fix{g, alice, agent, put, admin, d, appr}
}

const all = `permit(principal, action, resource);`

func rdpData(kind byte, body ...byte) []byte {
	n := 18 + len(body)
	b := binary.LittleEndian.AppendUint16(nil, uint16(n))
	b = append(b, 0x17, 0, 0xea, 3, 0, 0, 1, 0, 0, 1)
	b = binary.LittleEndian.AppendUint16(b, uint16(n))
	return append(append(b, kind, 0, 0, 0), body...)
}

func TestRDPEveryMessageIsRead(t *testing.T) {
	fresh := func(allowed ...string) *rdpRelay {
		return &rdpRelay{d: testDesk("desktop:view", allowed...), channels: map[uint16]string{}, open: map[string]bool{}, io: 1003, signedIn: true, active: true}
	}
	r := fresh()
	sync, input := rdpData(0x1f, 1, 0, 0xea, 3), rdpData(0x1c, 1, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0x1e, 0, 0, 0)
	if b, err := r.fromClient(sendData(0x64, 1007, 1003, input)); b != nil || err != nil {
		t.Error("input passes", err)
	}
	b, err := r.fromClient(sendData(0x64, 1007, 1003, slices.Concat(sync, input, sync)))
	if err != nil {
		t.Fatal(err)
	}
	if _, p, err := perData(b); err != nil || string(p) != string(sync)+string(sync) {
		t.Errorf("input hides behind another message: %x %v", p, err)
	}
	if b, err := r.fromClient(sendData(0x64, 1007, 1003, append(slices.Clone(sync), 1, 2, 3))); b != nil || err == nil {
		t.Error("a packet that ends in the middle passes")
	}
	if b, err := r.fromClient(sendData(0x64, 1007, 1003, infoPacket("mallory", "guess", "cmd.exe"))); b != nil || err == nil {
		t.Error("the account can be named a second time")
	}
	if b, err := fresh("desktop:control").fromClient(sendData(0x64, 1007, 1003, append(slices.Clone(sync), input...))); err != nil || len(b) == 0 {
		t.Error("allowed input is blocked", err)
	}
	// The same from the server: the packet that names the account.
	b, err = r.fromServer(sendData(0x68, 1007, 1003, append(slices.Clone(sync), rdpData(0x26, 9, 9)...)))
	if _, p, _ := perData(b); err != nil || string(p) != string(sync) {
		t.Errorf("the account reaches the client: %x %v", p, err)
	}
}

func TestClipboardInParts(t *testing.T) {
	r := &rdpRelay{d: testDesk("desktop:control", "desktop:clipboard"), channels: map[uint16]string{1005: "cliprdr"}, open: map[string]bool{}, io: 1003, signedIn: true, active: true}
	send := func(flags uint32, p []byte) bool {
		b := binary.LittleEndian.AppendUint32(binary.LittleEndian.AppendUint32(nil, 28), flags)
		x, err := r.fromClient(sendData(0x64, 1007, 1005, append(b, p...)))
		if err != nil {
			t.Fatal(err)
		}
		return x != nil
	}
	file := append([]byte{9, 0, 1, 0, 20, 0, 0, 0}, make([]byte, 20)...)
	text := append([]byte{5, 0, 1, 0, 20, 0, 0, 0}, make([]byte, 20)...)
	if send(1, file[:4]) || send(2, file[4:]) || send(3, file) || send(2, file) || send(3|0x200000, text) {
		t.Error("a file passes in parts")
	}
	if !send(1, text[:12]) || !send(0, text[12:20]) || !send(2, text[20:]) || !send(3, text) {
		t.Error("text is blocked")
	}
	caps := []byte{7, 0, 0, 0, 16, 0, 0, 0, 1, 0, 0, 0, 1, 0, 12, 0, 2, 0, 0, 0, 0x1e, 0, 0, 0}
	if !clipboardText(caps) || caps[20] != 2 {
		t.Errorf("files are still offered: %#x", caps[20])
	}
}

func TestApproverSeesWhatIsSent(t *testing.T) {
	got := make(chan string, 10)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		got <- r.RequestURI + "|" + r.Header.Get("X-Dry-Run") + "|" + strings.Join(r.Trailer["X-Late"], ",")
		io.WriteString(w, "body")
		w.(http.Flusher).Flush()
		w.Header().Set(http.TrailerPrefix+"X-Echo", r.Header.Get("Authorization"))
	}))
	defer up.Close()
	res := &policy.Resource{Name: "api", Type: "http", Gateway: "tag:gw", Upstream: up.URL, Port: 80, Secret: "tok", Inject: &policy.Inject{Header: "Authorization", Format: "Bearer {{secret}}"},
		TLS: policy.TLS{Mode: "off"}, Limits: policy.Limits{MaxSession: policy.Duration(time.Hour)}}
	f := fixture(t, &policy.Doc{Cedar: all, Resources: []*policy.Resource{res}, Secrets: []*policy.Secret{{Name: "tok", Kind: "token", Gateway: "tag:gw"}}}, map[string]string{"token": "s3cr3t-value"})
	shown := ""
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := plainRequest(r); err != nil {
			refuse(w, 400, "bad_request", err.Error(), "")
			return
		}
		body, done, _, _ := f.g.readBody(w, r, "x")
		defer done()
		a := httpAccess(f.alice, f.g.Ledger.State().Policy.Resource("api"), r, body)
		shown = a.Summary
		z, err := f.g.admit(r.Context(), "http.request", a)
		if err != nil {
			t.Error(err)
			return
		}
		f.g.forward(w, r, body, a, &z, nil)
	}))
	defer gw.Close()
	send := func(raw string) *http.Response {
		c, err := net.Dial("tcp", gw.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		io.WriteString(c, raw)
		p, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, p.Body)
		return p
	}
	p := send("POST /purge?all=1 HTTP/1.1\r\nHost: api\r\nX-Dry-Run: true\r\nConnection: X-Dry-Run\r\nContent-Length: 0\r\n\r\n")
	if x := <-got; strings.Contains(shown, "Dry") || x != "/purge?all=1||" {
		t.Errorf("shown %q, sent %q", shown, x)
	}
	if e := p.Trailer.Get("X-Echo"); strings.Contains(e, "s3cr3t") {
		t.Errorf("the credential comes back in a trailer: %q", e)
	}
	send("POST /purge?all=1 HTTP/1.1\r\nHost: api\r\nX-Dry-Run: true\r\nContent-Length: 0\r\n\r\n")
	if x := <-got; !strings.Contains(shown, "X-Dry-Run: true") || x != "/purge?all=1|true|" {
		t.Errorf("shown %q, sent %q", shown, x)
	}
	send("POST /purge HTTP/1.1\r\nHost: api\r\nTrailer: X-Late\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\nX-Late: hidden\r\n\r\n")
	if x := <-got; x != "/purge||" {
		t.Errorf("a trailer that nobody saw is sent: %q", x)
	}
	if p := send("POST /purge?all=1&dry_run=true; HTTP/1.1\r\nHost: api\r\nContent-Length: 0\r\n\r\n"); p.StatusCode != 400 {
		t.Error("an unreadable query passes:", p.Status)
	}
}

func TestMCPApprovalCoversEverything(t *testing.T) {
	see := func(target, more, head string) (*Access, string) {
		r := httptest.NewRequest("POST", target, nil)
		if head != "" {
			r.Header.Set("X-Mcp-Tenant", head)
		}
		a := &Access{}
		b, err := mcpAccess(a, &policy.Resource{Approval: policy.Approval{PerRequest: true}}, r, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pay","arguments":{"n":1}`+more+`}}`))
		if err != nil {
			t.Fatal(err)
		}
		return a, string(b)
	}
	plain, _ := see("/mcp", "", "")
	a := &Access{}
	a.exact("mcp", "pay", `{"n":1}`)
	if a.Op != plain.Op {
		t.Error("the digest of a plain call has changed, approvals from older gateways would not fit")
	}
	for _, x := range [][3]string{{"/mcp?tenant=prod", "", ""}, {"/mcp", `,"task":{"ttl":1}`, ""}, {"/mcp", "", "prod"}} {
		if y, _ := see(x[0], x[1], x[2]); y.Op == plain.Op || y.Summary == plain.Summary {
			t.Error("not part of the approval:", x)
		}
	}
	y, sent := see("/mcp", `,"_meta":{"progressToken":7,"client/tryId":"abc"}`, "")
	if y.Op != plain.Op || strings.Contains(sent, "tryId") || !strings.Contains(sent, "progressToken") {
		t.Error("what clients add on every try:", sent)
	}
}

func TestKubeNames(t *testing.T) {
	u := &url.URL{Path: "/api/v1/namespaces/shop/configmaps"}
	for b, want := range map[string]string{`{"metadata":{"name":"evil","Name":"allowed"}}`: "evil", `{"metadata":{"name":"evil"},"Metadata":{"name":"allowed"}}`: "evil", `{"metadata":{"generateName":"x-"}}`: "?", `{"metadata":{"name":"evil"},"metadata":{}}`: "?", `{"metadata":{"name":"evil","name":null}}`: "?", `{"metadata":{"name":null}}`: "?", `{"metadata":{"name":"evil","generateName":"x-"}}`: "evil", `{"spec":{}}`: "", "metadata: {name: evil}\n": "?", `{"metadata":{"name":1}}`: "?"} {
		k, err := parseKube("POST", u, []byte(b))
		if err != nil || k.unread != (want == "?") || !k.unread && k.object != want {
			t.Errorf("%s: %q unread=%v %v", b, k.object, k.unread, err)
		}
	}
	r := httptest.NewRequest("PATCH", "/apis/apps/v1/namespaces/shop/deployments/web", nil)
	k, _ := parseKube("PATCH", r.URL, nil)
	ops := map[string]bool{}
	for _, ct := range []string{"application/merge-patch+json", "application/strategic-merge-patch+json"} {
		r.Header.Set("Content-Type", ct)
		a := kubeAccess(&trust.Node{}, "k", k, r, []byte(`{"spec":{}}`))
		if ops[a.Op] = true; !strings.Contains(a.Summary, ct) {
			t.Error("the approver doesn't see how the patch is applied")
		}
	}
	if len(ops) != 2 {
		t.Error("one approval fits both kinds of patches")
	}
}

func TestChangesAreCounted(t *testing.T) {
	for q, want := range map[string]int64{"DROP TABLE t": 1, "/* x */ DROP TABLE t": 1, "SELECT 1; DROP TABLE t": 1, executes + "DROP TABLE t": 1, "-- a\nTRUNCATE t": 1, "/*!50000 DROP TABLE t */": 1, "SELECT 'x; drop table t'": 0, "SELECT `drop` FROM t": 0} {
		if n := myDefines(q); n != want {
			t.Errorf("%q counts %d", q, n)
		}
	}
	if pgChanges("COPY 7", false) != 7 || pgChanges("COPY 7", true) != 0 || pgDefines("CREATE TABLE a AS SELECT 1") != 1 || pgDefines("SELECT 1") != 0 {
		t.Error("COPY or CREATE TABLE AS")
	}
	for q, want := range map[string]bool{
		"WITH x AS (UPDATE t SET v=1 RETURNING 1) SELECT count(*) FROM x":                              true,
		"WITH x AS NOT MATERIALIZED (/* a */ DELETE FROM t RETURNING 1) SELECT 1":                      true,
		"SELECT 1; WITH x AS (WITH y AS (SELECT 1) INSERT INTO t SELECT * FROM y RETURNING 1) TABLE x": true,
		"EXPLAIN (ANALYZE) DELETE FROM t":                                                              true,
		"explain analyze update t set v=1":                                                             true,
		"COPY (DELETE FROM t RETURNING *) TO STDOUT":                                                   true,
		"EXPLAIN DELETE FROM t":                                                                        false,
		"WITH x AS (SELECT 1) UPDATE t SET v=1":                                                        false,
		"SELECT * FROM (SELECT * FROM t FOR UPDATE) x":                                                 false,
		"INSERT INTO t VALUES (1) ON CONFLICT (id) DO UPDATE SET v=1":                                  false,
		"SELECT '(delete from t)', $$ (delete $$, $1":                                                  false,
		"SELECT replace(a, 'b', 'c'), (replace(a, 'b', 'c'))":                                          false,
		"CREATE TABLE a (b int REFERENCES c ON DELETE CASCADE)":                                        false,
	} {
		if hidden := slices.ContainsFunc(sqlWords(q, false), func(w []string) bool { return hidesChanges(w, false) }); hidden != want {
			t.Errorf("%q hidden=%v", q, hidden)
		}
	}
	s := &Session{task: &trust.Task{Limits: &trust.TaskLimits{Changes: 5}}}
	if s.countable("WITH x AS (UPDATE t SET v=1 RETURNING 1) SELECT 1", false) == nil || s.countable("UPDATE t SET v=1", false) != nil {
		t.Error("countable")
	}
	s.task.Limits.Changes = 0
	if s.countable("WITH x AS (UPDATE t SET v=1 RETURNING 1) SELECT 1", false) != nil {
		t.Error("without a limit nothing is refused")
	}
}

// With a limit on changes only statements run whose changes somebody counts.
func TestUncountable(t *testing.T) {
	s := &Session{task: &trust.Task{Limits: &trust.TaskLimits{Changes: 5}}}
	for q, my := range map[string]bool{
		`EXPLAIN ("analyze") DELETE FROM t`:                                                         false,
		"PREPARE p AS DELETE FROM t; EXPLAIN ANALYZE EXECUTE p":                                     false,
		"WITH a AS (SELECT E'a'\n'\\'' AS c), x AS (DELETE FROM t RETURNING 1) SELECT 1, '' FROM x": false,
		"SELECT E'a' -- b\n '\\''; DO $$ BEGIN DELETE FROM t; END $$; SELECT ''":                    false,
		"SELECT 1E'\\''; CALL p(); SELECT ''":                                                       false,
		"SET standard_conforming_strings=off":                                                       false,
		`SET "standard_conforming_strings" TO 'off'`:                                                false,
		"SELECT set_config('standard_conforming_strings','off',false)":                              false,
		"SELECT set_config('standard_'||'conforming_strings','off',false)":                          false,
		`SELECT "set_config"($1,$2,false)`:                                                          false,
		`SELECT U&"set\005fconfig"('standard_conforming_strings','off',false)`:                      false,
		"UPDATE pg_settings SET setting='off'":                                                      false,
		"SET client_encoding = 'SJIS'":                                                              false,
		"SET NAMES 'GBK'":                                                                           false,
		"DO $$ BEGIN DELETE FROM t; END $$":                                                         false,
		"CREATE OR REPLACE FUNCTION f() RETURNS int LANGUAGE sql AS 'DELETE FROM t RETURNING 1'":    false,
		"CALL p()":                             true,
		"/*!999999 x */ ANALYZE DELETE FROM t": true,
		"/*!999999 ' */ DROP TABLE t":          true,
		"/*M!999999 ' */ DROP TABLE t":         true,
		"SET STATEMENT max_statement_time=9 FOR DELETE FROM t RETURNING v": true,
		"EXECUTE IMMEDIATE 'DROP TABLE t'":                                 true,
		"PREPARE p FROM 'DROP TABLE t'":                                    true,
		"BEGIN NOT ATOMIC ANALYZE DELETE FROM t; END":                      true,
		"DO 1--1; DROP TABLE t":                                            true,
		"SELECT 1--1; DO sleep(1)":                                         true,
		"SET sql_mode='NO_BACKSLASH_ESCAPES'":                              true,
		"SET SESSION sql_mode = 'ansi'":                                    true,
		"SET @@sql_mode = @x":                                              true,
		"SET sql_mode='STRICT_TRANS_TABLES' + 1048576":                     true,
		"SET sql_mode=concat('NO_BACKSLASH','_ESCAPES')":                   true,
		"SET `sql_mode`=4":                                                 true,
		"SET NAMES gbk":                                                    true,
		"SET a=1, character_set_client=sjis":                               true,
		"CREATE DEFINER=a@b PROCEDURE p() DELETE FROM t":                   true,
	} {
		if s.countable(q, my) == nil {
			t.Errorf("%q runs", q)
		}
	}
	for q, my := range map[string]bool{
		"SET standard_conforming_strings = on; SET client_encoding TO 'UTF8'":      false,
		"SELECT set_config('search_path', 'app', false)":                           false,
		"SET TIME ZONE 'UTC'; BEGIN ISOLATION LEVEL SERIALIZABLE; COMMIT":          false,
		"SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY":                     false,
		"(SELECT 1) UNION (SELECT 2)":                                              false,
		"EXPLAIN (ANALYZE, BUFFERS) SELECT * FROM t":                               false,
		"PREPARE p AS UPDATE t SET v=$1; EXECUTE p(1); DEALLOCATE p":               false,
		"COPY t FROM STDIN; MERGE INTO t USING s ON true WHEN MATCHED THEN DELETE": false,
		"CREATE TABLE event (rule text); ALTER TABLE t ADD function int":           false,
		"SELECT E'it\\'s', 'a'\n'b' FROM t -- it's":                                false,
		"SET NAMES utf8mb4 COLLATE utf8mb4_unicode_ci":                             true,
		"SET NAMES 'utf8mb4'; SET character set utf8":                              true,
		"SET sql_mode='STRICT_TRANS_TABLES,NO_ZERO_DATE', autocommit=0":            true,
		"SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED; BEGIN":            true,
		"SELECT @@session.sql_mode, `delete` FROM t -- '":                          true,
		"/* an app's comment */ REPLACE INTO t VALUES ('a\\'b')":                   true,
	} {
		if err := s.countable(q, my); err != nil {
			t.Errorf("%q is refused", q)
		}
	}
}

func FuzzSQLWords(f *testing.F) {
	for _, s := range []string{"a 'b\\' c", "/* /* */ */ x", "$a$ x $a$ $1", "/*!50000 x */;", "E'\\'' x", "(((", "--", "$"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, q string) {
		for _, my := range []bool{false, true} {
			for _, w := range sqlWords(q, my) {
				uncountable(w, my)
			}
		}
		pgDefines(q)
		myReturning(q)
	})
}

func TestMySQLHelloIsShort(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	m := newMyConn(a)
	m.most = 64 << 10
	go b.Write([]byte{0xff, 0xff, 0xff, 1})
	if _, err := m.read(); err == nil || !strings.Contains(err.Error(), "too long") {
		t.Error("a stranger makes the gateway wait for 16 MB:", err)
	}
}

func TestSessionEndsWhenApprovalIsAskedFor(t *testing.T) {
	for _, per := range []bool{false, true} {
		res := &policy.Resource{Name: "db", Type: "postgres", Gateway: "tag:gw", Upstream: "127.0.0.1:1", Port: 5432, Secret: "tok", TLS: policy.TLS{Mode: "off"}, Database: "d", Profiles: map[string]policy.Profile{"rw": {}},
			Limits: policy.Limits{MaxSession: policy.Duration(time.Hour)}, Approval: policy.Approval{By: []string{"bob@x.test"}, Count: 1, MaxWindow: policy.Duration(time.Hour), PerRequest: per}}
		d := &policy.Doc{Cedar: all, Resources: []*policy.Resource{res}, Secrets: []*policy.Secret{{Name: "tok", Kind: "postgres", Gateway: "tag:gw", Resource: "db"}}}
		f := fixture(t, d, nil)
		s, _, err := f.g.open(context.Background(), &Access{Node: f.alice, Resource: "db", Action: "db:rw"}, map[string]any{"a": 1})
		if err != nil {
			t.Fatal(err)
		}
		f.g.recheck()
		if f.g.SessionCount() != 1 {
			t.Fatal("the session is gone too early")
		}
		d.Epoch, d.Cedar = 2, `permit(principal, action, resource) when { context.approved };`
		f.put(trust.KPolicy, d, f.admin)
		if f.g.recheck(); f.g.SessionCount() != 0 {
			t.Errorf("per_request=%v: the session goes on without an approval", per)
		}
		s.End("x")
	}
}

func TestCopyDataIsRecorded(t *testing.T) {
	f := fixture(t, &policy.Doc{Cedar: all}, nil)
	r, err := f.g.newRecorder("x", map[string]any{"a": 1}, func(error) {})
	if err != nil {
		t.Fatal(err)
	}
	d := bulk{rec: r}
	d.add([]byte("1\talice\n"))
	d.add(bytes.Repeat([]byte("x"), 100<<10))
	r.mu.Lock()
	got := r.buf.String()
	r.mu.Unlock()
	if d.end(); !strings.Contains(got, "alice") || len(got) > 1<<20 {
		t.Error("the data isn't recorded, or without a limit")
	}
	r.Close()
}

// A certificate that can't be renewed must not take away the one that works.
func TestAzureCertificateOutlivesAFailedRenewal(t *testing.T) {
	g := &Gateway{Dir: t.TempDir(), Self: &trust.Node{ID: "n1", Name: "gw1"}, Log: slog.New(slog.DiscardHandler)}
	first, err := g.azureCerts(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	g.Dir = filepath.Join(g.Dir, "gone")
	soon := first[0].crt.NotAfter.Add(-azureRenew / 2)
	for range 2 {
		if cs, err := g.azureCerts(soon); err != nil || len(cs) != 1 || !cs[0].crt.Equal(first[0].crt) {
			t.Fatal(cs, err)
		}
	}
	g.Dir = filepath.Dir(g.Dir)
	if cs, err := g.azureCerts(soon.Add(2 * time.Hour)); err != nil || len(cs) != 2 {
		t.Error("no new attempt", cs, err)
	}
}

// The buffers of an answer are used again. No split may let a credential out
// or damage what stands around it.
func TestRedactionAcrossReads(t *testing.T) {
	secret := "s3cr3t-value"
	text := strings.Repeat("abc s3cr3", 9000) + secret + strings.Repeat("x", 70000) + "s3cr3t-valu" + secret + secret[:5]
	want := strings.ReplaceAll(text, secret, mask)
	for _, n := range []int{1, 7, 11, 4096, 32 << 10, 1 << 20} {
		r := (&redactor{values: []string{secret}}).wrap(io.NopCloser(&inPieces{strings.NewReader(text), n}), &http.Response{})
		if got, err := io.ReadAll(r); err != nil || string(got) != want {
			t.Errorf("in pieces of %d: %d bytes, want %d, %v", n, len(got), len(want), err)
		}
	}
}

type inPieces struct {
	r io.Reader
	n int
}

func (p *inPieces) Read(b []byte) (int, error) { return p.r.Read(b[:min(len(b), p.n)]) }

// A credential is opened once a minute at most, and a new value counts at once.
func TestOpenedCredentials(t *testing.T) {
	d := &policy.Doc{Cedar: all, Secrets: []*policy.Secret{{Name: "tok", Kind: "token", Gateway: "tag:gw"}}}
	f := fixture(t, d, map[string]string{"token": "one"})
	for range 2 {
		if v, err := f.g.fields("tok"); err != nil || v["token"] != "one" {
			t.Fatal(v, err)
		}
	}
	if len(f.g.opened) != 1 {
		t.Error("opened again each time")
	}
	e, err := SealSecret(f.g.Ledger.State(), d.Secrets[0], 2, "active", map[string]string{"token": "two"}, nil, "root", f.admin)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := trust.Decode[trust.Secret](e)
	s.By = f.admin.Public()
	f.put(trust.KSecret, s, f.admin)
	if v, err := f.g.fields("tok"); err != nil || v["token"] != "two" {
		t.Error("the old value is used", v, err)
	}
	o := f.g.opened["tok"]
	o.at = o.at.Add(-openFor - time.Second)
	f.g.opened["tok"] = o
	if f.g.forget(); len(f.g.opened) != 0 {
		t.Error("kept in memory")
	}
}

// Who a proxy has signed in must not come from the caller, and headers that a
// server could act on are shown.
func TestCallHeaders(t *testing.T) {
	h := http.Header{"X-Forwarded-User": {"admin"}, "X-Forwarded-Groups": {"root"}, "X-Real-Ip": {"10.0.0.1"}, "Forwarded": {"for=x"}, "X_forwarded_user": {"admin"}, "Mcp-Tenant": {"prod"}, "Mcp-Session-Id": {"1"}, "Accept": {"*/*"}}
	if got := callHeaders(h, ""); len(got) != 1 || got[0] != "Mcp-Tenant: prod" {
		t.Error("shown:", got)
	}
	if dropHeaders(h); len(h) != 3 {
		t.Error("sent:", h)
	}
}

func TestAnyBlanksAreNamed(t *testing.T) {
	for _, x := range []string{"\u3000", "\u00a0", "\u2003", "\u2800", "\u3164", " \u00a0", "\u3000\n", "\u2028", "\n"} {
		a := &Access{}
		a.describe("SELECT 1 /*" + strings.Repeat(x, 3000) + "*/; DROP TABLE t")
		if len(a.Summary) > 120 || a.cut || !strings.Contains(a.Summary, "3000 blanks") && !strings.Contains(a.Summary, "6000 blanks") && !strings.Contains(a.Summary, "2999 empty lines") {
			t.Errorf("%q: %.200q", x, a.Summary)
		}
	}
}
