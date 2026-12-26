package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/adamdekan/lockdown/internal/bucket"
	"github.com/adamdekan/lockdown/internal/control"
	"github.com/adamdekan/lockdown/internal/netx"
	"github.com/adamdekan/lockdown/internal/node"
	"github.com/adamdekan/lockdown/internal/relay"
	"github.com/adamdekan/lockdown/internal/scim"
	"github.com/adamdekan/lockdown/internal/store"
	"github.com/adamdekan/lockdown/internal/trust"
	"github.com/adamdekan/lockdown/internal/workload"
)

func serveTLS(ctx context.Context, addr string, cert tls.Certificate, h http.Handler, log *slog.Logger) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	// Go negotiates X25519MLKEM768 by default, so this channel is
	// post-quantum as well.
	s := &http.Server{Handler: h, TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13},
		ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute, ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelDebug)}
	go func() {
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		s.Shutdown(c)
		s.Close()
	}()
	if err := s.ServeTLS(ln, "", ""); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func serveSTUN(ctx context.Context, addr string, log *slog.Logger) error {
	if addr == "" {
		return nil
	}
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	context.AfterFunc(ctx, func() { pc.Close() })
	go relay.ServeSTUN(pc)
	log.Info("STUN is listening", "addr", pc.LocalAddr())
	return nil
}

func metrics(ctx context.Context, addr string, f func(w io.Writer)) error {
	if addr == "" {
		return nil
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	s := netx.LocalServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { f(w) }))
	context.AfterFunc(ctx, func() { s.Close() })
	go s.Serve(ln)
	return nil
}

func openStore(ctx context.Context, dir, db, file string) (*store.Store, error) {
	if file != "" {
		b, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		db = strings.TrimSpace(string(b))
	}
	if db == "" {
		db = filepath.Join(dir, "lockdown.db")
	}
	return store.Open(ctx, db)
}

func cmdControl(ctx context.Context, args []string) error {
	f := newFlags("control")
	dir := f.String("dir", "server", "directory with genesis.json, tls.crt and tls.key, as written by init")
	listen := f.String("listen", ":8443", "address for nodes")
	db := f.String("db", "", "PostgreSQL URL or SQLite file (default DIR/lockdown.db)")
	dbFile := f.String("db-file", "", "file that holds the PostgreSQL URL")
	recs := f.String("recordings", "", "keep recordings in S3 storage instead of the database: s3://BUCKET/PREFIX?endpoint=https://HOST&region=REGION&lock=compliance")
	recsKey := f.String("recordings-key", "", "file with the access key id and the secret on two lines (default: the usual AWS sources)")
	stunAddr := f.String("stun", ":3478", "UDP address for STUN, empty to disable")
	noRelay := f.Bool("no-relay", false, "do not offer a relay")
	metricsAddr := f.String("metrics", "", "address for Prometheus metrics, for example 127.0.0.1:9100")
	debug := f.Bool("debug", false, "verbose log")
	if err := f.parse(args); err != nil {
		return err
	}
	log := logger(*debug)
	b, err := os.ReadFile(filepath.Join(*dir, "genesis.json"))
	if err != nil {
		return err
	}
	g := &trust.Envelope{}
	if err := json.Unmarshal(b, g); err != nil {
		return err
	}
	netID := trust.NetID(g)
	cert, pin, err := netx.ServerCert(*dir)
	if err != nil {
		return err
	}
	st, err := openStore(ctx, *dir, *db, *dbFile)
	if err != nil {
		return err
	}
	defer st.Close()
	if *recs != "" {
		if st.Blobs, err = bucket.Open(ctx, *recs, *recsKey); err != nil {
			return err
		}
	}
	if _, err := st.Put(ctx, trust.KGenesis, "0", b, true); err != nil && !errors.Is(err, store.ErrConflict) {
		return err
	}
	s := control.NewServer(netID, st, log)
	if err := s.Run(ctx); err != nil {
		return err
	}
	if s.Ledger.State().Authority == nil {
		return errors.New("the database belongs to another network")
	}
	mux := http.NewServeMux()
	mux.Handle("/", s.Handler())
	var rs *relay.Server
	if !*noRelay {
		rs = &relay.Server{Net: netID, Log: log, Lookup: func(k string) *trust.Node { return s.Ledger.State().LiveNode(trust.NodeID(k)) }}
		mux.Handle("GET /relay", rs)
		go recheck(ctx, rs)
	}
	if err := serveSTUN(ctx, *stunAddr, log); err != nil {
		return err
	}
	if err := metrics(ctx, *metricsAddr, func(w io.Writer) {
		st := s.Ledger.State()
		fmt.Fprintf(w, "lockdown_requests_total %d\nlockdown_auth_failures_total %d\nlockdown_nodes %d\nlockdown_problems %d\n", s.Requests.Load(), s.Denied.Load(), len(st.Nodes), len(st.Problems))
		if rs != nil {
			relayMetrics(w, rs)
		}
	}); err != nil {
		return err
	}
	log.Info("control server is up", "listen", *listen, "network", netID, "pin", pin)
	return serveTLS(ctx, *listen, cert, mux, log)
}

func relayMetrics(w io.Writer, rs *relay.Server) {
	fmt.Fprintf(w, "lockdown_relay_clients %d\nlockdown_relay_packets_total %d\nlockdown_relay_bytes_total %d\nlockdown_relay_drops_total %d\n",
		rs.Clients(), rs.Packets.Load(), rs.Bytes.Load(), rs.Drops.Load())
}

func recheck(ctx context.Context, rs *relay.Server) {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			rs.Recheck()
		}
	}
}

func tokenArg(token, file string) (*node.Token, error) {
	if file != "" {
		b, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		token = string(b)
	}
	if token == "" {
		return nil, errors.New("this node is not enrolled yet, a join token is needed (--token-file)")
	}
	return node.ParseToken(token)
}

func enrolled(ctx context.Context, dir, token, tokenFile, name string, pass func() (string, error)) (*node.Identity, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	id, err := node.LoadIdentity(dir)
	if err == nil || !errors.Is(err, os.ErrNotExist) {
		return id, err
	}
	t, err := tokenArg(token, tokenFile)
	if err != nil {
		return nil, err
	}
	pw, err := pass()
	if err != nil {
		return nil, err
	}
	return node.Enroll(ctx, dir, t, name, pw)
}

func cmdRelay(ctx context.Context, args []string) error {
	f := newFlags("relay")
	dir := f.String("dir", defaultDir("-relay"), "state directory")
	token := f.String("token", "", "join token of kind relay")
	tokenFile := f.String("token-file", "", "file with the join token")
	name := f.String("name", "", "name of this relay")
	listen := f.String("listen", ":8443", "address for nodes")
	stunAddr := f.String("stun", ":3478", "UDP address for STUN, empty to disable")
	metricsAddr := f.String("metrics", "", "address for Prometheus metrics")
	debug := f.Bool("debug", false, "verbose log")
	if err := f.parse(args); err != nil {
		return err
	}
	log := logger(*debug)
	id, err := enrolled(ctx, *dir, *token, *tokenFile, *name, func() (string, error) { return "", nil })
	if err != nil {
		return err
	}
	if id.Node.Kind != "relay" {
		return errors.New("this identity is not a relay")
	}
	key, err := trust.KeyFromSeed(id.Sign)
	if err != nil {
		return err
	}
	cl, err := control.NewClient(id.Net, key, id.Control)
	if err != nil {
		return err
	}
	l := trust.NewLedger(id.Net)
	cache := filepath.Join(*dir, "ledger.json")
	l.Load(cache)
	cert, pin, err := netx.ServerCert(*dir)
	if err != nil {
		return err
	}
	rs := &relay.Server{Net: id.Net, Log: log, Lookup: func(k string) *trust.Node {
		st := l.State()
		if st.LiveNode(id.Node.ID) == nil {
			return nil
		}
		return st.LiveNode(trust.NodeID(k))
	}}
	go recheck(ctx, rs)
	go cl.Follow(ctx, l, log, func() { rs.Recheck(); l.Save(cache) }, func(error) {})
	if err := serveSTUN(ctx, *stunAddr, log); err != nil {
		return err
	}
	if err := metrics(ctx, *metricsAddr, func(w io.Writer) { relayMetrics(w, rs) }); err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.Handle("GET /relay", rs)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok\n") })
	log.Info("relay is up", "listen", *listen, "pin", pin)
	return serveTLS(ctx, *listen, cert, mux, log)
}

func cmdUp(ctx context.Context, args []string) error {
	f := newFlags("up")
	dir := f.dir()
	token := f.String("token", "", "join token (visible in the process list, prefer --token-file)")
	tokenFile := f.String("token-file", "", "file with the join token")
	name := f.String("name", "", "node name (default: the name in the join token, otherwise the host name)")
	user := f.Bool("userspace", false, "run without a network interface and without privileges")
	iface := f.String("interface", "lockdown0", "interface name")
	port := f.Int("port", 0, "UDP port, 0 picks one")
	proxy := f.String("proxy", "", "local SOCKS5 and HTTP proxy, for example 127.0.0.1:1080")
	exit := f.String("exit-node", "", "send all traffic through this node")
	routes := f.Bool("accept-routes", false, "use subnet routes from policy")
	dnsUp := f.String("dns-upstream", "", "resolvers for other names when policy names none")
	passFile := f.String("passphrase-file", "", "file with the passphrase for your approval key (humans, first start)")
	metricsAddr := f.String("metrics", "", "address for Prometheus metrics, for example 127.0.0.1:9101")
	phone := f.String("phone-listen", "", "gateways: serve the page for approvals from a phone, for example :443")
	phoneCert := f.String("phone-cert", "", "certificate chain for the phone page (PEM), read again when it changes")
	phoneKey := f.String("phone-key", "", "private key for the phone page (PEM)")
	phoneAPNs := f.String("phone-apns", "", "file with the access to Apple's push service, for the iPhone app (see ios/README.md)")
	scimListen := f.String("scim-listen", "", "services named in the policy's directory: take leavers from the identity provider, for example :8443")
	scimCert := f.String("scim-cert", "", "certificate chain for SCIM (PEM), read again when it changes")
	scimKey := f.String("scim-key", "", "private key for SCIM (PEM)")
	scimToken := f.String("scim-token", "", "file with the token that the identity provider shows, 32 characters or more")
	scimMax := f.Int("scim-max-leavers", scim.DefaultMaxLeavers, "people it may remove within an hour")
	debug := f.Bool("debug", false, "verbose log")
	var job workload.Source
	f.StringVar(&job.URL, "workload", "", "join as a job, without a join token: address of the join service (lockdown workload serve). A command after -- runs in the network, then the identity ends")
	f.StringVar(&job.File, "workload-token", "", "file with the token of the platform, for Kubernetes. GitHub Actions needs none")
	f.StringVar(&job.CA, "workload-ca", "", "certificate authority of the join service (PEM), if it is a private one")
	f.StringVar(&job.Net, "network", "", "with --workload: accept only this network ID")
	if err := f.parse(args); err != nil {
		return err
	}
	if job.URL != "" {
		if *token != "" || *tokenFile != "" || *phone != "" || *scimListen != "" {
			return errors.New("--workload is for jobs. It takes no join token and serves nothing")
		}
		given := false
		f.Visit(func(x *flag.Flag) { given = given || x.Name == "dir" })
		o := node.Options{Dir: *dir, Metrics: *metricsAddr, Userspace: *user, Interface: *iface, Port: uint16(*port), Proxy: *proxy, AcceptRoutes: *routes, Log: logger(*debug), Workload: true}
		if *dnsUp != "" {
			o.DNSUpstreams = strings.Split(*dnsUp, ",")
		}
		return upAsJob(ctx, job, o, given, f.pos)
	}
	human := false
	if t, err := tokenArg(*token, *tokenFile); err == nil {
		human = strings.HasPrefix(t.Delegation, "h-")
	}
	id, err := enrolled(ctx, *dir, *token, *tokenFile, *name, func() (string, error) {
		if !human {
			return "", nil
		}
		return passphrase(*passFile, "Choose a passphrase for approvals (12 characters or more)", true)
	})
	if err != nil {
		return err
	}
	if id.Node.Kind == "relay" {
		return errors.New("use lockdown relay for relay identities")
	}
	if *phone != "" && id.Node.Kind != "gateway" {
		return errors.New("only a gateway can serve the phone page")
	}
	o := node.Options{Metrics: *metricsAddr, PhoneListen: *phone, PhoneCert: *phoneCert, PhoneKey: *phoneKey, PhoneAPNs: *phoneAPNs, Dir: *dir, Userspace: *user, Interface: *iface, Port: uint16(*port), Proxy: *proxy, ExitNode: *exit, AcceptRoutes: *routes, Log: logger(*debug)}
	if *scimListen != "" {
		if id.Node.Kind != "service" {
			return errors.New("SCIM runs on a service node, so that no person and no gateway holds this right")
		}
		o.SCIM = &scim.Server{Listen: *scimListen, CertFile: *scimCert, KeyFile: *scimKey, TokenFile: *scimToken, MaxLeavers: *scimMax}
	}
	if *dnsUp != "" {
		o.DNSUpstreams = strings.Split(*dnsUp, ",")
	}
	return node.Run(ctx, o, id)
}
