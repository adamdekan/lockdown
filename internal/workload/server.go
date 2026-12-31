// Package workload lets programs that live for minutes join the network without
// a join token of their own. A pod or a CI job already has an identity that its
// platform signs, an OpenID Connect token. This server checks it and signs the
// job in, with a join token that only the server holds.
//
// The server can't give more than that token allows: an admin has signed the
// kind, the name, the tags, the accountable person and the lifetime, and every
// node of the network checks them again.
package workload

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/adamdekan/lockdown/internal/control"
	"github.com/adamdekan/lockdown/internal/gateway"
	"github.com/adamdekan/lockdown/internal/netx"
	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
)

// Join is a join token as far as this package needs it.
type Join struct {
	Net        string
	Control    []string
	Delegation string
	Key        *trust.Key
}

type Config struct {
	URL       string `yaml:"url"` // https://join.example.com, the audience that tokens must name
	Listen    string `yaml:"listen"`
	Cert      string `yaml:"cert"`
	Key       string `yaml:"key"`
	Workloads []Rule `yaml:"workloads"`
}

// Rule says which jobs may join, and with which join token.
type Rule struct {
	Issuer string            `yaml:"issuer"`
	CA     string            `yaml:"ca"`    // file, for an issuer with a private certificate
	Keys   string            `yaml:"keys"`  // file with the issuer's public keys (JWKS), when this server can't reach it
	Match  map[string]string `yaml:"match"` // claims, all must be equal. A * at the end stands for any rest
	Token  string            `yaml:"token"` // file with a join token for many uses
}

const github = "https://token.actions.githubusercontent.com"

// Check fills in defaults and finds what is wrong.
func (c *Config) Check() error {
	u, err := url.Parse(c.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return errors.New("url must look like https://join.example.com")
	}
	c.URL = "https://" + strings.ToLower(u.Host)
	if c.Listen == "" {
		c.Listen = ":443"
	}
	if c.Cert == "" || c.Key == "" {
		return errors.New("cert and key are required")
	}
	if len(c.Workloads) == 0 {
		return errors.New("no workloads")
	}
	for i, r := range c.Workloads {
		e := func(s string) error { return fmt.Errorf("workload %d: %s", i+1, s) }
		if r.Issuer == "" || r.Token == "" {
			return e("issuer and token are required")
		}
		for k, v := range r.Match {
			if k == "" || strings.Trim(v, "*") == "" {
				return e("match " + k + " would accept everything")
			}
		}
		if len(r.Match) == 0 {
			return e("match is empty, so every job of this issuer could join")
		}
		// Everybody can get a token from this issuer, so the owner must be named exactly.
		if r.Issuer == github {
			ok := false
			for _, k := range []string{"repository", "repository_id", "repository_owner", "repository_owner_id"} {
				ok = ok || r.Match[k] != "" && !strings.HasSuffix(r.Match[k], "*")
			}
			if sub := r.Match["sub"]; strings.HasPrefix(sub, "repo:") && strings.Contains(sub, "/") {
				ok = true
			}
			if !ok {
				return e("name the repository, or its owner, without a *")
			}
		}
	}
	return nil
}

type rule struct {
	Rule
	join   Join
	http   *http.Client
	client *control.Client
	led    *trust.Ledger

	mu       sync.Mutex
	verifier *oidc.IDTokenVerifier
}

type Server struct {
	Config
	Log   *slog.Logger
	rules []*rule
	rates netx.Rates

	mu    sync.Mutex
	taken map[netip.Addr]time.Time // addresses of jobs that are about to join
	alive map[string]alive         // the node of each platform identity
}

type alive struct {
	node  string
	until time.Time
}

// New prepares the server. The configuration must have passed Check.
func New(c Config, open func(file string) (Join, error), log *slog.Logger) (*Server, error) {
	s := &Server{Config: c, Log: log, rates: netx.Rates{Every: 20, Burst: 400}, taken: map[netip.Addr]time.Time{}, alive: map[string]alive{}}
	for i, r := range c.Workloads {
		x := &rule{Rule: r}
		var err error
		if x.join, err = open(r.Token); err != nil {
			return nil, fmt.Errorf("workload %d: %w", i+1, err)
		}
		var ca []byte
		if r.CA != "" {
			if ca, err = os.ReadFile(r.CA); err != nil {
				return nil, err
			}
		}
		if x.http, err = gateway.OIDCClient(&policy.OIDC{CA: string(ca)}); err != nil {
			return nil, err
		}
		if x.client, err = control.NewClient(x.join.Net, x.join.Key, x.join.Control); err != nil {
			return nil, err
		}
		s.rules = append(s.rules, x)
	}
	return s, nil
}

// Run serves until ctx ends.
func (s *Server) Run(ctx context.Context) error {
	for i, r := range s.rules {
		var err error
		if r.led, err = r.client.Pull(ctx); err != nil {
			return fmt.Errorf("workload %d: %w", i+1, err)
		}
		if err := r.usable(); err != nil {
			return fmt.Errorf("workload %d: %w", i+1, err)
		}
		go r.client.Follow(ctx, r.led, s.Log, func() {}, func(error) {})
	}
	cert := &netx.Reloader{Cert: s.Cert, Key: s.Key}
	if _, err := cert.Get(nil); err != nil {
		return err
	}
	h := &http.Server{Addr: s.Listen, Handler: s.Handler(), TLSConfig: &tls.Config{GetCertificate: cert.Get, MinVersion: tls.VersionTLS12},
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: time.Minute, IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10, ErrorLog: slog.NewLogLogger(s.Log.Handler(), slog.LevelDebug)}
	context.AfterFunc(ctx, func() { h.Close() })
	s.Log.Info("workloads can join", "url", s.URL, "rules", len(s.rules))
	if err := h.ListenAndServeTLS("", ""); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// MaxTTL bounds what a workload identity may live. It is meant for jobs.
const MaxTTL = trust.ShortLived

func (r *rule) usable() error {
	d := r.led.State().Delegations[r.join.Delegation]
	switch {
	case d == nil:
		return errors.New("the join token isn't signed by enough admins of the network")
	case !d.Ephemeral():
		return fmt.Errorf("the join token must be of kind agent, with --uses 0 and a --ttl of %s at most", MaxTTL)
	case time.Now().After(d.NotAfter) || r.led.State().Dead["delegation/"+d.ID] != "":
		return errors.New("the join token has expired or was revoked")
	}
	return nil
}

func (s *Server) Handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok\n")) })
	m.HandleFunc("POST /v1/join", s.wrap(s.begin))
	m.HandleFunc("POST /v1/confirm", s.wrap(s.confirm))
	return m
}

type refused struct{ why string }

func (r *refused) Error() string { return r.why }

// Refused tells whether trying again is pointless.
func Refused(err error) bool {
	var r *refused
	return errors.As(err, &r)
}

func (s *Server) wrap(f func(*http.Request, *Ask) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		answer := func(code int, v any) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(code)
			json.NewEncoder(w).Encode(v)
		}
		from := netx.Network(r.RemoteAddr)
		if !s.rates.Allow(from) {
			answer(429, map[string]string{"error": "too many attempts"})
			return
		}
		q := &Ask{}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(q); err != nil {
			answer(400, map[string]string{"error": "bad request"})
			return
		}
		out, err := f(r, q)
		var no *refused
		switch {
		case errors.As(err, &no):
			s.Log.Warn("workload refused", "from", from, "why", no.why)
			answer(403, map[string]string{"error": no.why})
		case err != nil:
			s.Log.Error("workload", "from", from, "err", err)
			answer(503, map[string]string{"error": "try again later"})
		default:
			answer(200, out)
		}
	}
}

// Ask is what a job sends: first its platform's token and its new public keys,
// then the signed statement about itself.
type Ask struct {
	Token     string          `json:"token"`
	SignKey   string          `json:"sign_key,omitempty"`
	WGKey     string          `json:"wg_key,omitempty"`
	Recipient string          `json:"recipient,omitempty"`
	Statement *trust.Envelope `json:"statement,omitempty"`
}

// Offer is the answer: who the job is going to be.
type Offer struct {
	Net       string          `json:"net"`
	Control   []string        `json:"control"`
	Range4    string          `json:"range4"`
	Statement *trust.Envelope `json:"statement"` // of kind node, signed with the join token
}

// who checks a token and finds the rule for it.
func (s *Server) who(ctx context.Context, raw, nodeID string) (*rule, map[string]string, error) {
	if len(raw) > 16<<10 {
		return nil, nil, &refused{"the token is too long"}
	}
	t, err := jose.ParseSignedCompact(raw, algs)
	if err != nil {
		return nil, nil, &refused{"no token of a platform"}
	}
	// Not trusted yet, it only tells which keys to check it with.
	var un struct {
		Issuer string `json:"iss"`
	}
	if json.Unmarshal(t.UnsafePayloadWithoutVerification(), &un) != nil {
		return nil, nil, &refused{"no token of a platform"}
	}
	var why error = &refused{"this server doesn't know the issuer of the token"}
	for _, r := range s.rules {
		if r.Issuer != un.Issuer {
			continue
		}
		v, err := r.verify(ctx)
		if err != nil {
			return nil, nil, err
		}
		tok, err := v.Verify(oidc.ClientContext(ctx, r.http), raw)
		if err != nil {
			why = &refused{"the token is not valid: " + trust.Printable(err.Error())}
			continue
		}
		// A job that can choose the audience ties the token to its key, so that
		// nobody else can use a copy.
		if !slices.Contains(tok.Audience, s.URL) && !slices.Contains(tok.Audience, Bound(s.URL, nodeID)) {
			why = &refused{"the token is for another audience, it must name " + s.URL}
			continue
		}
		var all map[string]any
		if err := tok.Claims(&all); err != nil {
			why = &refused{"the token is not valid"}
			continue
		}
		claims := map[string]string{}
		flatten("", all, claims)
		if miss := r.differs(claims); miss != "" {
			why = &refused{"no rule accepts this job, its " + miss + " differs"}
			continue
		}
		return r, claims, nil
	}
	return nil, nil, why
}

// Bound is the audience of a token that only one key can use.
func Bound(url, nodeID string) string { return url + "/" + nodeID }

var algs = []jose.SignatureAlgorithm{jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512, jose.ES256, jose.ES384, jose.ES512, jose.EdDSA}

func (r *rule) verify(ctx context.Context) (*oidc.IDTokenVerifier, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c := &oidc.Config{SkipClientIDCheck: true}
	for _, a := range algs {
		c.SupportedSigningAlgs = append(c.SupportedSigningAlgs, string(a))
	}
	if r.Keys != "" { // read each time, a cluster can change its keys
		b, err := os.ReadFile(r.Keys)
		if err != nil {
			return nil, err
		}
		var set jose.JSONWebKeySet
		if err := json.Unmarshal(b, &set); err != nil {
			return nil, fmt.Errorf("%s: %w", r.Keys, err)
		}
		return oidc.NewVerifier(r.Issuer, keySet(set), c), nil
	}
	if r.verifier == nil {
		p, err := oidc.NewProvider(oidc.ClientContext(context.WithoutCancel(ctx), r.http), r.Issuer)
		if err != nil {
			return nil, err
		}
		r.verifier = p.Verifier(c)
	}
	return r.verifier, nil
}

type keySet jose.JSONWebKeySet

func (k keySet) VerifySignature(_ context.Context, raw string) ([]byte, error) {
	t, err := jose.ParseSignedCompact(raw, algs)
	if err != nil {
		return nil, err
	}
	for _, x := range k.Keys {
		if len(t.Signatures) == 1 && (x.KeyID == t.Signatures[0].Header.KeyID || x.KeyID == "") && x.IsPublic() {
			if b, err := t.Verify(x.Key); err == nil {
				return b, nil
			}
		}
	}
	return nil, errors.New("signed by an unknown key")
}

// flatten turns nested claims into paths, as in kubernetes.io/namespace.
func flatten(p string, v any, out map[string]string) {
	switch v := v.(type) {
	case map[string]any:
		for k, x := range v {
			q := k
			if p != "" {
				q = p + "/" + k
			}
			flatten(q, x, out)
		}
	case string:
		out[p] = v
	case bool, float64:
		out[p] = fmt.Sprint(v)
	}
}

func (r *rule) differs(claims map[string]string) string {
	for k, want := range r.Match {
		got := claims[k]
		if p, any := strings.CutSuffix(want, "*"); any && len(got) > len(p) && strings.HasPrefix(got, p) {
			continue
		}
		if got != want || got == "" {
			return k
		}
	}
	return ""
}

var notName = regexp.MustCompile(`[^a-z0-9]+`)

// name builds a node name that tells which job it is. The end is random, so
// that no job can take or guess the name of another.
func name(prefix string, claims map[string]string) string {
	hint := claims["kubernetes.io/pod/name"]
	if hint == "" && claims["run_id"] != "" {
		_, repo, _ := strings.Cut(claims["repository"], "/")
		hint = repo + "-" + claims["run_id"]
	}
	hint = strings.Trim(notName.ReplaceAllString(strings.ToLower(hint), "-"), "-")
	end := strings.ToLower(trust.NewID()[:6])
	if n := 63 - len(prefix) - len(end) - 1; len(hint) > n {
		hint = strings.Trim(hint[len(hint)-max(n, 0):], "-")
	}
	if hint != "" {
		end = "-" + end
	}
	return prefix + hint + end
}

// holder is the one thing of the platform that an identity belongs to.
func holder(iss string, c map[string]string) string {
	for _, k := range []string{"kubernetes.io/pod/uid", "jti"} {
		if c[k] != "" {
			return iss + " " + k + " " + c[k]
		}
	}
	return iss + " " + c["sub"] + " " + c["iat"]
}

func (s *Server) begin(r *http.Request, q *Ask) (any, error) {
	id := trust.NodeID(q.SignKey)
	u, claims, err := s.who(r.Context(), q.Token, id)
	if err != nil {
		return nil, err
	}
	if err := u.usable(); err != nil {
		return nil, err
	}
	st := u.led.State()
	d := st.Delegations[u.join.Delegation]
	now := time.Now()
	n := &trust.Node{ID: id, Name: name(strings.TrimSuffix(d.Name, "*"), claims), Kind: d.Kind, User: d.User, Tags: d.Tags, SignKey: q.SignKey, WGKey: q.WGKey, Recipient: q.Recipient,
		IP6: trust.NodeIP6(u.join.Net, id), Delegation: d.ID, NotBefore: now, NotAfter: now.Add(d.NodeTTL)}
	if n.IP4, err = s.address(st, id); err != nil {
		return nil, err
	}
	e, err := trust.Sign(u.join.Net, trust.KNode, n, u.join.Key)
	if err != nil {
		return nil, &refused{"unusable keys"}
	}
	return &Offer{Net: u.join.Net, Control: u.client.URLs(), Range4: st.Addrs().Range.String(), Statement: e}, nil
}

func (s *Server) address(st *trust.State, id string) (netip.Addr, error) {
	used := map[netip.Addr]bool{}
	for _, o := range st.Nodes {
		used[o.IP4] = st.LiveNode(o.ID) != nil || used[o.IP4]
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for a, t := range s.taken {
		if time.Since(t) > time.Minute {
			delete(s.taken, a)
		}
	}
	for salt := range 100000 {
		a := st.Addrs().Pick(id, salt)
		if _, soon := s.taken[a]; !soon && !used[a] && st.Addrs().ForNode(a) {
			s.taken[a] = time.Now()
			return a, nil
		}
	}
	return netip.Addr{}, errors.New("no free address")
}

func (s *Server) confirm(r *http.Request, q *Ask) (any, error) {
	if q.Statement == nil || q.Statement.Kind != trust.KNode {
		return nil, &refused{"no statement"}
	}
	n, err := trust.Decode[trust.Node](q.Statement)
	if err != nil {
		return nil, &refused{"no statement"}
	}
	u, claims, err := s.who(r.Context(), q.Token, n.ID)
	if err != nil {
		return nil, err
	}
	// The first signature is this server's own, so the content is what it offered.
	if n.Delegation != u.join.Delegation || !q.Statement.SignedBy(u.join.Net, u.join.Key.Public()) || time.Since(n.NotBefore) > time.Minute {
		return nil, &refused{"this wasn't offered, or too long ago"}
	}
	if _, err := u.client.Put(r.Context(), q.Statement); err != nil {
		return nil, fmt.Errorf("join: %w", err)
	}
	h := holder(u.Issuer, claims)
	s.mu.Lock() // looked up and replaced at once, or two at the same moment would both stay
	for k, a := range s.alive {
		if time.Now().After(a.until) {
			delete(s.alive, k)
		}
	}
	old, again := s.alive[h]
	s.alive[h] = alive{n.ID, n.NotAfter}
	s.mu.Unlock()
	s.Log.Info("workload joined", "name", n.Name, "subject", claims["sub"], "until", n.NotAfter.UTC().Format(time.RFC3339))
	if again && old.node != n.ID { // a container that started again, or a copied token: one of them has to go
		s.Log.Warn("the same workload joined before, its earlier identity ends", "node", old.node, "subject", claims["sub"])
		v := trust.Revocation{ID: trust.NewID(), Kind: "node", Target: old.node, Reason: "the workload joined again", At: time.Now()}
		e, err := trust.Sign(u.join.Net, trust.KRevoke, v, u.join.Key)
		if err == nil {
			_, err = u.client.Put(r.Context(), e)
		}
		if err != nil {
			s.Log.Warn("cannot end the earlier identity, it expires by itself", "node", old.node, "err", err)
		}
	}
	return map[string]string{"name": n.Name}, nil
}
