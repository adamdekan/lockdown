// Package hosted gives AI assistants that run elsewhere, such as in a browser
// or at a provider, an address for the agents of this network. An assistant
// signs in with OAuth as the Model Context Protocol describes it: its person
// logs in at the company's identity provider, and only the person who answers
// for the agent gets through. From then on it works as that agent, through the
// agent's own node, so tasks, rules, approvals and the log stay the same.
package hosted

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/adamdekan/lockdown/internal/gateway"
	"github.com/adamdekan/lockdown/internal/netx"
	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
)

// Config is the file that describes the address.
type Config struct {
	URL    string `yaml:"url"`    // https://agents.example.com, also the name of the issuer
	Listen string `yaml:"listen"` // default :443
	Cert   string `yaml:"cert"`
	Key    string `yaml:"key"`
	State  string `yaml:"state"` // directory for the signing key and the sign-ins
	Login  Login  `yaml:"login"`
	// Clients are the hosts that assistants may come from, "localhost" for programs on a person's computer.
	Clients []string      `yaml:"clients"`
	Session time.Duration `yaml:"session"` // after this the person logs in again, default 8h
	Managed []Managed     `yaml:"managed"` // assistants that the identity provider vouches for (ID-JAG)
	Agents  []AgentConfig `yaml:"agents"`
}

type Login struct {
	Issuer     string `yaml:"issuer"`
	ClientID   string `yaml:"client_id"`
	SecretFile string `yaml:"client_secret_file"`
	Claim      string `yaml:"claim"` // default email
	CA         string `yaml:"ca"`    // file, for providers with a private CA
}

type Managed struct {
	ID         string `yaml:"client_id"`
	SecretFile string `yaml:"client_secret_file"`
	secret     string
}

type AgentConfig struct {
	Path string `yaml:"path"`
	Dir  string `yaml:"dir"` // state directory of the agent's node, which runs with lockdown up
}

// Agent is one agent of the network, reached through its own node.
type Agent struct {
	Path string
	// Who returns the agent's name and the person who answers for it, or an error once it is out.
	Who   func(context.Context) (name, user string, err error)
	Tools http.Handler
	Dial  func(ctx context.Context, addr string) (net.Conn, error)
	Tell  func(kind, outcome string, detail map[string]string) error
}

var pathOK = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// Check fills in defaults and finds what is wrong.
func (c *Config) Check() error {
	u, err := url.Parse(c.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return errors.New("url must look like https://agents.example.com")
	}
	c.URL = "https://" + strings.ToLower(u.Host)
	if c.Listen == "" {
		c.Listen = ":443"
	}
	if c.Login.Claim == "" {
		c.Login.Claim = "email"
	}
	if c.Session == 0 {
		c.Session = 8 * time.Hour
	}
	switch {
	case c.Cert == "" || c.Key == "":
		return errors.New("cert and key are required")
	case c.State == "":
		return errors.New("state is required, a directory of its own")
	case c.Login.Issuer == "" || c.Login.ClientID == "":
		return errors.New("login needs the issuer and the client_id of this address at your identity provider")
	case len(c.Clients) == 0 && len(c.Managed) == 0:
		return errors.New("clients is empty, name the hosts that assistants may come from, for example claude.ai")
	case c.Session < time.Minute || c.Session > 30*24*time.Hour:
		return errors.New("session must be between a minute and 30 days")
	case len(c.Agents) == 0:
		return errors.New("no agents")
	}
	for i := range c.Clients {
		c.Clients[i] = strings.ToLower(c.Clients[i])
		if strings.ContainsAny(c.Clients[i], "/*@ ") {
			return fmt.Errorf("clients: %q is not a host name", c.Clients[i])
		}
	}
	seen := map[string]bool{}
	for _, a := range c.Agents {
		if !pathOK.MatchString(a.Path) || seen[a.Path] || slices.Contains([]string{"authorize", "consent", "callback", "token", "register", "healthz"}, a.Path) {
			return fmt.Errorf("agents: %q can't be used as a path, or is used twice", a.Path)
		}
		if a.Dir == "" {
			return fmt.Errorf("agents: %s needs the dir of its node", a.Path)
		}
		seen[a.Path] = true
	}
	for i := range c.Managed {
		b, err := os.ReadFile(c.Managed[i].SecretFile)
		if err != nil {
			return err
		}
		if c.Managed[i].secret = strings.TrimSpace(string(b)); len(c.Managed[i].secret) < 32 || c.Managed[i].ID == "" {
			return errors.New("managed clients need an id and a secret of 32 characters or more")
		}
	}
	return nil
}

type Server struct {
	Config
	Log    *slog.Logger
	agents map[string]*Agent
	key    []byte // for everything this server signs for itself
	http   *http.Client
	meta   *http.Client // for the documents of assistants
	rates  netx.Rates
	secret string

	mu    sync.Mutex
	codes map[string]*code
	used  map[string]time.Time // identity assertions that were redeemed
	docs  map[string]*document
	sess  map[string]*session
}

// New prepares the server. The configuration must have passed Check.
func New(c Config, agents []*Agent, log *slog.Logger) (*Server, error) {
	s := &Server{Config: c, Log: log, agents: map[string]*Agent{}, codes: map[string]*code{}, used: map[string]time.Time{}, docs: map[string]*document{}, sess: map[string]*session{},
		rates: netx.Rates{Every: 5, Burst: 60}}
	for _, a := range agents {
		s.agents[a.Path] = a
	}
	if err := os.MkdirAll(c.State, 0o700); err != nil {
		return nil, err
	}
	kp := filepath.Join(c.State, "key")
	var err error
	if s.key, err = os.ReadFile(kp); errors.Is(err, os.ErrNotExist) {
		s.key = make([]byte, 32)
		rand.Read(s.key)
		err = trust.WriteFile(kp, s.key)
	}
	if err != nil {
		return nil, err
	}
	if len(s.key) != 32 {
		return nil, fmt.Errorf("%s is damaged, delete it to sign everybody out", kp)
	}
	if b, err := os.ReadFile(s.sessionFile()); err == nil {
		if err := json.Unmarshal(b, &s.sess); err != nil {
			return nil, fmt.Errorf("%s: %w", s.sessionFile(), err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if c.Login.SecretFile != "" {
		b, err := os.ReadFile(c.Login.SecretFile)
		if err != nil {
			return nil, err
		}
		s.secret = strings.TrimSpace(string(b))
	}
	var ca []byte
	if c.Login.CA != "" {
		if ca, err = os.ReadFile(c.Login.CA); err != nil {
			return nil, err
		}
	}
	if s.http, err = gateway.OIDCClient(&policy.OIDC{CA: string(ca)}); err != nil {
		return nil, err
	}
	s.meta = &http.Client{Timeout: 6 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirected") }}
	return s, nil
}

// Handler serves the address.
func (s *Server) Handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok\n")) })
	m.HandleFunc("GET /.well-known/oauth-authorization-server", s.metadata)
	m.HandleFunc("GET /.well-known/openid-configuration", s.metadata)
	m.HandleFunc("GET /.well-known/oauth-protected-resource/{agent}", s.resourceMetadata)
	m.HandleFunc("GET /.well-known/oauth-protected-resource/{agent}/{resource}", s.resourceMetadata)
	m.HandleFunc("GET /authorize", s.authorize)
	m.HandleFunc("POST /consent", s.consent)
	m.HandleFunc("GET /callback", s.callback)
	m.HandleFunc("POST /token", s.token)
	m.HandleFunc("POST /register", s.register)
	m.HandleFunc("/{agent}", s.serve)
	m.HandleFunc("/{agent}/{resource}", s.serve)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if "https://"+strings.ToLower(r.Host) != s.URL {
			http.Error(w, "wrong host", http.StatusMisdirectedRequest)
			return
		}
		h := w.Header()
		h.Set("Strict-Transport-Security", "max-age=31536000")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'")
		m.ServeHTTP(w, r)
	})
}

// target finds the agent and the resource behind a path, and its full address.
func (s *Server) target(agent, resource string) (*Agent, string) {
	a := s.agents[agent]
	if a == nil || resource != "" && !pathOK.MatchString(resource) {
		return nil, ""
	}
	u := s.URL + "/" + agent
	if resource != "" {
		u += "/" + resource
	}
	return a, u
}

func (s *Server) resourceMetadata(w http.ResponseWriter, r *http.Request) {
	a, u := s.target(r.PathValue("agent"), r.PathValue("resource"))
	if a == nil {
		http.NotFound(w, r)
		return
	}
	reply(w, 200, map[string]any{"resource": u, "authorization_servers": []string{s.URL}, "bearer_methods_supported": []string{"header"}, "resource_name": "Lockdown, agent " + a.Path})
}

// serve passes what an assistant asks to its agent. The answer to a wrong path
// is the same as to a missing sign-in, so nobody can look for names.
func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	a, u := s.target(r.PathValue("agent"), r.PathValue("resource"))
	raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if a == nil || !ok || s.access(raw, u) == nil {
		if !s.rates.Allow(netx.Network(r.RemoteAddr)) {
			http.Error(w, "too many attempts", http.StatusTooManyRequests)
			return
		}
		c := `Bearer resource_metadata="` + s.URL + "/.well-known/oauth-protected-resource" + strings.TrimSuffix(r.URL.EscapedPath(), "/") + `"`
		if raw != "" {
			c += `, error="invalid_token"`
		}
		w.Header().Set("WWW-Authenticate", c)
		reply(w, http.StatusUnauthorized, map[string]string{"error": "sign in first"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
	// The token was for this server. Nothing behind it may see it.
	r.Header.Del("Authorization")
	r.Header.Del("Cookie")
	if r.PathValue("resource") == "" {
		a.Tools.ServeHTTP(w, r)
		return
	}
	s.pass(a, r.PathValue("resource")).ServeHTTP(w, r)
}

var passed = []string{"Accept", "Content-Type", "Last-Event-Id"}

// pass hands a request to an MCP server behind a gateway, through the agent's
// node. The gateway decides whether the agent may, tool by tool.
func (s *Server) pass(a *Agent, resource string) http.Handler {
	return &httputil.ReverseProxy{
		FlushInterval: -1,
		ErrorLog:      slog.NewLogLogger(s.Log.Handler(), slog.LevelDebug),
		Transport:     &http.Transport{DisableKeepAlives: true, ResponseHeaderTimeout: 2 * time.Minute, DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) { return a.Dial(ctx, addr) }},
		Rewrite: func(p *httputil.ProxyRequest) {
			h := http.Header{"User-Agent": {"lockdown"}}
			for k, v := range p.In.Header {
				if slices.Contains(passed, k) || strings.HasPrefix(k, "Mcp-") {
					h[k] = v
				}
			}
			p.Out.Header, p.Out.Host = h, resource
			p.Out.URL = &url.URL{Scheme: "http", Host: resource, Path: "/"}
		},
		ModifyResponse: func(r *http.Response) error {
			r.Header.Del("Set-Cookie")
			r.Header.Del("Www-Authenticate")
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			s.Log.Debug("not reached", "resource", resource, "err", err)
			reply(w, http.StatusBadGateway, map[string]string{"error": "this agent doesn't reach " + resource})
		},
	}
}

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}
