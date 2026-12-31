package gateway

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/adamdekan/lockdown/internal/audit"
	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
)

const (
	storeFresh = time.Minute     // a value is read again after this time
	storeKeep  = 5 * time.Minute // and used for so long if the store doesn't answer
	storeAgain = 20 * time.Second
	storeAnswr = 1 << 20
)

// stored is what a gateway holds of one secret, in memory only.
type stored struct {
	mu     sync.Mutex // held while the store is asked, so that callers share one answer
	key    string
	fields map[string]string
	at     time.Time
	err    error
	failed time.Time
	told   time.Time
}

type login struct {
	mu    sync.Mutex
	key   string
	token string
	until time.Time
}

type storeCache struct {
	mu      sync.Mutex
	secrets map[string]*stored
	logins  map[string]*login

	certMu     sync.Mutex
	certs      []azureCert
	certFailed time.Time
}

func entry[T any](mu *sync.Mutex, m *map[string]*T, name string) *T {
	mu.Lock()
	defer mu.Unlock()
	if *m == nil {
		*m = map[string]*T{}
	}
	if (*m)[name] == nil {
		(*m)[name] = new(T)
	}
	return (*m)[name]
}

// sweep forgets values that were not used again.
func (c *storeCache) sweep() {
	c.mu.Lock()
	all := make([]*stored, 0, len(c.secrets))
	for _, s := range c.secrets {
		all = append(all, s)
	}
	c.mu.Unlock()
	for _, s := range all {
		if s.mu.TryLock() {
			if s.fields != nil && time.Since(s.at) > storeKeep {
				s.fields = nil
			}
			s.mu.Unlock()
		}
	}
}

// storeRefused is an answer of the store, in contrast to none.
type storeRefused struct {
	code int
	msg  string
}

func (e *storeRefused) Error() string { return fmt.Sprintf("the store answered %d: %s", e.code, e.msg) }

// final says that the store decided this, and isn't just in trouble.
func (e *storeRefused) final() bool { return e.code < 500 && e.code != http.StatusTooManyRequests }

// fromStore reads a secret that stays in the company's own secrets manager.
func (g *Gateway) fromStore(d *policy.Secret, s *policy.Store) (map[string]string, error) {
	b, _ := json.Marshal([]any{d, s})
	key := string(b)
	c := entry(&g.stores.mu, &g.stores.secrets, d.Name)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.key != key {
		c.key, c.fields, c.err, c.failed, c.told = key, nil, nil, time.Time{}, time.Time{}
	}
	if c.fields != nil && time.Since(c.at) < storeFresh {
		return c.fields, nil
	}
	// While there is a value to go on with, nobody waits for a store that is
	// down more than once in a while.
	if c.fields != nil && time.Since(c.at) < storeKeep && time.Since(c.failed) < storeAgain {
		return c.fields, nil
	}
	if time.Since(c.failed) < 2*time.Second {
		return nil, c.err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	at := time.Now()
	f, version, err := g.readStore(ctx, d, s)
	ev := audit.Event{Type: "secret.read", Outcome: "ok", Principal: "gateway:" + g.Self.Name, Node: g.Self.ID, Resource: d.Name, Detail: map[string]string{"store": s.Name}}
	if version != "" {
		ev.Detail["version"] = version
	}
	if err == nil {
		if err := g.Audit.Write(ev); err != nil {
			return nil, err
		}
		c.fields, c.at, c.err, c.failed, c.told = f, at, nil, time.Time{}, time.Time{}
		return f, nil
	}
	c.err, c.failed = fmt.Errorf("%s: %w", s.Name, err), time.Now()
	var no *storeRefused
	if errors.As(err, &no) && no.final() {
		c.fields = nil // the store took the right away, or the secret is gone
	}
	if time.Since(c.told) > time.Minute {
		c.told = time.Now()
		ev.Outcome, ev.Detail["error"] = "error", err.Error()
		g.Audit.Write(ev)
		g.Log.Warn("secret store", "secret", d.Name, "store", s.Name, "err", err)
	}
	if c.fields != nil && time.Since(c.at) < storeKeep {
		return c.fields, nil
	}
	c.fields = nil
	return nil, c.err
}

func (g *Gateway) readStore(ctx context.Context, d *policy.Secret, s *policy.Store) (map[string]string, string, error) {
	u, err := url.Parse(s.Address)
	if err != nil {
		return nil, "", err
	}
	tc, err := tlsConfig(s.TLS, u.Hostname())
	if err != nil {
		return nil, "", err
	}
	t := &http.Transport{TLSClientConfig: tc, ForceAttemptHTTP2: true, DisableKeepAlives: true, TLSHandshakeTimeout: 5 * time.Second}
	c := &storeClient{store: s, http: &http.Client{Transport: t, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	l := entry(&g.stores.mu, &g.stores.logins, s.Name)
	for again := false; ; again = true {
		tok, err := g.signIn(ctx, c, l, again)
		if err != nil {
			return nil, "", fmt.Errorf("sign in: %w", err)
		}
		read, unknown := c.vaultRead, http.StatusForbidden
		if s.Type == "azure" {
			read, unknown = c.azureRead, http.StatusUnauthorized
		}
		in, version, err := read(ctx, tok, d)
		var no *storeRefused
		if !again && errors.As(err, &no) && no.code == unknown {
			continue // the answer can also mean that the token is no longer known
		}
		if err != nil {
			return nil, version, err
		}
		f, err := storeFields(d, in)
		return f, version, err
	}
}

// vaultRead returns what a key/value engine holds at a path, and its version.
func (c *storeClient) vaultRead(ctx context.Context, tok string, d *policy.Secret) (map[string]any, string, error) {
	path := d.From.Mount + "/" + d.From.Path
	if d.From.KV == 2 {
		path = d.From.Mount + "/data/" + d.From.Path
	}
	var got struct {
		Data json.RawMessage `json:"data"`
	}
	if err := c.vault(ctx, "GET", path, tok, nil, &got); err != nil {
		return nil, "", err
	}
	version := ""
	if d.From.KV == 2 {
		var v struct {
			Data     json.RawMessage `json:"data"`
			Metadata struct {
				Version int64 `json:"version"`
			} `json:"metadata"`
		}
		if err := json.Unmarshal(got.Data, &v); err != nil || v.Metadata.Version == 0 {
			return nil, "", errors.New("this isn't a key/value engine of version 2, see from.kv")
		}
		got.Data, version = v.Data, fmt.Sprint(v.Metadata.Version)
	}
	var in map[string]any
	if json.Unmarshal(got.Data, &in) != nil || in == nil {
		return nil, version, &storeRefused{http.StatusNotFound, "the secret is empty or deleted"}
	}
	return in, version, nil
}

func storeFields(d *policy.Secret, in map[string]any) (map[string]string, error) {
	need, may := d.Fields()
	out := map[string]string{}
	if d.From.User != "" {
		out["username"] = d.From.User
	}
	for _, k := range slices.Concat(need, may) {
		if out[k] != "" {
			continue
		}
		name := cmp.Or(d.From.Names[k], k)
		v, _ := in[name].(string)
		if v == "" {
			if slices.Contains(need, k) {
				return nil, fmt.Errorf("the secret has no text named %q, see from.names", name)
			}
			continue
		}
		if k == "token" {
			v = strings.TrimSpace(v)
		}
		out[k] = v
	}
	return out, nil
}

// signIn returns a token of the store. The gateway proves who it is with its
// own key, so there is no password for the store anywhere.
func (g *Gateway) signIn(ctx context.Context, c *storeClient, l *login, anew bool) (string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b, _ := json.Marshal(c.store)
	if !anew && l.key == string(b) && time.Now().Before(l.until) {
		return l.token, nil
	}
	l.token = ""
	now := time.Now()
	in := g.vaultSignIn
	if c.store.Type == "azure" {
		in = g.azureSignIn
	}
	tok, ttl, err := in(ctx, c)
	if err != nil {
		return "", err
	}
	l.key, l.token, l.until = string(b), tok, now.Add(min(ttl/2, 10*time.Minute))
	return tok, nil
}

func (g *Gateway) vaultSignIn(ctx context.Context, c *storeClient) (string, time.Duration, error) {
	now := time.Now()
	jwt, err := g.Key.JWT(map[string]any{"iss": StoreIssuer(g.Ledger.State().Net), "sub": g.Self.ID, "name": g.Self.Name, "aud": c.store.Address,
		"iat": now.Unix(), "nbf": now.Add(-5 * time.Second).Unix(), "exp": now.Add(time.Minute).Unix(), "jti": trust.NewID()})
	if err != nil {
		return "", 0, err
	}
	var out struct {
		Auth struct {
			Token string `json:"client_token"`
			TTL   int64  `json:"lease_duration"`
		} `json:"auth"`
	}
	if err := c.vault(ctx, "POST", "auth/"+c.store.Auth+"/login", "", map[string]string{"role": c.store.Role, "jwt": jwt}, &out); err != nil {
		return "", 0, err
	}
	if out.Auth.Token == "" {
		return "", 0, errors.New("the store gave no token")
	}
	return out.Auth.Token, time.Duration(out.Auth.TTL) * time.Second, nil
}

// StoreIssuer names a network in the tokens that its gateways sign.
func StoreIssuer(net string) string { return "lockdown:" + net }

type storeClient struct {
	store *policy.Store
	http  *http.Client
}

// vault calls the API of OpenBao and HashiCorp Vault.
func (c *storeClient) vault(ctx context.Context, method, path, token string, body, out any) error {
	h := http.Header{"X-Vault-Request": {"true"}}
	if token != "" {
		h.Set("X-Vault-Token", token)
	}
	if c.store.Namespace != "" {
		h.Set("X-Vault-Namespace", c.store.Namespace)
	}
	var b []byte
	if body != nil {
		b, _ = json.Marshal(body)
	}
	return c.call(ctx, method, c.store.Address+(&url.URL{Path: "/v1/" + path}).EscapedPath(), h, b, out)
}

func (c *storeClient) call(ctx context.Context, method, to string, h http.Header, body []byte, out any) error {
	r, err := http.NewRequestWithContext(ctx, method, to, bytes.NewReader(body))
	if err != nil {
		return err
	}
	r.Header = h
	w, err := c.http.Do(r)
	if err != nil {
		return err
	}
	defer w.Body.Close()
	b, err := io.ReadAll(io.LimitReader(w.Body, storeAnswr+1))
	if err != nil {
		return err
	}
	if len(b) > storeAnswr {
		return errors.New("the answer is too large")
	}
	if w.StatusCode != http.StatusOK {
		var e struct {
			Errors []string `json:"errors"`
		}
		json.Unmarshal(b, &e)
		msg := trust.Printable(strings.Join(strings.Fields(cmp.Or(strings.Join(e.Errors, " "), azureError(b))), " "))
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return &storeRefused{w.StatusCode, cmp.Or(msg, http.StatusText(w.StatusCode))}
	}
	if json.Unmarshal(b, out) != nil {
		return errors.New("the answer isn't what this kind of store gives") // the error of the parser could quote it
	}
	return nil
}

// StoreSetup prints the commands that let the gateways of a store read exactly
// the secrets that the policy takes from it. A gateway that is new or gone
// changes the list of keys.
func StoreSetup(st *trust.State, name string) (string, error) {
	s := st.Policy.Store(name)
	if s == nil {
		return "", fmt.Errorf("store %q is not declared in the policy", name)
	}
	if s.Type == "azure" {
		return azureSetup(st, s)
	}
	var keys []string
	var who []string
	for _, n := range st.Gateways(s.Gateway) {
		p, err := trust.PublicPEM(n.SignKey)
		if err != nil {
			return "", err
		}
		keys, who = append(keys, p), append(who, n.Name)
	}
	if len(keys) == 0 {
		return "", fmt.Errorf("no gateway with %s has joined yet", s.Gateway)
	}
	var rules strings.Builder
	paths := map[string]bool{}
	for _, d := range st.Policy.Secrets {
		if d.From == nil || d.From.Store != name {
			continue
		}
		p := d.From.Mount + "/" + d.From.Path
		if d.From.KV == 2 {
			p = d.From.Mount + "/data/" + d.From.Path
		}
		if !paths[p] {
			paths[p] = true
			fmt.Fprintf(&rules, "path %q { capabilities = [\"read\"] }\n", p)
		}
	}
	js := func(v any) string { b, _ := json.MarshalIndent(v, "", "  "); return string(b) }
	pol := "lockdown-" + name
	var b strings.Builder
	fmt.Fprintf(&b, "# For %s, run by an admin of %s. With HashiCorp Vault write vault instead of bao.\n", strings.Join(who, " and "), s.Address)
	fmt.Fprintf(&b, "# Run it again when a gateway joins, is revoked or joins anew, and when the policy names other secrets.\n")
	fmt.Fprintf(&b, "# Whoever has one of these keys can use every role of this mount, so use the mount for nothing else.\n")
	if s.Namespace != "" {
		fmt.Fprintf(&b, "export BAO_NAMESPACE='%s' VAULT_NAMESPACE='%s'\n", s.Namespace, s.Namespace)
	}
	fmt.Fprintf(&b, "bao auth list -format=json | grep -q '\"%s/\"' || bao auth enable -path='%s' jwt\n", s.Auth, s.Auth)
	fmt.Fprintf(&b, "bao write 'auth/%s/config' - <<'EOF'\n%s\nEOF\n", s.Auth, js(map[string]any{"jwt_validation_pubkeys": keys, "jwt_supported_algs": []string{"EdDSA"}, "bound_issuer": StoreIssuer(st.Net)}))
	fmt.Fprintf(&b, "bao policy write '%s' - <<'EOF'\n%sEOF\n", pol, rules.String())
	fmt.Fprintf(&b, "bao write 'auth/%s/role/%s' - <<'EOF'\n%s\nEOF\n", s.Auth, s.Role, js(map[string]any{"role_type": "jwt", "user_claim": "sub", "bound_audiences": []string{s.Address},
		"token_policies": []string{pol}, "token_no_default_policy": true, "token_type": "batch", "token_ttl": "10m", "token_max_ttl": "10m"}))
	return b.String(), nil
}
