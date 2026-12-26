package hosted

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// idp is an identity provider where whoever comes is already logged in.
type idp struct {
	*httptest.Server
	key    *rsa.PrivateKey
	user   string
	mut    func(map[string]any)
	asked  url.Values
	pkceOK bool
}

func newIDP(t *testing.T) *idp {
	x := &idp{user: "Alice@x.test"}
	x.key, _ = rsa.GenerateKey(rand.Reader, 2048)
	m := http.NewServeMux()
	x.Server = httptest.NewServer(m)
	t.Cleanup(x.Close)
	m.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, 200, map[string]any{"issuer": x.URL, "authorization_endpoint": x.URL + "/auth", "token_endpoint": x.URL + "/token", "jwks_uri": x.URL + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"}})
	})
	m.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, 200, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: x.key.Public(), KeyID: "k", Algorithm: "RS256", Use: "sig"}}})
	})
	m.HandleFunc("/auth", func(w http.ResponseWriter, r *http.Request) {
		x.asked = r.URL.Query()
		http.Redirect(w, r, x.asked.Get("redirect_uri")+"?code=c1&state="+url.QueryEscape(x.asked.Get("state")), 303)
	})
	m.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		v := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		x.pkceOK = b64.EncodeToString(v[:]) == x.asked.Get("code_challenge")
		c := map[string]any{"iss": x.URL, "aud": "lockdown-agents", "sub": "1", "email": x.user, "email_verified": true, "nonce": x.asked.Get("nonce"), "iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix()}
		if x.mut != nil {
			x.mut(c)
		}
		reply(w, 200, map[string]any{"access_token": "x", "token_type": "Bearer", "id_token": x.jwt("JWT", c)})
	})
	return x
}

func (x *idp) jwt(typ string, c any) string {
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: x.key, KeyID: "k"}}, (&jose.SignerOptions{}).WithType(jose.ContentType(typ)))
	if err != nil {
		panic(err)
	}
	b, _ := json.Marshal(c)
	j, _ := s.Sign(b)
	t, _ := j.CompactSerialize()
	return t
}

type world struct {
	t      *testing.T
	idp    *idp
	s      *Server
	c      Config
	h      *httptest.Server
	web    *http.Client // a person's browser
	owner  string
	gone   error
	told   []string
	seen   http.Header
	agents []*Agent
}

const app = "https://assistant.test/cb"

func newWorld(t *testing.T) *world {
	w := &world{t: t, idp: newIDP(t), owner: "alice@x.test"}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "m"), []byte(strings.Repeat("s", 40)), 0o600)
	w.h = httptest.NewUnstartedServer(nil)
	w.h.StartTLS()
	t.Cleanup(w.h.Close)
	up := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		w.seen = r.Header.Clone()
		rw.Header().Set("Set-Cookie", "a=b")
		io.WriteString(rw, "tool answer for "+r.Host+r.URL.Path)
	}))
	t.Cleanup(up.Close)
	w.c = Config{URL: w.h.URL, Cert: "x", Key: "x", State: filepath.Join(dir, "state"), Login: Login{Issuer: w.idp.URL, ClientID: "lockdown-agents"}, Clients: []string{"assistant.test", "localhost"},
		Managed: []Managed{{ID: "corp", SecretFile: filepath.Join(dir, "m")}}, Agents: []AgentConfig{{"bot", "d"}, {"other", "d"}}}
	if err := w.c.Check(); err != nil {
		t.Fatal(err)
	}
	a := func(p string) *Agent {
		return &Agent{Path: p, Who: func(context.Context) (string, string, error) { return p, w.owner, w.gone },
			Tools: http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				w.seen = r.Header.Clone()
				io.WriteString(rw, "tools of "+p)
			}),
			Dial: func(ctx context.Context, addr string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", strings.TrimPrefix(up.URL, "http://"))
			},
			Tell: func(k, o string, d map[string]string) error {
				w.told = append(w.told, k+" "+o+" "+d["client"])
				return nil
			}}
	}
	w.agents = []*Agent{a("bot"), a("other")}
	w.start()
	return w
}

func (w *world) start() {
	s, err := New(w.c, w.agents, slog.New(slog.DiscardHandler))
	if err != nil {
		w.t.Fatal(err)
	}
	w.s = s
	w.h.Config.Handler = s.Handler()
	w.browser()
}

func (w *world) browser() {
	w.web = w.h.Client()
	c := *w.web
	c.Jar, _ = cookiejar.New(nil)
	c.CheckRedirect = func(r *http.Request, _ []*http.Request) error { // the assistant isn't really there
		if r.URL.Host == "assistant.test" || r.URL.Port() == "5999" {
			return http.ErrUseLastResponse
		}
		return nil
	}
	w.web = &c
}

func (w *world) json(r *http.Response, err error) (int, map[string]any) {
	if err != nil {
		w.t.Fatal(err)
	}
	defer r.Body.Close()
	m := map[string]any{}
	json.NewDecoder(r.Body).Decode(&m)
	return r.StatusCode, m
}

func (w *world) register(redirects ...string) string {
	b, _ := json.Marshal(map[string]any{"client_name": "Test app", "redirect_uris": redirects})
	c, m := w.json(w.web.Post(w.h.URL+"/register", "application/json", strings.NewReader(string(b))))
	if c != 201 {
		w.t.Fatal(c, m)
	}
	return m["client_id"].(string)
}

const verifier = "a-verifier-that-is-long-enough-for-everybody-here"

func ask0(client, resource string) url.Values {
	v := sha256.Sum256([]byte(verifier))
	return url.Values{"response_type": {"code"}, "client_id": {client}, "redirect_uri": {app}, "resource": {resource}, "state": {"st"}, "code_challenge": {b64.EncodeToString(v[:])}, "code_challenge_method": {"S256"}}
}

var hidden = regexp.MustCompile(`name="ask" value="([^"]+)"`)

// open shows the question. go answers it and follows the browser to the end.
func (w *world) open(q url.Values) (int, string, *url.URL) {
	r, err := w.web.Get(w.h.URL + "/authorize?" + q.Encode())
	if err != nil {
		w.t.Fatal(err)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	l, _ := r.Location()
	return r.StatusCode, string(b), l
}

func (w *world) agree(page string) url.Values {
	m := hidden.FindStringSubmatch(page)
	if m == nil {
		w.t.Fatal("no question: ", page)
	}
	r, err := w.web.PostForm(w.h.URL+"/consent", url.Values{"ask": {m[1]}, "answer": {"yes"}})
	if err != nil {
		w.t.Fatal(err)
	}
	r.Body.Close()
	l, err := r.Location()
	if err != nil {
		return url.Values{"status": {r.Status}}
	}
	return l.Query()
}

func (w *world) code(client, resource string) string {
	_, p, _ := w.open(ask0(client, resource))
	q := w.agree(p)
	if q.Get("code") == "" || q.Get("state") != "st" || q.Get("iss") != w.h.URL {
		w.t.Fatal(q)
	}
	return q.Get("code")
}

func (w *world) token(v url.Values) (int, map[string]any) {
	return w.json(w.h.Client().PostForm(w.h.URL+"/token", v))
}

func (w *world) redeem(client, code string) (int, map[string]any) {
	return w.token(url.Values{"grant_type": {"authorization_code"}, "client_id": {client}, "code": {code}, "redirect_uri": {app}, "code_verifier": {verifier}})
}

func (w *world) get(path, token string) (int, string, http.Header) {
	r, _ := http.NewRequest("POST", w.h.URL+path, strings.NewReader("{}"))
	r.Header.Set("Mcp-Method", "tools/list")
	r.Header.Set("X-Forwarded-For", "1.2.3.4")
	r.Header.Set("Cookie", "c=d")
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	a, err := w.h.Client().Do(r)
	if err != nil {
		w.t.Fatal(err)
	}
	defer a.Body.Close()
	b, _ := io.ReadAll(a.Body)
	return a.StatusCode, string(b), a.Header
}

func TestSignIn(t *testing.T) {
	w := newWorld(t)
	c, _, h := w.get("/bot", "")
	meta := regexp.MustCompile(`resource_metadata="([^"]+)"`).FindStringSubmatch(h.Get("WWW-Authenticate"))
	if c != 401 || meta == nil {
		t.Fatal(c, h)
	}
	_, m := w.json(w.web.Get(meta[1]))
	if m["resource"] != w.h.URL+"/bot" {
		t.Fatal(m)
	}
	id := w.register(app)
	_, page, _ := w.open(ask0(id, w.h.URL+"/bot"))
	if !strings.Contains(page, "Test app") || !strings.Contains(page, "assistant.test") {
		t.Fatal(page)
	}
	code := w.agree(page).Get("code")
	if !w.idp.pkceOK {
		t.Error("the way to the identity provider has no PKCE")
	}
	c, tok := w.redeem(id, code)
	if c != 200 {
		t.Fatal(tok)
	}
	at, rt := tok["access_token"].(string), tok["refresh_token"].(string)
	if c, b, _ := w.get("/bot", at); c != 200 || b != "tools of bot" {
		t.Fatal(c, b)
	}
	if w.seen.Get("Authorization") != "" || w.seen.Get("Cookie") != "" {
		t.Error("the token went on to the agent")
	}
	for _, p := range []string{"/other", "/bot/tickets", "/nothing", "/bot/../other"} {
		if c, _, _ := w.get(p, at); c != 401 {
			t.Errorf("%s with a token for another address: %d", p, c)
		}
	}
	if len(w.told) != 1 || w.told[0] != "agent.signin ok Test app" {
		t.Error(w.told)
	}

	// The next pair of tokens. A lost answer is no reason to log in again.
	next := func(rt string) (int, map[string]any) {
		return w.token(url.Values{"grant_type": {"refresh_token"}, "client_id": {id}, "refresh_token": {rt}})
	}
	c, two := next(rt)
	if c != 200 {
		t.Fatal(two)
	}
	if c, _ := next(rt); c != 200 {
		t.Error("the answer got lost, and that was the end")
	}
	// Restarting keeps the sign-ins.
	w.start()
	if c, _, _ := w.get("/bot", at); c != 200 {
		t.Error("signed out by a restart")
	}
	w.s.mu.Lock()
	for _, x := range w.s.sess {
		x.Turned = time.Now().Add(-time.Minute)
	}
	w.s.mu.Unlock()
	if c, m := next(two["refresh_token"].(string)); c != 400 || m["error"] != "invalid_grant" {
		t.Error("an old refresh token works", c, m)
	}
	if c, _, _ := w.get("/bot", at); c != 401 {
		t.Error("a copied refresh token didn't end the sign-in")
	}
}

func TestOneServerOnly(t *testing.T) {
	w := newWorld(t)
	id := w.register(app)
	_, tok := w.redeem(id, w.code(id, w.h.URL+"/bot/tickets"))
	at := tok["access_token"].(string)
	c, b, h := w.get("/bot/tickets", at)
	if c != 200 || b != "tool answer for tickets/" || h.Get("Set-Cookie") != "" {
		t.Error(c, b, h)
	}
	if w.seen.Get("Mcp-Method") == "" || w.seen.Get("Authorization") != "" || w.seen.Get("Cookie") != "" || w.seen.Get("X-Forwarded-For") != "" {
		t.Error("headers:", w.seen)
	}
	if c, _, _ := w.get("/bot", at); c != 401 {
		t.Error("a token for one server opens all tools")
	}
}

func TestSignInRefused(t *testing.T) {
	w := newWorld(t)
	id := w.register(app)
	res := w.h.URL + "/bot"
	for name, mut := range map[string]func(url.Values){
		"another address for the answer": func(q url.Values) { q.Set("redirect_uri", "https://assistant.test/other") },
		"a made-up client":               func(q url.Values) { q.Set("client_id", id[:len(id)-4]+"AAAA") },
		"metadata from a stranger":       func(q url.Values) { q.Set("client_id", "https://evil.test/c.json") },
		"two addresses":                  func(q url.Values) { q["redirect_uri"] = append(q["redirect_uri"], "https://evil.test/") },
	} {
		q := ask0(id, res)
		mut(q)
		if c, _, l := w.open(q); c != 400 || l != nil {
			t.Errorf("%s: %d %v", name, c, l)
		}
	}
	for name, mut := range map[string]func(url.Values){
		"no PKCE":         func(q url.Values) { q.Del("code_challenge") },
		"plain PKCE":      func(q url.Values) { q.Set("code_challenge_method", "plain") },
		"no resource":     func(q url.Values) { q.Del("resource") },
		"a foreign one":   func(q url.Values) { q.Set("resource", "https://evil.test/bot") },
		"an unknown one":  func(q url.Values) { q.Set("resource", w.h.URL+"/nobody") },
		"an implicit one": func(q url.Values) { q.Set("response_type", "token") },
	} {
		q := ask0(id, res)
		mut(q)
		if c, _, l := w.open(q); c != 303 || l.Query().Get("error") == "" || l.Query().Get("iss") != w.h.URL {
			t.Errorf("%s: %d %v", name, c, l)
		}
	}
	for _, r := range []string{"https://evil.test/cb", "http://assistant.test/cb", "javascript:alert(1)", "https://assistant.test@evil.test/", "myapp://cb"} {
		b, _ := json.Marshal(map[string]any{"client_name": "x", "redirect_uris": []string{r}})
		if c, _ := w.json(w.web.Post(w.h.URL+"/register", "application/json", strings.NewReader(string(b)))); c != 400 {
			t.Error("registered", r)
		}
	}

	// Somebody else starts it and has the victim finish.
	_, p, _ := w.open(ask0(id, res))
	mine := w.web
	w.browser()
	if q := w.agree(p); q.Get("code") != "" || q.Get("status") == "" {
		t.Error("another browser finished the sign-in", q)
	}
	w.web = mine
	// The question can't be skipped by handing its value to a later step.
	r, _ := w.web.Get(w.h.URL + "/callback?code=c1&state=" + url.QueryEscape(hidden.FindStringSubmatch(p)[1]))
	if r.StatusCode != 400 {
		t.Error("signed in without a question:", r.Status)
	}

	for name, set := range map[string]func(){
		"another person":           func() { w.idp.user = "mallory@x.test" },
		"an unchecked address":     func() { w.idp.mut = func(c map[string]any) { c["email_verified"] = false } },
		"a login for another app":  func() { w.idp.mut = func(c map[string]any) { c["aud"] = "wiki" } },
		"a login from before":      func() { w.idp.mut = func(c map[string]any) { c["nonce"] = "x" } },
		"a login that has expired": func() { w.idp.mut = func(c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() } },
		"an agent that is out":     func() { w.gone = errors.New("revoked") },
	} {
		w.idp.user, w.idp.mut, w.gone = "alice@x.test", nil, nil
		set()
		_, p, _ := w.open(ask0(id, res))
		if q := w.agree(p); q.Get("error") != "access_denied" || q.Get("code") != "" {
			t.Errorf("%s: %v", name, q)
		}
	}
	w.idp.user, w.idp.mut, w.gone = "alice@x.test", nil, nil

	// Codes.
	code := w.code(id, res)
	other := w.register(app, "https://assistant.test/2")
	for name, v := range map[string]url.Values{
		"another client":   {"client_id": {other}},
		"another verifier": {"code_verifier": {strings.Repeat("x", 50)}},
		"another address":  {"redirect_uri": {"https://assistant.test/2"}},
	} {
		f := url.Values{"grant_type": {"authorization_code"}, "client_id": {id}, "code": {code}, "redirect_uri": {app}, "code_verifier": {verifier}}
		for k, x := range v {
			f[k] = x
		}
		if c, m := w.token(f); c != 400 || m["error"] != "invalid_grant" {
			t.Errorf("%s: %d %v", name, c, m)
		}
	}
	_, tok := w.redeem(id, code)
	at := tok["access_token"].(string)
	if c, _ := w.redeem(id, code); c != 400 {
		t.Error("a code works twice")
	}
	if c, _, _ := w.get("/bot", at); c != 401 {
		t.Error("a copied code didn't end the sign-in")
	}
	if _, b, _ := w.get("/bot", "la_"+strings.Split(at[3:], ".")[0]+".AAAA"); strings.Contains(b, "tools") {
		t.Error("a forged token works")
	}

	// The person leaves: the running token is short, there is no next one.
	_, tok = w.redeem(id, w.code(id, res))
	w.owner = "carol@x.test"
	if c, m := w.token(url.Values{"grant_type": {"refresh_token"}, "client_id": {id}, "refresh_token": {tok["refresh_token"].(string)}}); c != 400 || m["error"] != "invalid_grant" {
		t.Error("the agent has another person now", c, m)
	}
	if c, _, _ := w.get("/bot", tok["access_token"].(string)); c != 401 {
		t.Error("the sign-in goes on")
	}
}

func TestClientMetadata(t *testing.T) {
	w := newWorld(t)
	doc := map[string]any{}
	n := 0
	m := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		n++
		if r.URL.Path == "/moved" {
			http.Redirect(rw, r, "/c.json", 302)
			return
		}
		reply(rw, 200, doc)
	}))
	defer m.Close()
	// The name assistant.test leads to the test server.
	tr := m.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig.ServerName = "example.com"
	tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", m.Listener.Addr().String())
	}
	w.s.meta.Transport = tr
	id := "https://assistant.test/c.json"
	doc["client_id"], doc["client_name"], doc["redirect_uris"] = "https://assistant.test/else", "Doc app", []string{app, "http://localhost/callback"}
	if c, _, _ := w.open(ask0(id, w.h.URL+"/bot")); c != 400 {
		t.Error("a document about somebody else is accepted")
	}
	doc["client_id"] = "https://assistant.test/moved"
	if c, _, _ := w.open(ask0("https://assistant.test/moved", w.h.URL+"/bot")); c != 400 {
		t.Error("a redirect is followed")
	}
	doc["client_id"] = id
	if c, tok := w.redeem(id, w.code(id, w.h.URL+"/bot")); c != 200 {
		t.Error(tok)
	}
	// Any port on the person's own computer, but no other path.
	q := ask0(id, w.h.URL+"/bot")
	q.Set("redirect_uri", "http://localhost:5999/callback")
	_, p, _ := w.open(q)
	if !strings.Contains(p, "program on your computer") || w.agree(p).Get("code") == "" {
		t.Error("a program on the computer can't connect")
	}
	q.Set("redirect_uri", "http://localhost:5999/else")
	if c, _, _ := w.open(q); c != 400 {
		t.Error("another path is accepted")
	}
	if n != 3 {
		t.Error("fetched", n)
	}
}

func TestVouched(t *testing.T) {
	w := newWorld(t)
	n := 0
	good := func() map[string]any {
		n++
		return map[string]any{"iss": w.idp.URL, "aud": w.h.URL, "sub": "1", "email": "alice@x.test", "client_id": "corp", "resource": w.h.URL + "/bot", "jti": "j" + string(rune('a'+n)), "iat": time.Now().Unix(), "exp": time.Now().Add(5 * time.Minute).Unix()}
	}
	send := func(typ string, c map[string]any, secret string) (int, map[string]any) {
		r, _ := http.NewRequest("POST", w.h.URL+"/token", strings.NewReader(url.Values{"grant_type": {jwtBearer}, "assertion": {w.idp.jwt(typ, c)}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.SetBasicAuth("corp", secret)
		return w.json(w.h.Client().Do(r))
	}
	const typ = "oauth-id-jag+jwt"
	secret := strings.Repeat("s", 40)
	ok := good()
	c, tok := send(typ, ok, secret)
	if c != 200 || tok["refresh_token"] != nil {
		t.Fatal(c, tok)
	}
	if c, b, _ := w.get("/bot", tok["access_token"].(string)); c != 200 || b != "tools of bot" {
		t.Error(c, b)
	}
	if c, _ := send(typ, ok, secret); c != 400 {
		t.Error("an assertion works twice")
	}
	if c, _ := send(typ, good(), "wrong"); c != 401 {
		t.Error("the secret isn't checked")
	}
	if c, _ := send("JWT", good(), secret); c != 400 {
		t.Error("an ordinary login token is taken")
	}
	for name, x := range map[string][2]any{"aud": {"aud", "https://else.test"}, "two audiences": {"aud", []string{w.h.URL, "x"}}, "client": {"client_id", "wiki"}, "person": {"email", "mallory@x.test"},
		"expired": {"exp", time.Now().Add(-time.Hour).Unix()}, "issuer": {"iss", "https://evil.test"}, "resource": {"resource", "https://else.test/bot"}, "no id": {"jti", ""}, "no person": {"email", ""}} {
		c := good()
		c[x[0].(string)] = x[1]
		if code, m := send(typ, c, secret); code != 400 {
			t.Errorf("%s: %d %v", name, code, m)
		}
	}
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	mine := w.idp.key
	w.idp.key = other
	forged := w.idp.jwt(typ, good())
	w.idp.key = mine
	if c, _ := w.token(url.Values{"grant_type": {jwtBearer}, "assertion": {forged}, "client_id": {"corp"}, "client_secret": {secret}}); c != 400 {
		t.Error("a forged assertion is taken")
	}
}
