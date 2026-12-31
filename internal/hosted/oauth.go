package hosted

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/adamdekan/lockdown/internal/netx"
	"github.com/adamdekan/lockdown/internal/trust"
	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	accessFor   = 10 * time.Minute
	askFor      = 10 * time.Minute // to log in
	codeFor     = time.Minute
	maxSessions = 100 // per agent
	jwtBearer   = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	cookieName  = "__Host-lockdown-agents"
)

var b64 = base64.RawURLEncoding

func (s *Server) metadata(w http.ResponseWriter, _ *http.Request) {
	m := map[string]any{
		"issuer": s.URL, "authorization_endpoint": s.URL + "/authorize", "token_endpoint": s.URL + "/token", "registration_endpoint": s.URL + "/register",
		"response_types_supported": []string{"code"}, "grant_types_supported": []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported": []string{"S256"}, "token_endpoint_auth_methods_supported": []string{"none"},
		"scopes_supported": []string{"offline_access"}, "client_id_metadata_document_supported": true, "authorization_response_iss_parameter_supported": true,
	}
	if len(s.Managed) > 0 {
		m["grant_types_supported"] = []string{"authorization_code", "refresh_token", jwtBearer}
		m["token_endpoint_auth_methods_supported"] = []string{"none", "client_secret_basic", "client_secret_post"}
		m["authorization_grant_profiles_supported"] = []string{"urn:ietf:params:oauth:grant-profile:id-jag"}
	}
	reply(w, 200, m)
}

// What the server needs to remember between two steps travels with the browser,
// signed, so strangers can't fill its memory. The purpose keeps a value from
// one step out of all others.

func (s *Server) mac(purpose, v string) []byte {
	h := hmac.New(sha256.New, s.key)
	fmt.Fprintf(h, "%d %s %s", len(purpose), purpose, v)
	return h.Sum(nil)
}

func (s *Server) seal(purpose string, v any) string {
	b, _ := json.Marshal(v)
	t := b64.EncodeToString(b)
	return t + "." + b64.EncodeToString(s.mac(purpose, t))
}

func (s *Server) open(purpose, t string, v any) bool {
	p, sig, ok := strings.Cut(t, ".")
	m, err := b64.DecodeString(sig)
	if !ok || err != nil || !hmac.Equal(m, s.mac(purpose, p)) {
		return false
	}
	b, err := b64.DecodeString(p)
	return err == nil && json.Unmarshal(b, v) == nil
}

func random() string {
	b := make([]byte, 24)
	rand.Read(b)
	return b64.EncodeToString(b)
}

func hash(t string) string {
	h := sha256.Sum256([]byte(t))
	return b64.EncodeToString(h[:])
}

// document describes an assistant, from its own metadata or its registration.
type document struct {
	ID        string   `json:"client_id,omitempty"`
	Name      string   `json:"client_name"`
	Redirects []string `json:"redirect_uris"`
	until     time.Time
}

func loopback(host string) bool { return host == "localhost" || host == "127.0.0.1" || host == "::1" }

// trusted tells whether an address belongs to a host that assistants may come from.
func (s *Server) trusted(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Fragment != "" || u.Host == "" {
		return false
	}
	h := strings.ToLower(u.Hostname())
	if loopback(h) {
		return u.Scheme == "http" && slices.Contains(s.Clients, "localhost")
	}
	return u.Scheme == "https" && slices.Contains(s.Clients, h)
}

func (d *document) check(s *Server) error {
	if d.Name = strings.TrimSpace(trust.Printable(d.Name)); d.Name == "" || len(d.Name) > 100 {
		return errors.New("the assistant has no usable name")
	}
	if len(d.Redirects) == 0 || len(d.Redirects) > 10 {
		return errors.New("one to ten redirect_uris are needed")
	}
	for _, r := range d.Redirects {
		if len(r) > 500 || !s.trusted(r) {
			return errors.New("the host of a redirect_uri isn't among the clients of this address")
		}
	}
	return nil
}

// allows compares exactly, except for the port of a program on the person's
// own computer, which it can't know in advance (RFC 8252).
func (d *document) allows(redirect string) bool {
	return slices.ContainsFunc(d.Redirects, func(r string) bool {
		if r == redirect {
			return true
		}
		a, err1 := url.Parse(r)
		b, err2 := url.Parse(redirect)
		return err1 == nil && err2 == nil && loopback(a.Hostname()) && a.Scheme == "http" && b.Scheme == "http" && b.User == nil && b.Fragment == "" &&
			a.Hostname() == b.Hostname() && a.EscapedPath() == b.EscapedPath() && a.RawQuery == b.RawQuery
	})
}

// client finds out who asks. An https address is the assistant's own metadata
// document, everything else must come from register.
func (s *Server) client(r *http.Request, id string) (*document, error) {
	if !strings.HasPrefix(id, "https://") {
		d := &document{}
		if len(id) > 8000 || !s.open("client", id, d) {
			return nil, errors.New("this assistant isn't registered here")
		}
		return d, d.check(s) // the list may be shorter by now
	}
	if u, err := url.Parse(id); err != nil || !s.trusted(id) || u.Path == "" || u.Path == "/" || len(id) > 500 {
		return nil, errors.New("assistants from there aren't allowed here")
	}
	s.mu.Lock()
	d := s.docs[id]
	s.mu.Unlock()
	if d != nil && time.Now().Before(d.until) {
		return d, nil
	}
	q, err := http.NewRequestWithContext(r.Context(), "GET", id, nil)
	if err != nil {
		return nil, err
	}
	q.Header.Set("Accept", "application/json")
	a, err := s.meta.Do(q)
	if err != nil {
		s.Log.Warn("the assistant's description can't be read", "client", id, "err", err)
		return nil, errors.New("the assistant's description can't be read")
	}
	defer a.Body.Close()
	b, err := io.ReadAll(io.LimitReader(a.Body, 16<<10+1))
	d = &document{until: time.Now().Add(5 * time.Minute)}
	if err != nil || a.StatusCode != 200 || len(b) > 16<<10 || json.Unmarshal(b, d) != nil || d.ID != id {
		return nil, errors.New("the assistant's description isn't valid")
	}
	if err := d.check(s); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.docs) > 200 {
		clear(s.docs)
	}
	s.docs[id] = d
	return d, nil
}

// register is for assistants without a metadata document. The id carries what
// was registered, so nothing is stored.
func (s *Server) register(w http.ResponseWriter, r *http.Request) {
	if !s.rates.Allow(netx.Network(r.RemoteAddr)) {
		fail(w, http.StatusTooManyRequests, "temporarily_unavailable", "too many attempts")
		return
	}
	d := &document{}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(d); err != nil {
		fail(w, 400, "invalid_client_metadata", "not valid JSON")
		return
	}
	d.ID = ""
	if err := d.check(s); err != nil {
		fail(w, 400, "invalid_redirect_uri", err.Error())
		return
	}
	reply(w, http.StatusCreated, map[string]any{"client_id": s.seal("client", d), "client_name": d.Name, "redirect_uris": d.Redirects, "token_endpoint_auth_method": "none",
		"grant_types": []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"}, "client_id_issued_at": time.Now().Unix()})
}

// ask is what an assistant wants, while its person logs in.
type ask struct {
	ID        string `json:"i"`
	Agent     string `json:"a"`
	Resource  string `json:"r"`
	Client    string `json:"c"`
	Name      string `json:"n"`
	Redirect  string `json:"u"`
	State     string `json:"s,omitempty"`
	Challenge string `json:"p"`
	Browser   string `json:"b"`
	Until     int64  `json:"t"`
}

func (s *Server) back(w http.ResponseWriter, r *http.Request, redirect, state string, v url.Values) {
	u, _ := url.Parse(redirect)
	q := u.Query()
	for k, x := range v {
		q[k] = x
	}
	if state != "" {
		q.Set("state", state)
	}
	q.Set("iss", s.URL)
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusSeeOther)
}

// find turns a resource parameter into one of our addresses.
func (s *Server) find(resource string) (*Agent, string) {
	u, err := url.Parse(resource)
	if err != nil || u.RawQuery != "" || u.Fragment != "" || !strings.EqualFold(u.Scheme+"://"+u.Host, s.URL) {
		return nil, ""
	}
	p := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(p) > 2 {
		return nil, ""
	}
	return s.target(p[0], strings.Join(p[1:], ""))
}

func (s *Server) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	for _, k := range []string{"client_id", "redirect_uri", "resource", "state", "code_challenge"} {
		if len(q[k]) > 1 {
			page(w, 400, "This link is not valid", "A value is given twice.", nil)
			return
		}
	}
	if !s.rates.Allow(netx.Network(r.RemoteAddr)) {
		page(w, 429, "Too many attempts", "Wait a minute and try again.", nil)
		return
	}
	d, err := s.client(r, q.Get("client_id"))
	if err == nil && !d.allows(q.Get("redirect_uri")) {
		err = errors.New("the assistant wants the answer sent to an address that it hasn't registered")
	}
	if err != nil { // nowhere to send an error to that could be trusted
		page(w, 400, "This assistant can't connect", err.Error()+".", nil)
		return
	}
	no := func(code, text string) {
		s.back(w, r, q.Get("redirect_uri"), q.Get("state"), url.Values{"error": {code}, "error_description": {text}})
	}
	a, res := s.find(q.Get("resource"))
	switch {
	case q.Get("response_type") != "code":
		no("unsupported_response_type", "only code is supported")
		return
	case q.Get("code_challenge_method") != "S256" || len(q.Get("code_challenge")) != 43:
		no("invalid_request", "PKCE with S256 is required")
		return
	case len(q.Get("state")) > 1000:
		no("invalid_request", "the state is too long")
		return
	case a == nil:
		no("invalid_target", "resource must be the address of an agent")
		return
	}
	who := ""
	if c, err := r.Cookie(cookieName); err == nil && len(c.Value) == 32 {
		who = c.Value
	} else {
		who = random()
		http.SetCookie(w, &http.Cookie{Name: cookieName, Value: who, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: 3600})
	}
	x := ask{random(), a.Path, res, q.Get("client_id"), d.Name, q.Get("redirect_uri"), q.Get("state"), q.Get("code_challenge"), hash(who), time.Now().Add(askFor).Unix()}
	ru, _ := url.Parse(x.Redirect)
	page(w, 200, "Connect an assistant?", "", &question{Name: d.Name, Host: ru.Host, Agent: a.Path, Local: loopback(ru.Hostname()), Resource: strings.TrimPrefix(strings.TrimPrefix(res, s.URL+"/"+a.Path), "/"), Ask: s.seal("ask", x)})
}

// asked opens what comes back from the browser. It must be the same browser.
func (s *Server) asked(r *http.Request, purpose, t string) *ask {
	x := &ask{}
	c, err := r.Cookie(cookieName)
	if err != nil || !s.open(purpose, t, x) || time.Now().Unix() > x.Until || subtle.ConstantTimeCompare([]byte(hash(c.Value)), []byte(x.Browser)) != 1 || s.agents[x.Agent] == nil {
		return nil
	}
	return x
}

func (s *Server) provider(r *http.Request) (*oidc.Provider, *oauth2.Config, error) {
	p, err := oidc.NewProvider(oidc.ClientContext(r.Context(), s.http), s.Login.Issuer)
	if err != nil {
		return nil, nil, err
	}
	return p, &oauth2.Config{ClientID: s.Login.ClientID, ClientSecret: s.secret, Endpoint: p.Endpoint(), RedirectURL: s.URL + "/callback", Scopes: []string{"openid", "email", "profile"}}, nil
}

// consent sends a person who agreed to the identity provider.
func (s *Server) consent(w http.ResponseWriter, r *http.Request) {
	if !s.rates.Allow(netx.Network(r.RemoteAddr)) {
		page(w, 429, "Too many attempts", "Wait a minute and try again.", nil)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	x := s.asked(r, "ask", r.PostFormValue("ask"))
	if x == nil {
		page(w, 400, "This took too long", "Start again in the assistant.", nil)
		return
	}
	if r.PostFormValue("answer") != "yes" {
		s.back(w, r, x.Redirect, x.State, url.Values{"error": {"access_denied"}})
		return
	}
	_, cfg, err := s.provider(r)
	if err != nil {
		s.Log.Warn("identity provider", "err", err)
		page(w, 502, "The sign-in service doesn't answer", "Try again in a moment.", nil)
		return
	}
	u := cfg.AuthCodeURL(s.seal("login", x), oidc.Nonce(b64.EncodeToString(s.mac("nonce", x.ID))), oauth2.S256ChallengeOption(b64.EncodeToString(s.mac("pkce", x.ID))))
	http.Redirect(w, r, u, http.StatusSeeOther)
}

type code struct {
	ask
	user    string
	until   time.Time
	session string // once redeemed
}

// callback is where the identity provider sends the person back to.
func (s *Server) callback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if !s.rates.Allow(netx.Network(r.RemoteAddr)) {
		page(w, 429, "Too many attempts", "Wait a minute and try again.", nil)
		return
	}
	x := s.asked(r, "login", q.Get("state"))
	if x == nil || !s.first(x) {
		page(w, 400, "This took too long", "Start again in the assistant.", nil)
		return
	}
	a := s.agents[x.Agent]
	user, err := s.login(r, x)
	if err == nil {
		err = s.may(r, a, user)
	}
	detail := map[string]string{"client": x.Name, "to": host(x.Redirect), "person": user}
	if err != nil {
		s.Log.Warn("sign-in refused", "agent", x.Agent, "err", err)
		if user != "" { // a stranger without a login must not fill the agent's log
			detail["why"] = err.Error()
			a.Tell("agent.signin", "denied", detail)
		}
		s.back(w, r, x.Redirect, x.State, url.Values{"error": {"access_denied"}, "error_description": {err.Error()}})
		return
	}
	if err := a.Tell("agent.signin", "ok", detail); err != nil { // without a trace nobody gets in
		s.Log.Error("the sign-in can't be logged", "err", err)
		s.back(w, r, x.Redirect, x.State, url.Values{"error": {"temporarily_unavailable"}})
		return
	}
	c := random()
	s.mu.Lock()
	for k, o := range s.codes {
		if time.Now().After(o.until) {
			delete(s.codes, k)
		}
	}
	s.codes[hash(c)] = &code{ask: *x, user: user, until: time.Now().Add(codeFor)}
	s.mu.Unlock()
	s.back(w, r, x.Redirect, x.State, url.Values{"code": {c}})
}

// first tells whether this request comes back for the first time.
func (s *Server) first(x *ask) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, t := range s.used {
		if time.Now().After(t) {
			delete(s.used, k)
		}
	}
	k := "ask " + x.ID
	if _, ok := s.used[k]; ok {
		return false
	}
	s.used[k] = time.Unix(x.Until+1, 0)
	return true
}

func host(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Host
}

func (s *Server) login(r *http.Request, x *ask) (string, error) {
	if e := r.URL.Query().Get("error"); e != "" {
		return "", errors.New("the sign-in service refused")
	}
	p, cfg, err := s.provider(r)
	if err != nil {
		return "", err
	}
	ctx := oidc.ClientContext(r.Context(), s.http)
	t, err := cfg.Exchange(ctx, r.URL.Query().Get("code"), oauth2.VerifierOption(b64.EncodeToString(s.mac("pkce", x.ID))))
	if err != nil {
		s.Log.Debug("exchange", "err", err)
		return "", errors.New("the sign-in service refused")
	}
	raw, _ := t.Extra("id_token").(string)
	id, err := p.Verifier(&oidc.Config{ClientID: s.Login.ClientID}).Verify(ctx, raw)
	if err != nil {
		return "", errors.New("the login is not valid")
	}
	if id.Nonce != b64.EncodeToString(s.mac("nonce", x.ID)) {
		return "", errors.New("the login belongs to another request")
	}
	return s.person(id)
}

// person reads who logged in from a verified token.
func (s *Server) person(t *oidc.IDToken) (string, error) {
	cl := map[string]any{}
	if err := t.Claims(&cl); err != nil {
		return "", err
	}
	if !netx.Verified(cl) {
		return "", errors.New("the email address is not verified")
	}
	u, _ := cl[s.Login.Claim].(string)
	if u == "" {
		return "", fmt.Errorf("the login doesn't say who it is (%s)", s.Login.Claim)
	}
	return strings.ToLower(u), nil
}

// ErrAway means that nobody can say at the moment whether an agent is still in
// the network, because its node doesn't answer.
var ErrAway = errors.New("this agent isn't reachable at the moment")

// may tells whether this person answers for the agent, right now.
func (s *Server) may(r *http.Request, a *Agent, user string) error {
	name, owner, err := a.Who(r.Context())
	if err != nil {
		s.Log.Warn("agent not usable", "agent", a.Path, "err", err)
		if errors.Is(err, ErrAway) {
			return ErrAway
		}
		return errors.New("this agent is not in the network")
	}
	if user == "" || !strings.EqualFold(user, owner) {
		return fmt.Errorf("another person answers for %s", name)
	}
	return nil
}

// session is one sign-in of an assistant. Tokens refer to it, so ending it
// ends them. Of a refresh token only its hash is kept.
type session struct {
	Agent    string    `json:"agent"`
	Resource string    `json:"resource"`
	Client   string    `json:"client"`
	User     string    `json:"user"`
	Until    time.Time `json:"until"`
	Refresh  string    `json:"refresh,omitempty"`
	Before   string    `json:"before,omitempty"` // the refresh token before that
	Turned   time.Time `json:"turned,omitzero"`
}

func (s *Server) sessionFile() string { return filepath.Join(s.State, "sessions.json") }

// save must be called with the lock held.
func (s *Server) save() error {
	n := map[string]int{}
	for k, x := range s.sess {
		if time.Now().After(x.Until) || s.agents[x.Agent] == nil {
			delete(s.sess, k)
			continue
		}
		n[x.Agent]++
	}
	for a, c := range n {
		for ; c > maxSessions; c-- { // the ones that end first make room
			old := ""
			for k, x := range s.sess {
				if x.Agent == a && (old == "" || x.Until.Before(s.sess[old].Until)) {
					old = k
				}
			}
			delete(s.sess, old)
		}
	}
	b, _ := json.Marshal(s.sess)
	return trust.WriteFile(s.sessionFile(), b)
}

type access struct {
	Session string `json:"s"`
	Until   int64  `json:"t"`
}

// access returns the sign-in behind a token, if it is for this address.
func (s *Server) access(raw, resource string) *session {
	var a access
	t, ok := strings.CutPrefix(raw, "la_")
	if !ok || len(t) > 500 || !s.open("access", t, &a) || time.Now().Unix() > a.Until {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.sess[a.Session]
	if x == nil || time.Now().After(x.Until) || x.Resource != resource {
		return nil
	}
	return x
}

func fail(w http.ResponseWriter, status int, code, text string) {
	reply(w, status, map[string]string{"error": code, "error_description": text})
}

func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if t, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); t != "application/x-www-form-urlencoded" || r.ParseForm() != nil {
		fail(w, 400, "invalid_request", "a form is expected")
		return
	}
	if !s.rates.Allow(netx.Network(r.RemoteAddr)) {
		fail(w, http.StatusTooManyRequests, "temporarily_unavailable", "too many attempts")
		return
	}
	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		s.redeem(w, r)
	case "refresh_token":
		s.refresh(w, r)
	case jwtBearer:
		s.vouched(w, r)
	default:
		fail(w, 400, "unsupported_grant_type", "")
	}
}

// issue writes the tokens of a sign-in. The lock must be held.
func (s *Server) issue(w http.ResponseWriter, id string, x *session, more bool) {
	until := time.Now().Add(accessFor)
	if x.Until.Before(until) {
		until = x.Until
	}
	out := map[string]any{"access_token": "la_" + s.seal("access", access{id, until.Unix()}), "token_type": "Bearer", "expires_in": max(int(time.Until(until).Seconds()), 1)}
	if more {
		t := random()
		x.Before, x.Refresh, x.Turned = x.Refresh, hash(t), time.Now()
		out["refresh_token"] = "lr_" + id + "." + t
	}
	s.sess[id] = x
	if err := s.save(); err != nil {
		s.Log.Error("sign-ins can't be stored", "err", err)
		delete(s.sess, id)
		fail(w, 500, "server_error", "")
		return
	}
	reply(w, 200, out)
}

func (s *Server) redeem(w http.ResponseWriter, r *http.Request) {
	f := r.PostForm
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.codes[hash(f.Get("code"))]
	bad := func() { fail(w, 400, "invalid_grant", "the code is not valid") }
	if c == nil || time.Now().After(c.until) {
		bad()
		return
	}
	if c.session != "" { // somebody has a copy
		delete(s.sess, c.session)
		s.save()
		bad()
		return
	}
	v := sha256.Sum256([]byte(f.Get("code_verifier")))
	if f.Get("client_id") != c.Client || f.Get("redirect_uri") != c.Redirect || subtle.ConstantTimeCompare([]byte(b64.EncodeToString(v[:])), []byte(c.Challenge)) != 1 {
		bad()
		return
	}
	if res := f.Get("resource"); res != "" {
		if _, u := s.find(res); u != c.Resource {
			fail(w, 400, "invalid_target", "the code is for another resource")
			return
		}
	}
	c.session = random()
	s.issue(w, c.session, &session{Agent: c.Agent, Resource: c.Resource, Client: c.Client, User: c.user, Until: time.Now().Add(s.Session)}, true)
}

func (s *Server) refresh(w http.ResponseWriter, r *http.Request) {
	f := r.PostForm
	t, _ := strings.CutPrefix(f.Get("refresh_token"), "lr_")
	id, t, _ := strings.Cut(t, ".")
	bad := func() { fail(w, 400, "invalid_grant", "sign in again") }
	s.mu.Lock()
	x := s.sess[id]
	var o session
	if x != nil {
		o = *x
	}
	s.mu.Unlock()
	a := s.agents[o.Agent] // nil when it was taken out of the configuration
	if x == nil || a == nil || o.Refresh == "" || time.Now().After(o.Until) || f.Get("client_id") != o.Client {
		bad()
		return
	}
	// The person may have left since, or the agent was stopped.
	err := s.may(r, a, o.User)
	if errors.Is(err, ErrAway) { // for example while it restarts
		fail(w, 503, "temporarily_unavailable", ErrAway.Error())
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if x = s.sess[id]; x == nil {
		bad()
		return
	}
	h := hash(t)
	// An answer can get lost, so the token before works a moment longer. After
	// that its use means that somebody has a copy, and so does any older one:
	// whoever knows the id of a sign-in once had a token of it.
	if err != nil || h != x.Refresh && (h != x.Before || time.Since(x.Turned) > 30*time.Second) {
		s.Log.Warn("a sign-in was ended", "agent", x.Agent, "why", err)
		delete(s.sess, id)
		s.save()
		bad()
		return
	}
	if res := f.Get("resource"); res != "" {
		if _, u := s.find(res); u != x.Resource {
			fail(w, 400, "invalid_target", "this sign-in is for another resource")
			return
		}
	}
	s.issue(w, id, x, true)
}

// vouched takes an identity assertion of the company's provider (ID-JAG): the
// provider has decided that this assistant may act for this person, so nobody
// is asked. The assistant must be known here and prove who it is.
func (s *Server) vouched(w http.ResponseWriter, r *http.Request) {
	f := r.PostForm
	id, secret, basic := r.BasicAuth()
	if basic { // RFC 6749 encodes both
		id, _ = url.QueryUnescape(id)
		secret, _ = url.QueryUnescape(secret)
	} else {
		id, secret = f.Get("client_id"), f.Get("client_secret")
	}
	i := slices.IndexFunc(s.Managed, func(m Managed) bool { return m.ID == id })
	if i < 0 || subtle.ConstantTimeCompare([]byte(hash(s.Managed[i].secret)), []byte(hash(secret))) != 1 {
		fail(w, 401, "invalid_client", "")
		return
	}
	bad := func(why string) {
		s.Log.Warn("identity assertion refused", "client", id, "why", why)
		fail(w, 400, "invalid_grant", why)
	}
	raw := f.Get("assertion")
	var head struct {
		Type string `json:"typ"`
	}
	b, err := b64.DecodeString(strings.SplitN(raw, ".", 2)[0])
	if err != nil || json.Unmarshal(b, &head) != nil || !strings.EqualFold(head.Type, "oauth-id-jag+jwt") {
		bad("not an identity assertion grant")
		return
	}
	p, _, err := s.provider(r)
	if err != nil {
		fail(w, 503, "temporarily_unavailable", "the identity provider doesn't answer")
		return
	}
	t, err := p.Verifier(&oidc.Config{SkipClientIDCheck: true}).Verify(oidc.ClientContext(r.Context(), s.http), raw)
	if err != nil {
		bad("the assertion is not valid")
		return
	}
	var cl struct {
		ID       string `json:"jti"`
		Client   string `json:"client_id"`
		Resource string `json:"resource"`
	}
	if err := t.Claims(&cl); err != nil || cl.ID == "" || cl.Client != id || len(t.Audience) != 1 || t.Audience[0] != s.URL || t.IssuedAt.After(time.Now().Add(time.Minute)) || time.Until(t.Expiry) > time.Hour {
		bad("the assertion is for somebody else")
		return
	}
	a, res := s.find(cl.Resource)
	if want := f.Get("resource"); a != nil && want != "" {
		if _, u := s.find(want); u != res {
			a = nil
		}
	}
	if a == nil {
		fail(w, 400, "invalid_target", "the assertion must name the address of an agent")
		return
	}
	user, err := s.person(t)
	if err == nil {
		err = s.may(r, a, user)
	}
	detail := map[string]string{"client": id, "person": user, "vouched": "by the identity provider"}
	if err != nil {
		detail["why"] = err.Error()
		a.Tell("agent.signin", "denied", detail)
		bad(err.Error())
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, u := range s.used {
		if time.Now().After(u) {
			delete(s.used, k)
		}
	}
	if _, again := s.used[cl.ID]; again {
		bad("the assertion was used before")
		return
	}
	s.used[cl.ID] = t.Expiry
	if err := a.Tell("agent.signin", "ok", detail); err != nil {
		fail(w, 503, "temporarily_unavailable", "")
		return
	}
	s.issue(w, random(), &session{Agent: a.Path, Resource: res, Client: id, User: user, Until: time.Now().Add(accessFor)}, false)
}
