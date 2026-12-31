// Package scim takes messages of an identity provider about people and groups
// (RFC 7644). It acts on one kind only: that somebody has left, or lost a
// group. Then it signs a revocation, which every node enforces. New people and
// new members are noted and change nothing, because access needs the signature
// of an admin. So whoever steals the token of this service, or takes over the
// whole machine, can lock people out but let nobody in.
package scim

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/adamdekan/lockdown/internal/audit"
	"github.com/adamdekan/lockdown/internal/netx"
	"github.com/adamdekan/lockdown/internal/trust"
	"golang.org/x/time/rate"
)

// DefaultMaxLeavers per hour. A mistake in the settings of an identity provider
// can report the whole company as gone, and a revocation can't be taken back.
const DefaultMaxLeavers = 10

type Server struct {
	Self       *trust.Node
	Key        *trust.Key
	Ledger     *trust.Ledger
	Put        func(context.Context, *trust.Envelope) error
	Audit      func(audit.Event) error
	Log        *slog.Logger
	Dir        string
	Listen     string
	CertFile   string
	KeyFile    string
	TokenFile  string
	MaxLeavers int

	mu     sync.Mutex
	d      data
	gone   []time.Time // revocations of the last hour
	again  []time.Time // the same for people who only have to log in again
	said   map[string]time.Time
	failed *rate.Limiter
}

// data is what the provider told us. It keeps no more than is needed to answer
// it: no names, phone numbers or titles.
type data struct {
	Users  map[string]*user  `json:"users"`
	Groups map[string]*group `json:"groups"`
}

type user struct {
	ID       string   `json:"id"`
	External string   `json:"external,omitempty"`
	Name     string   `json:"name"` // userName
	Emails   []string `json:"emails,omitempty"`
	Was      []string `json:"was,omitempty"` // names from before, devices may still carry them
	Active   bool     `json:"active"`
	Left     bool     `json:"left,omitempty"` // the revocation is out
}

type group struct {
	ID       string   `json:"id"`
	External string   `json:"external,omitempty"`
	Name     string   `json:"name"`
	Members  []string `json:"members"`
}

func (s *Server) path() string { return filepath.Join(s.Dir, "scim.json") }

func (s *Server) load() error {
	s.failed, s.said = rate.NewLimiter(1, 20), map[string]time.Time{}
	if s.MaxLeavers <= 0 {
		s.MaxLeavers = DefaultMaxLeavers
	}
	b, err := os.ReadFile(s.path())
	if err == nil {
		err = json.Unmarshal(b, &s.d)
	} else if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	if s.d.Users == nil {
		s.d.Users = map[string]*user{}
	}
	if s.d.Groups == nil {
		s.d.Groups = map[string]*group{}
	}
	return err
}

func (s *Server) save() error {
	b, err := json.Marshal(s.d)
	if err != nil {
		return err
	}
	return trust.WriteFile(s.path(), b)
}

func (s *Server) token() ([]byte, error) {
	b, err := os.ReadFile(s.TokenFile)
	if err != nil {
		return nil, err
	}
	if b = []byte(strings.TrimSpace(string(b))); len(b) < 32 {
		return nil, fmt.Errorf("%s: the token needs 32 characters or more", s.TokenFile)
	}
	return b, nil
}

// Run serves until ctx ends.
func (s *Server) Run(ctx context.Context) error {
	if err := s.load(); err != nil {
		return err
	}
	if _, err := s.token(); err != nil {
		return err
	}
	certs := &netx.Reloader{Cert: s.CertFile, Key: s.KeyFile}
	if _, err := certs.Get(nil); err != nil {
		return fmt.Errorf("certificate for SCIM: %w", err)
	}
	ln, err := net.Listen("tcp", s.Listen)
	if err != nil {
		return fmt.Errorf("SCIM: %w", err)
	}
	h := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 40 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 16 << 10,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: certs.Get}, ErrorLog: slog.NewLogLogger(s.Log.Handler(), slog.LevelDebug)}
	context.AfterFunc(ctx, func() { h.Close() })
	go s.retry(ctx)
	s.Log.Info("SCIM is up", "listen", ln.Addr())
	if err := h.ServeTLS(ln, "", ""); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// retry works off what could not be signed or stored when the provider said it.
func (s *Server) retry(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(15 * time.Second):
		}
		s.work(ctx)
	}
}

func (s *Server) work(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.d.Users {
		if !u.Active && !u.Left && s.leave(ctx, u) == nil {
			s.save()
		}
	}
}

const (
	coreUser  = "urn:ietf:params:scim:schemas:core:2.0:User"
	coreGroup = "urn:ietf:params:scim:schemas:core:2.0:Group"
	listOf    = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	mimeType  = "application/scim+json"
)

type fault struct {
	code int
	msg  string
}

func (f *fault) Error() string { return f.msg }

type obj = map[string]any

func (s *Server) Handler() http.Handler {
	m := http.NewServeMux()
	on := func(pattern string, code int, f func(r *http.Request, body obj) (any, error)) {
		method, path, _ := strings.Cut(pattern, " ")
		h := func(w http.ResponseWriter, r *http.Request) {
			v, err := s.call(r, f)
			w.Header().Set("Content-Type", mimeType)
			w.Header().Set("Cache-Control", "no-store")
			var x *fault
			switch {
			case errors.As(err, &x):
			case err != nil:
				s.Log.Error("SCIM request failed", "err", err)
				x = &fault{http.StatusServiceUnavailable, "try again later"} // providers do
			case v == nil:
				w.WriteHeader(http.StatusNoContent)
				return
			}
			if x != nil {
				w.WriteHeader(x.code)
				json.NewEncoder(w).Encode(obj{"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:Error"}, "status": strconv.Itoa(x.code), "detail": x.msg})
				return
			}
			w.WriteHeader(code)
			json.NewEncoder(w).Encode(v)
		}
		m.HandleFunc(method+" "+path, h)
		m.HandleFunc(method+" /scim/v2"+path, h)
	}
	on("GET /ServiceProviderConfig", 200, func(*http.Request, obj) (any, error) {
		no := obj{"supported": false}
		return obj{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"}, "patch": obj{"supported": true}, "bulk": obj{"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
			"filter": obj{"supported": true, "maxResults": 200}, "changePassword": no, "sort": no, "etag": no,
			"authenticationSchemes": []obj{{"type": "oauthbearertoken", "name": "Bearer token", "description": "Token from the file given to lockdown up --scim-token"}}}, nil
	})
	on("GET /ResourceTypes", 200, func(*http.Request, obj) (any, error) {
		return list([]any{obj{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:ResourceType"}, "id": "User", "name": "User", "endpoint": "/Users", "schema": coreUser},
			obj{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:ResourceType"}, "id": "Group", "name": "Group", "endpoint": "/Groups", "schema": coreGroup}}, 2, 1), nil
	})
	on("GET /Schemas", 200, func(*http.Request, obj) (any, error) {
		at := func(name, typ string, multi bool) obj {
			return obj{"name": name, "type": typ, "multiValued": multi, "required": name == "userName" || name == "displayName", "mutability": "readWrite", "returned": "default"}
		}
		return list([]any{obj{"id": coreUser, "name": "User", "attributes": []obj{at("userName", "string", false), at("active", "boolean", false), at("emails", "complex", true)}},
			obj{"id": coreGroup, "name": "Group", "attributes": []obj{at("displayName", "string", false), at("members", "complex", true)}}}, 2, 1), nil
	})

	on("GET /Users", 200, func(r *http.Request, _ obj) (any, error) {
		var out []*user
		for _, u := range s.d.Users {
			if ok, err := match(r, map[string]string{"username": u.Name, "externalid": u.External, "id": u.ID}); err != nil {
				return nil, err
			} else if ok {
				out = append(out, u)
			}
		}
		slices.SortFunc(out, func(a, b *user) int { return strings.Compare(a.ID, b.ID) })
		return page(r, out, func(u *user) any { return u.json() }), nil
	})
	on("POST /Users", 201, func(r *http.Request, b obj) (any, error) {
		u := &user{ID: trust.NewID(), Active: true}
		if err := u.set(b); err != nil {
			return nil, err
		}
		for _, o := range s.d.Users {
			if strings.EqualFold(o.Name, u.Name) {
				return nil, &fault{http.StatusConflict, "this userName exists"}
			}
		}
		s.d.Users[u.ID] = u
		return u.json(), s.changed(r.Context(), u, true)
	})
	on("GET /Users/{id}", 200, func(r *http.Request, _ obj) (any, error) {
		u, err := s.user(r)
		if err != nil {
			return nil, err
		}
		return u.json(), nil
	})
	on("PUT /Users/{id}", 200, func(r *http.Request, b obj) (any, error) {
		u, err := s.user(r)
		if err != nil {
			return nil, err
		}
		was, n := u.Active, *u
		if err := n.set(b); err != nil {
			return nil, err
		}
		*u = n
		return u.json(), s.changed(r.Context(), u, was)
	})
	on("PATCH /Users/{id}", 200, func(r *http.Request, b obj) (any, error) {
		u, err := s.user(r)
		if err != nil {
			return nil, err
		}
		was, n := u.Active, *u
		ops, err := operations(b)
		if err != nil {
			return nil, err
		}
		for _, o := range ops {
			v := o.value
			if o.path != "" {
				v = obj{o.path: o.value}
			}
			if m, ok := v.(obj); ok && o.op != "remove" {
				if err := n.set(m); err != nil {
					return nil, err
				}
			} else if o.op == "remove" && strings.EqualFold(o.path, "active") {
				n.Active = false
			}
		}
		*u = n
		return u.json(), s.changed(r.Context(), u, was)
	})
	on("DELETE /Users/{id}", 204, func(r *http.Request, _ obj) (any, error) {
		u, err := s.user(r)
		if err != nil {
			return nil, err
		}
		was := u.Active
		u.Active = false
		if err := s.changed(r.Context(), u, was); err != nil {
			return nil, err
		}
		delete(s.d.Users, u.ID)
		for _, g := range s.d.Groups {
			g.Members = slices.DeleteFunc(g.Members, func(m string) bool { return m == u.ID })
		}
		return nil, s.save()
	})

	on("GET /Groups", 200, func(r *http.Request, _ obj) (any, error) {
		var out []*group
		for _, g := range s.d.Groups {
			if ok, err := match(r, map[string]string{"displayname": g.Name, "externalid": g.External, "id": g.ID}); err != nil {
				return nil, err
			} else if ok {
				out = append(out, g)
			}
		}
		slices.SortFunc(out, func(a, b *group) int { return strings.Compare(a.ID, b.ID) })
		brief := strings.Contains(strings.ToLower(r.URL.Query().Get("excludedAttributes")), "members")
		return page(r, out, func(g *group) any { return g.json(brief) }), nil
	})
	on("POST /Groups", 201, func(r *http.Request, b obj) (any, error) {
		g := &group{ID: trust.NewID()}
		if err := g.set(b); err != nil {
			return nil, err
		}
		for _, o := range s.d.Groups {
			if o.Name == g.Name {
				return nil, &fault{http.StatusConflict, "this displayName exists"}
			}
		}
		s.d.Groups[g.ID] = g
		return g.json(false), s.save()
	})
	on("GET /Groups/{id}", 200, func(r *http.Request, _ obj) (any, error) {
		g, err := s.group(r)
		if err != nil {
			return nil, err
		}
		return g.json(strings.Contains(strings.ToLower(r.URL.Query().Get("excludedAttributes")), "members")), nil
	})
	change := func(r *http.Request, f func(*group) error) (any, error) {
		g, err := s.group(r)
		if err != nil {
			return nil, err
		}
		n := *g
		n.Members = slices.Clone(g.Members)
		if err := f(&n); err != nil {
			return nil, err
		}
		if err := s.lost(r.Context(), g, n.Members); err != nil {
			return nil, err
		}
		*g = n
		return g.json(false), s.save()
	}
	on("PUT /Groups/{id}", 200, func(r *http.Request, b obj) (any, error) {
		return change(r, func(g *group) error { g.Members = nil; return g.set(b) })
	})
	on("PATCH /Groups/{id}", 200, func(r *http.Request, b obj) (any, error) {
		return change(r, func(g *group) error { return g.patch(b) })
	})
	on("DELETE /Groups/{id}", 204, func(r *http.Request, _ obj) (any, error) {
		g, err := s.group(r)
		if err != nil {
			return nil, err
		}
		if err := s.lost(r.Context(), g, nil); err != nil {
			return nil, err
		}
		delete(s.d.Groups, g.ID)
		return nil, s.save()
	})
	return m
}

// call checks the token and runs one request at a time.
func (s *Server) call(r *http.Request, f func(*http.Request, obj) (any, error)) (any, error) {
	want, err := s.token()
	if err != nil {
		return nil, err
	}
	got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	a, b := sha256.Sum256(want), sha256.Sum256([]byte(got))
	if !ok || subtle.ConstantTimeCompare(a[:], b[:]) != 1 {
		if s.failed.Allow() {
			s.Log.Warn("SCIM request with a wrong token", "from", r.RemoteAddr)
		}
		return nil, &fault{http.StatusUnauthorized, "wrong token"}
	}
	var body obj
	if r.Method == "POST" || r.Method == "PUT" || r.Method == "PATCH" {
		if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&body); err != nil {
			return nil, &fault{http.StatusBadRequest, "not JSON"}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return f(r, body)
}

func (s *Server) user(r *http.Request) (*user, error) {
	if u := s.d.Users[r.PathValue("id")]; u != nil {
		return u, nil
	}
	return nil, &fault{http.StatusNotFound, "no such user"}
}

func (s *Server) group(r *http.Request) (*group, error) {
	if g := s.d.Groups[r.PathValue("id")]; g != nil {
		return g, nil
	}
	return nil, &fault{http.StatusNotFound, "no such group"}
}

// changed acts on a leaver. The state is saved first, so that nothing is
// forgotten if signing fails now.
func (s *Server) changed(ctx context.Context, u *user, was bool) error {
	if u.Active {
		if !was {
			s.Audit(audit.Event{Type: "directory.user", Outcome: "returned", User: u.Name, Detail: map[string]string{"note": "no access until an admin invites this person again"}})
		}
		u.Left = false
		return s.save()
	}
	if err := s.save(); err != nil {
		return err
	}
	if err := s.leave(ctx, u); err != nil {
		return err
	}
	return s.save()
}

func (s *Server) leave(ctx context.Context, u *user) error {
	s.gone = slices.DeleteFunc(s.gone, func(t time.Time) bool { return time.Since(t) > time.Hour })
	st := s.Ledger.State()
	found := u.Left
	for _, name := range s.names(u) {
		if !hasAccess(st, name) {
			continue
		}
		found = true
		if len(s.gone) >= s.MaxLeavers {
			if time.Since(s.said[name]) > time.Hour { // it is tried again every few seconds
				s.said[name] = time.Now()
				s.Audit(audit.Event{Type: "directory.user", Outcome: "held", User: name, Detail: map[string]string{"reason": fmt.Sprintf("more than %d people reported as gone within an hour, is that right?", s.MaxLeavers)}})
				s.Log.Error("the identity provider reports very many leavers, this one is held back", "user", name, "limit", s.MaxLeavers)
			}
			return &fault{http.StatusTooManyRequests, "too many leavers within an hour"}
		}
		if err := s.revoke(ctx, "user", name, "left, says the identity provider", audit.Event{Type: "directory.user", Outcome: "removed", User: name}); err != nil {
			return err
		}
		s.gone = append(s.gone, time.Now())
	}
	if !found { // rather one line too many than a device that stays without anybody knowing
		if err := s.Audit(audit.Event{Type: "directory.user", Outcome: "nothing", User: u.Name, Detail: map[string]string{"note": "left, says the identity provider, and no device or invite under this name is active"}}); err != nil {
			return err
		}
	}
	u.Left = true
	return nil
}

// hasAccess tells whether anything of this person is still alive.
func hasAccess(st *trust.State, name string) bool {
	for id, n := range st.Nodes {
		if strings.EqualFold(n.User, name) && st.LiveNode(id) != nil {
			return true
		}
	}
	for id, d := range st.Delegations {
		if strings.EqualFold(d.User, name) && st.Dead["delegation/"+id] == "" && time.Now().Before(d.NotAfter) {
			return true
		}
	}
	return false
}

// lost makes people sign in again who are no longer in a group that the policy
// uses. The new login then says which groups are left.
func (s *Server) lost(ctx context.Context, g *group, now []string) error {
	st := s.Ledger.State()
	if st.Policy == nil || st.Policy.OIDC == nil || len(st.Policy.OIDC.ProvidedGroups([]string{g.Name, g.External})) == 0 {
		return nil
	}
	for _, m := range g.Members {
		u := s.d.Users[m]
		if slices.Contains(now, m) || u == nil {
			continue
		}
		out := false
		for _, name := range s.names(u) {
			if !hasAccess(st, name) {
				continue
			}
			s.again = slices.DeleteFunc(s.again, func(t time.Time) bool { return time.Since(t) > time.Hour })
			if len(s.again) >= maxAgain {
				s.save() // the next try goes on from here
				return &fault{http.StatusTooManyRequests, "too many people lost a group within an hour"}
			}
			s.again = append(s.again, time.Now())
			if err := s.revoke(ctx, "login", name, "no longer in group "+g.Name, audit.Event{Type: "directory.group", Outcome: "removed", User: name, Detail: map[string]string{"group": g.Name}}); err != nil {
				return err
			}
			out = true
		}
		if out {
			g.Members = slices.DeleteFunc(slices.Clone(g.Members), func(x string) bool { return x == m })
		}
	}
	return nil
}

// maxAgain bounds how many people an hour have to log in again. Each of them
// stays in the network's history for good.
const maxAgain = 1000

// names are all names of a person, also those from before a change. One of
// those may belong to somebody else by now.
func (s *Server) names(u *user) []string {
	out := u.names()
	for _, w := range u.Was {
		if !slices.Contains(out, w) && !slices.ContainsFunc(slices.Collect(maps.Values(s.d.Users)), func(o *user) bool { return o != u && o.ID != u.ID && o.Active && slices.Contains(o.names(), w) }) {
			out = append(out, w)
		}
	}
	return out
}

func (s *Server) revoke(ctx context.Context, kind, target, why string, ev audit.Event) error {
	if err := s.Audit(ev); err != nil {
		return err
	}
	e, err := trust.Sign(s.Ledger.Net, trust.KRevoke, &trust.Revocation{ID: trust.NewID(), Kind: kind, Target: strings.ToLower(target), Reason: why, At: time.Now()}, s.Key)
	if err != nil {
		return err
	}
	if err := s.Put(ctx, e); err != nil {
		return err
	}
	s.Log.Info("revoked", "kind", kind, "target", target, "why", why)
	return nil
}

func (u *user) names() []string {
	out := []string{strings.ToLower(u.Name)}
	for _, m := range u.Emails {
		if m = strings.ToLower(m); !slices.Contains(out, m) {
			out = append(out, m)
		}
	}
	return out
}

func (u *user) json() obj {
	ms := []obj{}
	for _, m := range u.Emails {
		ms = append(ms, obj{"value": m, "type": "work"})
	}
	return obj{"schemas": []string{coreUser}, "id": u.ID, "externalId": u.External, "userName": u.Name, "active": u.Active, "emails": ms, "meta": obj{"resourceType": "User"}}
}

func (u *user) set(b obj) error {
	if u.Name != "" {
		before := u.names()
		defer func() {
			now, was := u.names(), []string{}
			for _, n := range append(slices.Clone(u.Was), before...) {
				if !slices.Contains(now, n) && !slices.Contains(was, n) {
					was = append(was, n)
				}
			}
			u.Was = was[max(0, len(was)-20):]
		}()
	}
	for k, v := range b {
		switch strings.ToLower(k) {
		case "username":
			n, _ := v.(string)
			if n == "" {
				return &fault{http.StatusBadRequest, "userName is missing"}
			}
			u.Name = n
		case "externalid":
			u.External, _ = v.(string)
		case "active":
			switch v := v.(type) {
			case bool:
				u.Active = v
			case string: // Entra ID writes "False"
				a, err := strconv.ParseBool(strings.ToLower(v))
				if err != nil {
					return &fault{http.StatusBadRequest, "active is true or false"}
				}
				u.Active = a
			default:
				return &fault{http.StatusBadRequest, "active is true or false"}
			}
		case "emails":
			u.Emails = values(v)
		case `emails[type eq "work"].value`:
			if m, ok := v.(string); ok {
				u.Emails = []string{m}
			}
		}
	}
	if u.Name == "" {
		return &fault{http.StatusBadRequest, "userName is missing"}
	}
	return nil
}

func (g *group) json(brief bool) obj {
	o := obj{"schemas": []string{coreGroup}, "id": g.ID, "externalId": g.External, "displayName": g.Name, "meta": obj{"resourceType": "Group"}}
	if !brief {
		ms := []obj{}
		for _, m := range g.Members {
			ms = append(ms, obj{"value": m})
		}
		o["members"] = ms
	}
	return o
}

func (g *group) set(b obj) error {
	for k, v := range b {
		switch strings.ToLower(k) {
		case "displayname":
			g.Name, _ = v.(string)
		case "externalid":
			g.External, _ = v.(string)
		case "members":
			g.Members = values(v)
		}
	}
	if g.Name == "" {
		return &fault{http.StatusBadRequest, "displayName is missing"}
	}
	return nil
}

var oneMember = regexp.MustCompile(`(?i)^members\[value eq "([^"]+)"\]$`)

func (g *group) patch(b obj) error {
	ops, err := operations(b)
	if err != nil {
		return err
	}
	for _, o := range ops {
		if m := oneMember.FindStringSubmatch(o.path); m != nil && o.op == "remove" {
			g.Members = slices.DeleteFunc(g.Members, func(x string) bool { return x == m[1] })
			continue
		}
		v := o.value
		if o.path != "" {
			v = obj{o.path: o.value}
		}
		set, _ := v.(obj)
		for k, v := range set {
			if !strings.EqualFold(k, "members") {
				if o.op != "remove" {
					if err := g.set(obj{k: v}); err != nil {
						return err
					}
				}
				continue
			}
			vs := values(v)
			switch o.op {
			case "add":
				for _, x := range vs {
					if !slices.Contains(g.Members, x) {
						g.Members = append(g.Members, x)
					}
				}
			case "replace":
				g.Members = vs
			case "remove":
				if v == nil { // all of them
					g.Members = nil
				}
				g.Members = slices.DeleteFunc(g.Members, func(x string) bool { return slices.Contains(vs, x) })
			}
		}
	}
	return nil
}

type operation struct {
	op, path string
	value    any
}

func operations(b obj) ([]operation, error) {
	var out []operation
	for k, v := range b {
		if !strings.EqualFold(k, "operations") {
			continue
		}
		l, _ := v.([]any)
		for _, x := range l {
			o, _ := x.(obj)
			op, _ := o["op"].(string)
			path, _ := o["path"].(string)
			op = strings.ToLower(op)
			if op != "add" && op != "replace" && op != "remove" {
				return nil, &fault{http.StatusBadRequest, "unknown operation"}
			}
			path = strings.TrimPrefix(strings.TrimPrefix(path, coreUser+":"), coreGroup+":")
			out = append(out, operation{op, path, o["value"]})
		}
	}
	if len(out) == 0 {
		return nil, &fault{http.StatusBadRequest, "no operations"}
	}
	return out, nil
}

// values reads a list of {"value": ...}, a single one, or plain text.
func values(v any) []string {
	var out []string
	add := func(x any) {
		if o, ok := x.(obj); ok {
			x = o["value"]
		}
		if s, ok := x.(string); ok && s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	if l, ok := v.([]any); ok {
		for _, x := range l {
			add(x)
		}
	} else {
		add(v)
	}
	return out
}

var filter = regexp.MustCompile(`(?i)^\s*(\w+)\s+eq\s+"((?:[^"\\]|\\.)*)"\s*$`)

// match applies the only filter that providers use: one attribute equals a text.
func match(r *http.Request, have map[string]string) (bool, error) {
	f := r.URL.Query().Get("filter")
	if f == "" {
		return true, nil
	}
	m := filter.FindStringSubmatch(f)
	if m == nil {
		return false, &fault{http.StatusBadRequest, "only ATTRIBUTE eq \"TEXT\" is supported"}
	}
	v, ok := have[strings.ToLower(m[1])]
	if !ok {
		return false, &fault{http.StatusBadRequest, "can't filter by " + m[1]}
	}
	want, err := strconv.Unquote(`"` + m[2] + `"`)
	return err == nil && strings.EqualFold(v, want), nil
}

func page[T any](r *http.Request, all []T, f func(T) any) any {
	from, _ := strconv.Atoi(r.URL.Query().Get("startIndex"))
	from = max(from, 1)
	n, err := strconv.Atoi(r.URL.Query().Get("count"))
	if err != nil || n > 200 || n < 0 {
		n = 200
	}
	out := []any{}
	for i := from - 1; i < len(all) && len(out) < n; i++ {
		out = append(out, f(all[i]))
	}
	return list(out, len(all), from)
}

func list(rs []any, total, from int) obj {
	return obj{"schemas": []string{listOf}, "totalResults": total, "startIndex": from, "itemsPerPage": len(rs), "Resources": rs}
}
