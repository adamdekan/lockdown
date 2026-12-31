package gateway

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/adamdekan/lockdown/internal/netx"
	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
	"github.com/coreos/go-oidc/v3/oidc"
)

type ssoResult struct {
	at    time.Time // when the identity provider issued the login
	err   error
	tried time.Time
}

// OIDCClient returns an HTTP client that trusts the issuer's CA.
func OIDCClient(o *policy.OIDC) (*http.Client, error) {
	c := &http.Client{Timeout: 8 * time.Second}
	if o.CA != "" {
		p := x509.NewCertPool()
		if !p.AppendCertsFromPEM([]byte(o.CA)) {
			return nil, errors.New("oidc.ca holds no certificate")
		}
		c.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: p, MinVersion: tls.VersionTLS12}}
	}
	return c, nil
}

// Login is what a verified ID token says.
type Login struct {
	At       time.Time // when the person signed in
	Groups   []string  // at the provider
	Overflow bool      // the provider left the groups out, because there are too many
}

// VerifySSO checks an ID token directly against the identity provider. The
// nonce commits to the node key, so a token is worthless on any other device
// and the control server cannot vouch for a login that did not happen.
func VerifySSO(ctx context.Context, st *trust.State, n *trust.Node, raw string) (*Login, error) {
	o := st.Policy.OIDC
	if o == nil {
		return nil, errors.New("single sign-on is not configured")
	}
	hc, err := OIDCClient(o)
	if err != nil {
		return nil, err
	}
	ctx = oidc.ClientContext(ctx, hc)
	p, err := oidc.NewProvider(ctx, o.Issuer)
	if err != nil {
		return nil, err
	}
	// ID tokens expire within minutes. What counts here is when the person
	// logged in, which policy limits with max_age.
	t, err := p.Verifier(&oidc.Config{ClientID: o.ClientID, SkipExpiryCheck: true}).Verify(ctx, raw)
	if err != nil {
		return nil, err
	}
	if t.Nonce != trust.SSONonce(st.Net, n.SignKey) {
		return nil, errors.New("login belongs to another device")
	}
	cl := map[string]any{}
	if err := t.Claims(&cl); err != nil {
		return nil, err
	}
	if !netx.Verified(cl) {
		return nil, errors.New("email address is not verified")
	}
	if s, _ := cl[o.Claim].(string); s == "" || !strings.EqualFold(s, n.User) {
		return nil, errors.New("login belongs to another person")
	}
	at := t.IssuedAt
	if v, ok := cl["auth_time"].(float64); ok {
		at = time.Unix(int64(v), 0)
	}
	if at.After(time.Now().Add(2 * time.Minute)) {
		return nil, errors.New("login is dated in the future")
	}
	l := &Login{At: at}
	claim := o.GroupsClaim
	if claim == "" {
		claim = "groups"
	}
	switch v := cl[claim].(type) {
	case []any:
		for _, x := range v {
			if s, ok := x.(string); ok {
				l.Groups = append(l.Groups, s)
			}
		}
	case string:
		l.Groups = []string{v}
	}
	if names, ok := cl["_claim_names"].(map[string]any); ok && l.Groups == nil { // Entra ID, over 200 groups
		_, l.Overflow = names[claim]
	}
	return l, nil
}

// ssoFresh reports whether the person at node n logged in recently enough. With
// wait unset it never blocks on the identity provider: a slow provider must not
// hold up the loop that ends sessions.
func (g *Gateway) ssoFresh(st *trust.State, n *trust.Node, now time.Time, wait bool) bool {
	p, o := st.SSO[n.ID], st.Policy.OIDC
	if o == nil || p == nil || n.Kind != "human" {
		return false
	}
	base := policy.Digest(o.Issuer, o.ClientID, o.Claim, n.ID)
	key := policy.Digest(base, p.IDToken)
	fresh := func() bool {
		g.mu.Lock()
		defer g.mu.Unlock()
		r, ok := g.sso[base] // newest login that verified
		return ok && now.Sub(r.at) < o.MaxAge.D() && r.at.After(st.SignInAfter[strings.ToLower(n.User)])
	}
	if fresh() {
		return true
	}
	g.mu.Lock()
	r, ok := g.sso[key]
	due := !ok || (r.err != nil && now.Sub(r.tried) > 5*time.Second)
	if due {
		g.sso[key] = ssoResult{err: errors.New("in progress"), tried: now}
	}
	g.mu.Unlock()
	if !due {
		return false
	}
	verify := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		var at time.Time
		l, err := VerifySSO(ctx, st, n, p.IDToken)
		if err == nil {
			at = l.At
		} else {
			g.Log.Warn("single sign-on proof rejected", "node", n.Name, "err", err)
		}
		g.mu.Lock()
		defer g.mu.Unlock()
		if len(g.sso) > 10000 {
			clear(g.sso)
		}
		g.sso[key] = ssoResult{at, err, now}
		if err == nil && at.After(g.sso[base].at) {
			g.sso[base] = ssoResult{at: at}
		}
	}
	if !wait {
		go verify()
		return false
	}
	verify()
	return fresh()
}
