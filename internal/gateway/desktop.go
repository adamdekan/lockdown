package gateway

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
)

// Desktops, RDP and VNC. The gateway signs in and stays in the middle: it
// records what the server draws, and drops input, clipboard and files that the
// policy doesn't allow.

// DeskGreeting starts a refusal in words, which RDP itself has no room for. Only
// lockdown's own programs ask for it.
const DeskGreeting = "lockdown: "

// deskTLS checks a desktop server's certificate, against a CA or by its
// fingerprint, because these servers often sign their own.
func deskTLS(res *policy.Resource) (*tls.Config, error) {
	host, _, err := net.SplitHostPort(res.Upstream)
	if err != nil {
		return nil, err
	}
	c, err := tlsConfig(res.TLS, host)
	if err != nil || res.HostKey == "" {
		return c, err
	}
	// The pin replaces the check of names and issuers.
	c.InsecureSkipVerify = true
	c.VerifyConnection = func(s tls.ConnectionState) error {
		if fp := CertPin(s.PeerCertificates[0]); fp != res.HostKey {
			return fmt.Errorf("the server shows the certificate %s, the policy expects another one", fp)
		}
		return nil
	}
	return c, nil
}

// CertPin is the form in which the policy names a certificate.
func CertPin(c *x509.Certificate) string {
	s := sha256.Sum256(c.Raw)
	return "sha256:" + hex.EncodeToString(s[:])
}

// desk is a running desktop session.
type desk struct {
	g     *Gateway
	s     *Session
	mu    sync.Mutex
	perms map[string]perm
	noted map[string]bool
}

type perm struct {
	ok bool
	at time.Time
}

// may tells whether something beyond looking is allowed right now.
func (d *desk) may(action string) bool {
	if action == d.s.Access.Action {
		return true // the session ends when this is withdrawn
	}
	if d.s.Access.Action == "desktop:view" {
		return false // whoever came to watch does only that
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	p, seen := d.perms[action]
	if time.Since(p.at) < 2*time.Second {
		return p.ok
	}
	a := *d.s.Access
	a.Action = action
	z, err := d.g.evaluate(&a, false)
	p = perm{err == nil && z.v.Outcome == policy.Allow, time.Now()}
	if d.perms == nil {
		d.perms = map[string]perm{}
	}
	d.perms[action] = p
	if !seen || p.ok {
		d.s.Note(strings.TrimPrefix(action, "desktop:"), map[bool]string{true: "allowed", false: "not allowed"}[p.ok])
	}
	return p.ok
}

// guard keeps a fault in one direction of one session from reaching others.
func (d *desk) guard(res chan<- string, f func() string) {
	defer func() {
		if p := recover(); p != nil {
			d.g.Log.Error("desktop session", "resource", d.s.Access.Resource, "panic", p)
			res <- "the gateway couldn't follow the session"
		}
	}()
	res <- f()
}

// screen records what the server sent.
func (d *desk) screen(b []byte) { d.s.Rec.Add("d", base64.StdEncoding.EncodeToString(b)) }

func deskMode(view bool) string {
	if view {
		return "desktop:view"
	}
	return "desktop:control"
}

// openDesk admits a desktop session. Without a wish it gives control if that is
// allowed, otherwise a view.
func (g *Gateway) openDesk(ctx context.Context, n *trust.Node, name, typ, mode string) (*desk, *authz, error) {
	a := &Access{Node: n, Resource: name, Action: mode}
	if mode == "" {
		a.Action = "desktop:control"
		if z, err := g.evaluate(a, false); err == nil && z.v.Outcome == policy.Deny {
			a.Action = "desktop:view"
		}
	}
	a.Summary = "use the desktop " + name
	if a.Action == "desktop:view" {
		a.Summary = "watch the desktop " + name
	}
	s, z, err := g.open(ctx, a, map[string]any{"type": typ, "timestamp": time.Now().Unix()})
	if err != nil {
		return nil, nil, err
	}
	return &desk{g: g, s: s}, z, nil
}

// account splits a stored credential into domain, user and password.
func account(f map[string]string) (domain, user, pass string) {
	user, pass = f["username"], f["password"]
	if d, u, ok := strings.Cut(user, `\`); ok {
		domain, user = d, u
	}
	return
}
