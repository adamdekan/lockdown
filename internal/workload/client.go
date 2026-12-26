package workload

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/adamdekan/lockdown/internal/control"
	"github.com/adamdekan/lockdown/internal/trust"
)

// Source is where a job gets the token of its platform.
type Source struct {
	URL  string // of the server that signs jobs in
	File string // a token that the platform writes, as Kubernetes does. Empty for GitHub Actions
	CA   string // file with the certificate authority of URL, if it is a private one
	Net  string // expected network, empty to trust URL
}

// token gets a token for the audience of the server. On GitHub it names the
// key as well, so that a copy is of no use to anybody else.
func (s *Source) token(ctx context.Context, nodeID string) (string, error) {
	if s.File != "" {
		b, err := os.ReadFile(s.File)
		return strings.TrimSpace(string(b)), err
	}
	u, bearer := os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL"), os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
	if u == "" || bearer == "" {
		return "", errors.New("no token of a platform. In Kubernetes name the file with --workload-token, on GitHub give the job the permission id-token: write")
	}
	q, err := http.NewRequestWithContext(ctx, "GET", u+"&audience="+url.QueryEscape(Bound(s.URL, nodeID)), nil)
	if err != nil {
		return "", err
	}
	q.Header.Set("Authorization", "Bearer "+bearer)
	r, err := http.DefaultClient.Do(q)
	if err != nil {
		return "", err
	}
	defer r.Body.Close()
	var a struct {
		Value string `json:"value"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&a); err != nil || a.Value == "" {
		return "", fmt.Errorf("the platform gave no token (HTTP %d)", r.StatusCode)
	}
	return a.Value, nil
}

func (s *Source) call(ctx context.Context, hc *http.Client, path string, in Ask, out any) error {
	b, _ := json.Marshal(in)
	q, err := http.NewRequestWithContext(ctx, "POST", s.URL+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	r, err := hc.Do(q)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	if b, err = io.ReadAll(io.LimitReader(r.Body, 1<<20)); err != nil {
		return err
	}
	if r.StatusCode != 200 {
		var e struct {
			Error string `json:"error"`
		}
		json.Unmarshal(b, &e)
		err := fmt.Errorf("%s: %s", s.URL, trust.Printable(e.Error))
		if r.StatusCode == 403 {
			return &refused{err.Error()}
		}
		return err
	}
	return json.Unmarshal(b, out)
}

// Join signs n in. The caller has made the keys in n and signs with sk.
func (s *Source) Join(ctx context.Context, n *trust.Node, sk *trust.Key) (*Offer, *trust.Node, error) {
	s.URL = strings.TrimRight(strings.ToLower(s.URL), "/")
	if !strings.HasPrefix(s.URL, "https://") {
		return nil, nil, errors.New("the address of the join service must begin with https://")
	}
	t := &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	defer t.CloseIdleConnections()
	if s.CA != "" {
		b, err := os.ReadFile(s.CA)
		if err != nil {
			return nil, nil, err
		}
		t.TLSClientConfig.RootCAs = x509.NewCertPool()
		if !t.TLSClientConfig.RootCAs.AppendCertsFromPEM(b) {
			return nil, nil, fmt.Errorf("%s holds no certificate", s.CA)
		}
	}
	hc := &http.Client{Transport: t, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirected") }}
	id := trust.NodeID(sk.Public())
	tok, err := s.token(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	var o Offer
	if err := s.call(ctx, hc, "/v1/join", Ask{Token: tok, SignKey: sk.Public(), WGKey: n.WGKey, Recipient: n.Recipient}, &o); err != nil {
		return nil, nil, err
	}
	if s.Net != "" && o.Net != s.Net {
		return nil, nil, fmt.Errorf("%s belongs to another network", s.URL)
	}
	if o.Statement == nil || o.Statement.Kind != trust.KNode {
		return nil, nil, errors.New("the join service sent no statement")
	}
	g, err := trust.Decode[trust.Node](o.Statement)
	if err != nil {
		return nil, nil, err
	}
	if g.ID != id || g.SignKey != sk.Public() || g.WGKey != n.WGKey || g.Recipient != n.Recipient || g.Kind != "agent" || g.ApproveKey != "" {
		return nil, nil, errors.New("the join service changed the keys")
	}
	o.Statement.AddSig(o.Net, sk)
	var done struct{}
	if err := s.call(ctx, hc, "/v1/confirm", Ask{Token: tok, Statement: o.Statement}, &done); err != nil {
		return nil, nil, err
	}
	return &o, g, nil
}

// Leave ends the identity, so that nothing of it can be used any more.
func Leave(ctx context.Context, c *control.Client, net string, n *trust.Node, sk *trust.Key) error {
	e, err := trust.Sign(net, trust.KRevoke, trust.Revocation{ID: trust.NewID(), Kind: "node", Target: n.ID, Reason: "the job ended", At: time.Now()}, sk)
	if err != nil {
		return err
	}
	_, err = c.Put(ctx, e)
	return err
}
