package gateway

import (
	"bytes"
	"cmp"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
)

const (
	azureAPI     = "2025-07-01"
	azureCertFor = 365 * 24 * time.Hour
	azureRenew   = 60 * 24 * time.Hour // before the end, a gateway makes the next certificate
)

// azureMachine is where a machine in Azure asks for its own identity. The
// address is the same everywhere and leads to the host of the machine.
var azureMachine = "http://169.254.169.254"

// azureCert is a key that only this gateway has. Microsoft Entra doesn't
// accept the Ed25519 keys of nodes, so a gateway makes an RSA one for it.
type azureCert struct {
	key *rsa.PrivateKey
	crt *x509.Certificate
}

func (g *Gateway) azureFile() string { return filepath.Join(g.Dir, "azure.pem") }

// azureCerts returns the certificates that are still good, the newest first,
// and makes one if there is none or if the last one ends soon.
func (g *Gateway) azureCerts(now time.Time) ([]azureCert, error) {
	g.stores.certMu.Lock()
	defer g.stores.certMu.Unlock()
	if g.stores.certs == nil {
		b, err := os.ReadFile(g.azureFile())
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		if g.stores.certs, err = parseAzureCerts(b); err != nil {
			return nil, fmt.Errorf("%s: %w", g.azureFile(), err)
		}
	}
	good := slices.DeleteFunc(slices.Clone(g.stores.certs), func(c azureCert) bool { return !now.Before(c.crt.NotAfter) })
	if len(good) == 0 || good[0].crt.NotAfter.Sub(now) < azureRenew && now.Sub(g.stores.certFailed) > time.Hour {
		more, err := g.newAzureCerts(good, now)
		if err != nil && len(good) == 0 {
			return nil, err
		} else if err != nil { // the one from before still works
			g.stores.certFailed = now
			g.Log.Error("the certificate for Azure can't be renewed", "until", good[0].crt.NotAfter, "err", err)
		} else {
			good = more
		}
	}
	g.stores.certs = good
	return good, nil
}

// newAzureCerts puts one more certificate in front and stores them all.
func (g *Gateway) newAzureCerts(good []azureCert, now time.Time) ([]azureCert, error) {
	c, err := newAzureCert(g.Self.Name+" "+g.Self.ID, now)
	if err != nil {
		return nil, err
	}
	good = slices.Insert(slices.Clone(good), 0, c)
	var b bytes.Buffer
	for _, c := range good {
		k, err := x509.MarshalPKCS8PrivateKey(c.key)
		if err != nil {
			return nil, err
		}
		pem.Encode(&b, &pem.Block{Type: "PRIVATE KEY", Bytes: k})
		pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: c.crt.Raw})
	}
	return good, trust.WriteFile(g.azureFile(), b.Bytes())
}

func newAzureCert(name string, now time.Time) (c azureCert, err error) {
	if c.key, err = rsa.GenerateKey(rand.Reader, 3072); err != nil {
		return c, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return c, err
	}
	t := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "lockdown " + name}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(azureCertFor),
		KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, t, t, c.key.Public(), c.key)
	if err != nil {
		return c, err
	}
	c.crt, err = x509.ParseCertificate(der)
	return c, err
}

func parseAzureCerts(b []byte) ([]azureCert, error) {
	var out []azureCert
	for {
		k, rest := pem.Decode(b)
		if k == nil {
			return out, nil
		}
		c, rest := pem.Decode(rest)
		if c == nil {
			return nil, errors.New("a certificate is missing")
		}
		key, err := x509.ParsePKCS8PrivateKey(k.Bytes)
		if err != nil {
			return nil, err
		}
		crt, err := x509.ParseCertificate(c.Bytes)
		if err != nil {
			return nil, err
		}
		r, ok := key.(*rsa.PrivateKey)
		if !ok || !r.PublicKey.Equal(crt.PublicKey) {
			return nil, errors.New("key and certificate don't belong together")
		}
		out, b = append(out, azureCert{r, crt}), rest
	}
}

// showAzureCerts puts the certificates into this node's signed presence, so
// that an admin can register them in Azure.
func (g *Gateway) showAzureCerts(st *trust.State) {
	need := st.Policy != nil && slices.ContainsFunc(st.Policy.Stores, func(s *policy.Store) bool {
		return s.Type == "azure" && s.Auth == "certificate" && g.Self.HasTag(s.Gateway)
	})
	var out [][]byte
	if need {
		cs, err := g.azureCerts(time.Now())
		if err != nil {
			g.Log.Warn("no certificate for Azure", "err", err)
			return
		}
		for _, c := range cs {
			out = append(out, c.crt.Raw)
		}
	}
	g.Mesh.SetCerts(out)
}

// assertion proves to Microsoft Entra that this gateway has the key.
func (c azureCert) assertion(client, audience string, now time.Time) (string, error) {
	b64 := base64.RawURLEncoding
	sum := sha256.Sum256(c.crt.Raw)
	h, _ := json.Marshal(map[string]string{"alg": "PS256", "typ": "JWT", "x5t#S256": b64.EncodeToString(sum[:])})
	p, _ := json.Marshal(map[string]any{"aud": audience, "iss": client, "sub": client, "jti": trust.NewID(), "iat": now.Unix(), "nbf": now.Add(-5 * time.Second).Unix(), "exp": now.Add(5 * time.Minute).Unix()})
	s := b64.EncodeToString(h) + "." + b64.EncodeToString(p)
	d := sha256.Sum256([]byte(s))
	sig, err := rsa.SignPSS(rand.Reader, c.key, crypto.SHA256, d[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	return s + "." + b64.EncodeToString(sig), err
}

// azureSignIn returns a token for the key vault and how long it is good.
func (g *Gateway) azureSignIn(ctx context.Context, c *storeClient) (string, time.Duration, error) {
	s := c.store
	var out struct {
		Token string      `json:"access_token"`
		In    json.Number `json:"expires_in"` // a number from Entra, a text from the machine
	}
	done := func(err error) (string, time.Duration, error) {
		if err != nil {
			return "", 0, err
		}
		if out.Token == "" {
			return "", 0, errors.New("no token in the answer")
		}
		n, _ := strconv.Atoi(out.In.String())
		return out.Token, time.Duration(n) * time.Second, nil
	}
	if s.Auth == "managed" {
		q := url.Values{"api-version": {"2018-02-01"}, "resource": {s.Audience()}, "client_id": {s.Client}}
		err := c.call(ctx, "GET", azureMachine+"/metadata/identity/oauth2/token?"+q.Encode(), http.Header{"Metadata": {"true"}}, nil, &out)
		var no *storeRefused
		if errors.As(err, &no) && (no.code == http.StatusNotFound || no.code == http.StatusGone) {
			err = errors.New(no.Error()) // it says so while it is updated, which is no refusal
		}
		return done(err)
	}
	cs, err := g.azureCerts(time.Now())
	if err != nil {
		return "", 0, err
	}
	at := s.Authority + "/" + s.Tenant + "/oauth2/v2.0/token"
	for i, k := range cs {
		jwt, err := k.assertion(s.Client, at, time.Now())
		if err != nil {
			return "", 0, err
		}
		q := url.Values{"grant_type": {"client_credentials"}, "client_id": {s.Client}, "scope": {s.Audience() + "/.default"},
			"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {jwt}}
		err = c.call(ctx, "POST", at, http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}, []byte(q.Encode()), &out)
		var no *storeRefused
		if i+1 < len(cs) && errors.As(err, &no) && no.final() {
			g.Log.Warn("Azure doesn't know the new certificate yet, run the setup commands again", "store", s.Name, "until", cs[i+1].crt.NotAfter)
			continue
		}
		return done(err)
	}
	return "", 0, errors.New("no certificate")
}

// azureRead returns the parts of a secret and its version.
func (c *storeClient) azureRead(ctx context.Context, tok string, d *policy.Secret) (map[string]any, string, error) {
	var got struct {
		Value string `json:"value"`
		ID    string `json:"id"`
	}
	if err := c.call(ctx, "GET", c.store.Address+"/secrets/"+url.PathEscape(d.From.Path)+"?api-version="+azureAPI, http.Header{"Authorization": {"Bearer " + tok}}, nil, &got); err != nil {
		return nil, "", err
	}
	version := ""
	if p := strings.Split(got.ID, "/"); len(p) > 5 {
		version = trust.Printable(p[5][:min(len(p[5]), 64)])
	}
	if len(d.From.Names) == 0 {
		need, _ := d.Fields()
		return map[string]any{need[len(need)-1]: got.Value}, version, nil
	}
	var in map[string]any
	if json.Unmarshal([]byte(got.Value), &in) != nil || in == nil {
		return nil, version, errors.New("the secret isn't a JSON object, which from.names needs") // the error of the parser would quote it
	}
	return in, version, nil
}

// azureSetup prints the commands that let the gateways of a store read exactly
// the secrets that the policy takes from it.
func azureSetup(st *trust.State, s *policy.Store) (string, error) {
	var b strings.Builder
	line := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	var who []string
	type cert struct{ name, pem string }
	var certs []cert
	for _, n := range st.Gateways(s.Gateway) {
		who = append(who, n.Name)
		if s.Auth == "managed" {
			continue
		}
		p := st.Presence[n.ID]
		if p == nil || len(p.Certs) == 0 {
			return "", fmt.Errorf("gateway %s hasn't shown its certificate yet. It makes one within a minute after the policy names this store", n.Name)
		}
		for i, der := range p.Certs {
			if c, err := x509.ParseCertificate(der); err != nil || !strings.HasSuffix(c.Subject.CommonName, " "+n.ID) {
				return "", fmt.Errorf("the certificate of gateway %s is damaged", n.Name)
			}
			certs = append(certs, cert{fmt.Sprintf("lockdown-%s-%d", n.Name, i+1), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))})
		}
	}
	if len(who) == 0 {
		return "", fmt.Errorf("no gateway with %s has joined yet", s.Gateway)
	}
	name, _, _ := strings.Cut(strings.TrimPrefix(s.Address, "https://"), ".")
	line("# For %s, run by an admin of the key vault with the Azure CLI, in bash.", strings.Join(who, " and "))
	line("# The key vault must use roles (Azure RBAC), not access policies.")
	if s.Auth == "managed" {
		line("# Give the managed identity %s to the machines of these gateways first, and to nothing else.", s.Client)
	} else {
		line("# Run it again when a gateway joins, is revoked or joins anew, and once a year when they renew their certificates.")
		line("# It replaces all certificates and passwords of the application, so use the application for nothing else.")
		more := ""
		for _, c := range certs {
			line("cat > '%s.pem' <<'EOF'\n%sEOF", c.name, c.pem)
			line("az ad app credential reset --id %s --cert '@%s.pem'%s --output none", s.Client, c.name, more)
			more = " --append"
		}
		line("az ad sp show --id %s --output none || az ad sp create --id %s --output none", s.Client, s.Client)
	}
	line("vault=$(az keyvault show --name '%s' --query id --output tsv)", name)
	seen := map[string]bool{}
	for _, d := range st.Policy.Secrets {
		if d.From == nil || d.From.Store != s.Name || seen[d.From.Path] {
			continue
		}
		seen[d.From.Path] = true
		line(`az role assignment create --role "Key Vault Secrets User" --assignee %s --scope "$vault/secrets/"'%s' --output none`, s.Client, d.From.Path)
	}
	line("# This should list exactly the secrets above. Remove others with: az role assignment delete --ids ID")
	line("az role assignment list --all --assignee %s --query '[].{role:roleDefinitionName, scope:scope, id:id}' --output table", s.Client)
	return b.String(), nil
}

// azureError reads the forms in which Entra, the key vault and the machine
// say no.
func azureError(b []byte) string {
	var e struct {
		Error json.RawMessage `json:"error"`
		Text  string          `json:"error_description"`
	}
	json.Unmarshal(b, &e)
	var o struct {
		Code    string `json:"code"`
		Message string `json:"message"`
		Inner   struct {
			Code string `json:"code"`
		} `json:"innererror"`
	}
	if json.Unmarshal(e.Error, &o) == nil && o.Code != "" {
		return strings.TrimSpace(cmp.Or(o.Inner.Code, o.Code) + " " + o.Message)
	}
	var s string
	json.Unmarshal(e.Error, &s)
	return strings.TrimSpace(s + " " + e.Text)
}
