// Package policy holds the signed policy document and the Cedar based decision
// engine. Every enforcement point (packet filter, gateways, control server)
// evaluates the same document, so there is one source of truth.
package policy

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Duration is a time.Duration that reads and writes "15m" style text.
type Duration time.Duration

func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(time.Duration(d).String()) }
func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, err := time.ParseDuration(s)
	*d = Duration(v)
	return err
}
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	v, err := time.ParseDuration(n.Value)
	*d = Duration(v)
	return err
}
func (d Duration) D() time.Duration { return time.Duration(d) }

// Doc is the whole authorization state of a network. It is written as YAML,
// stored as JSON and only takes effect once a quorum of admins has signed it.
type Doc struct {
	Epoch int64 `json:"epoch" yaml:"-"`
	// Needs is the format a node must be able to read, set when the policy is
	// signed. It is left out as long as every version can read the document.
	Needs     int                 `json:"needs,omitempty" yaml:"-"`
	Created   time.Time           `json:"created" yaml:"-"`
	Control   []string            `json:"control,omitempty" yaml:"control"`
	Relays    []Relay             `json:"relays,omitempty" yaml:"relays"`
	OIDC      *OIDC               `json:"oidc,omitempty" yaml:"oidc"`
	DNS       DNS                 `json:"dns" yaml:"dns"`
	Groups    map[string][]string `json:"groups,omitempty" yaml:"groups"`
	Auditors  []Auditor           `json:"auditors,omitempty" yaml:"auditors"`
	Resources []*Resource         `json:"resources,omitempty" yaml:"resources"`
	Secrets   []*Secret           `json:"secrets,omitempty" yaml:"secrets"`
	Stores    []*Store            `json:"stores,omitempty" yaml:"stores"`
	Routes    []*Route            `json:"routes,omitempty" yaml:"routes"`
	Phones    []Phone             `json:"phones,omitempty" yaml:"phones"`
	// SecurityKeys are the FIDO2 keys of people. Whoever has one here must use it for approvals and tasks.
	SecurityKeys []SecurityKey `json:"security_keys,omitempty" yaml:"security_keys"`
	Cedar        string        `json:"cedar" yaml:"cedar"`
	Tests        []Test        `json:"tests,omitempty" yaml:"tests"`
	// OfflineMax is how long gateways keep serving on cached state when no
	// control server answers. It bounds how long a revocation can be delayed.
	OfflineMax Duration `json:"offline_max" yaml:"offline_max"`
	// Directory are tags of services that take messages about leavers from the
	// identity provider (SCIM). They can take access away and never give any.
	Directory []string `json:"directory,omitempty" yaml:"directory"`
	// AgentHosts are the addresses outside the network that a confined agent
	// may reach, by agent name or "*" for all: host, *.host or host:port.
	AgentHosts map[string][]string `json:"agent_hosts,omitempty" yaml:"agent_hosts"`
	// Recordings limits how long recordings are kept.
	Recordings *Recordings `json:"recordings,omitempty" yaml:"recordings"`
	// LogReaders are tags of services that may read the log, but no recordings.
	// They forward it to a SIEM without the account of a person.
	LogReaders []string `json:"log_readers,omitempty" yaml:"log_readers"`
}

type Relay struct {
	URL  string `json:"url" yaml:"url"`                       // https://host:port#spki-pin
	STUN string `json:"stun,omitempty" yaml:"stun,omitempty"` // host:port
}

type OIDC struct {
	Issuer   string   `json:"issuer" yaml:"issuer"`
	ClientID string   `json:"client_id" yaml:"client_id"`
	Claim    string   `json:"claim,omitempty" yaml:"claim"` // default "email"
	MaxAge   Duration `json:"max_age" yaml:"max_age"`       // how long a login counts as fresh
	CA       string   `json:"ca,omitempty" yaml:"ca"`       // PEM, for issuers with a private CA
	// Groups gives people a group of this policy because the provider lists them
	// in one of its own: our group, then the names or ids there. A gateway takes
	// that from the signed login itself. The lists under groups go on to work.
	Groups      map[string][]string `json:"groups,omitempty" yaml:"groups"`
	GroupsClaim string              `json:"groups_claim,omitempty" yaml:"groups_claim"`   // default "groups"
	GroupsAge   Duration            `json:"groups_age,omitempty" yaml:"groups_age"`       // how long a login proves them, default max_age
	Port        int                 `json:"redirect_port,omitempty" yaml:"redirect_port"` // for providers that want one exact http://127.0.0.1:PORT/callback
}

type DNS struct {
	Upstreams []string          `json:"upstreams,omitempty" yaml:"upstreams"`
	Split     map[string]string `json:"split,omitempty" yaml:"split"`
}

// Auditor can read audit events (User) and decrypt session recordings (Recipient).
type Auditor struct {
	User      string `json:"user" yaml:"user"`
	Recipient string `json:"recipient" yaml:"recipient"`
}

// Phone is a web address where a gateway lets people approve from a phone. A
// phone's key is bound to this name, and what it approves counts only for
// resources behind the same gateway tag. So the page can do no harm that the
// gateway serving it could not do anyway.
type Phone struct {
	Host    string `json:"host" yaml:"host"` // name, with a port if it isn't 443
	Gateway string `json:"gateway" yaml:"gateway"`
	CA      string `json:"ca,omitempty" yaml:"ca"` // PEM, for certificates of a private CA
}

// Phone finds the entry of a host.
func (d *Doc) Phone(host string) *Phone {
	for i := range d.Phones {
		if host != "" && d.Phones[i].Host == host {
			return &d.Phones[i]
		}
	}
	return nil
}

// PhoneKey finds a key that works on its own, from a phone.
func (d *Doc) PhoneKey(id string) *SecurityKey {
	for i := range d.SecurityKeys {
		if k := &d.SecurityKeys[i]; k.ID == id && d.Phone(k.Phone) != nil {
			return k
		}
	}
	return nil
}

// SecurityKey is the public part of a FIDO2 key.
type SecurityKey struct {
	User  string `json:"user" yaml:"user"`
	Name  string `json:"name" yaml:"name"`
	ID    string `json:"id" yaml:"id"`                 // credential id, base64url
	Key   string `json:"key" yaml:"key"`               // public key, SPKI in base64url
	Phone string `json:"phone,omitempty" yaml:"phone"` // host of the phone page the key belongs to, empty for keys used at the computer
}

// Check tells whether the key can be used at all.
func (k *SecurityKey) Check() error {
	id, err := base64.RawURLEncoding.DecodeString(k.ID)
	if err != nil || len(id) == 0 || len(id) > 1023 {
		return errors.New("bad credential id")
	}
	der, err := base64.RawURLEncoding.DecodeString(k.Key)
	if err != nil {
		return errors.New("bad public key")
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return errors.New("bad public key")
	}
	switch p := pub.(type) {
	case *ecdsa.PublicKey, ed25519.PublicKey:
	case *rsa.PublicKey:
		if p.N.BitLen() < 2048 {
			return errors.New("the RSA key is too short")
		}
		if p.E != 65537 {
			return errors.New("the RSA key has an unusual exponent")
		}
	default:
		return errors.New("unknown kind of public key")
	}
	if k.User == "" || k.Name == "" || len(k.Name) > 60 {
		return errors.New("user and name are required")
	}
	return nil
}

// KeysOf lists the security keys a person uses at the computer.
func (d *Doc) KeysOf(user string) []SecurityKey {
	var out []SecurityKey
	for _, k := range d.SecurityKeys {
		if user != "" && strings.EqualFold(k.User, user) && k.Phone == "" {
			out = append(out, k)
		}
	}
	return out
}

type Resource struct {
	Name     string             `json:"name" yaml:"name"`
	Type     string             `json:"type" yaml:"type"` // ssh postgres mysql rdp vnc kubernetes http mcp tcp
	Gateway  string             `json:"gateway" yaml:"gateway"`
	Upstream string             `json:"upstream" yaml:"upstream"`
	Port     int                `json:"port,omitempty" yaml:"port"`
	Tags     []string           `json:"tags,omitempty" yaml:"tags"`
	Secret   string             `json:"secret,omitempty" yaml:"secret"`
	Logins   []string           `json:"logins,omitempty" yaml:"logins"`
	HostKey  string             `json:"host_key,omitempty" yaml:"host_key"` // for rdp and vnc: sha256:HEX of the certificate
	Database string             `json:"database,omitempty" yaml:"database"`
	Profiles map[string]Profile `json:"profiles,omitempty" yaml:"profiles"`
	TLS      TLS                `json:"tls" yaml:"tls"`
	Inject   *Inject            `json:"inject,omitempty" yaml:"inject"`
	Approval Approval           `json:"approval" yaml:"approval"`
	Limits   Limits             `json:"limits" yaml:"limits"`
	// Tools are the accepted tools of an MCP server and the digest of each
	// definition, see CleanTool. When set, no other tool is shown or called.
	Tools map[string]string `json:"tools,omitempty" yaml:"tools"`
	VIP4  netip.Addr        `json:"vip4" yaml:"-"`
	VIP6  netip.Addr        `json:"vip6" yaml:"-"`
}

type Profile struct {
	Grants []string `json:"grants" yaml:"grants"` // SQL, {{role}} is the ephemeral role
}

type TLS struct {
	Mode       string `json:"mode,omitempty" yaml:"mode"` // "verify" or "off" (plaintext upstream)
	CA         string `json:"ca,omitempty" yaml:"ca"`
	ServerName string `json:"server_name,omitempty" yaml:"server_name"`
}

type Inject struct {
	Header string `json:"header" yaml:"header"`
	Format string `json:"format" yaml:"format"` // {{secret}} or {{basic}}
}

type Approval struct {
	By          []string `json:"by,omitempty" yaml:"by"` // group:x or user
	Count       int      `json:"count,omitempty" yaml:"count"`
	NoSponsor   bool     `json:"no_sponsor,omitempty" yaml:"no_sponsor"`
	MaxWindow   Duration `json:"max_window,omitempty" yaml:"max_window"`
	PerRequest  bool     `json:"per_request,omitempty" yaml:"per_request"`   // bind approval to the exact call
	SecurityKey bool     `json:"security_key,omitempty" yaml:"security_key"` // only people with a security key can approve
}

type Limits struct {
	Rows       int64    `json:"rows,omitempty" yaml:"rows"`
	PerMinute  int      `json:"per_minute,omitempty" yaml:"per_minute"`
	MaxSession Duration `json:"max_session,omitempty" yaml:"max_session"`
}

type Secret struct {
	Name        string   `json:"name" yaml:"name"`
	Kind        string   `json:"kind" yaml:"kind"` // postgres mysql ssh-ca ssh-key password token
	Gateway     string   `json:"gateway" yaml:"gateway"`
	RotateEvery Duration `json:"rotate_every,omitempty" yaml:"rotate_every"`
	Resource    string   `json:"resource,omitempty" yaml:"resource"` // where rotation is applied
	Tags        []string `json:"tags,omitempty" yaml:"tags"`
	From        *From    `json:"from,omitempty" yaml:"from"` // it stays in another secrets manager
}

type Route struct {
	Name string       `json:"name" yaml:"name"`
	CIDR netip.Prefix `json:"cidr" yaml:"cidr"`
	Via  string       `json:"via" yaml:"via"` // tag
	Tags []string     `json:"tags,omitempty" yaml:"tags"`
}

// Exit reports whether this is a default route, used only by nodes that opt in.
func (r *Route) Exit() bool { return r.CIDR.Bits() == 0 }

// Test is an assertion that must hold before a policy can be signed.
type Test struct {
	As       string         `json:"as" yaml:"as"` // user, agent:name@sponsor or service:name
	Tags     []string       `json:"tags,omitempty" yaml:"tags"`
	Action   string         `json:"action" yaml:"action"`
	Resource string         `json:"resource" yaml:"resource"`
	With     map[string]any `json:"with,omitempty" yaml:"with"`
	Expect   string         `json:"expect" yaml:"expect"` // allow deny approval sso task
}

var nameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
var pinRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
var tagRE = regexp.MustCompile(`^tag:[a-z0-9][a-z0-9-]*$`)

func ValidName(s string) bool { return nameRE.MatchString(s) }
func ValidTag(s string) bool  { return tagRE.MatchString(s) }

// ParseYAML reads an authored policy. Unknown keys are errors: a misspelled
// restriction must never be ignored silently.
func ParseYAML(b []byte) (*Doc, error) {
	d := &Doc{}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(d); err != nil {
		return nil, err
	}
	return d, nil
}

func ParseJSON(b []byte) (*Doc, error) {
	d := &Doc{}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	return d, dec.Decode(d)
}

// AssignVIPs keeps addresses stable across epochs and never reuses one that
// still belongs to another resource.
func (d *Doc) AssignVIPs(prev *Doc, vips netip.Prefix, vip6 func(string) netip.Addr) error {
	old := map[string]netip.Addr{}
	used := map[netip.Addr]bool{}
	if prev != nil {
		for _, r := range prev.Resources {
			old[r.Name] = r.VIP4
			used[r.VIP4] = true
		}
	}
	next := vips.Addr().Next()
	for _, r := range d.Resources {
		r.VIP6 = vip6(r.Name)
		if a, ok := old[r.Name]; ok {
			r.VIP4 = a
			continue
		}
		for used[next] {
			next = next.Next()
		}
		if !vips.Contains(next) {
			return errors.New("out of resource addresses")
		}
		r.VIP4 = next
		used[next] = true
	}
	return nil
}

func (d *Doc) Resource(name string) *Resource {
	for _, r := range d.Resources {
		if r.Name == name {
			return r
		}
	}
	return nil
}

func (d *Doc) Secret(name string) *Secret {
	for _, s := range d.Secrets {
		if s.Name == name {
			return s
		}
	}
	return nil
}

var defaultPorts = map[string]int{"ssh": 22, "postgres": 5432, "mysql": 3306, "http": 80, "mcp": 80, "kubernetes": 80, "rdp": 3389, "vnc": 5900}

// Rotates tells which kinds of credential a gateway can change by itself.
func Rotates(kind string) bool { return kind == "postgres" || kind == "mysql" || kind == "ssh-key" }

// Normalize fills defaults and rejects documents that are not safe to enforce.
func (d *Doc) Normalize() error {
	if d.Needs > Format {
		return fmt.Errorf("it needs policy format %d, this version reads up to %d", d.Needs, Format)
	}
	seen := map[string]bool{}
	for g, users := range d.Groups {
		if !ValidName(g) {
			return fmt.Errorf("group %q: bad name", g)
		}
		for i := range users {
			users[i] = strings.ToLower(users[i])
		}
	}
	if d.OfflineMax < 0 || d.OIDC != nil && d.OIDC.MaxAge < 0 {
		return errors.New("offline_max and max_age can't be negative")
	}
	if d.Recordings != nil {
		if err := d.Recordings.check(); err != nil {
			return err
		}
	}
	for a, hs := range d.AgentHosts {
		if a != "*" && !ValidName(a) {
			return fmt.Errorf("agent_hosts: %q is not the name of an agent", a)
		}
		for _, h := range hs {
			if !agentHost.MatchString(h) {
				return fmt.Errorf("agent_hosts: %q must be a host name, *.name or either with :port", h)
			}
		}
	}
	for _, t := range slices.Concat(d.LogReaders, d.Directory) {
		if !ValidTag(t) {
			return fmt.Errorf("log_readers and directory: %q is not a tag", t)
		}
	}
	if d.OfflineMax == 0 {
		d.OfflineMax = Duration(24 * time.Hour)
	}
	secretKinds := []string{"postgres", "mysql", "ssh-ca", "ssh-key", "password", "token"}
	for _, s := range d.Secrets {
		if !ValidName(s.Name) || seen["s/"+s.Name] {
			return fmt.Errorf("secret %q: bad or duplicate name", s.Name)
		}
		seen["s/"+s.Name] = true
		if !slices.Contains(secretKinds, s.Kind) {
			return fmt.Errorf("secret %q: kind must be one of %v", s.Name, secretKinds)
		}
		if !ValidTag(s.Gateway) {
			return fmt.Errorf("secret %q: gateway must be a tag", s.Name)
		}
		if s.RotateEvery != 0 {
			if !Rotates(s.Kind) {
				return fmt.Errorf("secret %q: %s credentials cannot be rotated", s.Name, s.Kind)
			}
			if s.RotateEvery.D() < 10*time.Second {
				return fmt.Errorf("secret %q: rotate_every is too short", s.Name)
			}
		}
		if Rotates(s.Kind) && s.Resource == "" && s.From == nil {
			return fmt.Errorf("secret %q: resource is required so it can be rotated", s.Name)
		}
		if s.Resource != "" {
			r := d.Resource(s.Resource)
			if r == nil || r.Secret != s.Name {
				return fmt.Errorf("secret %q: resource %q does not use it", s.Name, s.Resource)
			}
		}
	}
	if err := d.checkStores(); err != nil {
		return err
	}
	for _, p := range d.Phones {
		if u, err := url.Parse("https://" + p.Host); err != nil || u.Host != p.Host || !strings.Contains(u.Hostname(), ".") || net.ParseIP(u.Hostname()) != nil || strings.ToLower(p.Host) != p.Host || u.Port() == "443" {
			return fmt.Errorf("phone page %q: must be a host name in lower case, with a port if it isn't 443", p.Host)
		}
		if !ValidTag(p.Gateway) {
			return fmt.Errorf("phone page %q: gateway must be a tag", p.Host)
		}
		if seen["ph/"+p.Host] {
			return fmt.Errorf("phone page %q is listed twice", p.Host)
		}
		seen["ph/"+p.Host] = true
	}
	for i := range d.SecurityKeys {
		k := &d.SecurityKeys[i]
		k.User = strings.ToLower(k.User)
		if err := k.Check(); err != nil {
			return fmt.Errorf("security key %q of %q: %w", k.Name, k.User, err)
		}
		if k.Phone != "" && d.Phone(k.Phone) == nil {
			return fmt.Errorf("security key %q of %q: there is no phone page %q", k.Name, k.User, k.Phone)
		}
		if seen["k/"+k.ID] {
			return fmt.Errorf("security key %q of %q is listed twice", k.Name, k.User)
		}
		seen["k/"+k.ID] = true
	}
	for _, r := range d.Resources {
		e := func(f string, a ...any) error { return fmt.Errorf("resource %q: "+f, append([]any{r.Name}, a...)...) }
		if !ValidName(r.Name) || seen["r/"+r.Name] {
			return e("bad or duplicate name")
		}
		seen["r/"+r.Name] = true
		if !ValidTag(r.Gateway) {
			return e("gateway must be a tag")
		}
		if r.Type != "tcp" && len(d.Auditors) == 0 {
			return e("sessions are recorded, so at least one auditor is required")
		}
		if r.Port == 0 {
			r.Port = defaultPorts[r.Type]
		}
		if r.Port <= 0 || r.Port > 65535 {
			return e("port is required")
		}
		if r.TLS.Mode != "" && r.TLS.Mode != "verify" && r.TLS.Mode != "off" {
			return e("tls.mode must be verify or off")
		}
		if r.Secret != "" {
			s := d.Secret(r.Secret)
			if s == nil {
				return e("secret %q is not declared", r.Secret)
			}
			if s.Gateway != r.Gateway {
				return e("secret %q belongs to another gateway", r.Secret)
			}
		}
		if r.Tools != nil {
			if err := r.checkTools(); err != nil {
				return e("%s", err)
			}
		}
		switch r.Type {
		case "ssh":
			if r.HostKey == "" {
				return e("host_key is required, unverified hosts are not allowed")
			}
			if len(r.Logins) == 0 || r.Secret == "" {
				return e("logins and secret are required")
			}
		case "postgres", "mysql":
			if r.Database == "" || r.Secret == "" || len(r.Profiles) == 0 {
				return e("database, secret and profiles are required")
			}
			if r.TLS.Mode == "" {
				return e("tls.mode is required (verify or off)")
			}
			if d.Secret(r.Secret).Kind != r.Type {
				return e("secret %q must be of kind %s", r.Secret, r.Type)
			}
			for p := range r.Profiles {
				if !ValidName(p) {
					return e("bad profile name %q", p)
				}
			}
		case "http", "mcp":
			u, err := url.Parse(r.Upstream)
			if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
				return e("upstream must be an http(s) URL")
			}
			if u.Scheme == "http" && r.TLS.Mode != "off" {
				return e("plain http upstream needs an explicit tls.mode: off")
			}
			if (r.Inject == nil) != (r.Secret == "") {
				return e("secret and inject go together")
			}
			if r.Inject != nil && (r.Inject.Header == "" || !strings.Contains(r.Inject.Format, "{{")) {
				return e("inject needs a header and a format with {{secret}} or {{basic}}")
			}
		case "kubernetes":
			u, err := url.Parse(r.Upstream)
			if err != nil || u.Host == "" || u.Scheme != "https" || strings.Trim(u.Path, "/") != "" {
				return e("upstream must be the https address of the API server")
			}
			if r.TLS.Mode == "off" {
				return e("the API server's certificate is always checked")
			}
			r.TLS.Mode = "verify"
			if r.Secret == "" || d.Secret(r.Secret).Kind != "token" {
				return e("a secret of kind token is required, the token of the gateway's service account")
			}
		case "rdp", "vnc":
			if _, _, err := net.SplitHostPort(r.Upstream); err != nil {
				return e("upstream must be HOST:PORT")
			}
			if r.HostKey = strings.ToLower(r.HostKey); r.HostKey != "" && !pinRE.MatchString(r.HostKey) {
				return e("host_key must be sha256: and the 64 hex digits of the certificate's fingerprint")
			}
			if r.Type == "rdp" && r.TLS.Mode == "off" {
				return e("RDP always runs in TLS, give the certificate's fingerprint as host_key or its CA as tls.ca")
			}
			if r.TLS.Mode == "" {
				if r.TLS.Mode = "verify"; r.Type == "vnc" && r.HostKey == "" && r.TLS.CA == "" {
					return e("tls.mode is required (verify or off)")
				}
			}
			if r.Secret == "" && (r.Type == "rdp" || r.TLS.Mode == "verify") || r.Secret != "" && d.Secret(r.Secret).Kind != "password" {
				return e("a secret of kind password is required")
			}
		case "tcp":
			if r.Secret != "" {
				return e("tcp resources cannot use a secret")
			}
		default:
			return e("unknown type %q", r.Type)
		}
		if r.Approval.Count < 0 || r.Approval.MaxWindow < 0 || r.Limits.Rows < 0 || r.Limits.PerMinute < 0 || r.Limits.MaxSession < 0 {
			return e("approval and limits can't be negative")
		}
		if r.Approval.Count == 0 {
			r.Approval.Count = 1
		}
		if r.Approval.MaxWindow == 0 {
			r.Approval.MaxWindow = Duration(time.Hour)
		}
		if r.Limits.MaxSession == 0 {
			r.Limits.MaxSession = Duration(8 * time.Hour)
		}
		for _, t := range r.Tags {
			if !ValidTag(t) {
				return e("bad tag %q", t)
			}
		}
	}
	for _, r := range d.Routes {
		if !ValidName(r.Name) || seen["t/"+r.Name] || !r.CIDR.IsValid() || !ValidTag(r.Via) {
			return fmt.Errorf("route %q: needs a unique name, cidr and via tag", r.Name)
		}
		seen["t/"+r.Name] = true
		r.CIDR = r.CIDR.Masked()
	}
	if d.OIDC != nil {
		if d.OIDC.Port < 0 || d.OIDC.Port > 65535 {
			return errors.New("oidc: redirect_port is not a port")
		}
		if d.OIDC.GroupsAge < 0 {
			return errors.New("oidc: groups_age can't be negative")
		}
		for g, ids := range d.OIDC.Groups {
			if !ValidName(g) || len(ids) == 0 || slices.Contains(ids, "") {
				return fmt.Errorf("oidc: group %q needs a good name and the groups of the provider", g)
			}
		}
		if d.OIDC.Claim == "" {
			d.OIDC.Claim = "email"
		}
		if d.OIDC.MaxAge == 0 {
			d.OIDC.MaxAge = Duration(8 * time.Hour)
		}
	}
	return nil
}

var agentHost = regexp.MustCompile(`^(\*\.)?[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:[0-9]{1,5})?$`)

// HostsOf lists what a confined agent may reach outside.
func (d *Doc) HostsOf(agent string) []string {
	return slices.Concat(d.AgentHosts["*"], d.AgentHosts[agent])
}

// ProvidedGroups turns the groups of the identity provider into ours.
func (o *OIDC) ProvidedGroups(theirs []string) []string {
	var out []string
	for g, ids := range o.Groups {
		if slices.ContainsFunc(ids, func(id string) bool { return slices.Contains(theirs, id) }) {
			out = append(out, g)
		}
	}
	slices.Sort(out)
	return out
}

// GroupsFor is how long a login proves the groups of a person.
func (o *OIDC) GroupsFor() time.Duration {
	if o.GroupsAge > 0 {
		return o.GroupsAge.D()
	}
	return o.MaxAge.D()
}

// InGroup reports whether user is matched by a "group:name" or user entry.
func (d *Doc) InGroup(user string, list []string) bool {
	user = strings.ToLower(user)
	for _, l := range list {
		if g, ok := strings.CutPrefix(l, "group:"); ok {
			if slices.Contains(d.Groups[g], user) {
				return true
			}
		} else if strings.EqualFold(l, user) {
			return true
		}
	}
	return false
}

func (d *Doc) IsAuditor(user string) bool {
	for _, a := range d.Auditors {
		if user != "" && strings.EqualFold(a.User, user) {
			return true
		}
	}
	return false
}

func Digest(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		fmt.Fprintf(h, "%d:%s,", len(p), p)
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}
