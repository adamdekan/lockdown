package policy

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// Store is a secrets manager that a company has already. Gateways read from it
// when they need a value. Nothing of it is stored in Lockdown.
type Store struct {
	Name    string `json:"name" yaml:"name"`
	Type    string `json:"type" yaml:"type"`       // vault: OpenBao and HashiCorp Vault, or azure: Azure Key Vault
	Address string `json:"address" yaml:"address"` // https://host:port
	Gateway string `json:"gateway" yaml:"gateway"`
	TLS     TLS    `json:"tls,omitzero" yaml:"tls"`
	// vault: gateways sign in with their own keys at this mount and role of the
	// JWT method, "lockdown" if empty. azure: Auth is how they sign in, with a
	// "certificate" of their own, or as the "managed" identity of their machine.
	Auth      string `json:"auth" yaml:"auth"`
	Role      string `json:"role" yaml:"role"`
	Namespace string `json:"namespace,omitempty" yaml:"namespace"`
	Tenant    string `json:"tenant,omitempty" yaml:"tenant"`       // azure
	Client    string `json:"client,omitempty" yaml:"client"`       // azure: id of the application or the managed identity
	Authority string `json:"authority,omitempty" yaml:"authority"` // azure: where to sign in, known for the clouds of Microsoft
}

// azureClouds are the ends of the vaults' names and where to sign in for them.
var azureClouds = map[string]string{
	".vault.azure.net":         "https://login.microsoftonline.com",
	".vault.usgovcloudapi.net": "https://login.microsoftonline.us",
	".vault.azure.cn":          "https://login.partner.microsoftonline.cn",
}

// Command is how a person reads a secret without Lockdown.
func (s *Store) Command(f *From) string {
	if s.Type == "azure" {
		return fmt.Sprintf("az keyvault secret show --id '%s/secrets/%s' --query value --output tsv", s.Address, f.Path)
	}
	return fmt.Sprintf("bao kv get -mount='%s' -address='%s' '%s'", f.Mount, s.Address, f.Path)
}

// Audience is what a token for an Azure Key Vault is made out to.
func (s *Store) Audience() string {
	for end := range azureClouds {
		if strings.HasSuffix(s.Address, end) {
			return "https://" + end[1:]
		}
	}
	return "https://vault.azure.net"
}

// From says where in a store a secret is.
type From struct {
	Store string `json:"store" yaml:"store"`
	Mount string `json:"mount" yaml:"mount"`         // vault: of the key/value engine
	Path  string `json:"path" yaml:"path"`           // as in: bao kv get -mount=MOUNT PATH. azure: name of the secret
	KV    int    `json:"kv" yaml:"kv"`               // vault: version of the engine, 2 if empty
	User  string `json:"user,omitempty" yaml:"user"` // if the user name isn't in the store
	// username, password, token or private_key: its name in the store. An Azure
	// secret is one text. With names it has to be a JSON object, without it is
	// the password, token or key itself.
	Names map[string]string `json:"names,omitempty" yaml:"names"`
}

// Fields lists what a kind of credential consists of.
func (s *Secret) Fields() (need, may []string) {
	switch s.Kind {
	case "token":
		return []string{"token"}, nil
	case "ssh-ca", "ssh-key":
		return []string{"private_key"}, nil
	case "password":
		return []string{"password"}, []string{"username"}
	}
	return []string{"username", "password"}, nil
}

func (d *Doc) Store(name string) *Store {
	for _, s := range d.Stores {
		if s.Name == name {
			return s
		}
	}
	return nil
}

var (
	storePath = regexp.MustCompile(`^[A-Za-z0-9_@-][A-Za-z0-9_.@ -]*(/[A-Za-z0-9_@-][A-Za-z0-9_.@ -]*)*$`)
	fieldName = regexp.MustCompile(`^[A-Za-z0-9_.@ -]{1,128}$`)
	azureID   = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
	// Addresses also stand in commands that people copy into a shell.
	hostPort  = regexp.MustCompile(`^([A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(:[0-9]{1,5})?$`)
	azureName = regexp.MustCompile(`^[A-Za-z0-9-]{1,127}$`)
)

func (d *Doc) checkStores() error {
	seen := map[string]bool{}
	for _, s := range d.Stores {
		e := func(f string, a ...any) error { return fmt.Errorf("store %q: "+f, append([]any{s.Name}, a...)...) }
		if !ValidName(s.Name) || seen[s.Name] {
			return e("bad or duplicate name")
		}
		seen[s.Name] = true
		if s.Type != "vault" && s.Type != "azure" {
			return e("type must be vault, for OpenBao and HashiCorp Vault, or azure, for Azure Key Vault")
		}
		if !plainHTTPS(s.Address) {
			return e("address must be https://host:port without a path")
		}
		if !ValidTag(s.Gateway) {
			return e("gateway must be a tag")
		}
		if s.Type == "azure" && s.TLS.ServerName != "" {
			return e("tls.server_name isn't possible, a gateway also signs in elsewhere")
		}
		if s.TLS.Mode != "" && s.TLS.Mode != "verify" {
			return e("tls can't be off, credentials travel here")
		}
		if s.Type == "azure" {
			if err := s.checkAzure(); err != nil {
				return e("%w", err)
			}
			continue
		}
		if s.Tenant != "" || s.Client != "" || s.Authority != "" {
			return e("tenant, client and authority are for type azure")
		}
		if s.Auth == "" {
			s.Auth = "lockdown"
		}
		if s.Role == "" {
			s.Role = "lockdown"
		}
		if !storePath.MatchString(s.Auth) || !fieldName.MatchString(s.Role) || s.Namespace != "" && !storePath.MatchString(s.Namespace) {
			return e("auth, role or namespace has characters that aren't allowed")
		}
	}
	for _, s := range d.Secrets {
		if s.From != nil {
			if err := s.checkFrom(d); err != nil {
				return fmt.Errorf("secret %q: %w", s.Name, err)
			}
		}
	}
	return nil
}

func plainHTTPS(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && s == "https://"+u.Host && hostPort.MatchString(u.Host)
}

func (s *Store) checkAzure() error {
	if s.Role != "" || s.Namespace != "" {
		return errors.New("role and namespace are for type vault")
	}
	if s.Auth == "" {
		s.Auth = "certificate"
	}
	if s.Auth != "certificate" && s.Auth != "managed" {
		return errors.New("auth must be certificate or managed")
	}
	if !azureID.MatchString(s.Client) {
		return errors.New("client must be the id of the application or managed identity, in small letters")
	}
	if s.Auth == "managed" {
		if s.Tenant != "" || s.Authority != "" {
			return errors.New("a managed identity needs no tenant and no authority")
		}
		return nil
	}
	if !azureID.MatchString(s.Tenant) {
		return errors.New("tenant must be the id of the Microsoft Entra tenant, in small letters")
	}
	for end, at := range azureClouds {
		if s.Authority == "" && strings.HasSuffix(s.Address, end) {
			s.Authority = at
		}
	}
	if !plainHTTPS(s.Authority) {
		return errors.New("authority must say where to sign in, such as https://login.microsoftonline.com")
	}
	return nil
}

func (s *Secret) checkFrom(d *Doc) error {
	f := s.From
	st := d.Store(f.Store)
	if st == nil {
		return fmt.Errorf("store %q is not declared", f.Store)
	}
	if st.Gateway != s.Gateway {
		return fmt.Errorf("store %q belongs to another gateway", f.Store)
	}
	if s.RotateEvery != 0 {
		return errors.New("rotate_every isn't possible, the store keeps the value. Rotate it there")
	}
	need, may := s.Fields()
	if st.Type == "azure" {
		if f.Mount != "" || f.KV != 0 {
			return errors.New("from.mount and from.kv are for a store of type vault")
		}
		if !azureName.MatchString(f.Path) {
			return errors.New("from.path must be the name of the secret in the key vault")
		}
		if slices.Contains(need, "username") && f.User == "" && len(f.Names) == 0 {
			return errors.New("the secret is one text, so say the user name in from.user, or name the parts of a JSON object in from.names")
		}
	} else {
		if !storePath.MatchString(f.Mount) || !storePath.MatchString(f.Path) {
			return errors.New("from needs mount and path, as in: bao kv get -mount=MOUNT PATH")
		}
		if f.KV == 0 {
			f.KV = 2
		}
		if f.KV != 1 && f.KV != 2 {
			return errors.New("from.kv must be 1 or 2")
		}
	}
	all := slices.Concat(need, may)
	for k, v := range f.Names {
		if !slices.Contains(all, k) || !fieldName.MatchString(v) {
			return fmt.Errorf("from.names: %q must be one of %v, with its name in the store", k, all)
		}
	}
	if f.User != "" && (!slices.Contains(all, "username") || f.Names["username"] != "") {
		return errors.New("from.user doesn't fit here")
	}
	return nil
}
