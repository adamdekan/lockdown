package policy

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
)

// Store is a secrets manager that a company has already. Gateways read from it
// when they need a value. Nothing of it is stored in Lockdown.
type Store struct {
	Name    string `json:"name" yaml:"name"`
	Type    string `json:"type" yaml:"type"`       // vault: OpenBao and HashiCorp Vault
	Address string `json:"address" yaml:"address"` // https://host:port
	Gateway string `json:"gateway" yaml:"gateway"`
	TLS     TLS    `json:"tls,omitzero" yaml:"tls"`
	// Gateways sign in with their own keys at this mount and role of the JWT method.
	Auth      string `json:"auth" yaml:"auth"` // lockdown if empty
	Role      string `json:"role" yaml:"role"` // lockdown if empty
	Namespace string `json:"namespace,omitempty" yaml:"namespace"`
}

// From says where in a store a secret is.
type From struct {
	Store string            `json:"store" yaml:"store"`
	Mount string            `json:"mount" yaml:"mount"`           // of the key/value engine
	Path  string            `json:"path" yaml:"path"`             // as in: bao kv get -mount=MOUNT PATH
	KV    int               `json:"kv" yaml:"kv"`                 // version of the engine, 2 if empty
	User  string            `json:"user,omitempty" yaml:"user"`   // if the user name isn't in the store
	Names map[string]string `json:"names,omitempty" yaml:"names"` // username, password, token or private_key: its name in the store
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
)

func (d *Doc) checkStores() error {
	seen := map[string]bool{}
	for _, s := range d.Stores {
		e := func(f string, a ...any) error { return fmt.Errorf("store %q: "+f, append([]any{s.Name}, a...)...) }
		if !ValidName(s.Name) || seen[s.Name] {
			return e("bad or duplicate name")
		}
		seen[s.Name] = true
		if s.Type != "vault" {
			return e("type must be vault, for OpenBao and HashiCorp Vault")
		}
		if u, err := url.Parse(s.Address); err != nil || u.Scheme != "https" || u.Hostname() == "" || s.Address != "https://"+u.Host {
			return e("address must be https://host:port without a path")
		}
		if !ValidTag(s.Gateway) {
			return e("gateway must be a tag")
		}
		if s.TLS.Mode != "" && s.TLS.Mode != "verify" {
			return e("tls can't be off, credentials travel here")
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
	if !storePath.MatchString(f.Mount) || !storePath.MatchString(f.Path) {
		return errors.New("from needs mount and path, as in: bao kv get -mount=MOUNT PATH")
	}
	if f.KV == 0 {
		f.KV = 2
	}
	if f.KV != 1 && f.KV != 2 {
		return errors.New("from.kv must be 1 or 2")
	}
	need, may := s.Fields()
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
