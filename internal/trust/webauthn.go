package trust

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/adamdekan/lockdown/internal/policy"
)

// Security keys (FIDO2, WebAuthn) add a second signature to approvals and
// tasks: the first one comes from the person's own approval key, the second
// from hardware that was touched and unlocked for exactly this statement. The
// challenge is the statement's hash, so every node can check it on its own.
// Which key belongs to whom is part of the policy, so only admins decide it.

const hwPrefix = "webauthn:"

// Assertion is what a security key returns.
type Assertion struct {
	AuthData []byte `json:"auth"`
	Client   []byte `json:"client"`
	Sig      []byte `json:"sig"`
	// Path leads from this statement to what was signed, when one touch stood
	// for several. Only admins can do that, see Batch.
	Path [][]byte `json:"path,omitempty"`
}

// KeyOffer is a person's wish to use a security key. It has no effect until an
// admin puts the key into the policy.
type KeyOffer struct {
	ID      string             `json:"id"`
	Node    string             `json:"node"`
	Key     policy.SecurityKey `json:"key"`
	Created time.Time          `json:"created"`
}

// Challenge is what a security key signs for this statement.
func (e *Envelope) Challenge(net string) []byte {
	h := sha256.Sum256(pae(net, e.Kind, e.Payload))
	return h[:]
}

// AddAssertion attaches a security key's signature.
func (e *Envelope) AddAssertion(id string, a *Assertion) {
	b, _ := json.Marshal(a)
	e.Sigs = append(e.Sigs, Sig{hwPrefix + id, b})
}

// Touched reports whether one of the keys has signed this statement.
func (e *Envelope) Touched(net string, keys []policy.SecurityKey) bool {
	for _, s := range e.Sigs {
		id, ok := strings.CutPrefix(s.Key, hwPrefix)
		if !ok {
			continue
		}
		var a Assertion
		if json.Unmarshal(s.Sig, &a) != nil {
			continue
		}
		for i := range keys {
			if keys[i].ID == id && CheckAssertion(&keys[i], e.Challenge(net), &a) == nil {
				return true
			}
		}
	}
	return false
}

// CheckAssertion verifies a security key's answer to a challenge. The key must
// have been touched and must have checked its user by PIN or finger.
func CheckAssertion(k *policy.SecurityKey, challenge []byte, a *Assertion) error {
	bad := errors.New("the security key's signature is not valid")
	var c struct {
		Type      string `json:"type"`
		Challenge string `json:"challenge"`
		Origin    string `json:"origin"`
		Cross     bool   `json:"crossOrigin"`
	}
	if json.Unmarshal(a.Client, &c) != nil || c.Type != "webauthn.get" || c.Challenge != b64.EncodeToString(challenge) || c.Cross {
		return bad
	}
	// A key belongs to the console on the person's own computer or to the phone
	// page of one gateway, and works nowhere else.
	name := "localhost"
	if u, err := url.Parse(c.Origin); err != nil {
		return bad
	} else if k.Phone != "" {
		if c.Origin != "https://"+k.Phone {
			return bad
		}
		name = u.Hostname()
	} else if u.Scheme != "http" || u.Hostname() != name {
		return bad
	}
	rp := sha256.Sum256([]byte(name))
	if len(a.AuthData) < 37 || !bytes.Equal(a.AuthData[:32], rp[:]) {
		return bad
	}
	if f := a.AuthData[32]; f&1 == 0 || f&4 == 0 {
		return errors.New("the security key has not checked its user")
	}
	der, err := b64.DecodeString(k.Key)
	if err != nil {
		return bad
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return bad
	}
	ch := sha256.Sum256(a.Client)
	msg := append(bytes.Clone(a.AuthData), ch[:]...)
	sum := sha256.Sum256(msg)
	ok := false
	switch p := pub.(type) {
	case *ecdsa.PublicKey:
		ok = ecdsa.VerifyASN1(p, sum[:], a.Sig)
	case ed25519.PublicKey:
		ok = ed25519.Verify(p, msg, a.Sig)
	case *rsa.PublicKey:
		ok = p.N.BitLen() >= 2048 && p.E == 65537 && rsa.VerifyPKCS1v15(p, crypto.SHA256, sum[:], a.Sig) == nil
	}
	if !ok {
		return bad
	}
	return nil
}

// PhoneLogin is the challenge for signing in to a phone page. It can never be
// mistaken for a statement.
func PhoneLogin(net string, nonce []byte) []byte {
	h := sha256.Sum256(pae(net, "phone-login", nonce))
	return h[:]
}

// phone returns the key if a phone signed this statement with it.
func (l *Ledger) phone(s *State, e *Envelope, id string) *policy.SecurityKey {
	if s.Policy == nil || id == "" {
		return nil
	}
	k := s.Policy.PhoneKey(id)
	if k == nil || !e.Touched(l.Net, []policy.SecurityKey{*k}) {
		return nil
	}
	return k
}

// phoneEver names the owner of a phone key that signed this revocation. The
// key may have left the policy since: a stopped agent must not come back
// because someone changed phones.
func (l *Ledger) phoneEver(s *State, e *Envelope, id string) string {
	if id == "" {
		return ""
	}
	for _, it := range l.sorted(KPolicy) {
		if !slices.ContainsFunc(s.EverAdmin, func(k string) bool { return l.signedBy(it.Env, k) }) {
			continue
		}
		var d policy.Doc
		if json.Unmarshal(it.Env.Payload, &d) != nil {
			continue
		}
		if k := d.PhoneKey(id); k != nil && e.Touched(l.Net, []policy.SecurityKey{*k}) {
			return strings.ToLower(k.User)
		}
	}
	return ""
}

// Person returns one of a person's own live devices. Without any, the person
// has left, and the phone key counts for nothing.
func (s *State) Person(user string) *Node {
	var out *Node
	for _, n := range s.Nodes {
		if n.Kind == "human" && user != "" && strings.EqualFold(n.User, user) && s.LiveNode(n.ID) != nil && (out == nil || n.ID < out.ID) {
			out = n
		}
	}
	return out
}

// Decider is the live person behind an approval, or nil when it doesn't count.
func (s *State) Decider(r *Request, ap *Approval) *Node {
	if ap.Key == "" {
		if n := s.LiveNode(ap.Node); n != nil && s.ApproverOK(r, n) == nil {
			return n
		}
		return nil
	}
	if s.Policy == nil {
		return nil
	}
	k := s.Policy.PhoneKey(ap.Key)
	if k == nil || s.PhoneOK(r, k) != nil {
		return nil
	}
	return s.Person(k.User)
}

// PhoneOK tells whether a phone key may decide a request. It reaches only what
// is behind the gateway that serves its page.
func (s *State) PhoneOK(r *Request, k *policy.SecurityKey) error {
	p, res := s.Policy.Phone(k.Phone), s.Policy.Resource(r.Resource)
	if p == nil || res == nil || res.Gateway != p.Gateway {
		return errors.New("this phone page doesn't cover that resource")
	}
	return s.mayApprove(r, s.Person(k.User))
}

// touched applies the rule for a person's own decisions: whoever has a security
// key in the policy must use it.
func (l *Ledger) touched(s *State, e *Envelope, user string) bool {
	if s.Policy == nil {
		return true
	}
	keys := s.Policy.KeysOf(user)
	return len(keys) == 0 || e.Touched(l.Net, keys)
}
