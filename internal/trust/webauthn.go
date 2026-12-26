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
	// The page runs on the person's own device and nowhere else.
	if u, err := url.Parse(c.Origin); err != nil || u.Scheme != "http" || u.Hostname() != "localhost" {
		return bad
	}
	rp := sha256.Sum256([]byte("localhost"))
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
		ok = p.N.BitLen() >= 2048 && rsa.VerifyPKCS1v15(p, crypto.SHA256, sum[:], a.Sig) == nil
	}
	if !ok {
		return bad
	}
	return nil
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
