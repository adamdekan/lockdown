// Package trust is the root of all authority in Lockdown. Everything that
// grants something (admins, policy, enrollment, node identity, approvals,
// secrets) is a signed statement that each node verifies on its own. The
// control server stores and forwards statements, it cannot create them.
package trust

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"filippo.io/age"
)

var b64 = base64.RawURLEncoding
var b32 = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

const keyPrefix = "ed25519:"

// Key is an Ed25519 signing key.
type Key struct{ priv ed25519.PrivateKey }

func NewKey() *Key {
	_, p, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return &Key{p}
}

func KeyFromSeed(seed []byte) (*Key, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("bad key seed")
	}
	return &Key{ed25519.NewKeyFromSeed(seed)}, nil
}

func (k *Key) Seed() []byte                { return k.priv.Seed() }
func (k *Key) Private() ed25519.PrivateKey { return k.priv }
func (k *Key) Public() string {
	return keyPrefix + b64.EncodeToString(k.priv.Public().(ed25519.PublicKey))
}

func parsePub(s string) (ed25519.PublicKey, error) {
	b, err := b64.DecodeString(strings.TrimPrefix(s, keyPrefix))
	if err != nil || len(b) != ed25519.PublicKeySize || !strings.HasPrefix(s, keyPrefix) {
		return nil, fmt.Errorf("bad public key %q", s)
	}
	return b, nil
}

// Envelope is a statement with its signatures.
type Envelope struct {
	Kind    string `json:"kind"`
	Payload []byte `json:"payload"`
	Sigs    []Sig  `json:"sigs"`
}

type Sig struct {
	Key string `json:"key"`
	Sig []byte `json:"sig"`
}

// pae is the DSSE v1 pre-authentication encoding. The type carries the network
// id and statement kind, so a signature is never valid in another context.
func pae(net, kind string, payload []byte) []byte {
	t := "lockdown/v1/" + net + "/" + kind
	var b bytes.Buffer
	fmt.Fprintf(&b, "DSSEv1 %d %s %d ", len(t), t, len(payload))
	b.Write(payload)
	return b.Bytes()
}

// SignRaw signs bytes under a context.
func (k *Key) SignRaw(net, kind string, payload []byte) []byte {
	return ed25519.Sign(k.priv, pae(net, kind, payload))
}

// JWT signs a token for a service outside the network that knows this key.
// Such a token can't pass for a statement or the other way round: what is
// signed there begins with DSSEv1, here with the header in base64.
func (k *Key) JWT(claims map[string]any) (string, error) {
	c, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	s := b64.EncodeToString([]byte(`{"alg":"EdDSA","typ":"JWT"}`)) + "." + b64.EncodeToString(c)
	return s + "." + b64.EncodeToString(ed25519.Sign(k.priv, []byte(s))), nil
}

// PublicPEM is a public key in the form that other programs read.
func PublicPEM(key string) (string, error) {
	pub, err := parsePub(key)
	if err != nil {
		return "", err
	}
	b, err := x509.MarshalPKIXPublicKey(pub)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: b})), err
}

func VerifyRaw(key, net, kind string, payload, sig []byte) bool {
	pub, err := parsePub(key)
	return err == nil && ed25519.Verify(pub, pae(net, kind, payload), sig)
}

// Sign wraps v in a signed envelope.
func Sign(net, kind string, v any, keys ...*Key) (*Envelope, error) {
	p, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	e := &Envelope{Kind: kind, Payload: p}
	for _, k := range keys {
		e.AddSig(net, k)
	}
	return e, nil
}

func (e *Envelope) AddSig(net string, k *Key) {
	for _, s := range e.Sigs {
		if s.Key == k.Public() {
			return
		}
	}
	e.Sigs = append(e.Sigs, Sig{k.Public(), k.SignRaw(net, e.Kind, e.Payload)})
}

func (e *Envelope) Hash() string {
	h := sha256.Sum256(e.Payload)
	return hex.EncodeToString(h[:])
}

// SignedBy reports whether a valid signature by key is present.
func (e *Envelope) SignedBy(net, key string) bool {
	for _, s := range e.Sigs {
		if s.Key == key && VerifyRaw(key, net, e.Kind, e.Payload, s.Sig) {
			return true
		}
	}
	return false
}

// CountSigners counts distinct keys from the set with a valid signature.
func (e *Envelope) CountSigners(net string, keys []string) int {
	n := 0
	seen := map[string]bool{}
	for _, k := range keys {
		if !seen[k] && e.SignedBy(net, k) {
			seen[k] = true
			n++
		}
	}
	return n
}

// NodeID derives the 80 bit node id from its signing key.
func NodeID(pub string) string {
	h := sha256.Sum256([]byte("lockdown node " + pub))
	return b32.EncodeToString(h[:10])
}

func NewID() string {
	b := make([]byte, 10)
	rand.Read(b)
	return b32.EncodeToString(b)
}

// Prefix6 is the network's private IPv6 prefix.
func Prefix6(net string) netip.Prefix {
	h := sha256.Sum256([]byte("lockdown net " + net))
	var a [16]byte
	a[0] = 0xfd
	copy(a[1:6], h[:5])
	return netip.PrefixFrom(netip.AddrFrom16(a), 48)
}

func suffix6(net string, id []byte) netip.Addr {
	a := Prefix6(net).Addr().As16()
	copy(a[6:], id[:10])
	return netip.AddrFrom16(a)
}

// NodeIP6 is bound to the node key itself: nobody can claim another node's address.
func NodeIP6(net, nodeID string) netip.Addr {
	b, err := b32.DecodeString(nodeID)
	if err != nil || len(b) != 10 {
		return netip.Addr{}
	}
	return suffix6(net, b)
}

func VIP6(net, resource string) netip.Addr {
	h := sha256.Sum256([]byte("lockdown vip " + resource))
	return suffix6(net, h[:])
}

// LockFile is a key file protected by a passphrase (age scrypt).
func LockFile(path, passphrase string, content []byte) error {
	if len(passphrase) < 12 {
		return errors.New("passphrase must have at least 12 characters")
	}
	r, err := age.NewScryptRecipient(passphrase)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, r)
	if err != nil {
		return err
	}
	if _, err := w.Write(content); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return WriteFile(path, buf.Bytes())
}

func UnlockFile(path, passphrase string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	id, err := age.NewScryptIdentity(passphrase)
	if err != nil {
		return nil, err
	}
	r, err := age.Decrypt(bytes.NewReader(b), id)
	if err != nil {
		return nil, fmt.Errorf("unlock %s: %w", path, err)
	}
	return io.ReadAll(r)
}

// WriteFile replaces a file atomically with owner-only permissions.
func WriteFile(path string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// Seal encrypts to post-quantum hybrid (X25519 + ML-KEM-768) recipients.
func Seal(plain []byte, recipients []string) ([]byte, error) {
	var rs []age.Recipient
	for _, s := range recipients {
		r, err := age.ParseHybridRecipient(s)
		if err != nil {
			return nil, err
		}
		rs = append(rs, r)
	}
	if len(rs) == 0 {
		return nil, errors.New("no recipients")
	}
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, rs...)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(plain); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func Open(ct []byte, id age.Identity) ([]byte, error) {
	r, err := age.Decrypt(bytes.NewReader(ct), id)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}
