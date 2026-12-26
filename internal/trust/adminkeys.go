package trust

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/adamdekan/lockdown/internal/policy"
)

// An admin can have security keys. What the admin signs then counts only
// together with the signature of one of them, so a stolen admin key and its
// passphrase change nothing any more. Only revocations still need the admin key
// alone: stopping has to work also when the hardware is lost.

// NeedsAdminKeys is the format from which on nodes know this rule.
const NeedsAdminKeys = 4

// Signed tells whether this statement counts as signed by an admin.
func (a *Authority) Signed(net string, e *Envelope, key string) bool {
	return a.signed(key, func(k string) bool { return e.SignedBy(net, k) }, func(ks []policy.SecurityKey) bool { return e.touchedHard(net, ks) })
}

// Count returns how many admins have signed.
func (a *Authority) Count(net string, e *Envelope) int {
	n := 0
	for _, ad := range a.Admins {
		if a.Signed(net, e, ad.Key) {
			n++
		}
	}
	return n
}

func (a *Authority) signed(key string, by func(string) bool, touched func([]policy.SecurityKey) bool) bool {
	i := slices.IndexFunc(a.Admins, func(x Admin) bool { return x.Key == key })
	return i >= 0 && by(key) && (len(a.Admins[i].SecurityKeys) == 0 || touched(a.Admins[i].SecurityKeys))
}

// byAdmin is Signed with a memory, because every fold asks again.
func (l *Ledger) byAdmin(e *Envelope, a *Authority, key string) bool {
	return a.signed(key, func(k string) bool { return l.signedBy(e, k) }, func(ks []policy.SecurityKey) bool {
		id := "touched" + e.Kind + e.Hash()
		for _, k := range ks {
			id += "/" + k.ID + "/" + k.Key
		}
		if !l.sigOK[id] {
			if !e.touchedHard(l.Net, ks) {
				return false
			}
			l.sigOK[id] = true
		}
		return true
	})
}

// anyAdminKey is the weaker question that is enough for a revocation.
func (l *Ledger) anyAdminKey(e *Envelope, keys []string) bool {
	return slices.ContainsFunc(keys, func(k string) bool { return l.signedBy(e, k) })
}

func (a *Authority) checkKeys() error {
	seen := map[string]bool{}
	for _, ad := range a.Admins {
		if len(ad.SecurityKeys) > 0 && a.Needs < NeedsAdminKeys {
			return errors.New("security keys without the format they need")
		}
		if len(ad.SecurityKeys) == 1 {
			return fmt.Errorf("%s needs at least two security keys, or losing one would lock them out", ad.Name)
		}
		for i := range ad.SecurityKeys {
			k := &ad.SecurityKeys[i]
			if err := k.Check(); err != nil {
				return err
			}
			if k.Phone != "" {
				return errors.New("a phone can't confirm what an admin signs")
			}
			if seen[k.ID] || seen[k.Key] {
				return errors.New("a security key is listed twice")
			}
			seen[k.ID], seen[k.Key] = true, true
		}
	}
	return nil
}

// touchedHard is Touched for admins. The key must be one that can't be copied,
// and one touch may stand for a list of statements.
func (e *Envelope) touchedHard(net string, keys []policy.SecurityKey) bool {
	for _, s := range e.Sigs {
		id, ok := strings.CutPrefix(s.Key, hwPrefix)
		if !ok {
			continue
		}
		i := slices.IndexFunc(keys, func(k policy.SecurityKey) bool { return k.ID == id })
		var a Assertion
		if i < 0 || json.Unmarshal(s.Sig, &a) != nil {
			continue
		}
		if CheckHard(&keys[i], a.challenge(net, e), &a) == nil {
			return true
		}
	}
	return false
}

// CheckHard is CheckAssertion for keys that stay in one piece of hardware.
// Passkeys that a cloud account copies to other devices say so in their answer.
func CheckHard(k *policy.SecurityKey, challenge []byte, a *Assertion) error {
	if err := CheckAssertion(k, challenge, a); err != nil {
		return err
	}
	if a.AuthData[32]&8 != 0 {
		return errors.New("this passkey can be copied to other devices. An admin needs a key that stays in its hardware")
	}
	return nil
}

// One touch for many statements: the statements are the leaves of a hash tree
// and the key signs its root. Each statement carries the way from its leaf to
// the root, so every node can check it without knowing the others.

const maxPath = 32

func (a *Assertion) challenge(net string, e *Envelope) []byte {
	h := e.Challenge(net)
	if len(a.Path) == 0 {
		return h
	}
	if len(a.Path) > maxPath {
		return nil
	}
	for _, p := range a.Path {
		switch {
		case len(p) != 1+sha256.Size:
			return nil
		case p[0] == 0: // the other one is on the left
			h = above(p[1:], h)
		default:
			h = above(h, p[1:])
		}
	}
	return root(net, h)
}

func above(l, r []byte) []byte {
	h := sha256.Sum256(slices.Concat([]byte{1}, l, r))
	return h[:]
}

func root(net string, h []byte) []byte {
	s := sha256.Sum256(pae(net, "batch", h))
	return s[:]
}

// Batch is what one touch confirms.
type Batch struct {
	Challenge []byte
	envs      []*Envelope
	paths     [][][]byte
}

// NewBatch prepares one challenge for these statements. A single one keeps its
// own challenge.
func NewBatch(net string, envs []*Envelope) *Batch {
	b := &Batch{envs: envs, paths: make([][][]byte, len(envs))}
	level := make([][]byte, len(envs))
	under := make([][]int, len(envs)) // statements below each hash
	for i, e := range envs {
		level[i], under[i] = e.Challenge(net), []int{i}
	}
	if len(envs) == 1 {
		b.Challenge = level[0]
		return b
	}
	for len(level) > 1 {
		var up [][]byte
		var ids [][]int
		for i := 0; i < len(level); i += 2 {
			if i+1 == len(level) {
				up, ids = append(up, level[i]), append(ids, under[i])
				break
			}
			for _, x := range under[i] {
				b.paths[x] = append(b.paths[x], append([]byte{1}, level[i+1]...))
			}
			for _, x := range under[i+1] {
				b.paths[x] = append(b.paths[x], append([]byte{0}, level[i]...))
			}
			up, ids = append(up, above(level[i], level[i+1])), append(ids, slices.Concat(under[i], under[i+1]))
		}
		level, under = up, ids
	}
	if len(level) == 1 {
		b.Challenge = root(net, level[0])
	}
	return b
}

// Confirm attaches the answer of a security key to all statements.
func (b *Batch) Confirm(id string, a *Assertion) []*Envelope {
	for i, e := range b.envs {
		x := *a
		x.Path = b.paths[i]
		e.AddAssertion(id, &x)
	}
	return b.envs
}

// Clone returns a copy whose signatures can change.
func (e *Envelope) Clone() *Envelope {
	c := *e
	c.Sigs = slices.Clone(e.Sigs)
	return &c
}

// AddTouches takes over the security keys' signatures of other. They can't be
// judged alone, so this is only for statements an admin delivers.
func (e *Envelope) AddTouches(other *Envelope) (n int) {
	for _, s := range other.Sigs {
		if len(e.Sigs) < maxSigs && strings.HasPrefix(s.Key, hwPrefix) && !slices.ContainsFunc(e.Sigs, func(o Sig) bool { return o.Key == s.Key && bytes.Equal(o.Sig, s.Sig) }) {
			e.Sigs = append(e.Sigs, s)
			n++
		}
	}
	return n
}
