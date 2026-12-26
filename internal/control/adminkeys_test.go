package control

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
)

// A backup from before the admin had security keys. The gateway returns the
// signatures of the key and is not locked out by the new list of admins.
func TestRestoreKeepsTouches(t *testing.T) {
	x := newLab(t)
	ctx := t.Context()
	gw, gk := x.node("gateway", "gw")
	led, err := x.current(gk).Pull(ctx)
	if err != nil {
		t.Fatal(err)
	}

	b64 := base64.RawURLEncoding
	var keys []policy.SecurityKey
	var priv *ecdsa.PrivateKey
	for _, name := range []string{"spare", "used"} {
		priv, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		der, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
		keys = append(keys, policy.SecurityKey{User: "root", Name: name, ID: b64.EncodeToString([]byte(name)), Key: b64.EncodeToString(der)})
	}
	touch := func(ch []byte) *trust.Assertion {
		c, _ := json.Marshal(map[string]any{"type": "webauthn.get", "challenge": b64.EncodeToString(ch), "origin": "http://localhost:1"})
		rp, h := sha256.Sum256([]byte("localhost")), sha256.Sum256(c)
		auth := append(rp[:], 5, 0, 0, 0, 1)
		m := sha256.Sum256(append(append([]byte{}, auth...), h[:]...))
		sig, _ := ecdsa.SignASN1(rand.Reader, priv, m[:])
		return &trust.Assertion{AuthData: auth, Client: c, Sig: sig}
	}
	st := led.State()
	a := *st.Authority
	a.Epoch, a.Prev, a.Needs, a.Created = 1, st.AuthHash, trust.NeedsAdminKeys, time.Now()
	a.Admins = []trust.Admin{{Name: "root", Key: x.admin.Public(), SecurityKeys: keys}}
	var envs []*trust.Envelope
	for _, k := range []string{trust.KDelegation, trust.KPolicy} {
		for _, it := range led.All(k) {
			envs = append(envs, it.Env.Clone())
		}
	}
	e, _ := trust.Sign(x.s.Net, trust.KAuthority, a, x.admin)
	b := trust.NewBatch(x.s.Net, append(envs, e))
	envs = b.Confirm(keys[1].ID, touch(b.Challenge))
	for _, e := range envs {
		id, _ := trust.ItemID(e)
		if err := led.Put(&trust.Item{Kind: e.Kind, ID: id, Rev: 100, Env: e}); err != nil {
			t.Fatal(err)
		}
	}
	if led.State().Authority.Epoch != 1 || led.State().LiveNode(gw.ID) == nil {
		t.Fatal(led.State().Problems)
	}

	// Without a restore a gateway can't add anything.
	body, _ := json.Marshal(envs[0])
	if c := x.call(gk, "POST", "/v1/put", body); c != http.StatusOK || len(x.s.Ledger.Get(envs[0].Kind, gw.Delegation).Env.Sigs) != 1 {
		t.Fatal("a gateway added a signature", c)
	}
	x.st.Restored = time.Now()
	if n, err := x.current(gk).GiveBack(ctx, led, gw.ID, slog.New(slog.DiscardHandler)); err != nil || n != 3 {
		t.Fatal(n, err)
	}
	now := x.s.Ledger.State()
	if now.Authority.Epoch != 1 || now.Policy == nil || now.LiveNode(gw.ID) == nil {
		t.Fatalf("the gateway is locked out: %v", now.Problems)
	}
	if n, err := x.current(gk).GiveBack(ctx, led, gw.ID, slog.New(slog.DiscardHandler)); err != nil || n != 0 {
		t.Fatal("no end:", n, err)
	}
}
