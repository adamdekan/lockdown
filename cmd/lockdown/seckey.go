package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
)

// touchError asks the page to have a security key sign. The page repeats its
// call with the answer.
type touchError struct {
	Challenge string   `json:"challenge"`
	Keys      []string `json:"keys"`
	What      string   `json:"what,omitempty"` // for the page, what is about to be signed
}

func (e *touchError) Error() string { return "touch your security key" }

type touchAnswer struct {
	Challenge string `json:"challenge"`
	Key       string `json:"key"`
	Auth      []byte `json:"auth"`
	Client    []byte `json:"client"`
	Sig       []byte `json:"sig"`
}

type touchKey struct{}

// ask is what a security key is to sign.
type ask struct {
	st   *trust.State
	keys []policy.SecurityKey
	envs []*trust.Envelope
	what string
	hard bool // for an admin, see trust.CheckHard
}

// confirm adds a security key's signature when the person has such a key.
// Only the console can do that, because the browser talks to the hardware.
func confirm(ctx context.Context, st *trust.State, user string, e *trust.Envelope) (*trust.Envelope, error) {
	if st.Policy == nil {
		return e, nil
	}
	keys := st.Policy.KeysOf(user)
	if len(keys) == 0 {
		return e, nil
	}
	f, _ := ctx.Value(touchKey{}).(func(ask) ([]*trust.Envelope, error))
	if f == nil {
		return nil, errors.New("your decisions need your security key, use lockdown console for this")
	}
	out, err := f(ask{st: st, keys: keys, envs: []*trust.Envelope{e}})
	if err != nil {
		return nil, err
	}
	return out[0], nil
}

type waiting struct {
	envs  []*trust.Envelope
	batch *trust.Batch
	until time.Time
}

// withTouch lets the calls below it ask for a security key.
func (c *console) withTouch(ctx context.Context, q *consoleCall) context.Context {
	return context.WithValue(ctx, touchKey{}, func(a ask) ([]*trust.Envelope, error) {
		c.touchMu.Lock()
		defer c.touchMu.Unlock()
		for k, w := range c.touch {
			if time.Now().After(w.until) {
				delete(c.touch, k)
			}
		}
		if q.Touch == nil {
			b := trust.NewBatch(a.st.Net, a.envs)
			t := &touchError{Challenge: base64.RawURLEncoding.EncodeToString(b.Challenge), What: a.what}
			for _, k := range a.keys {
				t.Keys = append(t.Keys, k.ID)
			}
			c.touch[t.Challenge] = waiting{a.envs, b, time.Now().Add(2 * time.Minute)}
			return nil, t
		}
		// What was touched are the statements of the first call, byte for byte.
		w, ok := c.touch[q.Touch.Challenge]
		delete(c.touch, q.Touch.Challenge)
		if !ok || len(w.envs) == 0 || w.envs[0].Kind != a.envs[0].Kind {
			return nil, errors.New("this took too long, try again")
		}
		x := &trust.Assertion{AuthData: q.Touch.Auth, Client: q.Touch.Client, Sig: q.Touch.Sig}
		check := trust.CheckAssertion
		if a.hard {
			check = trust.CheckHard
		}
		for i := range a.keys {
			if a.keys[i].ID == q.Touch.Key {
				if err := check(&a.keys[i], w.batch.Challenge, x); err != nil {
					return nil, err
				}
				return w.batch.Confirm(a.keys[i].ID, x), nil
			}
		}
		return nil, errors.New("this security key is not yours or not registered")
	})
}

// offerKey asks the admins to accept a new security key. The person's approval
// key signs it, so that they can see who it comes from.
func (c *console) offerKey(ctx context.Context, q *consoleCall) (any, error) {
	led, self, err := c.l.Ledger(ctx)
	if err != nil {
		return nil, err
	}
	if self == nil || self.Kind != "human" {
		return nil, errors.New("only a person's own device can do this")
	}
	k := policy.SecurityKey{User: strings.ToLower(self.User), Name: strings.TrimSpace(q.Name), ID: q.Fields["id"], Key: q.Fields["key"], Phone: q.Fields["phone"]}
	if err := k.Check(); err != nil {
		return nil, err
	}
	if st := led.State(); k.Phone != "" && (st.Policy == nil || st.Policy.Phone(k.Phone) == nil) {
		return nil, errors.New("the policy has no such phone page")
	}
	key, err := c.key(q)()
	if err != nil {
		return nil, err
	}
	e, err := trust.Sign(led.State().Net, trust.KKeyOffer, trust.KeyOffer{ID: trust.NewID(), Node: self.ID, Key: k, Created: time.Now()}, key)
	if err != nil {
		return nil, err
	}
	return nil, c.l.Call(ctx, "POST", "/put", e, nil)
}

// phoneJoined asks the phone page whether a phone has used the one-time code.
// What comes back is only a proposal: the person compares it with the phone.
func (c *console) phoneJoined(ctx context.Context, q *consoleCall) (any, error) {
	led, _, err := c.l.Ledger(ctx)
	if err != nil {
		return nil, err
	}
	st := led.State()
	if st.Policy == nil {
		return nil, errors.New("no policy yet")
	}
	p := st.Policy.Phone(q.get("host"))
	if p == nil {
		return nil, errors.New("the policy has no such phone page")
	}
	t := &tls.Config{MinVersion: tls.VersionTLS13}
	if p.CA != "" {
		t.RootCAs = x509.NewCertPool()
		if !t.RootCAs.AppendCertsFromPEM([]byte(p.CA)) {
			return nil, errors.New("the CA of the phone page is not valid")
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", "https://"+p.Host+"/api/join/"+url.PathEscape(q.get("ticket")), nil)
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{TLSClientConfig: t, Proxy: http.ProxyFromEnvironment}
	defer tr.CloseIdleConnections()
	res, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return nil, fmt.Errorf("the phone page doesn't answer: %w", err)
	}
	defer res.Body.Close()
	var k struct {
		ID    string `json:"id"`
		Key   string `json:"key"`
		Error string `json:"error"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 16<<10)).Decode(&k); err != nil {
		return nil, errors.New("the phone page gave no usable answer")
	}
	if res.StatusCode == http.StatusNotFound {
		return map[string]bool{"waiting": true}, nil
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the phone page says: %s", trust.Printable(k.Error))
	}
	return map[string]string{"id": k.ID, "key": k.Key}, nil
}
