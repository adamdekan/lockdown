package main

import (
	"context"
	"encoding/base64"
	"errors"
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
	f, _ := ctx.Value(touchKey{}).(func(*trust.State, []policy.SecurityKey, *trust.Envelope) (*trust.Envelope, error))
	if f == nil {
		return nil, errors.New("your decisions need your security key, use lockdown console for this")
	}
	return f(st, keys, e)
}

type waiting struct {
	env   *trust.Envelope
	until time.Time
}

// withTouch lets the calls below it ask for a security key.
func (c *console) withTouch(ctx context.Context, q *consoleCall) context.Context {
	return context.WithValue(ctx, touchKey{}, func(st *trust.State, keys []policy.SecurityKey, e *trust.Envelope) (*trust.Envelope, error) {
		c.touchMu.Lock()
		defer c.touchMu.Unlock()
		for k, w := range c.touch {
			if time.Now().After(w.until) {
				delete(c.touch, k)
			}
		}
		if q.Touch == nil {
			t := &touchError{Challenge: base64.RawURLEncoding.EncodeToString(e.Challenge(st.Net))}
			for _, k := range keys {
				t.Keys = append(t.Keys, k.ID)
			}
			c.touch[t.Challenge] = waiting{e, time.Now().Add(2 * time.Minute)}
			return nil, t
		}
		// What was touched is the statement of the first call, byte for byte.
		w, ok := c.touch[q.Touch.Challenge]
		delete(c.touch, q.Touch.Challenge)
		if !ok || w.env.Kind != e.Kind {
			return nil, errors.New("this took too long, try again")
		}
		a := &trust.Assertion{AuthData: q.Touch.Auth, Client: q.Touch.Client, Sig: q.Touch.Sig}
		for i := range keys {
			if keys[i].ID == q.Touch.Key {
				if err := trust.CheckAssertion(&keys[i], w.env.Challenge(st.Net), a); err != nil {
					return nil, err
				}
				w.env.AddAssertion(keys[i].ID, a)
				return w.env, nil
			}
		}
		return nil, errors.New("this security key is not yours or not in the policy")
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
	k := policy.SecurityKey{User: strings.ToLower(self.User), Name: strings.TrimSpace(q.Name), ID: q.Fields["id"], Key: q.Fields["key"]}
	if err := k.Check(); err != nil {
		return nil, err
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
