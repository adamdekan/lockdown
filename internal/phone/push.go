package phone

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
)

// pusher wakes the phones of people who can decide a new request, with Web
// Push. The message is empty: the push service of Apple, Google, Mozilla or
// Microsoft learns when something waits, but not what, where or for whom.
type pusher struct {
	s    *Server
	key  *ecdsa.PrivateKey
	hc   *http.Client
	wake chan struct{}
	file string
	ok   func(*url.URL) bool
	apns *apns

	mu   sync.Mutex
	subs map[string][]string // endpoints by phone key
	told map[string]bool     // requests
}

type pushState struct {
	Key  []byte              `json:"key"`
	Subs map[string][]string `json:"subs"`
}

func newPusher(s *Server) (*pusher, error) {
	p := &pusher{s: s, wake: make(chan struct{}, 1), file: filepath.Join(s.Dir, "phone-push.key"), subs: map[string][]string{}, told: map[string]bool{}, ok: pushService,
		hc: &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	var err error
	if s.APNs != "" {
		if p.apns, err = newAPNs(s.APNs); err != nil {
			return nil, err
		}
	}
	b, err := os.ReadFile(p.file)
	if errors.Is(err, os.ErrNotExist) {
		if p.key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			return nil, err
		}
		return p, p.save()
	} else if err != nil {
		return nil, err
	}
	var st pushState
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, fmt.Errorf("%s: %w", p.file, err)
	}
	if st.Subs != nil {
		p.subs = st.Subs
	}
	p.key, err = x509.ParseECPrivateKey(st.Key)
	return p, err
}

func (p *pusher) save() error {
	k, err := x509.MarshalECPrivateKey(p.key)
	if err != nil {
		return err
	}
	b, _ := json.Marshal(pushState{k, p.subs})
	return trust.WriteFile(p.file, b)
}

func (p *pusher) public() string {
	k, err := p.key.PublicKey.Bytes()
	if err != nil {
		return ""
	}
	return b64.EncodeToString(k)
}

// pushService limits where the gateway connects to, because the address comes
// from the phone.
func pushService(u *url.URL) bool {
	h := u.Hostname()
	return u.Scheme == "https" && u.Port() == "" && u.User == nil && (h == "fcm.googleapis.com" || strings.HasSuffix(h, ".push.apple.com") ||
		strings.HasSuffix(h, ".push.services.mozilla.com") || strings.HasSuffix(h, ".notify.windows.com"))
}

func (s *Server) subscribe(_ context.Context, _ *session, k *policy.SecurityKey, q *call) (any, error) {
	p := s.push
	u, err := url.Parse(q.Endpoint)
	if app := p.apns != nil && appToken.MatchString(q.Endpoint); !app && (err != nil || len(q.Endpoint) > 1000 || !p.ok(u)) {
		return nil, errors.New("unknown notification service")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	l := p.subs[k.ID]
	if slices.Contains(l, q.Endpoint) {
		return nil, nil
	}
	if l = append(l, q.Endpoint); len(l) > 3 {
		l = l[1:]
	}
	p.subs[k.ID] = l
	return nil, p.save()
}

func (p *pusher) kick() {
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

func (p *pusher) run(ctx context.Context) {
	start := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-p.wake:
		}
		for e, id := range p.due(start) {
			go p.send(ctx, e, id)
		}
		select { // one message for a burst of requests
		case <-ctx.Done():
			return
		case <-time.After(2 * time.Second):
		}
	}
}

// due lists the endpoints to wake for requests that are new.
func (p *pusher) due(start time.Time) map[string]string {
	st := p.s.Ledger.State()
	out := map[string]string{}
	if st.Policy == nil || st.Unread != "" {
		return out
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for id := range p.told {
		if st.Requests[id] == nil {
			delete(p.told, id)
		}
	}
	for id, r := range st.Requests {
		if p.told[id] || r.Created.Before(start.Add(-time.Minute)) || len(st.Approvals[id]) > 0 {
			continue
		}
		p.told[id] = true
		for key, l := range p.subs {
			k := st.Policy.PhoneKey(key)
			if k == nil || p.s.page(k.Phone) == nil || st.PhoneOK(r, k) != nil {
				continue
			}
			for _, e := range l {
				out[e] = key
			}
		}
	}
	return out
}

// jwt signs a token with ES256, as both kinds of push service want it.
func jwt(key *ecdsa.PrivateKey, head, claims map[string]any) (string, error) {
	part := func(v any) string { b, _ := json.Marshal(v); return b64.EncodeToString(b) }
	head["alg"], head["typ"] = "ES256", "JWT"
	msg := part(head) + "." + part(claims)
	h := sha256.Sum256([]byte(msg))
	r, s, err := ecdsa.Sign(rand.Reader, key, h[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return msg + "." + b64.EncodeToString(sig), nil
}

func (p *pusher) message(ctx context.Context, endpoint string, k *policy.SecurityKey) (*http.Request, error) {
	if appToken.MatchString(endpoint) {
		if p.apns == nil {
			return nil, errors.New("the access to Apple's service is not set up any more")
		}
		return p.apns.message(ctx, strings.TrimPrefix(endpoint, "apns:"))
	}
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, err
	}
	t, err := jwt(p.key, map[string]any{}, map[string]any{"aud": u.Scheme + "://" + u.Host, "exp": time.Now().Add(time.Hour).Unix(), "sub": "https://" + k.Phone})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "vapid t="+t+", k="+p.public())
	req.Header.Set("TTL", "1800")
	req.Header.Set("Urgency", "high")
	return req, nil
}

func (p *pusher) send(ctx context.Context, endpoint, key string) {
	k := p.s.Ledger.State().Policy.PhoneKey(key)
	if k == nil {
		return
	}
	req, err := p.message(ctx, endpoint, k)
	if err != nil {
		p.s.Log.Warn("notification not sent", "err", err)
		return
	}
	res, err := p.hc.Do(req)
	if err != nil {
		p.s.Log.Warn("notification not sent", "err", err)
		return
	}
	res.Body.Close()
	if res.StatusCode == http.StatusNotFound || res.StatusCode == http.StatusGone { // the phone has unsubscribed
		p.mu.Lock()
		p.subs[key] = slices.DeleteFunc(p.subs[key], func(e string) bool { return e == endpoint })
		p.save()
		p.mu.Unlock()
	} else if res.StatusCode >= 300 {
		p.s.Log.Warn("notification refused", "service", req.URL.Host, "status", res.StatusCode)
	}
}
