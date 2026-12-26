package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"time"

	"github.com/adamdekan/lockdown/internal/netx"
	"github.com/adamdekan/lockdown/internal/trust"
)

// APIError is a definite answer from a server, as opposed to a failure to reach one.
type APIError struct {
	Code int
	Msg  string
}

func (e *APIError) Error() string { return e.Msg }

// Client talks to any reachable control server and fails over between them.
type Client struct {
	Net string
	Key *trust.Key

	// OnStore is told which database answers, first and whenever it is another
	// one than before. That happens when the servers were restored.
	OnStore func(id string)

	mu    sync.Mutex
	store string
	urls  []string
	http  map[string]*http.Client
	cur   int
}

func NewClient(net string, key *trust.Key, urls []string) (*Client, error) {
	c := &Client{Net: net, Key: key, http: map[string]*http.Client{}}
	return c, c.SetURLs(urls)
}

// SetURLs replaces the server list, for example when a new policy names more.
func (c *Client) SetURLs(urls []string) error {
	if len(urls) == 0 {
		return errors.New("no control server given")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if slices.Equal(urls, c.urls) {
		return nil
	}
	hs := map[string]*http.Client{}
	for _, u := range urls {
		if h := c.http[u]; h != nil {
			hs[u] = h
			continue
		}
		ep, err := netx.ParseEndpoint(u)
		if err != nil {
			return err
		}
		hs[u] = &http.Client{Transport: &http.Transport{DialContext: netx.Dial, TLSClientConfig: ep.TLS(), ForceAttemptHTTP2: true,
			TLSHandshakeTimeout: 5 * time.Second, IdleConnTimeout: 60 * time.Second,
			HTTP2: &http.HTTP2Config{SendPingTimeout: 5 * time.Second, PingTimeout: 5 * time.Second}},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	c.urls, c.http, c.cur = slices.Clone(urls), hs, 0
	return nil
}

func (c *Client) URLs() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.urls)
}

func (c *Client) pick(i int) (string, *http.Client) {
	c.mu.Lock()
	defer c.mu.Unlock()
	u := c.urls[(c.cur+i)%len(c.urls)]
	return u, c.http[u]
}

// Do sends a signed request, trying each server once.
func (c *Client) Do(ctx context.Context, method, uri string, body []byte) ([]byte, error) {
	var last error
	c.mu.Lock()
	n, base := len(c.urls), c.cur
	c.mu.Unlock()
	for i := range n {
		u, hc := c.pick(i)
		b, err := c.once(ctx, hc, u, method, uri, body)
		if err == nil {
			if i > 0 {
				c.mu.Lock()
				if c.cur == base {
					c.cur = (base + i) % len(c.urls)
				}
				c.mu.Unlock()
			}
			return b, nil
		}
		var ae *APIError
		if errors.As(err, &ae) && ae.Code < 500 {
			return nil, err
		}
		last = err
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return nil, fmt.Errorf("no control server reachable: %w", last)
}

func (c *Client) once(ctx context.Context, hc *http.Client, u, method, uri string, body []byte) ([]byte, error) {
	ep, err := netx.ParseEndpoint(u)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, ep.URL+uri, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	sign(req.Header, c.Key, c.Net, method, uri, body)
	res, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 64<<20))
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		json.Unmarshal(b, &e)
		if e.Error == "" {
			e.Error = res.Status
		}
		return nil, &APIError{res.StatusCode, e.Error}
	}
	return b, nil
}

func (c *Client) call(ctx context.Context, method, uri string, in, out any) error {
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return err
		}
	}
	b, err := c.Do(ctx, method, uri, body)
	if err != nil || out == nil {
		return err
	}
	return json.Unmarshal(b, out)
}

// Put submits a statement and returns its revision.
func (c *Client) Put(ctx context.Context, e *trust.Envelope) (int64, error) {
	var r struct {
		Rev int64 `json:"rev"`
	}
	return r.Rev, c.call(ctx, "POST", "/v1/put", e, &r)
}

// Claim takes a lease, or with ttl 0 consumes a one-time token.
func (c *Client) Claim(ctx context.Context, key string, ttl time.Duration) (bool, error) {
	var r struct {
		OK bool `json:"ok"`
	}
	err := c.call(ctx, "POST", "/v1/claim", map[string]any{"key": key, "ttl": ttl}, &r)
	return r.OK, err
}

// Claimed tells whether a one-time token has been consumed, without doing so.
func (c *Client) Claimed(ctx context.Context, key string) (bool, error) {
	var r struct {
		OK bool `json:"ok"`
	}
	err := c.call(ctx, "POST", "/v1/claimed", map[string]any{"key": key}, &r)
	return r.OK, err
}

func (c *Client) PutAudit(ctx context.Context, envs []*trust.Envelope) error {
	return c.call(ctx, "POST", "/v1/audit", envs, nil)
}

func (c *Client) Audit(ctx context.Context, emitter string, after int64, limit int) (out []*trust.Envelope, err error) {
	return out, c.call(ctx, "GET", fmt.Sprintf("/v1/audit?emitter=%s&after=%d&limit=%d", emitter, after, limit), nil, &out)
}

func (c *Client) AuditHeads(ctx context.Context) (out map[string]int64, err error) {
	return out, c.call(ctx, "GET", "/v1/audit/heads", nil, &out)
}

// Seen asks every control server when it last heard from each node, and keeps
// the most recent answer.
func (c *Client) Seen(ctx context.Context) (map[string]time.Time, error) {
	out := map[string]time.Time{}
	var last error
	ok := false
	for i := range c.URLs() {
		u, hc := c.pick(i)
		b, err := c.once(ctx, hc, u, "GET", "/v1/seen", nil)
		var m map[string]int64
		if err == nil {
			err = json.Unmarshal(b, &m)
		}
		if err != nil {
			last = err
			continue
		}
		ok = true
		for id, ago := range m {
			if t := time.Now().Add(-time.Duration(ago) * time.Second); t.After(out[id]) {
				out[id] = t
			}
		}
	}
	if !ok {
		return nil, last
	}
	return out, nil
}

func (c *Client) PutChunk(ctx context.Context, id string, n int64, b []byte) error {
	_, err := c.Do(ctx, "PUT", fmt.Sprintf("/v1/rec/%s/%d", id, n), b)
	return err
}

// Chunk returns nil at the end of a recording.
func (c *Client) Chunk(ctx context.Context, id string, n int64) ([]byte, error) {
	b, err := c.Do(ctx, "GET", fmt.Sprintf("/v1/rec/%s/%d", id, n), nil)
	var ae *APIError
	if errors.As(err, &ae) && ae.Code == http.StatusNotFound {
		return nil, nil
	}
	return b, err
}

// SyncOnce pulls everything after since into the ledger.
func (c *Client) SyncOnce(ctx context.Context, l *trust.Ledger, since int64, wait int, log *slog.Logger) (int64, bool, error) {
	var r syncReply
	c.mu.Lock()
	known := c.store
	c.mu.Unlock()
	if err := c.call(ctx, "GET", fmt.Sprintf("/v1/sync?since=%d&wait=%d&store=%s", since, wait, url.QueryEscape(known)), nil, &r); err != nil {
		return since, false, err
	}
	if r.Store != known && r.Store != "" {
		c.mu.Lock()
		c.store = r.Store
		c.mu.Unlock()
		if c.OnStore != nil {
			c.OnStore(r.Store)
		}
		if known != "" { // the count of revisions started anew
			n, _, err := c.SyncOnce(ctx, l, 0, 0, log)
			return n, true, err
		}
	}
	for _, it := range r.Items {
		if it == nil {
			continue
		}
		if err := l.Put(it); err != nil && log != nil {
			log.Warn("statement rejected", "kind", it.Kind, "id", it.ID, "err", err)
		}
	}
	if r.More {
		n, _, err := c.SyncOnce(ctx, l, r.Rev, 0, log)
		return n, true, err
	}
	return r.Rev, len(r.Items) > 0, nil
}

// Pull loads the complete current state.
func (c *Client) Pull(ctx context.Context) (*trust.Ledger, error) {
	l := trust.NewLedger(c.Net)
	_, _, err := c.SyncOnce(ctx, l, 0, 0, nil)
	if err == nil && l.State().Authority == nil {
		err = errors.New("the server did not return a valid genesis for this network")
	}
	return l, err
}

// Follow keeps a ledger in sync and reports changes and connectivity.
func (c *Client) Follow(ctx context.Context, l *trust.Ledger, log *slog.Logger, onChange func(), onLink func(error)) {
	var since int64
	backoff := 200 * time.Millisecond
	policy := ""
	for ctx.Err() == nil {
		rctx, cancel := context.WithTimeout(ctx, 40*time.Second)
		next, changed, err := c.SyncOnce(rctx, l, since, 25, log)
		cancel()
		if ctx.Err() != nil {
			return
		}
		onLink(err)
		if err != nil {
			time.Sleep(backoff + rand.N(backoff))
			backoff = min(backoff*2, 5*time.Second)
			continue
		}
		backoff = 200 * time.Millisecond
		since = next
		if changed {
			// Visibility depends on policy, so older items may have opened up.
			if h := l.State().PolicyHash; h != policy {
				if policy != "" {
					since = 0
				}
				policy = h
			}
			onChange()
		}
	}
}
