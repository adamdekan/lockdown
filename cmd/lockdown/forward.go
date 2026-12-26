package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/adamdekan/lockdown/internal/audit"
	"github.com/adamdekan/lockdown/internal/node"
	"github.com/adamdekan/lockdown/internal/trust"
)

// place is how far the log of one node has been forwarded.
type place struct {
	Seq  int64  `json:"seq"`
	Hash string `json:"hash"`
}

// logEvent is an event as a SIEM gets it. ID is the same however often it is
// sent, so a receiver can drop a second copy.
type logEvent struct {
	ID          string `json:"id"`
	EmitterName string `json:"emitter_name,omitempty"`
	NodeName    string `json:"node_name,omitempty"`
	audit.Event
}

// forwarder hands the verified log to a SIEM. It saves its place after each
// delivery and never goes past an event that was not accepted.
type forwarder struct {
	l     *node.Local
	send  func(context.Context, []logEvent) error
	path  string // of its place
	at    map[string]*place
	log   *slog.Logger
	mu    sync.Mutex // for the numbers below
	sent  int64
	fails int64
	last  time.Time
	left  map[string]int64
}

func (f *forwarder) load() error {
	f.at, f.left = map[string]*place{}, map[string]int64{}
	b, err := os.ReadFile(f.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if err := json.Unmarshal(b, &f.at); err != nil {
		return fmt.Errorf("%s: %w", f.path, err)
	}
	return nil
}

func (f *forwarder) save() error {
	b, err := json.Marshal(f.at)
	if err != nil {
		return err
	}
	return trust.WriteFile(f.path, b)
}

const (
	maxBatch     = 500
	maxBatchSize = 900 << 10 // Azure takes 1 MB at once
)

// round forwards everything that is new.
func (f *forwarder) round(ctx context.Context) error {
	led, _, err := f.l.Ledger(ctx)
	if err != nil {
		return err
	}
	st := led.State()
	var heads map[string]int64
	if err := f.l.Call(ctx, "GET", "/control/v1/audit/heads", nil, &heads); err != nil {
		return err
	}
	f.mu.Lock()
	for id, h := range heads {
		f.left[id] = h
		if p := f.at[id]; p != nil {
			f.left[id] = max(h-p.Seq, 0)
		}
	}
	f.mu.Unlock()
	ids := make([]string, 0, len(heads))
	for id := range heads {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	var errs error
	for _, id := range ids {
		n := st.Nodes[id]
		if n == nil {
			continue // known to the server, not yet here
		}
		if err := f.forward(ctx, st, n, heads[id]); err != nil {
			errs = errors.Join(errs, err)
			if ctx.Err() != nil {
				break
			}
		}
	}
	return errs
}

func (f *forwarder) forward(ctx context.Context, st *trust.State, n *trust.Node, head int64) error {
	p := f.at[n.ID]
	if p == nil {
		p = &place{}
	}
	for p.Seq < head {
		var page []*trust.Envelope
		if err := f.l.Call(ctx, "GET", fmt.Sprintf("/control/v1/audit?emitter=%s&after=%d&limit=%d", n.ID, p.Seq, maxBatch), nil, &page); err != nil {
			return err
		}
		if len(page) == 0 {
			return nil
		}
		evs, bad := audit.VerifyFrom(st.Net, n, p.Seq, p.Hash, page)
		next := *p
		var out []logEvent
		size := 0
		for i, e := range evs {
			if size += len(page[i].Payload) + 300; size > maxBatchSize && len(out) > 0 {
				bad = nil // the rest comes with the next batch
				break
			}
			x := logEvent{ID: fmt.Sprintf("%s/%d", e.Emitter, e.Seq), EmitterName: n.Name, Event: e}
			if o := st.Nodes[e.Node]; o != nil {
				x.NodeName = o.Name
			}
			out = append(out, x)
			next = place{e.Seq, page[i].Hash()}
		}
		if bad != nil {
			// Somebody changed the log, or it lost something in a disaster. The
			// SIEM hears of that, and then of everything that is still signed.
			var ev audit.Event
			i := len(evs)
			whole := page[i] != nil && page[i].SignedBy(st.Net, n.SignKey) && json.Unmarshal(page[i].Payload, &ev) == nil && ev.Emitter == n.ID && ev.Seq > next.Seq
			out = append(out, logEvent{ID: fmt.Sprintf("%s/%d/damaged", n.ID, next.Seq+1), EmitterName: n.Name,
				Event: audit.Event{Emitter: n.ID, Seq: next.Seq + 1, Time: time.Now().UTC(), Type: "log.damaged", Outcome: "alert", Detail: map[string]string{"reason": bad.Error()}}})
			if whole {
				out = append(out, logEvent{ID: fmt.Sprintf("%s/%d", ev.Emitter, ev.Seq), EmitterName: n.Name, Event: ev})
				next = place{ev.Seq, page[i].Hash()}
			} else {
				next = place{next.Seq + 1, ""} // it can't be read, the chain begins anew behind it
			}
		}
		if err := f.send(ctx, out); err != nil {
			return err
		}
		*p = next
		f.at[n.ID] = p
		if err := f.save(); err != nil {
			return err
		}
		f.mu.Lock()
		f.sent += int64(len(out))
		f.last = time.Now()
		f.left[n.ID] = max(head-p.Seq, 0)
		f.mu.Unlock()
	}
	return nil
}

func (f *forwarder) metrics(w io.Writer) {
	f.mu.Lock()
	defer f.mu.Unlock()
	left := int64(0)
	for _, n := range f.left {
		left += n
	}
	last := int64(0)
	if !f.last.IsZero() {
		last = f.last.Unix()
	}
	fmt.Fprintf(w, "lockdown_forward_events_total %d\nlockdown_forward_waiting %d\nlockdown_forward_failures_total %d\nlockdown_forward_last_success_timestamp_seconds %d\n", f.sent, left, f.fails, last)
}

// target turns events into what one kind of SIEM accepts.
type target struct {
	kind, url      string
	key            func() (string, error) // read each time, so it can be changed while running
	tenant, client string
	hc             *http.Client

	token string // Entra ID
	until time.Time
}

func (t *target) send(ctx context.Context, evs []logEvent) error {
	var body bytes.Buffer
	enc := json.NewEncoder(&body)
	auth := ""
	switch t.kind {
	case "json":
		if err := enc.Encode(evs); err != nil {
			return err
		}
		if k, err := t.key(); err != nil {
			return err
		} else if k != "" {
			auth = "Bearer " + k
		}
	case "splunk":
		for _, e := range evs {
			if err := enc.Encode(map[string]any{"time": float64(e.Time.UnixMilli()) / 1000, "host": e.EmitterName, "source": "lockdown", "sourcetype": "lockdown:audit", "event": e}); err != nil {
				return err
			}
		}
		k, err := t.key()
		if err != nil {
			return err
		}
		auth = "Splunk " + k
	case "sentinel":
		rows := make([]map[string]any, len(evs))
		for i, e := range evs {
			rows[i] = map[string]any{"TimeGenerated": e.Time.UTC().Format(time.RFC3339Nano), "EventId": e.ID, "Gateway": e.EmitterName, "Seq": e.Seq, "EventType": e.Type, "Outcome": e.Outcome,
				"Principal": e.Principal, "AccountableUser": e.User, "Device": e.NodeName, "Resource": e.Resource, "Action": e.Action, "SessionId": e.Session,
				"TaskId": e.Task, "Purpose": e.Purpose, "Policies": nonNil(e.Policies), "Detail": e.Detail}
		}
		if err := enc.Encode(rows); err != nil {
			return err
		}
		tok, err := t.entra(ctx)
		if err != nil {
			return err
		}
		auth = "Bearer " + tok
	}
	q, err := http.NewRequestWithContext(ctx, "POST", t.url, &body)
	if err != nil {
		return err
	}
	q.Header.Set("Content-Type", "application/json")
	if auth != "" {
		q.Header.Set("Authorization", auth)
	}
	r, err := t.hc.Do(q)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	b, err := io.ReadAll(io.LimitReader(r.Body, 4096))
	if r.StatusCode/100 != 2 {
		if r.StatusCode == http.StatusUnauthorized {
			t.token = ""
		}
		return fmt.Errorf("%s answers %s: %s", q.URL.Host, r.Status, trust.Printable(strings.TrimSpace(string(b))))
	}
	return err
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// entra gets a token for Azure Monitor: with a client secret, or without any
// secret as the managed identity of the machine.
func (t *target) entra(ctx context.Context) (string, error) {
	if t.token != "" && time.Now().Before(t.until) {
		return t.token, nil
	}
	var q *http.Request
	var err error
	if t.tenant != "" {
		k, err2 := t.key()
		if err2 != nil {
			return "", err2
		}
		f := url.Values{"grant_type": {"client_credentials"}, "client_id": {t.client}, "client_secret": {k}, "scope": {"https://monitor.azure.com/.default"}}
		q, err = http.NewRequestWithContext(ctx, "POST", entraLogin+"/"+url.PathEscape(t.tenant)+"/oauth2/v2.0/token", strings.NewReader(f.Encode()))
		if err == nil {
			q.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	} else {
		v := url.Values{"api-version": {"2018-02-01"}, "resource": {"https://monitor.azure.com"}}
		if t.client != "" {
			v.Set("client_id", t.client)
		}
		q, err = http.NewRequestWithContext(ctx, "GET", azureIdentity+"?"+v.Encode(), nil)
		if err == nil {
			q.Header.Set("Metadata", "true")
		}
	}
	if err != nil {
		return "", err
	}
	r, err := t.hc.Do(q)
	if err != nil {
		return "", err
	}
	defer r.Body.Close()
	var a struct {
		Token string      `json:"access_token"`
		In    json.Number `json:"expires_in"`
		Why   string      `json:"error_description"`
	}
	d := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	if err := d.Decode(&a); err != nil || a.Token == "" {
		return "", fmt.Errorf("no token from Entra ID: %s %s", r.Status, trust.Printable(a.Why))
	}
	in, _ := strconv.Atoi(a.In.String())
	t.token, t.until = a.Token, time.Now().Add(time.Duration(in)*time.Second-5*time.Minute)
	return t.token, nil
}

var (
	entraLogin    = "https://login.microsoftonline.com"
	azureIdentity = "http://169.254.169.254/metadata/identity/oauth2/token"
)

func forwardLog(ctx context.Context, dir, kind, to, keyFile, tenant, client, state, metricsAddr string, once bool) error {
	u, err := url.Parse(to)
	if err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" {
		return errors.New("--to needs the address of the SIEM")
	}
	host := u.Hostname()
	if local := host == "localhost" || strings.HasPrefix(host, "127.") || host == "::1"; u.Scheme != "https" && !local && keyFile != "" {
		return errors.New("the key would be sent in the clear, use https")
	}
	t := &target{kind: kind, url: to, tenant: tenant, client: client, hc: &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	t.key = func() (string, error) {
		if keyFile == "" {
			return "", nil
		}
		b, err := os.ReadFile(keyFile)
		return strings.TrimSpace(string(b)), err
	}
	switch kind {
	case "json":
	case "splunk":
		if keyFile == "" {
			return errors.New("splunk needs --key, a file with the token of the HTTP Event Collector")
		}
	case "sentinel":
		if (tenant == "") != (keyFile == "") || tenant != "" && client == "" {
			return errors.New("sentinel needs --tenant, --client-id and --key together, or none of --tenant and --key on a machine with a managed identity")
		}
	default:
		return errors.New("--format is json, splunk or sentinel")
	}
	if state == "" {
		s := sha256.Sum256([]byte(to))
		state = filepath.Join(dir, "forward-"+hex.EncodeToString(s[:6])+".json")
	}
	f := &forwarder{l: node.NewLocal(dir), send: t.send, path: state, log: logger(false)}
	if err := f.load(); err != nil {
		return err
	}
	if err := metrics(ctx, metricsAddr, f.metrics); err != nil {
		return err
	}
	f.log.Info("forwarding the log", "to", u.Host, "format", kind, "place", state)
	wait := 2 * time.Second
	for {
		err := f.round(ctx)
		switch {
		case ctx.Err() != nil:
			return nil
		case err != nil && once:
			return err
		case err != nil:
			f.mu.Lock()
			f.fails++
			f.mu.Unlock()
			f.log.Warn("events wait until this works again", "err", err)
			wait = min(wait*2, time.Minute)
		case once:
			return nil
		default:
			wait = 2 * time.Second
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
	}
}
