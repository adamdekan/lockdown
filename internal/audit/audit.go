// Package audit keeps a signed, hash chained event log per emitter. Events are
// durable on local disk before the action they describe goes ahead, and are
// shipped to the control server from there.
package audit

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/adamdekan/lockdown/internal/trust"
)

const Kind = "audit"

type Event struct {
	Emitter   string            `json:"emitter"`
	Seq       int64             `json:"seq"`
	Prev      string            `json:"prev"`
	Time      time.Time         `json:"time"`
	Type      string            `json:"type"`
	Outcome   string            `json:"outcome,omitempty"`
	Principal string            `json:"principal,omitempty"`
	User      string            `json:"user,omitempty"` // accountable human
	Node      string            `json:"node,omitempty"`
	Resource  string            `json:"resource,omitempty"`
	Action    string            `json:"action,omitempty"`
	Session   string            `json:"session,omitempty"`
	Task      string            `json:"task,omitempty"`
	Purpose   string            `json:"purpose,omitempty"`
	Policies  []string          `json:"policies,omitempty"`
	Detail    map[string]string `json:"detail,omitempty"`
}

type pending struct {
	ev   *Event
	done chan error
}

// Log is an append-only event log owned by one node.
var maxRecent = 20000

type Log struct {
	recent []*trust.Envelope // written, not yet known to be shipped
	first  int64             // sequence number of recent[0]

	net, emitter, path string
	key                *trust.Key
	log                *slog.Logger
	in                 chan pending
	quit               chan struct{}
	stopped            chan struct{}
	mu                 sync.Mutex
	f                  *os.File
	seq                int64
	prev               string
	fail               error
	wake               chan struct{}
	again              atomic.Bool
	sent               atomic.Int64
}

func Open(dir, net string, key *trust.Key, log *slog.Logger) (*Log, error) {
	l := &Log{net: net, emitter: trust.NodeID(key.Public()), key: key, log: log, path: filepath.Join(dir, "audit.jsonl"),
		in: make(chan pending, 256), quit: make(chan struct{}), stopped: make(chan struct{}), wake: make(chan struct{}, 1)}
	envs, good, err := readFile(l.path)
	if err != nil {
		return nil, err
	}
	if n := len(envs); n > 0 {
		var e Event
		if err := json.Unmarshal(envs[n-1].Payload, &e); err != nil {
			return nil, err
		}
		l.seq, l.prev = e.Seq, envs[n-1].Hash()
	}
	if l.f, err = os.OpenFile(l.path, os.O_CREATE|os.O_RDWR, 0o600); err != nil {
		return nil, err
	}
	// A crash can leave a half written last line. It was never acknowledged.
	if err := l.f.Truncate(good); err != nil {
		return nil, err
	}
	if _, err := l.f.Seek(good, 0); err != nil {
		return nil, err
	}
	go l.run()
	return l, nil
}

func readFile(path string) ([]*trust.Envelope, int64, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, 0, nil
	} else if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	r := bufio.NewReader(f)
	var out []*trust.Envelope
	var good int64
	for {
		line, err := r.ReadBytes('\n')
		if err != nil {
			return out, good, nil
		}
		e := &trust.Envelope{}
		if json.Unmarshal(line, e) != nil {
			return out, good, nil
		}
		out = append(out, e)
		good += int64(len(line))
	}
}

// Write records an event. When it returns nil the event is on disk; when it
// returns an error the caller must not go ahead.
func (l *Log) Write(ev Event) error { return l.Append(&ev) }

// Append is Write that also fills in the place of the event in the log.
func (l *Log) Append(ev *Event) error {
	ev.fit()
	p := pending{ev, make(chan error, 1)}
	select {
	case l.in <- p:
	case <-l.quit:
		return errors.New("audit log closed")
	}
	select {
	case err := <-p.done:
		return err
	case <-l.stopped:
		return errors.New("audit log closed")
	}
}

const (
	longText = 16 << 10 // the longest text in an event
	maxEvent = 256 << 10
	maxBatch = 3 << 20 // a server takes 4 MB at once
)

// fit cuts texts that are too long. One event that no server takes would hold
// up all that come after it.
func (e *Event) fit() {
	from := *e
	for most := longText; ; most /= 4 {
		*e = from
		cut := func(s string) string {
			if len(s) <= most {
				return s
			}
			return strings.ToValidUTF8(s[:most], "") + fmt.Sprintf(" [cut, %d bytes]", len(s))
		}
		for _, s := range []*string{&e.Type, &e.Outcome, &e.Principal, &e.User, &e.Node, &e.Resource, &e.Action, &e.Session, &e.Task, &e.Purpose} {
			*s = cut(*s)
		}
		d := make(map[string]string, len(e.Detail)) // the caller's stays as it is
		for k, v := range e.Detail {
			if d[cut(k)] = cut(v); len(d) >= 200 {
				break
			}
		}
		if e.Detail != nil {
			e.Detail = d
		}
		for i := range e.Policies {
			if len(e.Policies[i]) > most {
				e.Policies = slices.Clone(e.Policies)
				e.Policies[i] = cut(e.Policies[i])
			}
		}
		if len(e.Policies) > 200 {
			e.Policies = e.Policies[:200]
		}
		if b, _ := json.Marshal(e); len(b) <= maxEvent || most < 256 {
			return
		}
	}
}

// some returns as many events from the start as fit into one upload.
func some(envs []*trust.Envelope) []*trust.Envelope {
	size := 0
	for i, e := range envs[:min(len(envs), 200)] {
		if size += len(e.Payload)*4/3 + 500; size > maxBatch && i > 0 {
			return slices.Clone(envs[:i])
		}
	}
	return slices.Clone(envs[:min(len(envs), 200)])
}

// run commits events in groups so that one fsync covers all waiting writers.
func (l *Log) run() {
	defer close(l.stopped)
	for {
		var batch []pending
		select {
		case <-l.quit:
			return
		case p := <-l.in:
			batch = append(batch, p)
		}
	more:
		for len(batch) < 256 {
			select {
			case p := <-l.in:
				batch = append(batch, p)
			default:
				break more
			}
		}
		err := l.commit(batch)
		for _, p := range batch {
			p.done <- err
		}
		select {
		case l.wake <- struct{}{}:
		default:
		}
	}
}

func (l *Log) commit(batch []pending) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.fail != nil {
		return l.fail
	}
	seq, prev := l.seq, l.prev
	var buf []byte
	var envs []*trust.Envelope
	for _, p := range batch {
		seq++
		p.ev.Emitter, p.ev.Seq, p.ev.Prev, p.ev.Time = l.emitter, seq, prev, time.Now().UTC()
		e, err := trust.Sign(l.net, Kind, p.ev, l.key)
		if err != nil {
			return err
		}
		prev = e.Hash()
		b, _ := json.Marshal(e)
		buf = append(append(buf, b...), '\n')
		envs = append(envs, e)
	}
	if _, err := l.f.Write(buf); err != nil {
		l.fail = fmt.Errorf("audit log failed, refusing all access until restart: %w", err)
		return l.fail
	}
	if err := l.f.Sync(); err != nil {
		l.fail = fmt.Errorf("audit log failed, refusing all access until restart: %w", err)
		return l.fail
	}
	// Keep the events for shipping. The list has no holes: when it is full or
	// ends before the file does, the shipper reads the rest from the file.
	if next := l.first + int64(len(l.recent)); len(l.recent) == 0 || (next == l.seq+1 && len(l.recent)+len(envs) <= maxRecent) {
		if len(l.recent) == 0 {
			l.first = l.seq + 1
		}
		l.recent = append(l.recent, envs...)
	}
	l.seq, l.prev = seq, prev
	return nil
}

// Head returns the newest sequence number and hash.
func (l *Log) Head() (int64, string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.seq, l.prev
}

// Waiting is how many events no server has yet.
func (l *Log) Waiting() int64 { n, _ := l.Head(); return n - l.sent.Load() }

func (l *Log) Close() { close(l.quit); <-l.stopped; l.f.Close() }

// Resend asks the server again how much it has, because it may have been
// restored from a backup, and sends the rest once more.
func (l *Log) Resend() {
	l.again.Store(true)
	select {
	case l.wake <- struct{}{}:
	default:
	}
}

// Flush sends what is left, for a node that is about to end. Ship must be over.
func (l *Log) Flush(ctx context.Context, put func(context.Context, []*trust.Envelope) error) error {
	last, _ := l.Head()
	for sent := l.sent.Load(); sent < last; {
		batch, err := l.unsentAfter(sent)
		if err != nil || len(batch) == 0 {
			return err
		}
		if err := put(ctx, batch); err != nil {
			return err
		}
		var ev Event
		if err := json.Unmarshal(batch[len(batch)-1].Payload, &ev); err != nil {
			return err
		}
		sent = ev.Seq
		l.sent.Store(sent)
	}
	return nil
}

// Ship uploads events in order and remembers how far it got. head returns the
// number of the last event that the server has.
func (l *Log) Ship(ctx context.Context, put func(context.Context, []*trust.Envelope) error, head func(context.Context) (int64, error)) {
	mark := l.path + ".sent"
	var sent int64
	if b, err := os.ReadFile(mark); err == nil {
		sent, _ = strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	}
	l.sent.Store(sent)
	backoff := time.Second
	l.again.Store(head != nil)
	for {
		if l.again.Swap(false) {
			if n, err := head(ctx); err != nil {
				l.again.Store(true)
			} else if n < sent {
				l.log.Info("the server lacks events, sending them again", "from", n+1, "to", sent)
				sent = n
			}
			l.sent.Store(sent)
		}
		last, _ := l.Head()
		for sent < last && ctx.Err() == nil {
			batch, err := l.unsentAfter(sent)
			if err != nil {
				l.log.Error("audit spool", "err", err)
				break
			}
			if len(batch) == 0 {
				break
			}
			if err := put(ctx, batch); err != nil {
				l.log.Warn("audit shipping delayed", "err", err, "waiting", last-sent)
				break
			}
			var ev Event
			if err := json.Unmarshal(batch[len(batch)-1].Payload, &ev); err != nil {
				l.log.Error("audit spool", "err", err)
				break
			}
			sent = ev.Seq
			l.sent.Store(sent)
			trust.WriteFile(mark, []byte(strconv.FormatInt(sent, 10)))
			backoff = time.Second
			l.compact(sent)
		}
		wait := time.NewTimer(backoff)
		backoff = min(backoff*2, 10*time.Second)
		if sent >= last && !l.again.Load() {
			wait.Reset(time.Minute)
			backoff = time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-l.wake:
			time.Sleep(50 * time.Millisecond) // collect what belongs together
		case <-wait.C:
		}
	}
}

// unsentAfter returns the next events to upload. They are normally still in
// memory. The file is read only after a restart or a long outage.
func (l *Log) unsentAfter(sent int64) ([]*trust.Envelope, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if d := sent + 1 - l.first; len(l.recent) > 0 && d > 0 {
		d = min(d, int64(len(l.recent)))
		l.recent, l.first = l.recent[d:], l.first+d
	}
	if len(l.recent) > 0 && l.first == sent+1 {
		return some(l.recent), nil
	}
	envs, _, err := readFile(l.path)
	if err != nil {
		return nil, err
	}
	for i, e := range envs {
		var h Event
		if json.Unmarshal(e.Payload, &h) == nil && h.Seq > sent {
			if h.Seq > sent+1 {
				l.log.Error("events are no longer here and will be missing on the server", "from", sent+1, "to", h.Seq-1)
			}
			envs = envs[i:]
			l.recent, l.first = slices.Clone(envs[:min(len(envs), maxRecent)]), h.Seq
			return some(l.recent), nil
		}
	}
	return nil, nil
}

// A node keeps what it has sent for a while, so that a server which comes back
// from a backup gets the events since that backup again.
var maxSpool, keepSpool int64 = 64 << 20, 32 << 20

// compact drops the older half of the shipped events once the spool is large.
// At least the last one stays, because the chain continues from it.
func (l *Log) compact(sent int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	st, err := l.f.Stat()
	if err != nil || st.Size() < maxSpool || sent != l.seq {
		return
	}
	b, err := os.ReadFile(l.path)
	if err != nil || len(b) < 2 {
		return
	}
	// Start at a line, and keep at least the last one.
	from := min(max(int64(len(b))-keepSpool, 0), int64(bytes.LastIndexByte(b[:len(b)-1], '\n')+1))
	if from > 0 {
		from += int64(bytes.IndexByte(b[from-1:], '\n'))
	}
	if err := trust.WriteFile(l.path, b[from:]); err != nil {
		return
	}
	f, err := os.OpenFile(l.path, os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		l.fail = err
		return
	}
	l.f.Close()
	l.f = f
}

// Verify checks an emitter's complete chain and returns the decoded events.
func Verify(net string, n *trust.Node, envs []*trust.Envelope) ([]Event, error) {
	return VerifyFrom(net, n, 0, "", envs)
}

// VerifyFrom continues after event number seq, whose envelope hash is prev.
func VerifyFrom(net string, n *trust.Node, seq int64, prev string, envs []*trust.Envelope) ([]Event, error) {
	out := make([]Event, 0, len(envs))
	for i, e := range envs {
		at := seq + int64(i) + 1
		var ev Event
		if e == nil || e.Kind != Kind || json.Unmarshal(e.Payload, &ev) != nil {
			return out, fmt.Errorf("event %d is unreadable", at)
		}
		switch {
		case !e.SignedBy(net, n.SignKey):
			return out, fmt.Errorf("event %d: signature invalid", at)
		case ev.Emitter != n.ID:
			return out, fmt.Errorf("event %d: wrong emitter", at)
		case ev.Seq != at:
			return out, fmt.Errorf("event %d is missing (found %d)", at, ev.Seq)
		case ev.Prev != prev:
			return out, fmt.Errorf("event %d: chain broken", at)
		}
		prev = e.Hash()
		out = append(out, ev)
	}
	return out, nil
}
