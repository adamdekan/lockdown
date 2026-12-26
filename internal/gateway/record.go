package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"filippo.io/age"
	"github.com/adamdekan/lockdown/internal/trust"
)

// Recorder writes a session as numbered chunks. Each chunk is encrypted on its
// own to the auditors, so a crash loses at most the last second, and neither
// the gateway's disk nor the control server holds readable recordings. The
// first line of every chunk names session and position; the hash over all
// chunks goes into the signed audit log.
type Recorder struct {
	id    string
	dir   string
	to    []string
	kick  chan struct{}
	fail  func(error)
	start time.Time

	mu     sync.Mutex
	buf    bytes.Buffer
	n      int
	sum    []byte
	closed bool
	stop   chan struct{}
	bytes  int64
}

type chunkHead struct {
	Session string `json:"session"`
	N       int    `json:"n"`
}

const (
	maxUnflushed = 256 << 10
	// maxRecording ends a session that floods its recording.
	maxRecording = 4 << 30
)

func (g *Gateway) newRecorder(id string, header any, fail func(error)) (*Recorder, error) {
	st := g.Ledger.State()
	r := &Recorder{id: id, dir: filepath.Join(g.Dir, "rec"), kick: g.recq, fail: fail, start: time.Now(), stop: make(chan struct{})}
	for _, a := range st.Policy.Auditors {
		r.to = append(r.to, a.Recipient)
	}
	b, _ := json.Marshal(header)
	r.buf.Write(append(b, '\n'))
	if err := r.flush(); err != nil {
		return nil, err
	}
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-r.stop:
				return
			case <-t.C:
				if err := r.flush(); err != nil {
					r.fail(err)
					return
				}
			}
		}
	}()
	return r, nil
}

// Add appends one event in asciicast form: [seconds, type, data].
func (r *Recorder) Add(typ, data string) {
	b, _ := json.Marshal([]any{time.Since(r.start).Seconds(), typ, data})
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.buf.Write(append(b, '\n'))
	full := r.buf.Len() > maxUnflushed
	r.mu.Unlock()
	if full {
		if err := r.flush(); err != nil {
			go r.fail(err)
		}
	}
}

func (r *Recorder) flush() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.buf.Len() == 0 {
		return nil
	}
	h, _ := json.Marshal(chunkHead{r.id, r.n})
	ct, err := trust.Seal(append(append(h, '\n'), r.buf.Bytes()...), r.to)
	if err != nil {
		return err
	}
	if err := trust.WriteFile(filepath.Join(r.dir, fmt.Sprintf("%s.%08d", r.id, r.n)), ct); err != nil {
		return err
	}
	s := sha256.Sum256(append(r.sum, ct...))
	r.sum = s[:]
	r.n++
	r.buf.Reset()
	if r.bytes += int64(len(ct)); r.bytes > maxRecording {
		return errors.New("the recording has reached its size limit")
	}
	select {
	case r.kick <- struct{}{}:
	default:
	}
	return nil
}

// Close flushes and returns the chunk count and the chained hash.
func (r *Recorder) Close() (int, string) {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return r.n, hex.EncodeToString(r.sum)
	}
	r.mu.Unlock()
	close(r.stop)
	r.flush()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	return r.n, hex.EncodeToString(r.sum)
}

// shipRecordings uploads chunks and removes them once stored.
func (g *Gateway) shipRecordings(ctx context.Context) {
	dir := filepath.Join(g.Dir, "rec")
	for {
		es, _ := os.ReadDir(dir)
		sort.Slice(es, func(i, j int) bool { return es[i].Name() < es[j].Name() })
		for _, e := range es {
			id, ns, ok := strings.Cut(e.Name(), ".")
			n, err := strconv.ParseInt(strings.TrimLeft(ns, "0")+"", 10, 64)
			if strings.Trim(ns, "0") == "" {
				n, err = 0, nil
			}
			if !ok || err != nil || id == "" {
				continue
			}
			p := filepath.Join(dir, e.Name())
			b, err := os.ReadFile(p)
			if err != nil {
				continue
			}
			if err := g.Ctl.PutChunk(ctx, id, n, b); err != nil {
				g.Log.Debug("recording upload delayed", "err", err)
				break
			}
			os.Remove(p)
		}
		select {
		case <-ctx.Done():
			return
		case <-g.recq:
		case <-time.After(5 * time.Second):
		}
	}
}

// OpenRecording decrypts chunks and checks order and, when known, the hash.
func OpenRecording(session string, chunks [][]byte, id age.Identity, wantSum string) ([]byte, error) {
	var out bytes.Buffer
	var sum []byte
	for i, ct := range chunks {
		s := sha256.Sum256(append(sum, ct...))
		sum = s[:]
		p, err := trust.Open(ct, id)
		if err != nil {
			return nil, fmt.Errorf("chunk %d: %w", i, err)
		}
		head, rest, _ := bytes.Cut(p, []byte("\n"))
		var h chunkHead
		if json.Unmarshal(head, &h) != nil || h.Session != session || h.N != i {
			return nil, fmt.Errorf("chunk %d does not belong here", i)
		}
		out.Write(rest)
	}
	if wantSum != "" && hex.EncodeToString(sum) != wantSum {
		return out.Bytes(), errors.New("recording does not match the signed audit log")
	}
	return out.Bytes(), nil
}
