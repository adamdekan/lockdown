// Package backup writes everything the control servers hold into one encrypted
// file and brings it back. Whoever stores the file can read nothing in it.
// What comes out is checked the way every node checks it, so a changed backup
// gives nobody access and a gap in the log shows.
package backup

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/adamdekan/lockdown/internal/audit"
	"github.com/adamdekan/lockdown/internal/store"
	"github.com/adamdekan/lockdown/internal/trust"
)

const format = 1

// Files make a control server: who the network is, and the key under which the
// nodes know the server. Without that key every node would have to join again.
var Files = []string{"genesis.json", "tls.crt", "tls.key"}

type head struct {
	Format  int               `json:"lockdown_backup"`
	Net     string            `json:"net"`
	Created time.Time         `json:"created"`
	Files   map[string][]byte `json:"files"`
}

// Row.Table of the last line. A file that ends before it is incomplete.
const end = "end"

// Report says what a backup holds.
type Report struct {
	Net        string
	Created    time.Time
	Statements int
	Policy     int64
	Nodes      int
	Events     int
	Recordings int
	Matched    int      // recordings that match their signed hash
	Elsewhere  int      // recordings in a bucket, which has to be kept safe on its own
	Unfinished int      // recordings of sessions that were still running or being stored
	Problems   []string // what does not verify
}

// Write makes a backup. The servers keep running meanwhile.
func Write(ctx context.Context, st *store.Store, dir string, to []string, w io.Writer) error {
	h := head{Format: format, Created: time.Now().UTC(), Files: map[string][]byte{}}
	for _, f := range Files {
		b, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil {
			return err
		}
		h.Files[f] = b
	}
	g := &trust.Envelope{}
	if err := json.Unmarshal(h.Files["genesis.json"], g); err != nil {
		return fmt.Errorf("genesis.json: %w", err)
	}
	h.Net = trust.NetID(g)
	rs := make([]age.Recipient, 0, len(to))
	for _, s := range to {
		r, err := age.ParseHybridRecipient(s)
		if err != nil {
			return err
		}
		rs = append(rs, r)
	}
	if len(rs) == 0 {
		return errors.New("nobody could open this backup, name a recipient")
	}
	ct, err := age.Encrypt(w, rs...)
	if err != nil {
		return err
	}
	z := gzip.NewWriter(ct)
	enc := json.NewEncoder(z)
	if err := enc.Encode(h); err != nil {
		return err
	}
	var n int64
	found := false
	if err := st.Dump(ctx, func(r store.Row) error {
		n++
		found = found || r.Table == "items"
		return enc.Encode(r)
	}); err != nil {
		return err
	}
	if !found {
		return errors.New("this database is empty, is it the right one?")
	}
	if err := enc.Encode(store.Row{Table: end, N: n}); err != nil {
		return err
	}
	if err := z.Close(); err != nil {
		return err
	}
	return ct.Close()
}

// Reader goes through a backup and checks it on the way.
type Reader struct {
	Report
	Files map[string][]byte

	dec    *json.Decoder
	rows   int64
	listed int
	led    *trust.Ledger
	st     *trust.State
	log    chain
	rec    chain
	ends   map[string]audit.Event
	closed bool
}

// chain is the position in one log or one recording.
type chain struct {
	id   string
	n    int64
	hash string
	sum  []byte
	bad  bool
}

func NewReader(r io.Reader, id age.Identity) (*Reader, error) {
	pt, err := age.Decrypt(r, id)
	if err != nil {
		return nil, fmt.Errorf("open the backup: %w", err)
	}
	z, err := gzip.NewReader(pt)
	if err != nil {
		return nil, err
	}
	b := &Reader{dec: json.NewDecoder(bufio.NewReaderSize(z, 1<<20)), ends: map[string]audit.Event{}}
	var h head
	if err := b.dec.Decode(&h); err != nil {
		return nil, err
	}
	if h.Format != format {
		return nil, fmt.Errorf("this backup has format %d, this version of Lockdown reads %d", h.Format, format)
	}
	g := &trust.Envelope{}
	if json.Unmarshal(h.Files["genesis.json"], g) != nil || trust.NetID(g) != h.Net {
		return nil, errors.New("the backup does not belong to the network it names")
	}
	b.Net, b.Created, b.Files, b.led = h.Net, h.Created, h.Files, trust.NewLedger(h.Net)
	return b, nil
}

func (b *Reader) problem(f string, a ...any) { b.Problems = append(b.Problems, fmt.Sprintf(f, a...)) }

// Next returns the next row, and a zero Row after the last one.
func (b *Reader) Next() (store.Row, error) {
	if b.closed {
		return store.Row{}, nil
	}
	var r store.Row
	if err := b.dec.Decode(&r); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return r, fmt.Errorf("the backup is incomplete: %w", err)
	}
	if r.Table == end {
		if r.N != b.rows {
			return r, fmt.Errorf("the backup is incomplete: %d of %d rows", b.rows, r.N)
		}
		// The encryption proves the end of the file, but only to who reads it.
		if _, err := b.dec.Token(); !errors.Is(err, io.EOF) {
			return r, errors.New("the backup is damaged at its end")
		}
		b.endRecording()
		b.state()
		b.Elsewhere = max(b.listed-b.Recordings, 0)
		b.closed = true
		return store.Row{}, nil
	}
	b.rows++
	switch r.Table {
	case "items":
		if r.Data == nil {
			break
		}
		b.Statements++
		e := &trust.Envelope{}
		if err := json.Unmarshal(r.Data, e); err != nil {
			b.problem("%s %s is unreadable", r.Kind, r.ID)
		} else if err := b.led.Put(&trust.Item{Kind: r.Kind, ID: r.ID, Rev: r.N, Env: e}); err != nil {
			b.problem("%v", err)
		}
	case "audit":
		b.event(r)
	case "recordings":
		if r.Who == "0" {
			b.listed++
		}
	case "chunks":
		b.chunk(r)
	}
	return r, nil
}

// state is what the statements add up to, once all of them are read.
func (b *Reader) state() *trust.State {
	if b.st == nil {
		b.st = b.led.State()
		if b.st.Authority == nil {
			b.problem("the statements do not begin with this network's genesis")
		}
		if b.st.Policy != nil {
			b.Policy = b.st.Policy.Epoch
		}
		for id := range b.st.Nodes {
			if b.st.LiveNode(id) != nil {
				b.Nodes++
			}
		}
	}
	return b.st
}

func (b *Reader) event(r store.Row) {
	b.Events++
	c := &b.log
	if c.id != r.ID {
		*c = chain{id: r.ID}
	}
	if c.bad {
		return
	}
	n := b.state().Nodes[r.ID]
	if n == nil {
		b.problem("log of %s: unknown node", r.ID)
		c.bad = true
		return
	}
	e := &trust.Envelope{}
	json.Unmarshal(r.Data, e)
	ev, err := audit.VerifyFrom(b.Net, n, c.n, c.hash, []*trust.Envelope{e})
	if err != nil {
		b.problem("log of %s: %v", n.Name, err)
		c.bad = true
		return
	}
	c.n, c.hash = c.n+1, e.Hash()
	if ev[0].Type == "session.end" && ev[0].Detail["recording_sha256"] != "" {
		b.ends[ev[0].Session] = ev[0]
	}
}

func (b *Reader) chunk(r store.Row) {
	c := &b.rec
	if c.id != r.ID {
		b.endRecording()
		*c = chain{id: r.ID}
		b.Recordings++
	}
	if r.N != c.n {
		c.bad = true
	}
	s := sha256.Sum256(append(c.sum, r.Data...))
	c.sum, c.n = s[:], c.n+1
}

func (b *Reader) endRecording() {
	c := &b.rec
	if c.id == "" {
		return
	}
	e, ok := b.ends[c.id]
	want, _ := strconv.ParseInt(e.Detail["recording_chunks"], 10, 64)
	switch {
	case c.bad:
		b.problem("recording %s has a gap", c.id)
	case ok && hex.EncodeToString(c.sum) == e.Detail["recording_sha256"]:
		b.Matched++
	case !ok || c.n < want: // the rest is still with the gateway, which sends it again
		b.Unfinished++
	default:
		b.problem("recording %s does not match the signed log", c.id)
	}
	c.id = ""
}

// Check reads a backup to its end without writing anything.
func (b *Reader) Check() error {
	for {
		r, err := b.Next()
		if err != nil {
			return err
		}
		if r.Table == "" {
			return nil
		}
	}
}

// WriteFiles makes dir the directory of a control server. It never replaces a
// server that is already there.
func (b *Reader) WriteFiles(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for _, f := range Files {
		if old, err := os.ReadFile(filepath.Join(dir, f)); err == nil && !bytes.Equal(old, b.Files[f]) {
			return fmt.Errorf("%s belongs to another server, choose an empty directory", filepath.Join(dir, f))
		}
	}
	for _, f := range Files {
		if err := trust.WriteFile(filepath.Join(dir, f), b.Files[f]); err != nil {
			return err
		}
	}
	return nil
}

func (r *Report) String() string {
	var s strings.Builder
	fmt.Fprintf(&s, "network %s, backup of %s\n%d signed statements, policy %d, %d nodes\n%d log events\n%d recordings, %d complete and matching the signed log",
		r.Net, r.Created.Format(time.RFC3339), r.Statements, r.Policy, r.Nodes, r.Events, r.Recordings, r.Matched)
	if r.Unfinished > 0 {
		fmt.Fprintf(&s, ", %d not finished at that time", r.Unfinished)
	}
	if r.Elsewhere > 0 {
		fmt.Fprintf(&s, "\n%d recordings are in the bucket and not in this backup", r.Elsewhere)
	}
	for _, p := range r.Problems {
		s.WriteString("\nPROBLEM: " + p)
	}
	return s.String()
}
