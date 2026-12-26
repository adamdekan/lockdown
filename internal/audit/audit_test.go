package audit

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/adamdekan/lockdown/internal/trust"
)

func TestChain(t *testing.T) {
	dir, k := t.TempDir(), trust.NewKey()
	l, err := Open(dir, "n", k, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			if err := l.Write(Event{Type: "x"}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	l.Close()
	// Simulate a crash in the middle of a write.
	f, _ := os.OpenFile(filepath.Join(dir, "audit.jsonl"), os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(`{"kind":"audit","payl`)
	f.Close()
	if l, err = Open(dir, "n", k, slog.Default()); err != nil {
		t.Fatal(err)
	}
	l.Write(Event{Type: "after"})
	var got []*trust.Envelope
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	l.Ship(ctx, func(_ context.Context, e []*trust.Envelope) error { got = append(got, e...); return nil })
	n := &trust.Node{ID: trust.NodeID(k.Public()), SignKey: k.Public()}
	if ev, err := Verify("n", n, got); err != nil || len(ev) != 51 {
		t.Fatalf("%d events, %v", len(ev), err)
	}
	if _, err := Verify("n", n, append(append([]*trust.Envelope{}, got[:10]...), got[11:]...)); err == nil {
		t.Error("deletion not detected")
	}
	// Checking on from a verified point must catch a replaced history too.
	prev := func(es []*trust.Envelope, i int) string { return es[i-1].Hash() }
	if ev, err := VerifyFrom("n", n, 20, prev(got, 20), got[20:]); err != nil || len(ev) != 31 {
		t.Errorf("continuing: %d events, %v", len(ev), err)
	}
	if _, err := VerifyFrom("n", n, 20, prev(got, 19), got[20:]); err == nil {
		t.Error("a chain that does not follow the known one was accepted")
	}
	mod := *got[5]
	mod.Payload = append([]byte{}, mod.Payload...)
	mod.Payload[len(mod.Payload)-3] ^= 1
	bad := append([]*trust.Envelope{}, got...)
	bad[5] = &mod
	if _, err := Verify("n", n, bad); err == nil {
		t.Error("modification not detected")
	}
	l.f.Close() // disk failure
	if l.Write(Event{Type: "y"}) == nil {
		t.Error("write reported success without durable storage")
	}
}

// Events arrive complete and in order when the server is away for a while, the
// memory list overflows or the node restarts.
func TestShip(t *testing.T) {
	defer func(n int) { maxRecent = n }(maxRecent)
	maxRecent = 100
	dir, key := t.TempDir(), trust.NewKey()
	log := slog.New(slog.DiscardHandler)
	var mu sync.Mutex
	var got []int64
	down := true
	put := func(_ context.Context, envs []*trust.Envelope) error {
		mu.Lock()
		defer mu.Unlock()
		if down {
			return errors.New("away")
		}
		for _, e := range envs {
			var ev Event
			json.Unmarshal(e.Payload, &ev)
			got = append(got, ev.Seq)
		}
		return nil
	}
	total := 0
	for round := range 3 {
		l, err := Open(dir, "net", key, log)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		stopped := make(chan struct{})
		go func() { l.Ship(ctx, put); close(stopped) }()
		var wg sync.WaitGroup
		for range 500 {
			wg.Add(1)
			go func() { defer wg.Done(); l.Write(Event{Type: "x"}) }()
		}
		wg.Wait()
		total += 500
		if round > 0 {
			mu.Lock()
			down = false
			mu.Unlock()
			for i := 0; i < 500; i++ {
				mu.Lock()
				n := len(got)
				mu.Unlock()
				if n == total {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
		}
		cancel()
		<-stopped
		l.Close()
	}
	if len(got) != total {
		t.Fatalf("%d of %d events arrived", len(got), total)
	}
	for i, s := range got {
		if s != int64(i+1) {
			t.Fatalf("event %d arrived at place %d", s, i+1)
		}
	}
}
