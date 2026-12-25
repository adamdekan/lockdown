package audit

import (
	"context"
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
