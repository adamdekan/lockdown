package mesh

import (
	"log/slog"
	"testing"

	"github.com/adamdekan/lockdown/internal/relay"
)

// The port must be known, also on a computer without IPv6.
func TestPortIsKnown(t *testing.T) {
	b := NewBind(relay.Key{}, slog.New(slog.DiscardHandler))
	for range 3 {
		_, port, err := b.Open(0)
		if err != nil {
			t.Fatal(err)
		}
		if port == 0 || b.port != port {
			t.Fatalf("port %d, %d", port, b.port)
		}
		if _, again, err := b.Open(0); err == nil {
			t.Errorf("open twice, port %d", again)
		}
		b.Close()
	}
}
