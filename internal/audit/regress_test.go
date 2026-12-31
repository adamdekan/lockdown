package audit

import (
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"github.com/adamdekan/lockdown/internal/trust"
)

// Events that a server doesn't take would hold up all that come later.
func TestUploadsFitTheServer(t *testing.T) {
	l, err := Open(t.TempDir(), "n", trust.NewKey(), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	d := map[string]string{}
	for i := range 30 {
		d[string(rune('a'+i))] = strings.Repeat("ü", 1<<20)
	}
	const n = 60
	for range n {
		if err := l.Write(Event{Type: "x", Resource: strings.Repeat("r", 1<<20), Detail: d}); err != nil {
			t.Fatal(err)
		}
	}
	if len(d["a"]) != 2<<20 {
		t.Error("the caller's event was changed")
	}
	var sent int64
	rounds := 0
	for ; sent < n; rounds++ {
		b, err := l.unsentAfter(sent)
		if err != nil || len(b) == 0 {
			t.Fatal(err, sent)
		}
		body, _ := json.Marshal(b)
		if len(body) > 4<<20 {
			t.Fatalf("%d events in %d bytes", len(b), len(body))
		}
		var e Event
		json.Unmarshal(b[len(b)-1].Payload, &e)
		sent = e.Seq
		if !strings.Contains(e.Detail["a"], "[cut, 2097152 bytes]") {
			t.Fatal("no mark")
		}
	}
	if rounds < 2 {
		t.Error("one upload for all")
	}
}
