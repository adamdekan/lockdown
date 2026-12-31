package node

import (
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/adamdekan/lockdown/internal/audit"
	"github.com/adamdekan/lockdown/internal/trust"
)

// What the audits found stays fixed.

func TestScanDoesNotFillTheLog(t *testing.T) {
	n := &Node{Ledger: trust.NewLedger("net"), Log: slog.New(slog.DiscardHandler), flows: map[string]time.Time{}, flowRates: map[string]*flowRate{}, flowQ: make(chan audit.Event, 4096)}
	low, other := &trust.Node{ID: "low", Name: "low", Kind: "human", User: "low@x.test"}, &trust.Node{ID: "o", Name: "o", Kind: "human", User: "o@x.test"}
	at := netip.MustParseAddr("100.64.0.1")
	for p := range uint16(3000) {
		n.onFlow(low, at, "udp", p, false, nil)
	}
	if k := len(n.flowQ); k > 110 {
		t.Error("one device writes", k, "events at once")
	}
	k := len(n.flowQ)
	n.onFlow(low, at, "tcp", 443, true, nil)
	n.onFlow(other, at, "udp", 1, false, nil)
	if len(n.flowQ) != k+2 {
		t.Error("the flood hides what was allowed, or what others do")
	}
	more := n.moreFlows()
	if len(more) != 1 || more[0].Node != "low" || more[0].Detail["count"] == "0" || len(n.moreFlows()) != 0 {
		t.Errorf("what is missing isn't counted: %+v", more)
	}
}

func TestDialAddressStaysAnAddress(t *testing.T) {
	dir, err := os.MkdirTemp("", "ld")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	ln, err := net.Listen("unix", filepath.Join(dir, filepath.Base(SocketPath(dir))))
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan string, 2)
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- r.Method + " " + r.URL.Path + " " + r.URL.Query().Get("addr")
		http.Error(w, "{}", 400)
	}))
	defer ln.Close()
	const evil = "x HTTP/1.1\r\nHost: a\r\n\r\nGET /self"
	(&Local{Dir: dir}).Dial(t.Context(), evil)
	if s := <-got; s != "GET /dial "+evil || len(got) != 0 {
		t.Errorf("%q", s)
	}
}
