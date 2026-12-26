package mesh

import (
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/adamdekan/lockdown/internal/trust"
)

// During an update some gateways refuse everything. The others take over.
func TestGatewaysThatRefuseComeLast(t *testing.T) {
	l := trust.NewLedger("x")
	st := l.State()
	a, b := &trust.Node{ID: "a", Name: "a"}, &trust.Node{ID: "b", Name: "b"}
	e := &Engine{ledger: l, active: map[string]string{"gw": "a"}, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	up := func() *Peer { p := &Peer{}; p.lastPong.Store(time.Now().UnixNano()); return p }
	e.peers = map[string]*Peer{"a": up(), "b": {}}
	st.Presence["a"] = &trust.Presence{Node: "a", Behind: true, At: time.Now()}
	if n := e.pick("gw", []*trust.Node{a, b}); n != a {
		t.Fatal("nobody learns why, because the other one is off")
	}
	e.peers["b"] = up()
	if n := e.pick("gw", []*trust.Node{a, b}); n != b {
		t.Fatal("stays with the one that refuses")
	}
	st.Presence["b"] = &trust.Presence{Node: "b", Behind: true, At: time.Now()}
	if n := e.pick("gw", []*trust.Node{a, b}); n == nil {
		t.Fatal("no gateway at all, so nobody learns why")
	}
}
