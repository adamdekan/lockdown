package gateway

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// One node can't fill a gateway's memory with calls it never finishes, and
// doesn't keep others out by trying.
func TestCallsOfOneNodeAreBounded(t *testing.T) {
	g := &Gateway{}
	g.bodies.Share = maxBodies
	codes, good := make(chan int, 100), make(chan int, 1)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, done, code, _ := g.readBody(w, r, r.Header.Get("Node"))
		defer done()
		if r.Header.Get("Node") == "good" {
			good <- code
			return
		}
		codes <- code
	}))
	t.Cleanup(s.Close)
	send := func(node string, size, sent int) {
		c, err := net.Dial("tcp", s.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		go func() {
			fmt.Fprintf(c, "POST / HTTP/1.1\r\nHost: x\r\nNode: %s\r\nContent-Length: %d\r\n\r\n", node, size)
			io.WriteString(c, string(make([]byte, sent)))
		}()
	}
	for range 40 {
		send("bad", maxCall, maxCall-1)
	}
	for range 40 - maxBodies/maxCall {
		select {
		case c := <-codes:
			if c != http.StatusTooManyRequests {
				t.Fatal(c)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("no limit")
		}
	}
	send("good", maxCall, maxCall)
	if c := <-good; c != 0 {
		t.Fatal("others are locked out:", c)
	}
}
