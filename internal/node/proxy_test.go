package node

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"testing/synctest"
	"time"
)

// pipes is a listener without a network, so that the test can use its own clock.
type pipes struct {
	ch   chan net.Conn
	done chan struct{}
}

func (p *pipes) Accept() (net.Conn, error) {
	select {
	case c := <-p.ch:
		return c, nil
	case <-p.done:
		return nil, net.ErrClosed
	}
}
func (p *pipes) Close() error   { close(p.done); return nil }
func (p *pipes) Addr() net.Addr { return &net.TCPAddr{} }

func (p *pipes) dial() net.Conn {
	a, b := net.Pipe()
	p.ch <- b
	return a
}

func TestProxyClosesWhatNobodyUses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		ln := &pipes{make(chan net.Conn), make(chan struct{})}
		ServeProxy(ctx, ln, "pw", func(context.Context, string, string) (net.Conn, error) { // echoes
			a, b := net.Pipe()
			go func() { io.Copy(b, b); b.Close() }()
			return a, nil
		})
		ask := func(c net.Conn, q string) *http.Response {
			go io.WriteString(c, q)
			a, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: "CONNECT"})
			if err != nil {
				t.Fatal(err)
			}
			return a
		}
		closed := func(c net.Conn, within time.Duration) {
			t.Helper()
			from := time.Now()
			c.SetReadDeadline(from.Add(time.Hour))
			_, err := io.Copy(io.Discard, c)
			if errors.Is(err, context.DeadlineExceeded) || time.Since(from) > within {
				t.Errorf("still open after %v", time.Since(from))
			}
		}

		c := ln.dial()
		if a := ask(c, "CONNECT x:1 HTTP/1.1\r\nHost: x\r\n\r\n"); a.StatusCode != http.StatusProxyAuthRequired {
			t.Fatal(a.Status)
		}
		closed(c, time.Second) // refused, so it goes at once

		const auth = "Proxy-Authorization: Basic bG9ja2Rvd246cHc=\r\n"
		c = ln.dial()
		if a := ask(c, "GET / HTTP/1.1\r\nHost: x\r\n"+auth+"\r\n"); a.StatusCode != http.StatusBadRequest {
			t.Fatal(a.Status)
		}
		closed(c, time.Minute+time.Second)

		// A session stays, however long nothing happens in it.
		c = ln.dial()
		if a := ask(c, "CONNECT x:1 HTTP/1.1\r\nHost: x\r\n"+auth+"\r\n"); a.StatusCode != http.StatusOK {
			t.Fatal(a.Status)
		}
		time.Sleep(12 * time.Hour)
		go io.WriteString(c, "hello")
		b := make([]byte, 5)
		if _, err := io.ReadFull(c, b); err != nil || string(b) != "hello" {
			t.Errorf("the session is gone: %q %v", b, err)
		}
		c.Close()
		cancel()
	})
}
