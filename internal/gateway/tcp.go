package gateway

import (
	"context"
	"fmt"
	"io"
	"net"

	"github.com/adamdekan/lockdown/internal/netx"
	"github.com/adamdekan/lockdown/internal/trust"
)

// serveTCP forwards a connection without looking inside. It is authorized,
// audited and ended like every other session, but not recorded.
func (g *Gateway) serveTCP(ctx context.Context, c net.Conn, n *trust.Node, name string) {
	a := &Access{Node: n, Resource: name, Action: "tcp:connect", Summary: "raw TCP connection"}
	s, z, err := g.open(ctx, a, nil)
	if err != nil {
		return
	}
	defer s.End("closed")
	up, err := netx.Dial(s.Ctx, "tcp", z.res.Upstream)
	if err != nil {
		s.End("upstream failed: " + err.Error())
		return
	}
	defer up.Close()
	defer context.AfterFunc(s.Ctx, func() { c.Close(); up.Close() })()
	sent := make(chan int64, 1)
	go func() {
		n, _ := io.Copy(up, c)
		if t, ok := up.(*net.TCPConn); ok {
			t.CloseWrite()
		}
		sent <- n
	}()
	got, _ := io.Copy(c, up)
	c.Close()
	s.Note("bytes_out", fmt.Sprint(<-sent))
	s.Note("bytes_in", fmt.Sprint(got))
}
