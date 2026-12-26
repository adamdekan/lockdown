package netx

import (
	"net/http"
	"time"
)

// LocalServer serves programs on this machine. A connection that asks nothing
// for a minute is closed, so that a program that forgets its connections
// can't use up all of them. Answers and streams may last as long as they like.
func LocalServer(h http.Handler) *http.Server {
	return &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 256 << 10}
}
