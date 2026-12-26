package netx

import (
	"crypto/tls"
	"os"
	"sync"
	"time"
)

// Reloader picks up a renewed certificate without a restart.
type Reloader struct {
	Cert, Key string
	mu        sync.Mutex
	at        time.Time
	have      *tls.Certificate
}

func (r *Reloader) Get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	st, err := os.Stat(r.Cert)
	if err == nil && (r.have == nil || !st.ModTime().Equal(r.at)) {
		var c tls.Certificate
		if c, err = tls.LoadX509KeyPair(r.Cert, r.Key); err == nil {
			r.have, r.at = &c, st.ModTime()
		}
	}
	if r.have == nil {
		return nil, err
	}
	return r.have, nil
}
