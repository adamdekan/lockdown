package gateway

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"sync"
)

var (
	transportsMu sync.Mutex
	transports   = map[string]*http.Transport{}
)

const mask = "[redacted by lockdown]"

// redactor removes the injected credential from whatever the target sends
// back, for example an endpoint that echoes request headers.
type redactor struct {
	values []string
	hits   int
}

func (r *redactor) str(s string) string {
	for _, v := range r.values {
		if n := strings.Count(s, v); n > 0 {
			r.hits += n
			s = strings.ReplaceAll(s, v, mask)
		}
	}
	return s
}

func (r *redactor) wrap(src io.ReadCloser, trailer http.Header) io.ReadCloser {
	m := 0
	for _, v := range r.values {
		m = max(m, len(v))
	}
	return &redactReader{r: r, src: src, keep: m - 1, trailer: trailer}
}

type redactReader struct {
	r    *redactor
	src  io.ReadCloser
	keep int
	buf  []byte // not yet released, may end in part of a credential
	out  []byte
	err  error

	trailer http.Header // filled in when src ends
}

func (d *redactReader) Close() error { return d.src.Close() }

// tail returns how many trailing bytes could be the start of a credential.
func (d *redactReader) tail(b []byte) int {
	for n := min(d.keep, len(b)); n > 0; n-- {
		s := b[len(b)-n:]
		for _, v := range d.r.values {
			if n < len(v) && v[:n] == string(s) {
				return n
			}
		}
	}
	return 0
}

func (d *redactReader) Read(p []byte) (int, error) {
	for len(d.out) == 0 {
		if d.err != nil {
			return 0, d.err
		}
		tmp := make([]byte, 32<<10)
		n, err := d.src.Read(tmp)
		d.buf = append(d.buf, tmp[:n]...)
		for _, v := range d.r.values {
			if c := bytes.Count(d.buf, []byte(v)); c > 0 {
				d.r.hits += c
				d.buf = bytes.ReplaceAll(d.buf, []byte(v), []byte(mask))
			}
		}
		if err != nil {
			for _, vs := range d.trailer {
				for i := range vs {
					vs[i] = d.r.str(vs[i])
				}
			}
		}
		k := 0
		if err == nil {
			k = d.tail(d.buf)
		}
		cut := len(d.buf) - k
		d.out = append([]byte(nil), d.buf[:cut]...)
		d.buf = append([]byte(nil), d.buf[cut:]...)
		d.err = err
	}
	n := copy(p, d.out)
	d.out = d.out[n:]
	return n, nil
}
