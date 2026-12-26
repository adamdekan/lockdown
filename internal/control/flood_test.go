package control

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"testing"
	"time"

	"github.com/adamdekan/lockdown/internal/trust"
)

func heap() int64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return int64(m.HeapAlloc)
}

// hold sends a request with a member's name but without a valid signature, all
// but the last byte, and leaves it open.
func (x *lab) hold(from, key, more string, size int) net.Conn {
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}}
	c, err := d.Dial("tcp", x.url[len("http://"):])
	if err != nil {
		x.t.Fatal(err)
	}
	x.t.Cleanup(func() { c.Close() })
	go func() {
		fmt.Fprintf(c, "POST /v1/put HTTP/1.1\r\nHost: x\r\nLockdown-Key: %s\r\nLockdown-Time: %d\r\nLockdown-Nonce: %s\r\nLockdown-Signature: 00\r\n%sContent-Length: %d\r\n\r\n",
			key, time.Now().Unix(), trust.NewID(), more, size)
		c.Write(make([]byte, size-1))
	}()
	return c
}

// Unsigned requests must not fill the memory, and members must get through.
func TestUnsignedBodiesAreBounded(t *testing.T) {
	x := newLab(t)
	n, k := x.node("human", "ann")
	before := heap()
	for i := range 80 { // from many addresses, so that no limit per address helps
		x.hold(fmt.Sprintf("127.0.%d.1", 1+i), n.SignKey, "", maxBody)
	}
	time.Sleep(1500 * time.Millisecond)
	if got := heap() - before; got > 80<<20 {
		t.Errorf("unsigned requests hold %d MiB", got>>20)
	}
	if x.s.Denied.Load() == 0 {
		t.Error("none of them counts as a failed attempt")
	}

	c := x.current(k)
	e, _ := trust.Sign(x.s.Net, trust.KRequest, &trust.Request{ID: trust.NewID(), Node: n.ID, Resource: "db", Action: "read", Created: time.Now(), Window: time.Minute}, k)
	big, _ := json.Marshal(e)
	big = append(big, bytes.Repeat([]byte(" "), 1<<20)...)
	if _, err := c.Do(t.Context(), "POST", "/v1/put", big); err != nil {
		t.Errorf("a member is locked out: %v", err)
	}
	if code := x.call(k, "GET", "/v1/sync?since=0", nil); code != http.StatusOK { // as version 0.1.1 asks
		t.Errorf("a member with an older version is locked out: %d", code)
	}
}

// A signature is checked before anything of the body is read.
func TestBadSignatureIsRefusedAtOnce(t *testing.T) {
	x := newLab(t)
	n, _ := x.node("human", "ann")
	sum := sha256.Sum256(nil)
	c := x.hold("127.0.0.1", n.SignKey, "Lockdown-Body: "+hex.EncodeToString(sum[:])+"\r\n", maxBody)
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	a, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	if a.StatusCode != http.StatusUnauthorized || x.s.Denied.Load() != 1 {
		t.Fatal(a.Status, x.s.Denied.Load())
	}
}

// What arrives must be what was signed.
func TestBodyMustMatchItsHash(t *testing.T) {
	x := newLab(t)
	_, k := x.node("human", "ann")
	r, _ := http.NewRequest("POST", x.url+"/v1/put", bytes.NewReader([]byte("other")))
	sign(r.Header, k, x.s.Net, "POST", "/v1/put", []byte("signed"))
	a, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(a.Body)
	a.Body.Close()
	if a.StatusCode != http.StatusUnauthorized || !bytes.Contains(b, []byte("signature")) {
		t.Fatal(a.Status, string(b))
	}
}

// The members behind an address stay in when somebody there fails all the time.
func TestNeighboursOfAFailingClient(t *testing.T) {
	x := newLab(t)
	n, k := x.node("human", "ann")
	for range 40 {
		r, _ := http.NewRequest("GET", x.url+"/v1/sync?since=0", nil)
		r.Header.Set("Lockdown-Key", n.SignKey)
		if a, err := http.DefaultClient.Do(r); err == nil {
			a.Body.Close()
		}
	}
	c := x.current(k)
	big := bytes.Repeat([]byte(" "), 1<<20)
	if _, err := c.Do(t.Context(), "POST", "/v1/put", big); err == nil || bytes.Contains([]byte(err.Error()), []byte("too many")) {
		t.Fatal(err)
	}
}
