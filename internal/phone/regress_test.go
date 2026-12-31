package phone

import (
	"compress/gzip"
	"encoding/binary"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/adamdekan/lockdown/internal/trust"
)

// Sign-ins that were only started take no room, so nobody can use it up.
func TestSignInsTakeNoRoom(t *testing.T) {
	x := newLab(t)
	if _, err := x.s.handler(); err != nil {
		t.Skip(err)
	}
	v, _ := x.s.loginStart(nil, nil, nil)
	m := v.(map[string]string)
	c := x.s.started(m["nonce"])
	if b64.EncodeToString(c) != m["challenge"] {
		t.Fatal("our own nonce is refused")
	}
	n, _ := b64.DecodeString(m["nonce"])
	n[20] ^= 1
	if x.s.started(b64.EncodeToString(n)) != nil || x.s.started("") != nil {
		t.Error("a made-up nonce")
	}
	old := make([]byte, 16)
	binary.BigEndian.PutUint32(old, uint32(time.Now().Add(-signTime-2*time.Second).Unix()))
	if x.s.started(b64.EncodeToString(append(old, x.s.seal(old)...))) != nil {
		t.Error("an old nonce")
	}
}

// A site with 65,536 networks of its own is still one site.
func TestOneSiteCantTakeAllPlaces(t *testing.T) {
	x := newLab(t)
	h, err := x.s.handler()
	if err != nil {
		t.Skip(err)
	}
	k := x.l.State().Policy.SecurityKeys[0]
	last := 0
	for i := range 15 {
		r := httptest.NewRequest("POST", "https://"+host+"/api/join", strings.NewReader(`{"join":"`+trust.NewID()+trust.NewID()+`","id":"`+k.ID+`","key":"`+k.Key+`"}`))
		r.RemoteAddr = "[2001:db8:1:" + strconv.Itoa(i+1) + "::1]:1"
		r.Header.Set("Origin", "https://"+host)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		last = w.Code
	}
	if last != http.StatusTooManyRequests {
		t.Error(last)
	}
}

func TestScriptsArePacked(t *testing.T) {
	x := newLab(t)
	h, err := x.s.handler()
	if err != nil {
		t.Skip(err)
	}
	all, _ := fs.Glob(web, "web/_nuxt/*.js")
	for _, p := range all {
		get := func(enc string) *httptest.ResponseRecorder {
			r := httptest.NewRequest("GET", "https://"+host+"/"+strings.TrimPrefix(p, "web/"), nil)
			r.Header.Set("Accept-Encoding", enc)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			return w
		}
		plain, z := get(""), get("gzip, br")
		g, err := gzip.NewReader(z.Body)
		if err != nil || z.Header().Get("Content-Encoding") != "gzip" || z.Header().Get("Content-Type") != plain.Header().Get("Content-Type") || !strings.Contains(z.Header().Get("Cache-Control"), "immutable") {
			t.Fatal(err, z.Header(), plain.Header())
		}
		if b, _ := io.ReadAll(g); string(b) != plain.Body.String() {
			t.Error("another content:", p)
		}
	}
}
