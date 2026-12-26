package gateway

import "testing"

func TestSHA256Crypt(t *testing.T) {
	// The reference vector of SHA-crypt, with a salt short enough for every library.
	if g := sha256Crypt("Hello world!", "saltstring", 5000); g != "5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5" {
		t.Error(g)
	}
}

func TestKill(t *testing.T) {
	for q, want := range map[string]string{"KILL QUERY 12": "12", "kill 7;": "7", " KILL CONNECTION 3 ": "3", "SELECT 'KILL 3'": "", "KILL 3; DROP TABLE x": ""} {
		got := ""
		if m := killRE.FindStringSubmatch(q); m != nil {
			got = m[2]
		}
		if got != want {
			t.Errorf("%q: %q", q, got)
		}
	}
}

func FuzzMyHello(f *testing.F) {
	f.Add(append(append([]byte{0x05, 0xa6, 0xff, 0x01, 0, 0, 0, 1, 45}, make([]byte, 23)...), "read\x00\x00shop\x00caching_sha2_password\x00"...))
	f.Fuzz(func(t *testing.T, b []byte) { parseHello(b); parseGreeting(b); lenenc(b) })
}
