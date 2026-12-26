package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestContentPolicy(t *testing.T) {
	p := contentPolicy([]byte(`<script src="/a.js"></script><script>go()</script><script type="application/json">{"x":1}</script>`), "127.0.0.1:1")
	if strings.Count(p, "sha256-") != 1 {
		t.Errorf("exactly the one inline script must be allowed: %s", p)
	}
	script, _, _ := strings.Cut(p[strings.Index(p, "script-src"):], ";")
	if strings.Contains(strings.ReplaceAll(script, "'wasm-unsafe-eval'", ""), "unsafe") { // WebAssembly draws remote desktops and runs no JavaScript
		t.Errorf("scripts are not limited: %s", script)
	}
}

// Another page in the browser, or another program without the token, gets
// nothing, whatever the path.
func TestConsoleRefusesStrangers(t *testing.T) {
	c := &console{host: "127.0.0.1:4711", token: "right"}
	h, err := c.handler()
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/api/state", "/api/admin/publish", "/api/secret/reveal", "/api/terminal", "/api/nothing"} {
		for name, x := range map[string]struct {
			host, auth string
			code       int
		}{
			"rebound name": {"evil.test", "Bearer right", http.StatusMisdirectedRequest},
			"no token":     {"127.0.0.1:4711", "", http.StatusUnauthorized},
			"wrong token":  {"127.0.0.1:4711", "Bearer wrong", http.StatusUnauthorized},
		} {
			for _, m := range []string{"GET", "POST"} {
				r := httptest.NewRequest(m, "http://"+x.host+path, strings.NewReader("{}"))
				r.Host = x.host
				if x.auth != "" {
					r.Header.Set("Authorization", x.auth)
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != x.code && (x.code != http.StatusUnauthorized || w.Code != http.StatusNotFound && w.Code != http.StatusMethodNotAllowed) { // a wrong method or path

					t.Errorf("%s, %s %s: got %d", name, m, path, w.Code)
				}
			}
		}
	}
}
