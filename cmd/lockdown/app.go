package main

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/adamdekan/lockdown/internal/node"
	"github.com/adamdekan/lockdown/internal/trust"
)

//go:embed join.html
var joinPage []byte

// cmdApp is what the icon starts: the node without privileges and the
// console, in one program for one person. A second start only opens the page.
func cmdApp(ctx context.Context, args []string) error {
	f := newFlags("app")
	dir := f.dir()
	quiet := f.Bool("background", false, "open no page, for a start at login")
	proxy := f.String("proxy", "", "local SOCKS5 and HTTP proxy, for example 127.0.0.1:1080")
	if err := f.parse(args); err != nil {
		return err
	}
	if err := os.MkdirAll(*dir, 0o700); err != nil {
		return err
	}
	page := filepath.Join(*dir, "open.html")
	if link := running(page); link != "" {
		if *quiet {
			return nil
		}
		return browse(page)
	}
	// Started from an icon, the program has no terminal to complain to.
	file, err := os.OpenFile(filepath.Join(*dir, "app.log"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer file.Close()
	log := slog.New(slog.NewTextHandler(file, nil))

	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	c, lns, err := newConsole(ctx, *dir, "127.0.0.1:0", "", "")
	if err != nil {
		return err
	}
	full, err := c.handler()
	if err != nil {
		return err
	}
	var up atomic.Bool
	start := func(id *node.Identity) {
		up.Store(true)
		go func() {
			err := node.Run(ctx, node.Options{Dir: *dir, Userspace: true, AcceptRoutes: true, Proxy: *proxy, Log: log}, id)
			if err == nil {
				err = context.Canceled
			}
			cancel(err)
		}()
	}
	id, err := node.LoadIdentity(*dir)
	if err == nil {
		start(id)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	join := c.joinHandler(*dir, start)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/alive" && r.Host == c.host {
			w.Header().Set("Lockdown", alive(c.link()))
		} else if up.Load() {
			full.ServeHTTP(w, r)
		} else {
			join.ServeHTTP(w, r)
		}
	})
	// Other users of this computer can read the arguments of every program, so
	// the browser gets a file that only its owner can read, not the link.
	b := `<!doctype html><meta charset="utf-8"><meta name="referrer" content="no-referrer"><title>Lockdown</title><meta http-equiv="refresh" content="0;url=` + html.EscapeString(c.link()) + `"><a href="` + html.EscapeString(c.link()) + `">Open Lockdown</a>`
	if err := trust.WriteFile(page, []byte(b)); err != nil {
		return err
	}
	defer os.Remove(page)
	fmt.Println(c.link())
	if !*quiet {
		if err := browse(page); err != nil {
			log.Warn("no browser opened", "err", err)
		}
	}
	err = serveConsole(ctx, h, lns)
	if why := context.Cause(ctx); why != nil && !errors.Is(why, context.Canceled) {
		log.Error("stopped", "err", why)
		return why
	}
	return err
}

var linkRE = regexp.MustCompile(`http://(localhost:\d+)/#[\w-]+`)

// running returns the link of a program that is up already.
func running(page string) string {
	b, err := os.ReadFile(page)
	if err != nil {
		return ""
	}
	m := linkRE.FindSubmatch(b)
	if m == nil {
		return ""
	}
	// Another program may have the port now, so only the right answer counts.
	hc := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{}}
	r, err := hc.Get("http://" + string(m[1]) + "/alive")
	if err != nil {
		return ""
	}
	r.Body.Close()
	if r.Header.Get("Lockdown") != alive(string(m[0])) {
		return ""
	}
	return string(m[0])
}

// alive proves that a program knows the link without telling it.
func alive(link string) string {
	h := sha256.Sum256([]byte("alive " + link))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func browse(file string) error {
	var c *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		c = exec.Command("rundll32", "url.dll,FileProtocolHandler", file)
	case "darwin":
		c = exec.Command("open", file)
	default:
		c = exec.Command("xdg-open", file)
	}
	return c.Run()
}

// joinHandler serves one page that takes the join token and the passphrase of
// a new device. Afterwards the console takes over.
func (c *console) joinHandler(dir string, start func(*node.Identity)) http.Handler {
	csp := "default-src 'none'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
	for tag, src := range map[string]string{"script": "script-src", "style": "style-src"} {
		m := regexp.MustCompile(`(?s)<` + tag + `>(.*?)</` + tag + `>`).FindSubmatch(joinPage)
		h := sha256.Sum256(m[1])
		csp += "; " + src + " 'sha256-" + base64.StdEncoding.EncodeToString(h[:]) + "'"
	}
	var one sync.Mutex
	m := http.NewServeMux()
	m.HandleFunc("GET /icon.svg", func(w http.ResponseWriter, r *http.Request) {
		b, _ := fs.ReadFile(web, "web/icon.svg")
		w.Header().Set("Content-Type", "image/svg+xml")
		w.Write(b)
	})
	m.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(joinPage)
	})
	m.HandleFunc("POST /join", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		refuse := func(code int, err error) {
			w.WriteHeader(code)
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		}
		t, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !c.authorized(t) {
			refuse(http.StatusUnauthorized, errors.New("open Lockdown from its icon"))
			return
		}
		var q struct{ Token, Name, Passphrase string }
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&q); err != nil {
			refuse(http.StatusBadRequest, errors.New("bad request"))
			return
		}
		one.Lock()
		defer one.Unlock()
		if _, err := node.LoadIdentity(dir); err == nil {
			refuse(http.StatusConflict, errors.New("this device has joined already"))
			return
		}
		tok, err := node.ParseToken(strings.TrimSpace(q.Token))
		if err != nil {
			refuse(http.StatusUnprocessableEntity, errors.New("this is not a complete join token"))
			return
		}
		if !strings.HasPrefix(tok.Delegation, "h-") {
			refuse(http.StatusUnprocessableEntity, errors.New("this token is for a server or an agent, not for a person's computer"))
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		id, err := node.Enroll(ctx, dir, tok, strings.TrimSpace(q.Name), q.Passphrase)
		if err != nil {
			refuse(http.StatusUnprocessableEntity, err)
			return
		}
		start(id)
		json.NewEncoder(w).Encode(map[string]bool{"ok": true})
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != c.host {
			http.Error(w, "wrong host", http.StatusMisdirectedRequest)
			return
		}
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		m.ServeHTTP(w, r)
	})
}
