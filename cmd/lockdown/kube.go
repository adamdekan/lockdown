package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/adamdekan/lockdown/internal/mesh"
	"github.com/adamdekan/lockdown/internal/netx"
	"github.com/adamdekan/lockdown/internal/node"
	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/coder/websocket"
)

func kubeResource(ctx context.Context, l *node.Local, name string) (*policy.Resource, string, error) {
	led, _, err := l.Ledger(ctx)
	if err != nil {
		return nil, "", err
	}
	st := led.State()
	if st.Policy == nil || st.Policy.Resource(name) == nil || st.Policy.Resource(name).Type != "kubernetes" {
		return nil, "", fmt.Errorf("%q is not a kubernetes resource", name)
	}
	return st.Policy.Resource(name), mesh.Domain(st), nil
}

func kubeTransport(l *node.Local, r *policy.Resource) *http.Transport {
	return &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return l.Dial(ctx, fmt.Sprintf("%s:%d", r.Name, r.Port))
	}, IdleConnTimeout: 30 * time.Second}
}

func kubeconfig(name, server, proxy string) string {
	c := map[string]any{"server": server}
	if proxy != "" {
		c["proxy-url"] = proxy
	}
	b, _ := json.MarshalIndent(map[string]any{"apiVersion": "v1", "kind": "Config", "current-context": name,
		"clusters": []any{map[string]any{"name": name, "cluster": c}},
		"contexts": []any{map[string]any{"name": name, "context": map[string]string{"cluster": name, "user": "lockdown"}}},
		"users":    []any{map[string]any{"name": "lockdown", "user": map[string]string{}}}}, "", "  ")
	return string(b) + "\n"
}

// cmdKubectl runs kubectl against a port on this computer that leads to the
// gateway. Other accounts on this computer can reach the port but don't know
// the secret path.
func cmdKubectl(ctx context.Context, args []string) error {
	f := newFlags("kubectl")
	dir := f.dir()
	if err := f.parse(args); err != nil {
		return err
	}
	l := node.NewLocal(*dir)
	r, _, err := kubeResource(ctx, l, f.arg(0))
	if err != nil {
		return fmt.Errorf("usage: lockdown kubectl RESOURCE -- ARGUMENTS OF KUBECTL: %w", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	secret := "/" + rand.Text()
	p := &httputil.ReverseProxy{Transport: kubeTransport(l, r), FlushInterval: -1, Rewrite: func(p *httputil.ProxyRequest) {
		p.SetURL(&url.URL{Scheme: "http", Host: r.Name})
	}}
	s := netx.LocalServer(http.StripPrefix(secret, p))
	go s.Serve(ln)
	defer s.Close()
	tmp, err := os.MkdirTemp("", "lockdown-kube-") // mode 0700
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	cfg := filepath.Join(tmp, "config")
	if err := os.WriteFile(cfg, []byte(kubeconfig(r.Name, "http://"+ln.Addr().String()+secret, "")), 0o600); err != nil {
		return err
	}
	c := exec.CommandContext(ctx, "kubectl", f.pos[1:]...)
	c.Env = append(os.Environ(), "KUBECONFIG="+cfg, "NO_PROXY=127.0.0.1", "no_proxy=127.0.0.1")
	return runChild(c)
}

func cmdKubeconfig(ctx context.Context, args []string) error {
	f := newFlags("kubeconfig")
	dir := f.dir()
	proxy := f.String("proxy", "", "address of the local proxy (--proxy of lockdown up), for devices without a network interface")
	if err := f.parse(args); err != nil {
		return err
	}
	r, domain, err := kubeResource(ctx, node.NewLocal(*dir), f.arg(0))
	if err != nil {
		return fmt.Errorf("usage: lockdown kubeconfig RESOURCE: %w", err)
	}
	server := "http://" + r.Name + "." + domain
	if r.Port != 80 {
		server += fmt.Sprintf(":%d", r.Port)
	}
	px := ""
	if *proxy != "" {
		b, err := os.ReadFile(filepath.Join(*dir, "proxy.cred"))
		if err != nil {
			return fmt.Errorf("start the daemon with --proxy first: %w", err)
		}
		px = "http://lockdown:" + string(b) + "@" + *proxy
	}
	fmt.Print(kubeconfig(r.Name, server, px))
	return nil
}

// kube passes one API call of the web interface to the gateway.
func (c *console) kube(ctx context.Context, q *consoleCall) (any, error) {
	r, _, err := kubeResource(ctx, c.l, q.Resource)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(q.Path, "/api") {
		return nil, errors.New("bad path")
	}
	t := kubeTransport(c.l, r)
	defer t.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	h, err := http.NewRequestWithContext(ctx, q.Method, "http://"+r.Name+q.Path, strings.NewReader(q.Body))
	if err != nil {
		return nil, err
	}
	h.Header.Set("Content-Type", "application/json")
	if q.Method == "PATCH" {
		h.Header.Set("Content-Type", "application/strategic-merge-patch+json")
	}
	res, err := t.RoundTrip(h)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 16<<20))
	if err != nil {
		return nil, err
	}
	if res.StatusCode >= 300 {
		var st struct{ Message string }
		if json.Unmarshal(b, &st) != nil || st.Message == "" {
			st.Message = res.Status
		}
		return nil, errors.New(st.Message)
	}
	if !json.Valid(b) {
		return map[string]string{"text": string(b)}, nil
	}
	return json.RawMessage(b), nil
}

// podTerminal is a shell in a container, for the page in the browser.
func podTerminal(ctx context.Context, l *node.Local, q url.Values, cols, rows int, out io.Writer) (*podShell, error) {
	r, _, err := kubeResource(ctx, l, q.Get("resource"))
	if err != nil {
		return nil, err
	}
	v := url.Values{"stdin": {"true"}, "stdout": {"true"}, "tty": {"true"}, "container": {q.Get("container")},
		"command": {"/bin/sh", "-c", "exec $(command -v bash || echo sh)"}}
	u := fmt.Sprintf("ws://%s/api/v1/namespaces/%s/pods/%s/exec?%s", r.Name, url.PathEscape(q.Get("namespace")), url.PathEscape(q.Get("pod")), v.Encode())
	ws, res, err := websocket.Dial(ctx, u, &websocket.DialOptions{HTTPClient: &http.Client{Transport: kubeTransport(l, r)}, Subprotocols: []string{"v5.channel.k8s.io", "v4.channel.k8s.io"}})
	if err != nil {
		var st struct{ Message string }
		if res != nil && json.NewDecoder(res.Body).Decode(&st) == nil && st.Message != "" {
			err = errors.New(st.Message)
		}
		return nil, err
	}
	ws.SetReadLimit(-1)
	p := &podShell{ctx: ctx, ws: ws, out: out}
	return p, p.size(cols, rows)
}

type podShell struct {
	ctx context.Context
	ws  *websocket.Conn
	out io.Writer
}

func (p *podShell) size(cols, rows int) error {
	return p.ws.Write(p.ctx, websocket.MessageBinary, fmt.Appendf([]byte{4}, `{"Width":%d,"Height":%d}`, cols, rows))
}

func (p *podShell) Write(b []byte) (int, error) {
	return len(b), p.ws.Write(p.ctx, websocket.MessageBinary, append([]byte{0}, b...))
}

func (p *podShell) wait() (code int, err error) {
	for {
		_, b, err := p.ws.Read(p.ctx)
		if err != nil {
			if websocket.CloseStatus(err) == websocket.StatusNormalClosure {
				err = nil
			}
			return code, err
		}
		if len(b) < 2 {
			continue
		}
		switch b[0] {
		case 1, 2:
			p.out.Write(b[1:])
		case 3:
			var st struct {
				Status, Message, Reason string
				Details                 struct {
					Causes []struct{ Reason, Message string }
				}
			}
			if json.Unmarshal(b[1:], &st) != nil || st.Status != "Failure" {
				return 0, nil
			}
			if st.Reason == "NonZeroExitCode" && len(st.Details.Causes) > 0 {
				fmt.Sscan(st.Details.Causes[0].Message, &code)
				return code, nil
			}
			return 1, errors.New(st.Message)
		}
	}
}
