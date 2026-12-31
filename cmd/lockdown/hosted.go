package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/adamdekan/lockdown/internal/audit"
	"github.com/adamdekan/lockdown/internal/hosted"
	"github.com/adamdekan/lockdown/internal/netx"
	"github.com/adamdekan/lockdown/internal/node"
	"github.com/adamdekan/lockdown/internal/trust"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"go.yaml.in/yaml/v3"
)

// cmdAgentServe is the address for assistants that run elsewhere.
func cmdAgentServe(ctx context.Context, args []string) error {
	f := newFlags("agent serve")
	file := f.String("config", "agents.yaml", "describes the address, see deploy/agents.example.yaml")
	check := f.Bool("check", false, "only check the file")
	debug := f.Bool("debug", false, "verbose log")
	if err := f.parse(args); err != nil {
		return err
	}
	b, err := os.ReadFile(*file)
	if err != nil {
		return err
	}
	var c hosted.Config
	d := yaml.NewDecoder(bytes.NewReader(b))
	d.KnownFields(true)
	if err := d.Decode(&c); err != nil {
		return fmt.Errorf("%s: %w", *file, err)
	}
	if err := c.Check(); err != nil {
		return fmt.Errorf("%s: %w", *file, err)
	}
	if *check {
		fmt.Println("the file is valid")
		return nil
	}
	log := logger(*debug)
	var agents []*hosted.Agent
	for _, a := range c.Agents {
		x, err := hostedAgent(ctx, a, log)
		if err != nil {
			return err
		}
		agents = append(agents, x)
	}
	s, err := hosted.New(c, agents, log)
	if err != nil {
		return err
	}
	cert := &netx.Reloader{Cert: c.Cert, Key: c.Key}
	if _, err := cert.Get(nil); err != nil {
		return err
	}
	h := &http.Server{Addr: c.Listen, Handler: s.Handler(), TLSConfig: &tls.Config{GetCertificate: cert.Get, MinVersion: tls.VersionTLS12},
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10, ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelDebug)}
	context.AfterFunc(ctx, func() { h.Close() })
	log.Info("assistants can connect", "url", c.URL, "agents", len(agents))
	if err := h.ListenAndServeTLS("", ""); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func hostedAgent(ctx context.Context, a hosted.AgentConfig, log *slog.Logger) (*hosted.Agent, error) {
	l := node.NewLocal(a.Dir)
	who := func(ctx context.Context) (string, string, error) {
		led, self, err := l.Ledger(ctx)
		if err != nil {
			return "", "", fmt.Errorf("%w: %w", hosted.ErrAway, err)
		}
		if self.Kind != "agent" {
			return "", "", errors.New("the node in " + a.Dir + " is not an agent")
		}
		if err := led.State().Live(self, time.Now()); err != nil {
			return "", "", err
		}
		return self.Name, self.User, nil
	}
	name, user, err := who(ctx)
	if err != nil {
		return nil, fmt.Errorf("agent %s: %w. Its node must run: lockdown up --dir %s", a.Path, err, a.Dir)
	}
	log.Info("agent", "path", a.Path, "name", name, "answers for it", user)
	tools := agentTools(l)
	return &hosted.Agent{Path: a.Path, Who: who, Dial: l.Dial,
		Tools: mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return tools }, &mcp.StreamableHTTPOptions{Stateless: true, DisableLocalhostProtection: true, MaxRequestBodyBytes: 4 << 20, PropagateRequestCancellation: true}),
		Tell: func(kind, outcome string, detail map[string]string) error {
			for k, v := range detail {
				detail[k] = trust.Printable(v)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			return l.Call(ctx, "POST", "/audit/agent", audit.Event{Type: kind, Outcome: outcome, Detail: detail}, nil)
		}}, nil
}
