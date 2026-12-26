package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/adamdekan/lockdown/internal/node"
	"github.com/adamdekan/lockdown/internal/trust"
	"github.com/adamdekan/lockdown/internal/workload"
	"go.yaml.in/yaml/v3"
)

// cmdWorkload serves the address where jobs exchange the identity of their
// platform for a short-lived one of this network.
func cmdWorkload(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] != "serve" {
		return errors.New("usage: lockdown " + commands["workload"].usage)
	}
	f := newFlags("workload")
	file := f.String("config", "workloads.yaml", "says who may join, see deploy/workloads.example.yaml")
	check := f.Bool("check", false, "only check the file")
	debug := f.Bool("debug", false, "verbose log")
	if err := f.parse(args[1:]); err != nil {
		return err
	}
	b, err := os.ReadFile(*file)
	if err != nil {
		return err
	}
	var c workload.Config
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
	s, err := workload.New(c, func(file string) (j workload.Join, err error) {
		t, err := tokenArg("", file)
		if err != nil {
			return j, err
		}
		k, err := trust.KeyFromSeed(t.Seed)
		return workload.Join{Net: t.Net, Control: t.Control, Delegation: t.Delegation, Key: k}, err
	}, logger(*debug))
	if err != nil {
		return err
	}
	return s.Run(ctx)
}

// upAsJob runs a node whose identity lives as long as the job. Its keys are
// never written to a disk. A job that outlives its identity gets a new one.
func upAsJob(ctx context.Context, src workload.Source, o node.Options, keepDir bool, command []string) error {
	if !keepDir {
		base := ""
		if st, err := os.Stat("/dev/shm"); err == nil && st.IsDir() {
			base = "/dev/shm"
		}
		d, err := os.MkdirTemp(base, "lockdown-job-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(d)
		o.Dir = d
	} else if err := os.MkdirAll(o.Dir, 0o700); err != nil {
		return err
	}
	if _, err := node.LoadIdentity(o.Dir); err == nil {
		return fmt.Errorf("%s belongs to a node that has joined with a token, use another --dir", o.Dir)
	}
	if len(command) > 0 && o.Proxy == "" {
		o.Proxy = "127.0.0.1:1080"
	}
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	ended := make(chan error, 1)
	started := false
	for wait := time.Second; ; {
		id, err := node.JoinWorkload(ctx, &src)
		if err != nil {
			if workload.Refused(err) || ctx.Err() != nil || !started && wait > 30*time.Second {
				return err
			}
			o.Log.Warn("cannot join yet", "err", err)
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(wait):
			}
			wait = min(2*wait, time.Minute)
			continue
		}
		wait = time.Second
		o.Log.Info("joined", "name", id.Node.Name, "until", id.Node.NotAfter)
		// The log and the cache belong to one identity.
		for _, x := range []string{"ledger.json", "store-id", "last-link"} {
			os.Remove(filepath.Join(o.Dir, x))
		}
		old, _ := filepath.Glob(filepath.Join(o.Dir, "audit*"))
		for _, x := range old {
			os.RemoveAll(x)
		}
		if len(command) > 0 && !started {
			go func() {
				ended <- runInJob(ctx, o, command)
				stop()
			}()
		}
		started = true
		life := time.Until(id.Node.NotAfter)
		c, cancel := context.WithTimeout(ctx, life-min(life/10, 5*time.Minute))
		err = node.Run(c, o, id)
		cancel()
		if err != nil && !errors.Is(err, context.Canceled) {
			return err
		}
		if ctx.Err() != nil {
			break
		}
		o.Log.Info("this identity ends, joining again")
	}
	select {
	case err := <-ended:
		return err
	default:
		return nil
	}
}

// runInJob starts the command as soon as the network can be used.
func runInJob(ctx context.Context, o node.Options, command []string) error {
	l := node.NewLocal(o.Dir)
	var env []string
	for end := time.Now().Add(time.Minute); ; {
		led, _, err := l.Ledger(ctx)
		if err == nil && led.State().Policy == nil {
			err = errors.New("no policy is in force")
		}
		if err == nil {
			if env, err = proxyEnv(o.Dir, o.Proxy); err == nil {
				break
			}
		}
		if ctx.Err() != nil || time.Now().After(end) {
			return fmt.Errorf("the network can't be used: %w", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	c := exec.CommandContext(ctx, command[0], command[1:]...)
	for _, v := range os.Environ() {
		if !strings.HasPrefix(v, "ACTIONS_ID_TOKEN_REQUEST_") { // it must not get identities of its own
			c.Env = append(c.Env, v)
		}
	}
	c.Env = append(append(c.Env, env...), "LOCKDOWN_DIR="+o.Dir)
	return runChild(c)
}
