package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"filippo.io/age"
	"github.com/adamdekan/lockdown/internal/audit"
	"github.com/adamdekan/lockdown/internal/evidence"
	"github.com/adamdekan/lockdown/internal/gateway"
	"github.com/adamdekan/lockdown/internal/node"
	"github.com/adamdekan/lockdown/internal/trust"
)

// evidenceFile collects a task's evidence and signs it with this device's key.
func evidenceFile(ctx context.Context, l *node.Local, task string, id age.Identity, whole bool) ([]byte, *evidence.Seal, error) {
	led, self, err := l.Ledger(ctx)
	if err != nil {
		return nil, nil, err
	}
	if !led.State().Auditor(self) {
		return nil, nil, errors.New("only an auditor can read the log")
	}
	logs, err := rawLogs(ctx, l)
	if err != nil {
		return nil, nil, err
	}
	src := &evidence.Source{Ledger: led, Self: self, Logs: logs, Whole: whole}
	if id != nil {
		sums := map[string]string{}
		for _, es := range logs {
			for _, e := range es {
				var ev audit.Event
				if json.Unmarshal(e.Payload, &ev) == nil && ev.Type == "session.end" {
					sums[ev.Session] = ev.Detail["recording_sha256"]
				}
			}
		}
		src.Recording = func(session string) ([]byte, error) {
			chunks, err := chunksOf(ctx, l, session)
			if err != nil {
				return nil, err
			}
			if len(chunks) == 0 {
				return nil, errors.New("it isn't stored any more")
			}
			return gateway.OpenRecording(session, chunks, id, sums[session])
		}
	}
	seal, body, err := evidence.Build(src, task)
	if err != nil {
		return nil, nil, err
	}
	var env trust.Envelope
	if err := l.Call(ctx, "POST", "/sign/"+evidence.Kind, seal, &env); err != nil {
		return nil, nil, err
	}
	first, err := json.Marshal(&env)
	return append(append(first, '\n'), body...), seal, err
}

func cmdEvidence(ctx context.Context, args []string) error {
	f := newFlags("evidence")
	dir := f.dir()
	out := f.String("out", "", "file to write")
	idf := f.String("identity", "", "auditor key file, to include what was recorded")
	pass := f.String("passphrase-file", "", "file with the auditor passphrase")
	whole := f.Bool("whole-log", false, "include every event since the task began, also those of others, so that the file itself proves that none is missing")
	if err := f.parse(args); err != nil {
		return err
	}
	if len(f.pos) != 1 || *out == "" {
		return errors.New("usage: lockdown evidence TASK --out FILE [--identity FILE] [--whole-log]")
	}
	var id age.Identity
	if *idf != "" {
		var err error
		if id, err = auditorKey(*idf, *pass); err != nil {
			return err
		}
	}
	b, seal, err := evidenceFile(ctx, node.NewLocal(*dir), f.arg(0), id, *whole)
	if err != nil {
		return err
	}
	w, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err = w.Write(b); err == nil {
		err = w.Close()
	}
	if err != nil {
		return err
	}
	fmt.Printf("%s holds the evidence for task %s. Check it with: lockdown-verify --network %s %s\n", *out, seal.Task, seal.Net, *out)
	for _, m := range seal.Missing {
		fmt.Println("not included:", m)
	}
	return nil
}

// evidence hands the same file to the page. The auditor key has to be open.
func (c *console) evidence(ctx context.Context, q *consoleCall) (any, error) {
	c.mu.Lock()
	id := c.auditor
	if id != nil {
		c.audTill = time.Now().Add(keyIdle)
	}
	c.mu.Unlock()
	if id == nil {
		return nil, &lockedError{"auditor"}
	}
	b, seal, err := evidenceFile(ctx, c.l, q.get("task"), id, q.get("whole") != "")
	if err != nil {
		return nil, err
	}
	return map[string]any{"file": string(b), "net": seal.Net, "missing": seal.Missing}, nil
}
