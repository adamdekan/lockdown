package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"slices"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"filippo.io/age"
	"github.com/adamdekan/lockdown/internal/audit"
	"github.com/adamdekan/lockdown/internal/gateway"
	"github.com/adamdekan/lockdown/internal/node"
	"github.com/adamdekan/lockdown/internal/trust"
)

// rawLogs downloads the logs of all nodes as they are.
func rawLogs(ctx context.Context, l *node.Local) (map[string][]*trust.Envelope, error) {
	var heads map[string]int64
	if err := l.Call(ctx, "GET", "/control/v1/audit/heads", nil, &heads); err != nil {
		return nil, err
	}
	out := map[string][]*trust.Envelope{}
	for id := range heads {
		all := []*trust.Envelope{}
		for {
			var page []*trust.Envelope
			if err := l.Call(ctx, "GET", fmt.Sprintf("/control/v1/audit?emitter=%s&after=%d", id, len(all)), nil, &page); err != nil {
				return nil, err
			}
			all = append(all, page...)
			if len(page) < 1000 {
				break
			}
		}
		out[id] = all
	}
	return out, nil
}

// chains downloads and verifies the logs of all nodes.
func chains(ctx context.Context, l *node.Local, st *trust.State) (map[string][]audit.Event, map[string]error, error) {
	logs, err := rawLogs(ctx, l)
	if err != nil {
		return nil, nil, err
	}
	evs, bad := map[string][]audit.Event{}, map[string]error{}
	for id, all := range logs {
		n := st.Nodes[id]
		if n == nil {
			bad[id] = errors.New("events from an unknown node")
			continue
		}
		ev, err := audit.Verify(st.Net, n, all)
		evs[id] = ev
		if err != nil {
			bad[id] = err
		}
	}
	return evs, bad, nil
}

func cmdAudit(ctx context.Context, args []string) error {
	f := newFlags("audit")
	dir := f.dir()
	follow := f.Bool("follow", false, "keep running and print new events")
	hook := f.String("webhook", "", "also POST each event as JSON to this URL, from the beginning each time (for a SIEM use forward)")
	typ := f.String("type", "", "only events of this type")
	to := f.String("to", "", "forward: address of the SIEM")
	format := f.String("format", "json", "forward: json, splunk (HTTP Event Collector) or sentinel (Logs Ingestion API)")
	key := f.String("key", "", "forward: file with the token or client secret")
	tenant := f.String("tenant", "", "forward to Sentinel: Entra ID tenant")
	client := f.String("client-id", "", "forward to Sentinel: application or managed identity")
	state := f.String("state", "", "forward: file that remembers the place (default: one for each address in the state directory)")
	metricsAddr := f.String("metrics", "", "forward: address for Prometheus metrics")
	days := f.Int("days", 30, "approvals: how far to look back")
	js := f.Bool("json", false, "approvals: JSON output")
	once := f.Bool("once", false, "forward: send what is new and stop")
	if err := f.parse(args); err != nil {
		return err
	}
	if f.arg(0) == "forward" {
		return forwardLog(ctx, *dir, *format, *to, *key, *tenant, *client, *state, *metricsAddr, *once)
	}
	l := node.NewLocal(*dir)
	led, _, err := l.Ledger(ctx)
	if err != nil {
		return err
	}
	st := led.State()
	switch f.arg(0) {
	case "verify":
		// Ask the gateways first: whatever they report must be stored by the
		// time we read the server, apart from the last moment.
		heads := map[string]int64{}
		for _, n := range st.Nodes {
			if n.Kind != "gateway" || st.Live(n, time.Now()) != nil {
				continue
			}
			c, cancel := context.WithTimeout(ctx, 5*time.Second)
			b, err := gatewayCall(c, l, st, n, "GET", "/v1/audit/head", "")
			cancel()
			if err != nil {
				fmt.Printf("%-16s cannot be asked for its newest event: %v\n", n.Name, err)
				continue
			}
			var h struct{ Seq int64 }
			json.Unmarshal(b, &h)
			heads[n.ID] = h.Seq
		}
		time.Sleep(3 * time.Second)
		evs, bad, err := chains(ctx, l, st)
		if err != nil {
			return err
		}
		for id, h := range heads {
			if int64(len(evs[id])) < h && bad[id] == nil {
				bad[id] = fmt.Errorf("the control server shows %d events but the gateway has written %d", len(evs[id]), h)
			}
		}
		ids := make([]string, 0, len(st.Nodes))
		for id := range st.Nodes {
			if evs[id] != nil || bad[id] != nil {
				ids = append(ids, id)
			}
		}
		for id := range bad {
			if st.Nodes[id] == nil {
				ids = append(ids, id)
			}
		}
		sort.Strings(ids)
		for _, id := range ids {
			name := id
			if n := st.Nodes[id]; n != nil {
				name = n.Name
			}
			if e := bad[id]; e != nil {
				fmt.Printf("%-16s TAMPERED: %v\n", name, e)
			} else {
				fmt.Printf("%-16s %d events, signatures and chain intact\n", name, len(evs[id]))
			}
		}
		sum, lost, err := checkRecordings(ctx, l, led, evs)
		if err != nil {
			return err
		}
		fmt.Printf("%-16s %s\n", "recordings", sum)
		for _, x := range lost {
			fmt.Printf("%-16s TAMPERED: %s\n", "recordings", x)
		}
		if len(bad)+len(lost) > 0 {
			return errors.New("the audit log was changed or is incomplete")
		}
		return nil
	case "approvals":
		evs, _, err := chains(ctx, l, st)
		if err != nil {
			return err
		}
		rows := approvalSpeed(slices.Collect(maps.Values(evs)), time.Now().AddDate(0, 0, -*days))
		if *js {
			return json.NewEncoder(os.Stdout).Encode(rows)
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintf(w, "APPROVER\tDECISIONS\tMEDIAN\tUNDER %d S\t\n", quickSeconds)
		for _, r := range rows {
			note := ""
			if r.Rubber {
				note = "mostly too fast to have read it"
			}
			fmt.Fprintf(w, "%s\t%d\t%s\t%d\t%s\n", trust.Printable(r.Who), r.Decisions, time.Duration(r.Median)*time.Second, r.Quick, note)
		}
		return w.Flush()
	case "tail":
		seen := map[string]int{}
		enc := json.NewEncoder(os.Stdout)
		for {
			evs, bad, err := chains(ctx, l, st)
			if err != nil && !*follow {
				return err
			}
			var out []audit.Event
			for id, es := range evs {
				if len(es) > seen[id] {
					out = append(out, es[seen[id]:]...)
					seen[id] = len(es)
				}
			}
			sort.Slice(out, func(i, j int) bool { return out[i].Time.Before(out[j].Time) })
			for _, e := range out {
				if *typ != "" && e.Type != *typ {
					continue
				}
				enc.Encode(e)
				if *hook != "" {
					if err := post(ctx, *hook, e); err != nil {
						return err
					}
				}
			}
			for id, e := range bad {
				fmt.Fprintf(os.Stderr, "lockdown: log of %s: %v\n", id, e)
			}
			if !*follow {
				return nil
			}
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(2 * time.Second):
			}
			if led, _, err := l.Ledger(ctx); err == nil {
				st = led.State()
			}
		}
	}
	return errors.New("usage: lockdown audit verify|approvals|tail|forward")
}

func post(ctx context.Context, url string, e audit.Event) error {
	b, _ := json.Marshal(e)
	var last error
	for i := range 5 {
		q, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(b))
		if err != nil {
			return err
		}
		q.Header.Set("Content-Type", "application/json")
		r, err := (&http.Client{Timeout: 10 * time.Second}).Do(q)
		if err == nil {
			r.Body.Close()
			if r.StatusCode < 300 {
				return nil
			}
			err = errors.New(r.Status)
		}
		last = err
		time.Sleep(time.Duration(i+1) * time.Second)
	}
	return fmt.Errorf("webhook: %w", last)
}

// chunksOf downloads a recording, still encrypted.
func chunksOf(ctx context.Context, l *node.Local, session string) (chunks [][]byte, err error) {
	for i := 0; ; i++ {
		b, err := l.Raw(ctx, "GET", fmt.Sprintf("/control/v1/rec/%s/%d", session, i), nil)
		if err != nil {
			if strings.Contains(err.Error(), "no such chunk") {
				break
			}
			return nil, err
		}
		chunks = append(chunks, b)
	}
	return chunks, nil
}

func fetchRecording(ctx context.Context, l *node.Local, st *trust.State, session string, id age.Identity) ([]byte, string, error) {
	chunks, err := chunksOf(ctx, l, session)
	if err != nil {
		return nil, "", err
	}
	evs, bad, err := chains(ctx, l, st)
	if err != nil {
		return nil, "", err
	}
	if len(chunks) == 0 {
		if e := expired(evs, session); e != nil {
			return nil, "", errors.New(expiredText(e))
		}
		return nil, "", errors.New("no recording for this session")
	}
	sum, note := "", "the session has no end event yet, completeness is not proven"
	gw, _, _ := strings.Cut(session, "-")
	for _, e := range evs[gw] {
		if e.Session == session && e.Type == "session.end" {
			sum, note = e.Detail["recording_sha256"], "complete, matches the signed audit log"
		}
	}
	if e := bad[gw]; e != nil {
		note = "the audit log of this gateway was tampered with: " + e.Error()
	}
	b, err := gateway.OpenRecording(session, chunks, id, sum)
	return b, note, err
}

func auditorKey(file, pass string) (age.Identity, error) {
	pw, err := passphrase(pass, "Auditor passphrase", false)
	if err != nil {
		return nil, err
	}
	b, err := trust.UnlockFile(file, pw)
	if err != nil {
		return nil, err
	}
	return age.ParseHybridIdentity(string(b))
}

func cmdReplay(ctx context.Context, args []string) error {
	f := newFlags("replay")
	dir := f.dir()
	idf := f.String("identity", "auditor.key", "auditor key file")
	pass := f.String("passphrase-file", "", "file with the auditor passphrase")
	raw := f.Bool("raw", false, "print the recording file (asciicast v2 for SSH)")
	if err := f.parse(args); err != nil {
		return err
	}
	id, err := auditorKey(*idf, *pass)
	if err != nil {
		return err
	}
	l := node.NewLocal(*dir)
	led, _, err := l.Ledger(ctx)
	if err != nil {
		return err
	}
	rec, note, err := fetchRecording(ctx, l, led.State(), f.arg(0), id)
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "recording:", note)
	if *raw {
		os.Stdout.Write(rec)
		return nil
	}
	for i, line := range bytes.Split(bytes.TrimSpace(rec), []byte("\n")) {
		var ev []any
		if i == 0 || json.Unmarshal(line, &ev) != nil || len(ev) != 3 || ev[1] == "request" || ev[1] == "op" {
			continue
		}
		fmt.Printf("%8.2fs %s %s\n", ev[0], ev[1], strings.TrimRight(trust.Printable(fmt.Sprint(ev[2])), "\n"))
	}
	return nil
}
