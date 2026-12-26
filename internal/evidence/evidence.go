// Package evidence puts everything that proves what an agent did for one task
// into one file: who gave the mandate, every call with its outcome, who approved
// it, and what the recordings hold. Each part keeps its original signature.
// cmd/lockdown-verify checks such a file and shares no code with this package.
package evidence

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/adamdekan/lockdown/internal/audit"
	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
)

// Kind is the context of the signature on the first line.
const Kind = "evidence"

// Seal is the first line, signed by the device that made the file. It vouches
// for what the parts can't show on their own: that nothing was left out.
type Seal struct {
	Format  int             `json:"format"`
	Net     string          `json:"net"`
	Task    string          `json:"task"`
	Node    string          `json:"node"`
	Created time.Time       `json:"created"`
	SHA256  string          `json:"sha256"` // of all bytes after the first line
	Logs    map[string]*Log `json:"logs"`   // by gateway
	Missing []string        `json:"missing,omitempty"`
}

// Log says how far the log of one gateway went and how it was included.
type Log struct {
	Seq   int64  `json:"seq"` // newest event when the file was made
	Hash  string `json:"hash"`
	Whole bool   `json:"whole,omitempty"` // every event from before the task was created until Seq is in the file
}

// Line is one of the other lines.
type Line struct {
	Type    string          `json:"type"` // statement, event or recording
	Env     *trust.Envelope `json:"env,omitempty"`
	Session string          `json:"session,omitempty"`
	Content string          `json:"content,omitempty"`
}

// Source is what the file is made from.
type Source struct {
	Ledger *trust.Ledger
	Self   *trust.Node
	Logs   map[string][]*trust.Envelope // complete logs, by emitter
	// Recording returns the readable recording of a session, or why there is none.
	Recording func(session string) ([]byte, error)
	Whole     bool
}

// MaxRecording is the size up to which a recording goes into the file. Those of
// desktops are films, and the log still names their hash.
const MaxRecording = 8 << 20

// Build returns the seal, which still has to be signed, and the other lines.
func Build(src *Source, task string) (*Seal, []byte, error) {
	led, st := src.Ledger, src.Ledger.State()
	it := led.Get(trust.KTask, task)
	if it == nil {
		return nil, nil, fmt.Errorf("there is no task %q", task)
	}
	t, err := trust.Decode[trust.Task](it.Env)
	if err != nil {
		return nil, nil, err
	}
	seal := &Seal{Format: 1, Net: st.Net, Task: task, Node: src.Self.ID, Created: time.Now().UTC(), Logs: map[string]*Log{}}

	type found struct {
		ev  audit.Event
		env *trust.Envelope
	}
	var events []found
	nodes, requests, epochs, sessions := map[string]bool{t.Node: true, src.Self.ID: true}, map[string]bool{}, map[string]bool{}, map[string]*audit.Event{}
	var order []string
	allEpochs := false
	emitters := make([]string, 0, len(src.Logs))
	for id := range src.Logs {
		emitters = append(emitters, id)
	}
	slices.Sort(emitters)
	for _, id := range emitters {
		n := st.Nodes[id]
		if n == nil || n.Kind != "gateway" {
			continue
		}
		evs, err := audit.Verify(st.Net, n, src.Logs[id])
		if err != nil {
			return nil, nil, fmt.Errorf("the log of %s is damaged, run lockdown audit verify: %w", n.Name, err)
		}
		mine := func(e *audit.Event) bool { return e.Task == task || e.Session != "" && sessions[e.Session] != nil }
		first := -1
		if src.Whole {
			// One event from before the task shows that none is missing at the start.
			for first = 0; first+1 < len(evs) && evs[first+1].Time.Before(t.Created); first++ {
			}
		}
		for i := range evs {
			e := &evs[i]
			if e.Task == task && e.Session != "" && sessions[e.Session] == nil {
				sessions[e.Session] = e
				order = append(order, e.Session)
			}
			if !mine(e) {
				if src.Whole && i >= first {
					events = append(events, found{*e, src.Logs[id][i]})
				}
				continue
			}
			if first < 0 {
				first = i
			}
			if e.Type == "session.end" {
				sessions[e.Session] = e
			}
			nodes[e.Node], nodes[id] = true, true
			if r := e.Detail["request"]; r != "" {
				requests[r] = true
			}
			if p := e.Detail["policy"]; p != "" {
				epochs[p] = true
			} else if strings.HasSuffix(e.Type, ".request") {
				allEpochs = true // written by an older gateway
			}
			events = append(events, found{*e, src.Logs[id][i]})
		}
		if first >= 0 && len(evs) > 0 {
			nodes[id] = true
			seal.Logs[id] = &Log{Seq: int64(len(evs)), Hash: src.Logs[id][len(evs)-1].Hash(), Whole: src.Whole}
		}
	}
	for _, n := range st.Nodes { // the agent, also when it did nothing
		if n.Kind == "agent" && n.Name == t.Agent && strings.EqualFold(n.User, st.Nodes[t.Node].User) {
			nodes[n.ID] = true
		}
	}

	var out bytes.Buffer
	add := func(l *Line) {
		b, _ := json.Marshal(l)
		out.Write(append(b, '\n'))
	}
	statement := func(e *trust.Envelope) { add(&Line{Type: "statement", Env: e}) }

	// Approvals decide which people belong in the file.
	var approvals, asked []*trust.Envelope
	for _, x := range led.All(trust.KApproval) {
		ap, err := trust.Decode[trust.Approval](x.Env)
		if err != nil || !slices.ContainsFunc(ap.Steps(), func(s trust.PlanStep) bool { return requests[s.Request] }) {
			continue
		}
		approvals = append(approvals, x.Env)
		if ap.Node != "" {
			nodes[ap.Node] = true
		}
		for _, s := range ap.Steps() {
			requests[s.Request] = true
		}
	}
	for _, x := range led.All(trust.KRequest) {
		if r, err := trust.Decode[trust.Request](x.Env); err == nil && requests[r.ID] {
			asked = append(asked, x.Env)
			if r.Via != "" {
				nodes[r.Via] = true
			}
		}
	}

	for _, k := range []string{trust.KGenesis, trust.KAuthority} {
		for _, x := range led.All(k) {
			statement(x.Env)
		}
	}
	newest := ""
	if st.Policy != nil {
		newest = fmt.Sprint(st.Policy.Epoch)
	}
	for _, x := range led.All(trust.KPolicy) {
		var d policy.Doc
		if json.Unmarshal(x.Env.Payload, &d) == nil && (allEpochs || epochs[fmt.Sprint(d.Epoch)] || len(epochs) == 0 && fmt.Sprint(d.Epoch) == newest) {
			statement(x.Env)
		}
	}
	tokens, people := map[string]bool{}, map[string]bool{}
	var devices []*trust.Envelope
	for _, x := range led.All(trust.KNode) {
		if n, err := trust.Decode[trust.Node](x.Env); err == nil && nodes[n.ID] {
			devices = append(devices, x.Env)
			tokens[n.Delegation], people[strings.ToLower(n.User)] = true, true
		}
	}
	for _, x := range led.All(trust.KDelegation) {
		if d, err := trust.Decode[trust.Delegation](x.Env); err == nil && tokens[d.ID] {
			statement(x.Env)
		}
	}
	for _, e := range devices {
		statement(e)
	}
	statement(it.Env)
	for _, e := range slices.Concat(asked, approvals) {
		statement(e)
	}
	for _, x := range led.All(trust.KRevoke) {
		r, err := trust.Decode[trust.Revocation](x.Env)
		if err != nil {
			continue
		}
		if r.Kind == "task" && r.Target == task || r.Kind == "node" && nodes[r.Target] || r.Kind == "agent" && r.Target == t.Agent ||
			r.Kind == "user" && people[strings.ToLower(r.Target)] || r.Kind == "delegation" && tokens[r.Target] ||
			r.Kind == "approval" && slices.ContainsFunc(approvals, func(e *trust.Envelope) bool { id, _ := trust.ItemID(e); return id == r.Target }) {
			statement(x.Env)
		}
	}
	for _, x := range events {
		add(&Line{Type: "event", Env: x.env})
	}
	for _, id := range order {
		e := sessions[id]
		switch {
		case e.Type != "session.end":
			seal.Missing = append(seal.Missing, "session "+id+" has no end in the log yet")
			continue
		case e.Detail["recording_chunks"] == "": // raw TCP isn't recorded
			continue
		}
		err := errors.New("made without the key of an auditor")
		var b []byte
		if src.Recording != nil {
			b, err = src.Recording(id)
		}
		if err == nil && len(b) > MaxRecording {
			err = fmt.Errorf("larger than %d MB, see lockdown replay", MaxRecording>>20)
		}
		if err != nil {
			seal.Missing = append(seal.Missing, "recording "+id+": "+err.Error())
			continue
		}
		add(&Line{Type: "recording", Session: id, Content: string(b)})
	}
	h := sha256.Sum256(out.Bytes())
	seal.SHA256 = hex.EncodeToString(h[:])
	return seal, out.Bytes(), nil
}
