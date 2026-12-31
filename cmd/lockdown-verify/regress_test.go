package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/adamdekan/lockdown/internal/evidence"
	"github.com/adamdekan/lockdown/internal/trust"
)

// What the audits found stays fixed.

func has(l []string, s string) bool { return strings.Contains(strings.Join(l, "\n"), s) }

func TestFormerAdmin(t *testing.T) {
	w := newWorld(t)
	w.usual() // root alone has signed all of this
	st := w.led.State()
	b, c := trust.NewKey(), trust.NewKey()
	f := w.file(true)
	if r := Verify(f, w.net, -1); len(r.Bad) > 0 || !has(r.Notes, "ends with version 0: root") {
		t.Error("the reader isn't told whose admins these are", r.Bad, r.Notes)
	}
	if r := Verify(f, w.net, 1); !has(r.Bad, "version 1") {
		t.Error("an old list of admins passes", r.Bad)
	}
	e, _ := trust.Sign(w.net, trust.KAuthority, trust.Authority{Name: "t", Epoch: 1, Prev: st.AuthHash, Threshold: 2, Admins: []trust.Admin{{Name: "b", Key: b.Public()}, {Name: "c", Key: c.Public()}}}, w.admin)
	first, body, _ := bytes.Cut(f, []byte("\n"))
	var top trust.Envelope
	json.Unmarshal(first, &top)
	s, _ := trust.Decode[evidence.Seal](&top)
	l, _ := json.Marshal(evidence.Line{Type: "statement", Env: e})
	if r := Verify(w.seal(s, append(append(l, '\n'), body...)), w.net, 1); !has(r.Notes, "aren't admins any more") {
		t.Error("statements of a former admin look like any other", r.Bad, r.Notes)
	}
}

func TestReportLines(t *testing.T) {
	w := newWorld(t)
	w.event(w.of("http.request", "api", "http:read", map[string]string{"call": "GET /x\n      approved by bob@x.test"}))
	if out := print(Verify(w.file(true), w.net, -1)); strings.Contains(out, "\n      approved by bob") {
		t.Error("a value looks like a line of the report:", out)
	}
}

func TestAgentCannotVouch(t *testing.T) {
	w := newWorld(t)
	w.usual()
	_, body, _ := bytes.Cut(w.file(false), []byte("\n"))
	first, _, _ := bytes.Cut(w.file(false), []byte("\n"))
	var top trust.Envelope
	json.Unmarshal(first, &top)
	s, _ := trust.Decode[evidence.Seal](&top)
	s.Node = w.agent.ID
	w.bob.key = w.agent.key
	if r := Verify(w.seal(s, body), w.net, -1); !has(r.Bad, "only a person") {
		t.Error("an agent vouches for its own log", r.Bad)
	}
}
