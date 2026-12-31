package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adamdekan/lockdown/internal/policy"
)

const oneTool = `{"name":"search","description":"finds tickets","inputSchema":{"type":"object","properties":{"n":{"maximum":1.0}}}}`

func rpc(w http.ResponseWriter, id any, result string) {
	b, _ := json.Marshal(id)
	fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":%s}`, b, result)
}

func ask(t *testing.T, h func(w http.ResponseWriter, r *http.Request, m map[string]any)) ([]json.RawMessage, error) {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m := map[string]any{}
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &m)
		h(w, r, m)
	}))
	defer s.Close()
	return (&mcpClient{url: s.URL + "/mcp", head: http.Header{}, http: s.Client(), red: redactor{values: []string{"hunter22"}}}).tools(context.Background())
}

func TestToolsWithoutSessions(t *testing.T) {
	out, err := ask(t, func(w http.ResponseWriter, r *http.Request, m map[string]any) {
		p, _ := m["params"].(map[string]any)
		meta, _ := p["_meta"].(map[string]any)
		if r.Header.Get("Mcp-Protocol-Version") != "2026-07-28" || r.Header.Get("Mcp-Method") != "tools/list" || meta["io.modelcontextprotocol/protocolVersion"] != "2026-07-28" || meta["io.modelcontextprotocol/clientCapabilities"] == nil {
			http.Error(w, "bad request", 400)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		fmt.Fprint(w, ": hello\r\n\r\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\"}\r\n\r\nevent: message\r\ndata: ")
		if p["cursor"] == nil {
			rpc(w, m["id"], `{"tools":[`+oneTool+`],"nextCursor":"2"}`)
		} else {
			rpc(w, m["id"], `{"tools":[{"name":"other","description":"key hunter22"}]}`)
		}
		if p["cursor"] == nil {
			fmt.Fprint(w, "\r\n\r\n")
		} // the last answer ends without an empty line
	})
	if err != nil || len(out) != 2 {
		t.Fatal(out, err)
	}
	if strings.Contains(string(out[1]), "hunter22") {
		t.Error("the credential is shown in a definition")
	}
}

func TestToolsOfAnOlderServer(t *testing.T) {
	var steps []string
	out, err := ask(t, func(w http.ResponseWriter, r *http.Request, m map[string]any) {
		w.Header().Set("Content-Type", "application/json")
		steps = append(steps, fmt.Sprint(r.Method, " ", m["method"]))
		switch {
		case m["method"] == "initialize":
			w.Header().Set("Mcp-Session-Id", "abc")
			rpc(w, m["id"], `{"protocolVersion":"2025-06-18","capabilities":{}}`)
		case r.Header.Get("Mcp-Session-Id") != "abc" || r.Header.Get("Mcp-Protocol-Version") != "2025-06-18":
			http.Error(w, "no session", 400)
		case m["method"] == "tools/list":
			rpc(w, m["id"], `{"tools":[`+oneTool+`]}`)
		default:
			w.WriteHeader(202)
		}
	})
	if err != nil || len(out) != 1 {
		t.Fatal(out, err)
	}
	if got := strings.Join(steps, ","); got != "POST tools/list,POST initialize,POST notifications/initialized,POST tools/list,DELETE <nil>" {
		t.Error(got)
	}
}

func TestToolsThatCannotBeRead(t *testing.T) {
	for name, h := range map[string]func(http.ResponseWriter, any){
		"endless": func(w http.ResponseWriter, id any) { rpc(w, id, `{"tools":[],"nextCursor":"again"}`) },
		"too big": func(w http.ResponseWriter, id any) {
			rpc(w, id, `{"tools":[{"name":"`+strings.Repeat("x", maxToolBytes)+`"}]}`)
		},
		"no list":     func(w http.ResponseWriter, id any) { rpc(w, id, `{}`) },
		"other id":    func(w http.ResponseWriter, _ any) { rpc(w, 999, `{"tools":[]}`) },
		"redirection": func(w http.ResponseWriter, _ any) { w.Header().Set("Location", "/x"); w.WriteHeader(404) },
	} {
		if out, err := ask(t, func(w http.ResponseWriter, r *http.Request, m map[string]any) {
			w.Header().Set("Content-Type", "application/json")
			h(w, m["id"])
		}); err == nil {
			t.Error(name, "was accepted: ", len(out))
		}
	}
}

func TestToolDigest(t *testing.T) {
	_, _, a, err := policy.CleanTool([]byte(oneTool))
	if err != nil {
		t.Fatal(err)
	}
	same := `{ "inputSchema":{"properties":{"n":{"maximum":1.0}},"type":"object"}, "description":"finds tickets","name":"search"}`
	if _, _, b, _ := policy.CleanTool([]byte(same)); a != b {
		t.Error("the order of keys counts")
	}
	for _, x := range [][2]string{{"finds tickets", "finds tickets."}, {`"n"`, `"m"`}, {"1.0", "2"}, {`"name":"search"`, `"name":"search","_meta":{"x":1}`}, {"tickets", "tickets\u200b"}} {
		if _, _, b, _ := policy.CleanTool([]byte(strings.Replace(oneTool, x[0], x[1], 1))); a == b {
			t.Errorf("%q instead of %q isn't noticed", x[1], x[0])
		}
	}
	for _, bad := range []string{`{}`, `[]`, `{"name":""}`, `{"name":"a b"}`, `{"name":"a\nb"}`} {
		if _, _, _, err := policy.CleanTool([]byte(bad)); err == nil {
			t.Error("accepted ", bad)
		}
	}
}

func TestOtherSpellingsOfToolCalls(t *testing.T) {
	for _, m := range []string{"Tools/Call", "tools/call ", "TOOLS/LIST", "tools/li\u017ft"} {
		b, _ := json.Marshal(map[string]any{"method": m, "params": map[string]any{"name": "x"}})
		if _, err := mcpAccess(&Access{}, &policy.Resource{}, httptest.NewRequest("POST", "/mcp", nil), b); err == nil {
			t.Errorf("%q would reach the server", m)
		}
	}
}
