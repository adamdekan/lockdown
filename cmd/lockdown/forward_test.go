package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/adamdekan/lockdown/internal/audit"
)

func TestSentinel(t *testing.T) {
	tokens, refuse := 0, true
	var rows []map[string]any
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token") {
			r.ParseForm()
			if r.URL.Path != "/tenant/oauth2/v2.0/token" || r.Form.Get("client_secret") != "synthetic" || r.Form.Get("scope") != "https://monitor.azure.com/.default" {
				t.Error("token request:", r.URL.Path, r.Form)
			}
			tokens++
			io.WriteString(w, `{"access_token":"t1","expires_in":3599}`)
			return
		}
		if r.Header.Get("Authorization") != "Bearer t1" {
			t.Error("not signed in")
		}
		if refuse {
			refuse = false
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if err := json.NewDecoder(r.Body).Decode(&rows); err != nil {
			t.Error(err)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer s.Close()
	defer func(old string) { entraLogin = old }(entraLogin)
	entraLogin = s.URL
	x := &target{kind: "sentinel", url: s.URL + "/dataCollectionRules/dcr-1/streams/Custom-Lockdown_CL?api-version=2023-01-01", tenant: "tenant", client: "app",
		key: func() (string, error) { return "synthetic", nil }, hc: s.Client()}
	evs := []logEvent{{ID: "n/1", EmitterName: "gw1", Event: audit.Event{Emitter: "n", Seq: 1, Time: time.Now(), Type: "session.request", Outcome: "deny", Detail: map[string]string{"a": "b"}}}}
	if x.send(context.Background(), evs) == nil {
		t.Fatal("a refusal counts as delivered")
	}
	if err := x.send(context.Background(), evs); err != nil || tokens != 2 {
		t.Fatal("no new token after a refusal", err, tokens)
	}
	// The columns are those of the table in the template.
	b, err := os.ReadFile("../../deploy/siem/sentinel.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Resources []struct {
			Properties struct {
				Schema struct{ Columns []struct{ Name string } }
			}
		}
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	cols := doc.Resources[0].Properties.Schema.Columns
	for _, c := range cols {
		if _, ok := rows[0][c.Name]; !ok {
			t.Error("not sent:", c.Name)
		}
	}
	if len(cols) != len(rows[0]) {
		t.Error("the template and the forwarder differ:", len(cols), len(rows[0]))
	}
}

func TestForwardNeedsTLS(t *testing.T) {
	k := filepath.Join(t.TempDir(), "k")
	os.WriteFile(k, []byte("synthetic"), 0o600)
	for _, a := range [][2]string{{"splunk", "http://siem.example/"}, {"json", "ftp://siem.example"}, {"other", "https://siem.example"}} {
		if forwardLog(context.Background(), t.TempDir(), a[0], a[1], k, "", "", "", "", true) == nil {
			t.Error("accepted", a)
		}
	}
}

func TestSIEMFilesAreCurrent(t *testing.T) {
	if exec.Command("python3", "-c", "import yaml").Run() != nil {
		t.Skip("needs python3 with yaml")
	}
	if b, err := exec.Command("python3", "../../scripts/siem.py", "--check").CombinedOutput(); err != nil {
		t.Error(string(b))
	}
}
