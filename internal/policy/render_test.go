package policy

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// The console shows the policy as YAML and takes it back. Nothing may get lost.
func TestYAMLRoundTrip(t *testing.T) {
	b, err := os.ReadFile("../../deploy/policy.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for name, y := range map[string]string{"small": good, "example": string(b)} {
		d, err := ParseYAML([]byte(y))
		if err != nil {
			t.Fatal(name, err)
		}
		if err := d.Normalize(); err != nil {
			t.Fatal(name, err)
		}
		text, err := ToYAML(d)
		if err != nil {
			t.Fatal(name, err)
		}
		e, err := ParseYAML(text)
		if err != nil {
			t.Fatalf("%s: %v\n%s", name, err, text)
		}
		if err := e.Normalize(); err != nil {
			t.Fatal(name, err)
		}
		a, _ := json.Marshal(d)
		c, _ := json.Marshal(e)
		if string(a) != string(c) {
			t.Errorf("%s changed:\n%s\n%s", name, a, c)
		}
	}
}

func TestRules(t *testing.T) {
	text := `// Zugang für alle; wirklich
@id("a;b") permit (principal, action, resource) when { context.path like "/ü;*" };
forbid (principal, action, resource); // end
`
	r, err := Rules(text)
	if err != nil || len(r) != 2 {
		t.Fatal(len(r), err)
	}
	if r[0].ID != "a;b" || r[0].Effect != "permit" || r[1].ID != "policy1" || r[1].Effect != "forbid" {
		t.Errorf("%+v", r)
	}
	if !strings.HasSuffix(text[r[0].Start:r[0].End], "};") {
		t.Errorf("wrong offsets: %q", text[r[0].Start:r[0].End])
	}
	if _, err := Rules("permit (principal"); err == nil {
		t.Error("an unfinished rule was accepted")
	}
}
