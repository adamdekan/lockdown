package policy

import (
	"strings"
	"testing"
)

const good = `
groups: {sre: [a@x.test]}
auditors: [{user: a@x.test, recipient: r}]
secrets: [{name: s, kind: token, gateway: "tag:gw"}]
resources:
  - {name: api, type: http, gateway: "tag:gw", upstream: "https://api.test", secret: s, inject: {header: Authorization, format: "Bearer {{secret}}"}}
cedar: |
  permit (principal in Group::"sre", action == Action::"http:read", resource == Resource::"api");
tests:
  - {as: a@x.test, action: "http:read", resource: api, expect: allow}
  - {as: b@x.test, action: "http:read", resource: api, expect: deny}
`

func load(y string) error {
	d, err := ParseYAML([]byte(y))
	if err != nil {
		return err
	}
	if err := d.Normalize(); err != nil {
		return err
	}
	e, err := Compile(d)
	if err != nil {
		return err
	}
	return e.RunTests()
}

func TestPolicyDocument(t *testing.T) {
	if err := load(good); err != nil {
		t.Fatal(err)
	}
	for name, r := range map[string][2]string{
		"typo in a field":            {"auditors:", "auditor:"},
		"nobody can read recordings": {"auditors: [{user: a@x.test, recipient: r}]", ""},
		"broken rule":                {"permit (", "permit ((("},
		"failing test":               {"expect: deny", "expect: allow"},
		"unknown secret":             {"secret: s", "secret: nope"},
		"unknown secret kind":        {"kind: token", "kind: magic"},
		"gateway is not a tag": {`resources:
  - {name: api, type: http, gateway: "tag:gw"`, `resources:
  - {name: api, type: http, gateway: gw`},
		"unknown type": {"type: http", "type: telepathy"},
	} {
		y := strings.Replace(good, r[0], r[1], 1)
		if y == good {
			t.Fatalf("%s: the test changes nothing", name)
		}
		if err := load(y); err == nil {
			t.Errorf("%s: accepted", name)
		} else {
			t.Logf("%s: %v", name, err)
		}
	}
}
