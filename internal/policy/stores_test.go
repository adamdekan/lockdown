package policy

import (
	"strings"
	"testing"
	"time"
)

func TestStores(t *testing.T) {
	const ok = `
stores:
  - {name: bao, type: vault, address: "https://bao.example.internal:8200", gateway: "tag:gw"}
secrets:
  - {name: api, kind: token, gateway: "tag:gw", from: {store: bao, mount: secret, path: "apps/tickets", names: {token: value}}}
cedar: ""
`
	for name, x := range map[string][3]string{
		"as it is":           {"", "", ""},
		"no TLS":             {`"https://bao`, `"http://bao`, "https"},
		"TLS off":            {`:8200", `, `:8200", tls: {mode: "off"}, `, "can't be off"},
		"a path":             {`:8200"`, `:8200/v1"`, "without a path"},
		"a password in it":   {`https://bao`, `https://a:b@bao`, "without a path"},
		"other type":         {`type: vault`, `type: azure`, "type must be"},
		"unknown store":      {`store: bao`, `store: no`, "not declared"},
		"other gateway":      {`kind: token, gateway: "tag:gw"`, `kind: token, gateway: "tag:x"`, "another gateway"},
		"up the tree":        {`apps/tickets`, `apps/../root`, "mount and path"},
		"a pattern":          {`apps/tickets`, `apps/*`, "mount and path"},
		"a query":            {`apps/tickets`, `apps/tickets?x=1`, "mount and path"},
		"name of other kind": {`token: value`, `password: value`, "from.names"},
		"rotation":           {`kind: token, `, `kind: postgres, rotate_every: 24h, `, "Rotate it there"},
		"user for a token":   {`path: "apps`, `user: x, path: "apps`, "from.user"},
		"twice":              {"secrets:", `  - {name: bao, type: vault, address: "https://b", gateway: "tag:gw"}` + "\nsecrets:", "duplicate"},
	} {
		d, err := ParseYAML([]byte(strings.Replace(ok, x[0], x[1], 1)))
		if err == nil {
			d.OfflineMax = Duration(time.Hour)
			err = d.Normalize()
		}
		if x[2] == "" && err != nil || x[2] != "" && (err == nil || !strings.Contains(err.Error(), x[2])) {
			t.Error(name, err)
		}
		if x[2] == "" {
			if n, _ := d.Needed(); n != 7 || d.Stores[0].Auth != "lockdown" || d.Secrets[0].From.KV != 2 {
				t.Error(name, n)
			}
		}
	}
}
