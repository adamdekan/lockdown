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
		"other type":         {`type: vault`, `type: other`, "type must be"},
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

func TestAzureStores(t *testing.T) {
	const ok = `
stores:
  - {name: kv, type: azure, address: "https://corp.vault.azure.net", gateway: "tag:gw", tenant: 11111111-2222-3333-4444-555555555555, client: aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}
secrets:
  - {name: db, kind: postgres, gateway: "tag:gw", from: {store: kv, path: db-orders, user: app}}
cedar: ""
`
	for name, x := range map[string][3]string{
		"as it is":           {"", "", ""},
		"government cloud":   {`vault.azure.net`, `vault.usgovcloudapi.net`, ""},
		"another address":    {`corp.vault.azure.net`, `vault.example.internal`, "authority must"},
		"authority no TLS":   {`gateway: "tag:gw", tenant`, `gateway: "tag:gw", authority: "http://login.example", tenant`, "authority must"},
		"no tenant":          {`tenant: 11111111-2222-3333-4444-555555555555, `, ``, "tenant must"},
		"a path as client":   {`client: aaaaaaaa`, `client: ../aaaaaaaa`, "client must"},
		"managed":            {`tenant: 11111111-2222-3333-4444-555555555555`, `auth: managed`, ""},
		"managed and tenant": {`tenant: `, `auth: managed, tenant: `, "needs no tenant"},
		"a role":             {`gateway: "tag:gw", tenant`, `gateway: "tag:gw", role: x, tenant`, "for type vault"},
		"name of the server": {`gateway: "tag:gw", tenant`, `gateway: "tag:gw", tls: {server_name: x}, tenant`, "server_name"},
		"a mount":            {`path: db-orders`, `mount: x, path: db-orders`, "from.mount"},
		"up the tree":        {`path: db-orders`, `path: "../keys/x"`, "name of the secret"},
		"no user name":       {`, user: app`, ``, "from.user"},
		"a JSON object":      {`user: app`, `names: {password: pw}`, ""},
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
			if n, _ := d.Needed(); n != 8 {
				t.Error(name, n)
			}
		}
		if name == "government cloud" && (d.Stores[0].Audience() != "https://vault.usgovcloudapi.net" || d.Stores[0].Authority != "https://login.microsoftonline.us") {
			t.Error(d.Stores[0])
		}
	}
}
