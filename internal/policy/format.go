package policy

import (
	"encoding/json"
	"fmt"
)

// Format counts the forms a policy can have. It grows by one with each version
// that adds something to Doc, or that gives something there a new meaning.
// Nodes say in their presence which one they can read. Version 0.1.1 and older
// say nothing and count as 1. Format 5 added nothing here, it says that a
// gateway knows the limits of tasks (trust.NeedsTaskLimits). Format 6 has the
// accepted tools of MCP servers, format 7 secrets that stay in another manager,
// format 8 those in an Azure Key Vault.
const Format = 8

// since says which parts of a policy need a newer format than 1. A part is a
// field, or a field and its value: "resources.type=mssql". A test fails when a
// new field isn't here. Fields need omitempty, or every policy would seem to use them.
var since = map[string]int{
	"needs":             2,
	"recordings":        3,
	"directory":         3,
	"agent_hosts":       4,
	"log_readers":       3,
	"oidc.groups":       3,
	"oidc.groups_age":   3,
	"oidc.groups_claim": 3,
	"resources.tools":   6,
	"stores":            7,
	"secrets.from":      7,
	"stores.type=azure": 8,
	"stores.tenant":     8,
	"stores.client":     8,
	"stores.authority":  8,
}

// Needed returns the lowest format that can express the document, and what in
// it is the reason.
func (d *Doc) Needed() (format int, why string) {
	b, _ := json.Marshal(d)
	var v any
	json.Unmarshal(b, &v)
	format = 1
	see := func(p string) {
		if n := since[p]; n > format && p != "needs" {
			format, why = n, p
		}
	}
	var walk func(p string, v any)
	walk = func(p string, v any) {
		switch v := v.(type) {
		case map[string]any:
			for k, x := range v {
				q := k
				if p == "resources.profiles" || p == "resources.tools" {
					q = p // the keys are names here
				} else if p != "" {
					q = p + "." + k
				}
				see(q)
				walk(q, x)
			}
		case []any:
			for _, x := range v {
				walk(p, x)
			}
		default:
			see(fmt.Sprint(p, "=", v))
		}
	}
	walk("", v)
	return format, why
}
