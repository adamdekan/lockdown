package policy

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

// first is everything version 0.1.1 knew. Never add to it: what is new belongs
// into the map since, or old gateways would miss it.
const first = `auditors auditors.recipient auditors.user cedar control created dns dns.split dns.upstreams epoch groups oidc oidc.ca oidc.claim oidc.client_id
oidc.issuer oidc.max_age oidc.redirect_port offline_max phones phones.ca phones.gateway phones.host relays relays.stun relays.url resources resources.approval
resources.approval.by resources.approval.count resources.approval.max_window resources.approval.no_sponsor resources.approval.per_request resources.approval.security_key
resources.database resources.gateway resources.host_key resources.inject resources.inject.format resources.inject.header resources.limits resources.limits.max_session
resources.limits.per_minute resources.limits.rows resources.logins resources.name resources.port resources.profiles resources.profiles.grants resources.secret resources.tags
resources.tls resources.tls.ca resources.tls.mode resources.tls.server_name resources.type resources.upstream resources.vip4 resources.vip6 routes routes.cidr routes.name
routes.tags routes.via secrets secrets.gateway secrets.kind secrets.name secrets.resource secrets.rotate_every secrets.tags security_keys security_keys.id security_keys.key
security_keys.name security_keys.phone security_keys.user tests tests.action tests.as tests.expect tests.resource tests.tags tests.with`

func TestNewFieldsAreRegistered(t *testing.T) {
	known := strings.Fields(first)
	var walk func(p string, x reflect.Type)
	walk = func(p string, x reflect.Type) {
		for x.Kind() == reflect.Pointer || x.Kind() == reflect.Slice || x.Kind() == reflect.Map {
			x = x.Elem()
		}
		if x.Kind() != reflect.Struct || !strings.HasSuffix(x.PkgPath(), "/policy") {
			return
		}
		for i := range x.NumField() {
			f := x.Field(i)
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			q := strings.TrimPrefix(p+"."+name, ".")
			n := since[q]
			if n == 0 && !slices.Contains(known, q) {
				t.Errorf("%s is new: raise Format and add it to since", q)
			}
			if n != 0 && slices.Contains(known, q) || n > Format {
				t.Errorf("%s: format %d is wrong", q, n)
			}
			if n == 0 { // inside something new everything is new
				walk(q, f.Type)
			}
		}
	}
	walk("", reflect.TypeFor[Doc]())
}

func TestNeeded(t *testing.T) {
	since["resources.type=later"], since["dns.upstreams"] = Format+1, 5
	defer delete(since, "resources.type=later")
	defer delete(since, "dns.upstreams")
	d := &Doc{Resources: []*Resource{{Name: "a", Type: "ssh"}}}
	if n, _ := d.Needed(); n != 1 {
		t.Error("an old document needs ", n)
	}
	d.DNS.Upstreams = []string{"x"}
	if n, _ := d.Needed(); n != 5 {
		t.Error("new field: ", n)
	}
	d.Resources = append(d.Resources, &Resource{Name: "b", Type: "later"})
	if n, why := d.Needed(); n != Format+1 || why != "resources.type=later" {
		t.Error("new value: ", n, why)
	}
	d = &Doc{Needs: Format + 1}
	if d.Normalize() == nil {
		t.Error("a document that names a later format is accepted")
	}
}

func TestAcceptedTools(t *testing.T) {
	good := "sha256:" + strings.Repeat("a", 64)
	for i, x := range []struct {
		r  Resource
		ok bool
	}{
		{Resource{Type: "mcp", Upstream: "https://x/mcp", Tools: map[string]string{"search": good}}, true},
		{Resource{Type: "mcp", Upstream: "https://x/", Tools: map[string]string{"search": good}}, true},
		{Resource{Type: "mcp", Upstream: "https://x", Tools: map[string]string{"search": good}}, false},
		{Resource{Type: "mcp", Upstream: "https://x/mcp", Tools: map[string]string{}}, false}, // would turn the check off
		{Resource{Type: "mcp", Upstream: "https://x/mcp", Tools: map[string]string{"search": "yes"}}, false},
		{Resource{Type: "http", Upstream: "https://x/mcp", Tools: map[string]string{"search": good}}, false},
	} {
		if err := x.r.checkTools(); (err == nil) != x.ok {
			t.Error(i, err)
		}
	}
	d := &Doc{Resources: []*Resource{{Name: "a", Type: "mcp", Tools: map[string]string{"limits": good}}}}
	if n, why := d.Needed(); n != 6 || why != "resources.tools" {
		t.Error(n, why)
	}
}
