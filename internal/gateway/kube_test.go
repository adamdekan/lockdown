package gateway

import (
	"net/url"
	"testing"
)

func TestParseKube(t *testing.T) {
	for _, c := range []struct{ method, uri, body, action, verb, ns, kind, object string }{
		{"GET", "/api", "", "", "", "", "", ""},
		{"GET", "/apis/apps/v1", "", "", "", "", "", ""},
		{"GET", "/openapi/v3/apis/apps/v1", "", "", "", "", "", ""},
		{"POST", "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", "{}", "", "", "", "", ""},
		{"POST", "/apis/authorization.k8s.io/v1/subjectaccessreviews", "{}", "k8s:write", "create", "", "subjectaccessreviews", ""},
		{"GET", "/api/v1/namespaces/shop/pods?limit=500", "", "k8s:read", "list", "shop", "pods", ""},
		{"GET", "/api/v1/pods?watch=true", "", "k8s:read", "watch", "", "pods", ""},
		{"GET", "/api/v1/pods?watch", "", "k8s:read", "watch", "", "pods", ""},
		{"GET", "/api/v1/namespaces/shop", "", "k8s:read", "get", "shop", "namespaces", "shop"},
		{"PUT", "/api/v1/namespaces/shop/finalize", "", "k8s:write", "update", "shop", "namespaces/finalize", "shop"},
		{"GET", "/api/v1/namespaces/shop/pods/web/log", "", "k8s:read", "get", "shop", "pods/log", "web"},
		{"GET", "/api/v1/namespaces/shop/pods/web/exec?command=id", "", "k8s:exec", "get", "shop", "pods/exec", "web"},
		{"POST", "/api/v1/namespaces/shop/pods/web/attach", "", "k8s:exec", "create", "shop", "pods/attach", "web"},
		{"GET", "/api/v1/nodes/n1/proxy/exec/shop/web/web", "", "k8s:connect", "get", "", "nodes/proxy", "n1"},
		{"GET", "/api/v1/secrets", "", "k8s:secrets", "list", "", "secrets", ""},
		{"PATCH", "/api/v1/namespaces/shop/secrets/key", "{}", "k8s:secrets", "patch", "shop", "secrets", "key"},
		{"POST", "/api/v1/namespaces/shop/serviceaccounts/default/token", "{}", "k8s:secrets", "create", "shop", "serviceaccounts/token", "default"},
		{"POST", "/apis/apps/v1/namespaces/shop/deployments", `{"metadata":{"name":"web"}}`, "k8s:write", "create", "shop", "deployments", "web"},
		{"DELETE", "/api/v1/namespaces/shop/pods", "", "k8s:write", "deletecollection", "shop", "pods", ""},
		{"GET", "/metrics", "", "k8s:read", "get", "", "server", "/metrics"},
	} {
		u, _ := url.Parse(c.uri)
		k, err := parseKube(c.method, u, []byte(c.body))
		if want := (kubeCall{c.action, c.verb, c.ns, c.kind, c.object, false}); err != nil || k != want {
			t.Errorf("%s %s: %+v %v", c.method, c.uri, k, err)
		}
	}
	for _, x := range [][2]string{{"GET", "/api/v1/watch/secrets"}, {"GET", "/api/v1/proxy/nodes/n1"}, {"POST", "/logs/x"}, {"OPTIONS", "/api/v1/pods"}} {
		u, _ := url.Parse(x[1])
		if k, err := parseKube(x[0], u, nil); err == nil {
			t.Errorf("%s %s: %+v", x[0], x[1], k)
		}
	}
}

func FuzzParseKube(f *testing.F) {
	f.Add("GET", "/api/v1/namespaces/a/pods/b/exec")
	f.Fuzz(func(t *testing.T, m, p string) { parseKube(m, &url.URL{Path: p}, nil) })
}
