package policy

import "testing"

func TestNegativeLimitsAreRefused(t *testing.T) {
	doc := func(f func(*Doc, *Resource)) error {
		r := &Resource{Name: "api", Type: "tcp", Gateway: "tag:gw", Port: 1}
		d := &Doc{Resources: []*Resource{r}}
		f(d, r)
		return d.Normalize()
	}
	if err := doc(func(*Doc, *Resource) {}); err != nil {
		t.Fatal(err)
	}
	for i, f := range []func(*Doc, *Resource){
		func(_ *Doc, r *Resource) { r.Approval.Count = -1 },
		func(_ *Doc, r *Resource) { r.Approval.MaxWindow = -1 },
		func(_ *Doc, r *Resource) { r.Limits.Rows = -1 },
		func(_ *Doc, r *Resource) { r.Limits.PerMinute = -1 },
		func(_ *Doc, r *Resource) { r.Limits.MaxSession = -1 },
		func(d *Doc, _ *Resource) { d.OfflineMax = -1 },
	} {
		if doc(f) == nil {
			t.Error(i)
		}
	}
}
