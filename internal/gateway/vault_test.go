package gateway

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
)

func seal(t *testing.T, id *age.HybridIdentity, version int64, state, pw string, more ...string) *trust.Secret {
	t.Helper()
	st := &trust.State{Authority: &trust.Authority{Admins: []trust.Admin{{Key: "k", Recipient: id.Recipient().String()}}}}
	val := func(pw string) map[string]string { return map[string]string{"username": "root", "password": pw} }
	var un []map[string]string
	for _, m := range more {
		un = append(un, val(m))
	}
	e, err := SealSecret(st, &policy.Secret{Name: "db"}, version, state, val(pw), un, "k", trust.NewKey())
	if err != nil {
		t.Fatal(err)
	}
	s, err := trust.Decode[trust.Secret](e)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestRotationThatWasCutOff(t *testing.T) {
	id, _ := age.GenerateHybridIdentity()
	other, _ := age.GenerateHybridIdentity()
	for name, x := range map[string]struct {
		newestFirst []*trust.Secret
		want        map[string]string
		unsettled   bool
	}{
		"finished": {[]*trust.Secret{seal(t, id, 3, "active", "new"), seal(t, id, 2, "pending", "new"), seal(t, id, 1, "active", "old")},
			map[string]string{"username": "root", "password": "new"}, false},
		"one": {[]*trust.Secret{seal(t, id, 2, "pending", "new"), seal(t, id, 1, "active", "old")},
			map[string]string{"username": "root", "password": "old", "password_unconfirmed": "new", "warning": Unconfirmed}, true},
		// The second attempt began from the value of the first, so all three count.
		"twice": {[]*trust.Secret{seal(t, id, 3, "pending", "newer"), seal(t, id, 2, "pending", "new"), seal(t, id, 1, "active", "old")},
			map[string]string{"username": "root", "password": "old", "password_unconfirmed": "newer", "password_unconfirmed_2": "new", "warning": Unconfirmed}, true},
		"encrypted again": {[]*trust.Secret{seal(t, id, 4, "active", "old", "newer", "new"), seal(t, id, 3, "pending", "newer"), seal(t, id, 2, "pending", "new")},
			map[string]string{"username": "root", "password": "old", "password_unconfirmed": "newer", "password_unconfirmed_2": "new", "warning": Unconfirmed}, true},
	} {
		st := &trust.State{Secrets: map[string][]*trust.Secret{"db": x.newestFirst}}
		vs, err := st.OpenSecret("db", id)
		if err != nil {
			t.Fatal(name, err)
		}
		if got := Reveal(vs); !reflect.DeepEqual(got, x.want) {
			t.Error(name, got)
		}
		if st.Unsettled("db") != x.unsettled || st.CutOff("db", time.Now()) || st.CutOff("db", time.Now().Add(trust.RotationMax)) != x.unsettled {
			t.Error(name, "wrong state")
		}
	}
	// A value that this key can't open is not passed over in silence.
	st := &trust.State{Secrets: map[string][]*trust.Secret{"db": {seal(t, other, 2, "pending", "new"), seal(t, id, 1, "active", "old")}}}
	vs, err := st.OpenSecret("db", id)
	if err != nil || len(vs) != 2 || vs[1].Fields != nil || vs[1].Confirmed || Reveal(vs)["warning"] == "" {
		t.Error(vs, err)
	}
}

func TestWhichValueWorks(t *testing.T) {
	v := func(s string) map[string]string { return map[string]string{"password": s} }
	accepts := []string{}
	r := &rotator{test: func(_ context.Context, _ *policy.Resource, f map[string]string) error {
		if slices.Contains(accepts, f["password"]) {
			return nil
		}
		return errors.New("wrong")
	}}
	all := []map[string]string{v("old"), v("newer"), v("new")}
	for _, x := range []struct {
		accepts []string
		cur     string
	}{{[]string{"old"}, "old"}, {[]string{"new"}, "new"}, {[]string{"old", "newer"}, "newer"}} {
		accepts = x.accepts
		cur, rest, err := r.working(context.Background(), nil, all)
		if err != nil || cur["password"] != x.cur || len(rest) != 2 {
			t.Error(x, cur, rest, err)
		}
	}
	accepts = nil
	if _, _, err := r.working(context.Background(), nil, all); err == nil {
		t.Error("nothing works, and nobody says so")
	}
}
