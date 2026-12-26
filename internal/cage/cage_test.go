package cage

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAllowed(t *testing.T) {
	l := []string{"api.example.com", "*.cdn.example.com", "git.example.com:22", "*.any.example:8443"}
	for a, want := range map[string][2]bool{
		"api.example.com:443": {true, true}, "API.example.com.:443": {true, true}, "api.example.com:80": {}, "x.api.example.com:443": {}, "evilapi.example.com:443": {},
		"a.cdn.example.com:443": {true, false}, "a.b.cdn.example.com:443": {true, false}, "cdn.example.com:443": {}, "evilcdn.example.com:443": {}, ".cdn.example.com:443": {},
		"git.example.com:22": {true, true}, "git.example.com:443": {}, "a.any.example:8443": {true, false}, "nonsense": {},
	} {
		if ok, exact := Allowed(l, a); ok != want[0] || exact != want[1] {
			t.Errorf("%s: %v %v", a, ok, exact)
		}
	}
}

func TestCheck(t *testing.T) {
	home, _ := filepath.EvalSymlinks(t.TempDir())
	for _, d := range []string{"work/app/.git/hooks", "work/app/keys", ".ssh", ".config/lockdown", "node", "tools/bin"} {
		os.MkdirAll(filepath.Join(home, d), 0o755)
	}
	os.WriteFile(filepath.Join(home, "work/app/keys/server.pem"), nil, 0o600)
	os.Symlink(filepath.Join(home, ".ssh"), filepath.Join(home, "work/innocent"))
	at := func(p string) string { return filepath.Join(home, p) }
	try := func(s Spec) (*Spec, error) { err := s.Check(home, at("node")); return &s, err }
	for name, s := range map[string]Spec{
		"home":           {Project: home},
		"above home":     {Project: filepath.Dir(home)},
		"root":           {Project: "/"},
		"keys":           {Project: at("work/app"), RO: []string{at(".ssh")}},
		"link to keys":   {Project: at("work/innocent")},
		"above keys":     {Project: at("work/app"), RO: []string{at(".config")}},
		"node":           {Project: at("work/app"), RW: []string{at("node")}},
		"system":         {Project: at("work/app"), RW: []string{"/etc"}},
		"sockets":        {Project: at("work/app"), RW: []string{"/run"}},
		"does not exist": {Project: at("work/none")},
	} {
		if _, err := try(s); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	s, err := try(Spec{Project: at("work/app"), RO: []string{at("tools")}, Hide: []string{"*.pem"}})
	if err != nil || len(s.Hidden) != 1 || !strings.HasSuffix(s.Hidden[0], "server.pem") || len(s.Locked) != 1 {
		t.Errorf("%v %+v", err, s)
	}
}

func TestRunners(t *testing.T) {
	d := t.TempDir()
	os.MkdirAll(filepath.Join(d, "sub/.git/hooks"), 0o755)
	os.WriteFile(filepath.Join(d, "Makefile"), []byte("a"), 0o644)
	was := Runners(d)
	fi, _ := os.Stat(filepath.Join(d, "Makefile"))
	os.WriteFile(filepath.Join(d, "Makefile"), []byte("b"), 0o644)
	os.Chtimes(filepath.Join(d, "Makefile"), fi.ModTime(), fi.ModTime()) // tries to hide it
	os.WriteFile(filepath.Join(d, "sub/.git/hooks/post-checkout"), []byte("x"), 0o755)
	now := Runners(d)
	if len(was) != 1 || len(now) != 2 || was["Makefile"] == now["Makefile"] || now["sub/.git/hooks/post-checkout"] == "" {
		t.Errorf("%v %v", was, now)
	}
}
