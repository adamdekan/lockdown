package cage

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func write(t *testing.T, p, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestGitPartsAreLocked(t *testing.T) {
	home, _ := filepath.EvalSymlinks(t.TempDir())
	app, more := filepath.Join(home, "app"), filepath.Join(home, "more")
	want := []string{".git/config", ".git/config.worktree", ".git/modules/lib/config", ".git/modules/lib/hooks", ".git/modules/lib/modules/deep/config", ".git/worktrees/w/commondir"}
	for _, p := range want {
		if strings.HasSuffix(p, "hooks") {
			p += "/post-checkout.sample"
		}
		write(t, filepath.Join(app, p), "x")
	}
	write(t, filepath.Join(app, ".git/modules/lib/HEAD"), "x")
	write(t, filepath.Join(app, ".git/modules/lib/objects/hooks"), "not one of them")
	write(t, filepath.Join(more, ".git/config"), "x")
	s := &Spec{Project: app, RW: []string{more}}
	if err := s.Check(home); err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, p := range s.Locked {
		if r, err := filepath.Rel(app, p); err == nil && !strings.HasPrefix(r, "..") {
			got = append(got, r)
		}
	}
	slices.Sort(got)
	if slices.Sort(want); !slices.Equal(got, want) || !slices.Contains(s.Locked, filepath.Join(more, ".git/config")) {
		t.Errorf("%q\n%q", got, s.Locked)
	}

	// A worktree has a file that points at its repository.
	write(t, filepath.Join(home, "tree/.git"), "gitdir: /x")
	s = &Spec{Project: filepath.Join(home, "tree")}
	if err := s.Check(home); err != nil || len(s.Locked) != 1 {
		t.Error(err, s.Locked)
	}
}

func TestRunnersFindWaysAround(t *testing.T) {
	d, _ := filepath.EvalSymlinks(t.TempDir())
	more, _ := filepath.EvalSymlinks(t.TempDir())
	write(t, filepath.Join(d, ".git/config"), "[core]\n\thooksPath = \"tools/hooks\"\n")
	write(t, filepath.Join(d, "tools/hooks/pre-commit"), "a")
	write(t, filepath.Join(d, "scripts/run"), "a")
	os.Symlink("../scripts/run", filepath.Join(d, ".git/hooks"))
	was := Runners(d, more)
	for _, p := range []string{"tools/hooks/pre-commit", "scripts/run", ".git/commondir", ".git/modules/x/hooks/post-merge"} {
		write(t, filepath.Join(d, p), "b")
	}
	write(t, filepath.Join(more, "sub/Makefile"), "b")
	now := Runners(d, more)
	for _, p := range []string{"tools/hooks/pre-commit", "scripts/run", ".git/commondir", ".git/modules/x/hooks/post-merge", filepath.Join(more, "sub/Makefile")} {
		if now[p] == "" || now[p] == was[p] {
			t.Errorf("%s isn't reported: %v", p, now)
		}
	}
}

// Root reads everything, so here the rule itself is tested. The lab has the rest.
func TestFolderThatCantBeSearched(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads everything")
	}
	home, _ := filepath.EvalSymlinks(t.TempDir())
	write(t, filepath.Join(home, "app/shut/a.pem"), "x")
	os.Chmod(filepath.Join(home, "app/shut"), 0o111)
	defer os.Chmod(filepath.Join(home, "app/shut"), 0o755)
	if err := (&Spec{Project: filepath.Join(home, "app"), Hide: []string{"*.pem"}}).Check(home); err == nil {
		t.Error("accepted")
	}
}

func TestWatch(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "a.pem")
	write(t, p, "old")
	got, over := make(chan string, 1), make(chan struct{})
	defer close(over)
	go (&Spec{Hidden: []string{p}}).watch(over, func(p string) { got <- p })
	time.Sleep(50 * time.Millisecond)
	write(t, p, "changed in place") // what hides it still does
	select {
	case <-got:
		t.Fatal("the same file")
	case <-time.After(300 * time.Millisecond):
	}
	write(t, p+".new", "x")
	os.Rename(p+".new", p)
	select {
	case <-got:
	case <-time.After(3 * time.Second):
		t.Error("not noticed")
	}
}

// Two saves between two looks: the second file can get the number of the first.
func TestReplacedFileIsNoticed(t *testing.T) {
	for name, change := range map[string]func(p string){
		"saved twice": func(p string) {
			for range 2 {
				write(t, p+".new", "new")
				os.Rename(p+".new", p)
			}
		},
		"deleted": func(p string) { os.Remove(p) },
		"moved":   func(p string) { os.Rename(p, p+".old"); write(t, p, "new") },
	} {
		d := t.TempDir()
		p, fresh := filepath.Join(d, ".env"), filepath.Join(d, "commondir")
		write(t, p, "old")
		got, over := make(chan string, 1), make(chan struct{})
		go (&Spec{Hidden: []string{p}, Fresh: []string{fresh}}).watch(over, func(p string) { got <- p })
		time.Sleep(120 * time.Millisecond)
		select {
		case <-got:
			t.Fatal("noticed too early")
		default:
		}
		change(p)
		select {
		case <-got:
		case <-time.After(2 * time.Second):
			t.Error("not noticed:", name)
		}
		close(over)
	}
}

func TestRunnersDontHang(t *testing.T) {
	d := t.TempDir()
	write(t, filepath.Join(d, ".git/modules/x/HEAD"), "x")
	unix.Mkfifo(filepath.Join(d, ".git/modules/x/config"), 0o644)
	os.Symlink("/dev/zero", filepath.Join(d, ".git/config"))
	unix.Mkfifo(filepath.Join(d, "Makefile"), 0o644)
	done := make(chan bool)
	go func() { Runners(d); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("the end of an agent hangs")
	}
}

func TestWhatGitFollowsIsLocked(t *testing.T) {
	home, _ := filepath.EvalSymlinks(t.TempDir())
	app := filepath.Join(home, "app")
	at := func(p string) string { return filepath.Join(app, p) }
	write(t, at(".git/config"), "[core]\n\thooksPath = .githooks\n[include]\n\tpath = ../.gitconfig\n")
	write(t, at(".git/HEAD"), "x")
	write(t, at(".githooks/pre-commit"), "x")
	write(t, at(".gitconfig"), "[include]\npath=more.conf\n")
	write(t, at("more.conf"), "x")
	write(t, at("lib/.git"), "gitdir: ../.git/modules/logs")
	write(t, at(".git/modules/logs/HEAD"), "x")
	write(t, at(".git/modules/logs/config"), "x")
	write(t, at("vendor/tool/.git/config"), "x")
	write(t, at("env/prod"), "SECRET")
	os.Symlink("env/prod", at(".env"))
	s := &Spec{Project: app, Hide: []string{".env"}}
	if err := s.Check(home); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{".git/config", ".githooks", ".gitconfig", "more.conf", "lib/.git", ".git/modules/logs/config", "vendor/tool/.git/config"} {
		if !slices.Contains(s.Locked, at(p)) {
			t.Error("can be changed:", p, s.Locked)
		}
	}
	for _, p := range []string{".git/commondir", ".git/config.worktree", ".git/modules/logs/commondir", "vendor/tool/.git/commondir"} {
		if !slices.Contains(s.Fresh, at(p)) {
			t.Error("can be made:", p, s.Fresh)
		}
	}
	if !slices.Equal(s.Hidden, []string{at("env/prod")}) {
		t.Error("hidden:", s.Hidden)
	}
}
