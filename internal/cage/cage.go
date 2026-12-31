// Package cage runs a program so that it can use what its own agent identity
// may use, and nothing of the person who started it: no keys, no files outside
// the folders it was given, no sessions, no direct network, no other processes.
//
// It uses what the Linux kernel offers without privileges: namespaces, a
// new root file system, no new privileges and a system call filter. If any
// of it can't be set up, the program does not start.
package cage

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Where the cage has its things. ProxyAddr is local to the cage.
const (
	Dir       = "/run/lockdown"
	Home      = "/home/agent"
	ProxyAddr = "127.0.0.1:1080"
)

type Spec struct {
	Command []string
	Project string   // may be changed, also the working directory
	RW, RO  []string // more folders or files
	Hide    []string // patterns of file names that look empty inside
	Home    string   // the agent's own home, stays between runs
	Env     []string // KEY=VALUE
	Socks   string   // folder with the sockets that lead out: proxy.sock and lockdown.sock
	Self    string   // this program
	UID     int
	GID     int
	Term    bool     // the program gets the terminal
	Hidden  []string // found by Check
	Locked  []string // found by Check
	Fresh   []string // found by Check: what must not be made, git outside would follow it
}

// Files in a project that run by themselves on the outside later on. The agent
// can't change those that exist at the start.
var locked = []string{".envrc", ".vscode", ".idea", ".husky", ".devcontainer", ".mcp.json", ".claude", ".cursor"}

// moves are files that make git read its settings elsewhere.
var moves = []string{"commondir", "config.worktree"}

// secrets are folders in a home that no agent gets, not even on request.
var secrets = []string{".ssh", ".gnupg", ".aws", ".azure", ".kube", ".docker", ".password-store", ".mozilla", ".netrc", ".git-credentials", ".config/lockdown", ".config/gcloud", ".config/gh",
	".config/google-chrome", ".config/chromium", ".local/share/keyrings", "Library"}

func within(p, dir string) bool {
	return p == dir || strings.HasPrefix(p, strings.TrimSuffix(dir, "/")+"/")
}

// Check resolves the paths and refuses those that would open the cage.
// private are more folders that nobody may hand in, such as the node's.
func (s *Spec) Check(home string, private ...string) error {
	home = real(home)
	for i, x := range secrets {
		if i == 0 {
			private = slices.Clone(private)
		}
		private = append(private, filepath.Join(home, x))
	}
	one := func(p string) (string, error) {
		a, err := filepath.Abs(p)
		if err == nil {
			a, err = filepath.EvalSymlinks(a)
		}
		if err != nil {
			return "", err
		}
		if within(home, a) {
			return "", fmt.Errorf("%s holds your whole home, name the project's own folder", p)
		}
		for _, x := range private {
			if x = real(x); within(a, x) || within(x, a) {
				return "", fmt.Errorf("%s holds keys or sign-ins (%s), an agent can't get that", p, x)
			}
		}
		for _, x := range []string{"/proc", "/sys", "/dev", "/run", "/etc", "/var/run", "/var/lib", "/boot"} {
			if within(a, x) {
				return "", fmt.Errorf("%s belongs to the system", p)
			}
		}
		return a, nil
	}
	var err error
	if s.Project, err = one(s.Project); err != nil {
		return err
	}
	for _, l := range []*[]string{&s.RW, &s.RO} {
		for i := range *l {
			if (*l)[i], err = one((*l)[i]); err != nil {
				return err
			}
		}
	}
	writable := append([]string{s.Project}, s.RW...)
	all := append(slices.Clone(writable), s.RO...)
	in := func(p string, roots []string) bool {
		return slices.ContainsFunc(roots, func(r string) bool { return within(p, r) })
	}
	lock := func(p string) {
		if fi, err := os.Lstat(p); err == nil && fi.Mode()&fs.ModeSymlink == 0 && !slices.Contains(s.Locked, p) { // a link leads inside, where the same rules hold, or nowhere
			s.Locked = append(s.Locked, p)
		}
	}
	git := func(p string) { // a .git, wherever it is
		parts, dirs := gitParts(p)
		for _, x := range parts {
			lock(x)
			if filepath.Base(x) != "config" {
				continue
			}
			for _, x := range leadsTo(x) {
				// The folder of the repository itself can't be locked.
				if x = real(x); in(x, writable) && !within(filepath.Dir(p), x) {
					lock(x)
				}
			}
		}
		for _, d := range dirs {
			for _, m := range moves {
				if _, err := os.Lstat(filepath.Join(d, m)); err != nil {
					s.Fresh = append(s.Fresh, filepath.Join(d, m))
				}
			}
		}
	}
	for _, root := range writable {
		for _, p := range locked {
			lock(filepath.Join(root, p))
		}
	}
	n := 0
	for i, root := range all {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				// What the person can't read, the agent can't either, unless
				// it only has to change the rights of its owner's folder.
				if own(p) {
					return fmt.Errorf("%s can't be read, so nobody knows what to hide in it. It is yours, so the agent could open it: chmod u+rwx or name another folder", p)
				}
				return nil
			}
			if n++; n > 2_000_000 {
				return errors.New("too many files to look for hidden ones, name a smaller folder")
			}
			if i < len(writable) && d.Name() == ".git" {
				git(p)
			}
			if p == root || !s.hides(d.Name()) {
				return nil
			}
			if d.Type()&fs.ModeSymlink != 0 {
				// What it leads to has the content.
				to, err := filepath.EvalSymlinks(p)
				if err != nil || !in(to, all) || slices.ContainsFunc(all, func(r string) bool { return within(r, to) }) {
					return nil
				}
				p = to
			}
			if !slices.Contains(s.Hidden, p) {
				s.Hidden = append(s.Hidden, p)
			}
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// gitParts are the settings and hooks of a .git, with those of submodules and
// worktrees in it, or the file itself where it points elsewhere. dirs are all
// folders that git reads settings in.
func gitParts(git string) (parts, dirs []string) {
	if fi, err := os.Lstat(git); err != nil || !fi.IsDir() {
		return []string{git}, nil
	}
	for _, n := range gitRunners {
		parts = append(parts, filepath.Join(git, n))
	}
	dirs = []string{git}
	for _, d := range []string{"modules", "worktrees"} {
		filepath.WalkDir(filepath.Join(git, d), func(p string, e fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if e.Name() == "HEAD" {
				dirs = append(dirs, filepath.Dir(p))
			}
			if gitData(p) {
				return filepath.SkipDir
			}
			if slices.Contains(gitRunners, e.Name()) {
				parts = append(parts, p)
				if e.IsDir() {
					return filepath.SkipDir
				}
			}
			return nil
		})
	}
	return parts, dirs
}

// gitData tells folders with many files that nothing runs. A submodule can have
// the same name, but then there is no HEAD next to it.
func gitData(p string) bool {
	if !slices.Contains([]string{"objects", "refs", "logs"}, filepath.Base(p)) {
		return false
	}
	_, err := os.Lstat(filepath.Join(filepath.Dir(p), "HEAD"))
	return err == nil
}

// read returns the start of an ordinary file. Anything else could keep whoever
// reads it waiting, or never end.
func read(p string, most int64) ([]byte, bool) {
	f, err := os.OpenFile(p, os.O_RDONLY|carefully, 0)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return nil, false
	}
	b, err := io.ReadAll(io.LimitReader(f, most))
	return b, err == nil
}

// leadsTo names the hooks and further settings that a git config points to.
func leadsTo(config string) (out []string) {
	var follow func(p string, depth int)
	follow = func(p string, depth int) {
		b, _ := read(real(p), 1<<20)
		for _, m := range hooksPath.FindAllStringSubmatch(string(b), 5) {
			h := string(m[1])
			if i := strings.LastIndex(config, "/.git/"); !filepath.IsAbs(h) && i >= 0 {
				h = filepath.Join(config[:i], h)
			}
			out = append(out, h)
		}
		for _, m := range includes.FindAllStringSubmatch(string(b), 20) {
			f := string(m[1])
			if !filepath.IsAbs(f) {
				f = filepath.Join(filepath.Dir(p), f)
			}
			if out = append(out, f); depth < 5 {
				follow(f, depth+1)
			}
		}
	}
	follow(config, 0)
	return out
}

func (s *Spec) hides(name string) bool {
	return slices.ContainsFunc(s.Hide, func(p string) bool { ok, _ := filepath.Match(p, name); return ok })
}

func real(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return filepath.Clean(p)
}

// runners are names of files that programs outside run without asking much.
var runners = append([]string{"Makefile", "package.json", ".gitmodules", ".gitattributes", ".pre-commit-config.yaml"}, locked...)

// gitRunners are more of them inside a .git, at any depth: submodules and
// worktrees have their own.
var gitRunners = []string{"hooks", "config", "config.worktree", "commondir"}

var hooksPath = regexp.MustCompile(`(?im)^\s*hookspath\s*=\s*"?([^"\n]+?)"?\s*$`)

// includes finds more than those, which does no harm.
var includes = regexp.MustCompile(`(?im)^\s*path\s*=\s*"?([^"\n]+?)"?\s*$`)

// Runners notes files in the folders that run on the outside later, with the
// digest of their content. Compare it before and after. Paths in the first
// folder are relative to it.
func Runners(roots ...string) map[string]string {
	out := map[string]string{}
	for i, root := range roots {
		name := func(p string) string {
			if rel, err := filepath.Rel(root, p); err == nil && i == 0 {
				return rel
			}
			return p
		}
		file := func(p string) {
			b, ok := read(p, 16<<20)
			h := sha256.Sum256(b)
			if out[name(p)] = string(h[:]); !ok {
				out[name(p)] = "unreadable"
			}
		}
		var note func(p string, depth int)
		note = func(p string, depth int) {
			fi, err := os.Lstat(p)
			switch {
			case err != nil:
			case fi.Mode().IsRegular():
				file(p)
			case fi.Mode()&fs.ModeSymlink != 0:
				t, _ := os.Readlink(p)
				out[name(p)] = "link " + t
				if to, err := filepath.EvalSymlinks(p); err == nil && depth < 5 && slices.ContainsFunc(roots, func(r string) bool { return within(to, real(r)) }) {
					note(to, depth+1) // what it leads to can be changed as well
				}
			case fi.IsDir():
				es, err := os.ReadDir(p)
				if err != nil {
					out[name(p)] = "unreadable"
				}
				for _, e := range es {
					if e.Type().IsRegular() && !strings.HasSuffix(e.Name(), ".sample") || e.Type()&fs.ModeSymlink != 0 && depth < 5 {
						note(filepath.Join(p, e.Name()), depth+1)
					}
				}
			}
		}
		filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				if own(p) {
					out[name(p)] = "unreadable"
				}
				return nil
			}
			if d.IsDir() && (d.Name() == "node_modules" || strings.Contains(p, "/.git/") && gitData(p)) {
				return filepath.SkipDir
			}
			rel, _ := filepath.Rel(root, p)
			in := "/" + rel
			for _, r := range runners {
				if strings.HasSuffix(in, "/"+r) {
					note(p, 0)
				}
			}
			if d.Name() == ".git" && d.Type().IsRegular() || strings.Contains(in, "/.git/") && slices.Contains(gitRunners, d.Name()) {
				note(p, 0)
			}
			if d.Name() == "config" && strings.Contains(in, "/.git/") {
				for _, h := range leadsTo(p) {
					note(h, 0)
				}
			}
			return nil
		})
	}
	return out
}

// Allowed reports whether a policy entry covers a host and port. "*.x" covers
// all names below x. Without a port, 443 is meant.
func Allowed(list []string, addr string) (ok, exact bool) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return false, false
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, l := range list {
		h, p, err := net.SplitHostPort(l)
		if err != nil {
			h, p = l, "443"
		}
		h = strings.ToLower(h)
		if p != port {
			continue
		}
		if h == host {
			return true, true
		}
		if d, wild := strings.CutPrefix(h, "*"); wild && strings.HasPrefix(d, ".") && strings.HasSuffix(host, d) && len(host) > len(d) {
			ok = true
		}
	}
	return ok, false
}
