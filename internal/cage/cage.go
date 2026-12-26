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
	Hidden  []string // found by Check
	Locked  []string // found by Check
}

// Files in a project that run by themselves on the outside later on. The agent
// can't change those that exist at the start.
var locked = []string{".git/hooks", ".git/config", ".envrc", ".vscode", ".idea", ".husky", ".devcontainer", ".mcp.json", ".claude", ".cursor"}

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
	for _, x := range locked {
		p := filepath.Join(s.Project, x)
		if fi, err := os.Lstat(p); err == nil {
			if fi.Mode()&fs.ModeSymlink != 0 {
				continue // it leads inside, where the same rules hold, or nowhere
			}
			s.Locked = append(s.Locked, p)
		}
	}
	n := 0
	for _, root := range append([]string{s.Project}, append(slices.Clone(s.RW), s.RO...)...) {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil // what the person can't read, the agent can't either
			}
			if n++; n > 2_000_000 {
				return errors.New("too many files to look for hidden ones, name a smaller folder")
			}
			if p != root && d.Type()&fs.ModeSymlink == 0 && s.hides(d.Name()) {
				s.Hidden = append(s.Hidden, p)
				if d.IsDir() {
					return filepath.SkipDir
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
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

// Runners notes files in the project that run on the outside later, with the
// digest of their content. Compare it before and after.
func Runners(project string) map[string]string {
	out := map[string]string{}
	note := func(rel string) {
		f, err := os.Open(filepath.Join(project, rel))
		if err != nil {
			out[rel] = "unreadable"
			return
		}
		defer f.Close()
		h := sha256.New()
		io.Copy(h, io.LimitReader(f, 16<<20))
		out[rel] = string(h.Sum(nil))
	}
	filepath.WalkDir(project, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.Name() == "node_modules" {
			return nil
		}
		rel, _ := filepath.Rel(project, p)
		for _, r := range runners {
			if rel == r || strings.HasSuffix(rel, "/"+r) {
				if d.Type().IsRegular() {
					note(rel)
				} else if !d.IsDir() {
					t, _ := os.Readlink(p)
					out[rel] = "link " + t
				} else {
					es, _ := os.ReadDir(p)
					for _, e := range es {
						if e.Type().IsRegular() && !strings.HasSuffix(e.Name(), ".sample") {
							note(filepath.Join(rel, e.Name()))
						}
					}
				}
			}
		}
		return nil
	})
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
