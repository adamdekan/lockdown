package cage

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Run starts the program and waits for it. The steps after this one happen in
// the child: Setup builds the walls, Init is process 1 inside them.
func Run(ctx context.Context, s *Spec) (int, error) {
	if os.Geteuid() == 0 {
		return 1, errors.New("start this as the person, not as root")
	}
	s.UID, s.GID = os.Getuid(), os.Getgid()
	r, w, err := os.Pipe()
	if err != nil {
		return 1, err
	}
	defer r.Close()
	// Nothing that was open in the shell gets inside.
	if err := unix.CloseRange(3, ^uint(0), unix.CLOSE_RANGE_CLOEXEC); err != nil {
		return 1, fmt.Errorf("this kernel is too old to confine an agent: %w", err)
	}
	stopped, stops, err := os.Pipe() // Init says when the program was paused
	if err != nil {
		return 1, err
	}
	defer stopped.Close()
	std := [3]*os.File{os.Stdin, os.Stdout, os.Stderr}
	t, inner, err := newTerminal(&std)
	if err != nil {
		return 1, err
	}
	s.Term = std[0] == inner && t != nil
	c := exec.Command("/proc/self/exe", "cage-setup")
	c.Stdin, c.Stdout, c.Stderr = std[0], std[1], std[2]
	c.ExtraFiles = []*os.File{r, stops}
	c.Env = []string{}
	c.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  unix.CLONE_NEWUSER | unix.CLONE_NEWNS | unix.CLONE_NEWPID | unix.CLONE_NEWNET | unix.CLONE_NEWIPC | unix.CLONE_NEWUTS | unix.CLONE_NEWCGROUP,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: s.UID, HostID: s.UID, Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: s.GID, HostID: s.GID, Size: 1}},
		AmbientCaps: []uintptr{unix.CAP_SYS_ADMIN, unix.CAP_NET_ADMIN, unix.CAP_SETPCAP},
		Pdeathsig:   unix.SIGKILL,
		// Without a session of its own the program could open the person's
		// terminal as /dev/tty.
		Setsid: true,
	}
	if t != nil {
		c.SysProcAttr.Setctty, c.SysProcAttr.Ctty = true, slices.Index(std[:], inner)
	}
	// Pdeathsig follows the thread that started the child.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	err = c.Start()
	stops.Close()
	if inner != nil {
		inner.Close()
	}
	if err != nil {
		w.Close()
		if t != nil {
			t.own.Close()
		}
		return 1, fmt.Errorf("this system doesn't let programs confine others (user namespaces): %w. On Ubuntu see packaging/README.md, in a container give it more rights or use the container as the wall", err)
	}
	err = json.NewEncoder(w).Encode(s)
	w.Close()
	if err != nil {
		c.Process.Kill()
	}
	stop := context.AfterFunc(ctx, func() { c.Process.Kill() })
	defer stop()
	over := make(chan struct{})
	replaced := make(chan string, 1)
	go s.watch(over, func(p string) {
		replaced <- p
		c.Process.Kill()
	})
	if t != nil {
		t.run()
	}
	go func() {
		for b := make([]byte, 1); ; {
			if _, err := stopped.Read(b); err != nil {
				return
			}
			t.pause()
			c.Process.Signal(goOn)
		}
	}()
	// The program is in another session, so these no longer reach it by themselves.
	sig := make(chan os.Signal, 4)
	signal.Notify(sig, unix.SIGINT, unix.SIGQUIT)
	defer signal.Stop(sig)
	go func() {
		for {
			select {
			case <-over:
				return
			case x := <-sig:
				c.Process.Signal(x)
			}
		}
	}()
	err = c.Wait()
	close(over)
	if t != nil {
		t.close()
	}
	select {
	case p := <-replaced:
		if slices.Contains(s.Fresh, p) {
			return 1, movedAway(p)
		}
		return 1, fmt.Errorf("%s was replaced while the agent ran, so it was no longer hidden. The agent was stopped", p)
	default:
	}
	var x *exec.ExitError
	if errors.As(err, &x) {
		if x.ExitCode() < 0 {
			return 137, nil
		}
		return x.ExitCode(), nil
	}
	return 0, err
}

// watch calls f once when a hidden file isn't the one any more that was hidden:
// the kernel ties what hides it to the file, so a new one would be readable. It
// also does when one of fresh is there, which must not exist.
func (s *Spec) watch(over chan struct{}, f func(string)) {
	type hidden struct {
		p   string
		f   *os.File
		was unix.Stat_t
	}
	var hs []*hidden
	for _, p := range s.Hidden {
		h := &hidden{p: p}
		// An open file keeps its number, or a new one could get the same.
		if fd, err := unix.Open(p, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0); err == nil {
			h.f = os.NewFile(uintptr(fd), p)
			defer h.f.Close()
			unix.Fstat(fd, &h.was)
		} else if err = unix.Lstat(p, &h.was); err != nil {
			f(p)
			return
		}
		hs = append(hs, h)
	}
	for {
		for _, h := range hs {
			var now unix.Stat_t
			if h.f != nil && unix.Fstat(int(h.f.Fd()), &now) == nil && now.Nlink == 0 {
				f(h.p)
				return
			}
			// The agent may move a folder with a hidden file, which stays hidden.
			if unix.Lstat(h.p, &now) == nil && (now.Dev != h.was.Dev || now.Ino != h.was.Ino) {
				f(h.p)
				return
			}
		}
		for _, p := range s.Fresh {
			if _, err := os.Lstat(p); err == nil {
				f(p)
				return
			}
		}
		select {
		case <-over:
			return
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// goOn tells Init that the program can continue after a pause.
const goOn = unix.SIGUSR1

// carefully opens no link and never waits.
const carefully = unix.O_NONBLOCK | unix.O_NOFOLLOW

// own tells whether p belongs to whoever runs this.
func own(p string) bool {
	var st unix.Stat_t
	return unix.Lstat(p, &st) == nil && int(st.Uid) == os.Getuid()
}

// Setup runs in the new namespaces with rights that count only there. It
// gives them up before anything of the agent runs.
func Setup() error {
	runtime.LockOSThread()
	s := &Spec{}
	in := os.NewFile(3, "spec")
	if err := json.NewDecoder(in).Decode(s); err != nil {
		return err
	}
	in.Close()
	if err := walls(s); err != nil {
		return fmt.Errorf("cannot confine the agent, it was not started: %w", err)
	}
	if err := harden(); err != nil {
		return fmt.Errorf("cannot confine the agent, it was not started: %w", err)
	}
	b, _ := json.Marshal(start{s.Command, s.Term})
	return unix.Exec(Dir+"/bin/lockdown", []string{"lockdown", "cage-init", string(b)}, s.Env)
}

type start struct {
	Command []string
	Term    bool
}

func step(what string, err error) error {
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	return nil
}

func walls(s *Spec) error {
	// Changes to mounts stay in here.
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return step("mounts", err)
	}
	// A fresh root on top of /tmp. The old one moves below it, is used as the
	// source, and then goes away.
	if err := unix.Mount("root", "/tmp", "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "mode=0755,size=64m"); err != nil {
		return step("new root", err)
	}
	if err := errors.Join(os.Mkdir("/tmp/new", 0o755), os.Mkdir("/tmp/old", 0o755)); err != nil {
		return err
	}
	if err := unix.PivotRoot("/tmp", "/tmp/old"); err != nil {
		return step("new root", err)
	}
	if err := unix.Chdir("/"); err != nil {
		return err
	}
	if err := unix.Mount("root", "/new", "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "mode=0755,size=64m"); err != nil {
		return step("new root", err)
	}
	for _, d := range []string{"/proc", "/dev", "/tmp", "/var/tmp", "/etc", Home, Dir + "/bin", "/root"} {
		if err := os.MkdirAll("/new"+d, 0o755); err != nil {
			return err
		}
	}
	// The system, to read only.
	for _, d := range []string{"/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32", "/libx32", "/nix/store"} {
		fi, err := os.Lstat("/old" + d)
		if err != nil {
			continue
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			t, err := os.Readlink("/old" + d)
			if err == nil {
				err = os.Symlink(t, "/new"+d)
			}
			if err != nil {
				return err
			}
		} else if err := bind(d, d, false); err != nil {
			return err
		}
	}
	for _, f := range []string{"alternatives", "ssl", "pki", "ca-certificates", "crypto-policies", "ld.so.cache", "ld.so.conf", "ld.so.conf.d", "localtime", "timezone",
		"locale.conf", "mime.types", "services", "protocols", "inputrc", "terminfo", "bash.bashrc", "fonts"} {
		p := "/etc/" + f
		if fi, err := os.Lstat("/old" + p); err != nil {
			continue
		} else if fi.Mode()&os.ModeSymlink != 0 {
			if t, err := os.Readlink("/old" + p); err == nil {
				os.Symlink(t, "/new"+p)
			}
			continue
		}
		if err := bind(p, p, false); err != nil {
			return err
		}
	}
	for f, text := range map[string]string{
		"passwd": fmt.Sprintf("root:x:0:0:root:/root:/bin/sh\nagent:x:%d:%d:agent:%s:/bin/sh\nnobody:x:65534:65534:nobody:/:/bin/false\n", s.UID, s.GID, Home),
		"group":  fmt.Sprintf("root:x:0:\nagent:x:%d:\nnogroup:x:65534:\n", s.GID), "hosts": "127.0.0.1 localhost agent\n", "hostname": "agent\n",
		"nsswitch.conf": "passwd: files\ngroup: files\nhosts: files\n", "resolv.conf": "# names are resolved by the proxy at " + ProxyAddr + "\n"} {
		if err := os.WriteFile("/new/etc/"+f, []byte(text), 0o644); err != nil {
			return err
		}
	}
	if err := unix.Mount("proc", "/new/proc", "proc", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, ""); err != nil {
		return step("process list", err)
	}
	if err := devices(); err != nil {
		return err
	}
	for _, d := range []string{"/tmp", "/var/tmp"} {
		if err := unix.Mount("tmp", "/new"+d, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "mode=1777"); err != nil {
			return step(d, err)
		}
	}
	// Longer paths later, so that a folder inside another one keeps its rule.
	type entry struct {
		from, to string
		write    bool
	}
	es := []entry{{s.Home, Home, true}, {s.Project, s.Project, true}, {s.Self, Dir + "/bin/lockdown", false}}
	for _, p := range s.RW {
		es = append(es, entry{p, p, true})
	}
	for _, p := range s.RO {
		es = append(es, entry{p, p, false})
	}
	slices.SortStableFunc(es, func(a, b entry) int { return len(a.to) - len(b.to) })
	for _, e := range es {
		if err := bind(e.from, e.to, e.write); err != nil {
			return err
		}
	}
	for _, n := range []string{"proxy.sock", "lockdown.sock"} {
		if err := bind(filepath.Join(s.Socks, n), Dir+"/"+n, true); err != nil {
			return err
		}
	}
	// A folder that is a mount can't be renamed. Without that the agent could
	// put another .git with its own hooks in place.
	// The same goes for every folder above something locked.
	above := []string{}
	for _, root := range append([]string{s.Project}, s.RW...) {
		if g := filepath.Join(root, ".git"); isDir("/old" + g) {
			above = append(above, g)
		}
		for _, p := range s.Locked {
			for d := filepath.Dir(p); within(d, root) && d != root; d = filepath.Dir(d) {
				above = append(above, d)
			}
		}
	}
	slices.SortFunc(above, func(a, b string) int { return cmp.Or(len(a)-len(b), strings.Compare(a, b)) })
	for _, d := range slices.Compact(above) {
		// From the new root, so that what is to read only stays that.
		if err := unix.Mount("/new"+d, "/new"+d, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
			return step(d, err)
		}
	}
	for _, p := range s.Locked {
		if err := bind(p, p, false); err != nil {
			return err
		}
	}
	if err := errors.Join(os.WriteFile("/empty", nil, 0o444), os.Mkdir("/emptydir", 0o555)); err != nil {
		return err
	}
	for _, p := range s.Hidden {
		src := "/empty"
		if isDir("/old" + p) {
			src = "/emptydir"
		}
		if err := unix.Mount(src, "/new"+p, "", unix.MS_BIND, ""); err != nil {
			return step("hide "+p, err)
		}
		if err := readonly("/new" + p); err != nil {
			return step("hide "+p, err)
		}
	}
	if err := unix.PivotRoot("/new", "/new/proc"); err != nil {
		// The old root goes on top of /proc for a moment and is then removed.
		return step("switch root", err)
	}
	if err := unix.Unmount("/proc", unix.MNT_DETACH); err != nil {
		return step("old root", err)
	}
	if err := readonlyOne("/"); err != nil {
		return step("root", err)
	}
	if err := unix.Sethostname([]byte("agent")); err != nil {
		return step("name", err)
	}
	if err := loopback(); err != nil {
		return step("local network", err)
	}
	return step("working directory", unix.Chdir(s.Project))
}

// movedAway moves a file out of the way that would make git outside run what the
// agent wrote, also when nobody reads the warning.
func movedAway(p string) error {
	to := p + ".from-agent"
	if err := os.Rename(p, to); err != nil {
		return fmt.Errorf("the agent made %s, with which git runs programs out here. The agent was stopped. Delete the file before you use git in this folder", p)
	}
	return fmt.Errorf("the agent made %s, with which git runs programs out here. The agent was stopped and the file is now called %s", p, filepath.Base(to))
}

func isDir(p string) bool { fi, err := os.Lstat(p); return err == nil && fi.IsDir() }

// bind shows a file or folder of the old root in the new one.
func bind(from, to string, write bool) error {
	src, dst := "/old"+from, "/new"+to
	fi, err := os.Stat(src)
	if err != nil {
		return step(from, err)
	}
	if fi.IsDir() {
		err = os.MkdirAll(dst, 0o755)
	} else if err = os.MkdirAll(filepath.Dir(dst), 0o755); err == nil {
		if _, e := os.Lstat(dst); e != nil {
			err = os.WriteFile(dst, nil, 0o644)
		}
	}
	if err != nil {
		return step(to, err)
	}
	if err := unix.Mount(src, dst, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
		return step(from, err)
	}
	if !write {
		return step(from, readonly(dst))
	}
	return step(from, unix.MountSetattr(-1, dst, unix.AT_RECURSIVE, &unix.MountAttr{Attr_set: unix.MOUNT_ATTR_NOSUID | unix.MOUNT_ATTR_NODEV}))
}

func readonly(p string) error {
	return unix.MountSetattr(-1, p, unix.AT_RECURSIVE, &unix.MountAttr{Attr_set: unix.MOUNT_ATTR_RDONLY | unix.MOUNT_ATTR_NOSUID | unix.MOUNT_ATTR_NODEV})
}

func readonlyOne(p string) error {
	return unix.MountSetattr(-1, p, 0, &unix.MountAttr{Attr_set: unix.MOUNT_ATTR_RDONLY | unix.MOUNT_ATTR_NOSUID | unix.MOUNT_ATTR_NODEV})
}

func devices() error {
	if err := unix.Mount("dev", "/new/dev", "tmpfs", unix.MS_NOSUID|unix.MS_NOEXEC, "mode=0755,size=1m"); err != nil {
		return step("devices", err)
	}
	for _, d := range []string{"null", "zero", "full", "random", "urandom", "tty"} {
		if err := os.WriteFile("/new/dev/"+d, nil, 0o666); err != nil {
			return err
		}
		if err := unix.Mount("/old/dev/"+d, "/new/dev/"+d, "", unix.MS_BIND, ""); err != nil {
			return step("device "+d, err)
		}
	}
	for _, d := range []string{"pts", "shm"} {
		if err := os.Mkdir("/new/dev/"+d, 0o755); err != nil {
			return err
		}
	}
	if err := unix.Mount("devpts", "/new/dev/pts", "devpts", unix.MS_NOSUID|unix.MS_NOEXEC, "newinstance,ptmxmode=0666,mode=0620"); err != nil {
		return step("terminals", err)
	}
	if err := unix.Mount("shm", "/new/dev/shm", "tmpfs", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "mode=1777"); err != nil {
		return step("shared memory", err)
	}
	for l, t := range map[string]string{"ptmx": "pts/ptmx", "fd": "/proc/self/fd", "stdin": "/proc/self/fd/0", "stdout": "/proc/self/fd/1", "stderr": "/proc/self/fd/2"} {
		if err := os.Symlink(t, "/new/dev/"+l); err != nil {
			return err
		}
	}
	return nil
}

func loopback() error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	r, err := unix.NewIfreq("lo")
	if err != nil {
		return err
	}
	r.SetUint16(unix.IFF_UP)
	return unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, r)
}

// harden gives up all rights for good, on this thread. The Exec that follows
// makes it hold for the whole process and all that it starts.
func harden() error {
	last := 63
	for c := range last + 1 {
		if err := unix.Prctl(unix.PR_CAPBSET_DROP, uintptr(c), 0, 0, 0); err != nil && !errors.Is(err, unix.EINVAL) {
			return step("rights", err)
		}
	}
	if err := unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0); err != nil {
		return step("rights", err)
	}
	h := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var none [2]unix.CapUserData
	if err := unix.Capset(&h, &none[0]); err != nil {
		return step("rights", err)
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return step("rights", err)
	}
	return step("system call filter", filterCalls())
}

// Init is process 1 of the cage: it leads the proxy's port out through the
// socket, starts the command, and ends with it.
func Init() error {
	unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
	unix.CloseOnExec(4)
	stops := os.NewFile(4, "stops")
	var st start
	if err := json.Unmarshal([]byte(os.Args[2]), &st); err != nil || len(st.Command) == 0 {
		return errors.New("no command")
	}
	cmd := st.Command
	ln, err := net.Listen("tcp", ProxyAddr)
	if err != nil {
		return err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				u, err := net.Dial("unix", Dir+"/proxy.sock")
				if err != nil {
					return
				}
				defer u.Close()
				done := make(chan struct{})
				go func() {
					io.Copy(u, c)
					u.(*net.UnixConn).CloseWrite()
					close(done)
				}()
				io.Copy(c, u)
				c.(*net.TCPConn).CloseWrite()
				<-done
			}()
		}
	}()
	p, err := exec.LookPath(cmd[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "lockdown: %s is not there inside. Programs come from /usr, name other folders with --ro\n", cmd[0])
		os.Exit(127)
	}
	sig := make(chan os.Signal, 8)
	signal.Notify(sig, unix.SIGINT, unix.SIGQUIT, unix.SIGTERM, unix.SIGHUP, goOn)
	c := exec.Command(p, cmd[1:]...)
	c.Args[0] = cmd[0]
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Foreground: st.Term}
	if err := c.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "lockdown:", err)
		os.Exit(126)
	}
	go func() {
		for s := range sig {
			if s == goOn {
				s = unix.SIGCONT
			}
			unix.Kill(-c.Process.Pid, s.(syscall.Signal))
		}
	}()
	go reap(c.Process.Pid)
	for {
		var ws unix.WaitStatus
		_, err := unix.Wait4(c.Process.Pid, &ws, unix.WUNTRACED, nil)
		switch {
		case err == unix.EINTR:
		case err != nil:
			return err
		case ws.Stopped():
			if st.Term {
				stops.Write([]byte{'z'})
			}
		case ws.Signaled():
			os.Exit(128 + int(ws.Signal()))
		default:
			os.Exit(ws.ExitStatus())
		}
	}
}

// reap takes care of processes whose parents are gone.
func reap(not int) {
	for {
		time.Sleep(2 * time.Second)
		ds, _ := os.ReadDir("/proc")
		for _, d := range ds {
			b, err := os.ReadFile("/proc/" + d.Name() + "/stat")
			if err != nil {
				continue
			}
			// pid (name) state parent ...
			i := strings.LastIndexByte(string(b), ')')
			var st string
			var pid, ppid int
			fmt.Sscan(d.Name(), &pid)
			if i > 0 {
				fmt.Sscan(string(b[i+1:]), &st, &ppid)
			}
			if st == "Z" && ppid == 1 && pid != not {
				unix.Wait4(pid, nil, unix.WNOHANG, nil)
			}
		}
	}
}
