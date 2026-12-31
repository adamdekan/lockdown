package cage

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// terminal is one that only the program inside has. It never gets the person's
// own: whoever holds that could read what the person types into the shell or at
// a password prompt while the agent is paused or in the background.
//
// What the person types is passed on while this program is in the foreground.
type terminal struct {
	own    *os.File // this side of the new one
	out    *os.File // where its output goes
	typed  bool     // the person types at standard input
	here   int      // this program's process group
	was    unix.Termios
	mu     sync.Mutex
	raw    bool
	over   chan struct{}
	copied chan struct{}
}

func isTerminal(f *os.File) bool {
	_, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
	return err == nil
}

// newTerminal puts a new terminal in the place of the person's in std. It
// returns nil if there is none. The caller closes inner once it is handed over.
func newTerminal(std *[3]*os.File) (t *terminal, inner *os.File, err error) {
	is := [3]bool{}
	for i, f := range std {
		is[i] = isTerminal(f)
	}
	var user *os.File
	switch {
	case is[1]:
		user = std[1]
	case is[2]:
		user = std[2]
	case is[0]:
		user = std[0]
	default:
		return nil, nil, nil
	}
	fd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("a terminal for the agent: %w", err)
	}
	t = &terminal{own: os.NewFile(uintptr(fd), "ptmx"), out: user, typed: is[0], here: unix.Getpgrp(), over: make(chan struct{}), copied: make(chan struct{})}
	err = unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0)
	var in int
	if err == nil {
		in, err = peer(fd)
	}
	if err == nil {
		inner = os.NewFile(uintptr(in), "terminal")
		var was *unix.Termios
		if was, err = unix.IoctlGetTermios(int(user.Fd()), unix.TCGETS); err == nil {
			t.was = *was
			set := *was
			set.Lflag &^= unix.TOSTOP
			err = unix.IoctlSetTermios(in, unix.TCSETS, &set)
		}
	}
	if err != nil {
		t.own.Close()
		if inner != nil {
			inner.Close()
		}
		return nil, nil, fmt.Errorf("a terminal for the agent: %w", err)
	}
	t.size()
	for i := range std {
		if is[i] {
			std[i] = inner
		}
	}
	return t, inner, nil
}

func peer(fd int) (int, error) {
	r, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.TIOCGPTPEER, unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC)
	if e != 0 {
		return -1, e
	}
	return int(r), nil
}

func (t *terminal) size() {
	if w, err := unix.IoctlGetWinsize(int(t.out.Fd()), unix.TIOCGWINSZ); err == nil {
		t.ctl(func(fd int) { unix.IoctlSetWinsize(fd, unix.TIOCSWINSZ, w) })
	}
}

// ctl leaves the file non-blocking, which Fd wouldn't.
func (t *terminal) ctl(f func(fd int)) {
	if c, err := t.own.SyscallConn(); err == nil {
		c.Control(func(fd uintptr) { f(int(fd)) })
	}
}

func (t *terminal) front() bool {
	g, err := unix.IoctlGetInt(0, unix.TIOCGPGRP)
	return err == nil && g == t.here
}

// enter makes every key go through as it is, also Ctrl-C and Ctrl-Z.
func (t *terminal) enter() {
	if t.raw {
		return
	}
	m := t.was
	m.Iflag &^= unix.IGNBRK | unix.BRKINT | unix.PARMRK | unix.ISTRIP | unix.INLCR | unix.IGNCR | unix.ICRNL | unix.IXON
	if t.out == os.Stdout { // otherwise others in a pipe may still write to it
		m.Oflag &^= unix.OPOST
	}
	m.Lflag &^= unix.ECHO | unix.ECHONL | unix.ICANON | unix.ISIG | unix.IEXTEN
	m.Cflag = m.Cflag&^(unix.CSIZE|unix.PARENB) | unix.CS8
	m.Cc[unix.VMIN], m.Cc[unix.VTIME] = 1, 0
	t.raw = unix.IoctlSetTermios(0, unix.TCSETSW, &m) == nil
	t.size()
}

func (t *terminal) leave() {
	if t.raw && t.front() {
		unix.IoctlSetTermios(0, unix.TCSETSW, &t.was)
	}
	t.raw = false
}

// run passes everything on until close.
func (t *terminal) run() {
	go func() {
		io.Copy(t.out, t.own)
		close(t.copied)
	}()
	sig := make(chan os.Signal, 4)
	signal.Notify(sig, unix.SIGWINCH, unix.SIGCONT)
	go func() {
		defer signal.Stop(sig)
		for {
			select {
			case <-t.over:
				return
			case s := <-sig:
				if s == unix.SIGCONT { // the shell has set its terminal up for itself
					t.mu.Lock()
					t.raw = false
					t.mu.Unlock()
				}
				t.size()
			}
		}
	}()
	if t.typed {
		go t.keys()
	}
}

func (t *terminal) keys() {
	b := make([]byte, 4<<10)
	for {
		n, err := t.key(b)
		if n > 0 {
			_, err = t.own.Write(b[:n])
		}
		if err != nil {
			return
		}
	}
}

func (t *terminal) key(b []byte) (int, error) {
	t.mu.Lock()
	if t.front() {
		t.enter()
	}
	t.mu.Unlock()
	p := []unix.PollFd{{Fd: 0, Events: unix.POLLIN}}
	n, err := unix.Poll(p, 100)
	select {
	case <-t.over:
		return 0, os.ErrClosed
	default:
	}
	if err != nil && !errors.Is(err, unix.EINTR) {
		return 0, err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	// What is typed while another program is in front isn't for the agent.
	if n <= 0 || !t.raw || !t.front() {
		if n > 0 {
			time.Sleep(50 * time.Millisecond)
		}
		return 0, nil
	}
	n, err = unix.Read(0, b)
	if n == 0 && err == nil {
		err = io.EOF
	}
	return max(n, 0), err
}

// pause stops this program with everything the shell started along with it, as
// Ctrl-Z would. It returns after fg or bg.
func (t *terminal) pause() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.leave()
	unix.Kill(0, unix.SIGTSTP)
	time.Sleep(20 * time.Millisecond) // the stop comes a moment later
}

func (t *terminal) close() {
	select {
	case <-t.copied: // the end of what the program wrote
	case <-time.After(2 * time.Second):
	}
	close(t.over)
	t.mu.Lock()
	t.leave()
	t.mu.Unlock()
	t.own.Close()
}
