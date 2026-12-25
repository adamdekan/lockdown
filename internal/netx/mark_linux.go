package netx

import (
	"syscall"

	"golang.org/x/sys/unix"
)

func markControl(_, _ string, c syscall.RawConn) error {
	var serr error
	err := c.Control(func(fd uintptr) { serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, Mark) })
	if err != nil {
		return err
	}
	return serr
}
