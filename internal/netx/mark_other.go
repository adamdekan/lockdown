//go:build !linux

package netx

import "syscall"

func markControl(_, _ string, _ syscall.RawConn) error { return nil }
