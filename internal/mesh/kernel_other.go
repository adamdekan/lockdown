//go:build !linux

package mesh

import (
	"errors"
	"net/netip"
)

// NewKernelStack is only implemented on Linux. Other systems use the user
// space stack with its local proxy.
func NewKernelStack(string, netip.Prefix, netip.Prefix) (Stack, error) {
	return nil, errors.New("kernel mode is only supported on Linux, use --userspace")
}

func enableForwarding(string) error { return errors.New("routing is only supported on Linux") }
