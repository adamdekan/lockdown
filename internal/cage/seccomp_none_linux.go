//go:build linux && !amd64 && !arm64

package cage

import "errors"

func filterCalls() error { return errors.New("there is no system call filter for this processor") }
