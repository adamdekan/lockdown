//go:build !linux

package cage

import (
	"context"
	"errors"
)

// Run is only there on Linux. Nothing weaker is offered under the same name.
func Run(context.Context, *Spec) (int, error) {
	return 1, errors.New("agents can be confined on Linux only so far. On macOS and Windows start this in a Linux virtual machine or WSL")
}

func Setup() error { return errors.New("not on this system") }
func Init() error  { return errors.New("not on this system") }

func own(string) bool { return false }

const carefully = 0
