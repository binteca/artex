//go:build !darwin

package server

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
)

// SeatbeltSupported reports whether macOS Seatbelt isolation is available.
func SeatbeltSupported() bool { return false }

// PrepareSeatbeltIsolation is macOS-only.
func PrepareSeatbeltIsolation(targets IsolationTargets) (ExecPrivilege, func(), error) {
	return ExecPrivilege{}, nil, errors.New("macOS Seatbelt isolation is supported on darwin only")
}

func wrapCmdWithSeatbelt(c *exec.Cmd, profilePath string) {}

func execInSeatbelt(profilePath, target string, argv []string) {
	fmt.Fprintln(os.Stderr, "artex: agent process not started: macOS Seatbelt isolation is supported on darwin only")
	os.Exit(126)
}
