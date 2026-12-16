//go:build darwin

package server

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

// reexecSealed replaces the server image on macOS with the same binary and the
// secret-stripped environment block, passing the sealed values over an inherited
// pipe descriptor so KERN_PROCARGS2 (`ps eww`) never carries them. Only returns
// on failure.
func reexecSealed(env []string, payload []byte) error {
	var fds [2]int
	if err := syscall.Pipe(fds[:]); err != nil {
		return fmt.Errorf("pipe: %w", err)
	}
	rfd, wfd := fds[0], fds[1]
	// The write end is closed before exec, and close-on-exec ensures it cannot leak.
	syscall.CloseOnExec(wfd)
	// Ensure the read end stays open across syscall.Exec.
	if _, err := unix.FcntlInt(uintptr(rfd), unix.F_SETFD, 0); err != nil {
		syscall.Close(rfd)
		syscall.Close(wfd)
		return fmt.Errorf("clear cloexec on handoff fd: %w", err)
	}
	if err := writeFully(wfd, payload); err != nil {
		syscall.Close(rfd)
		syscall.Close(wfd)
		return fmt.Errorf("handoff write: %w", err)
	}
	syscall.Close(wfd)

	exe, err := os.Executable()
	if err != nil {
		syscall.Close(rfd)
		return fmt.Errorf("locate the server binary: %w", err)
	}
	env = append(env, sealFDEnv+"="+strconv.Itoa(rfd))
	err = syscall.Exec(exe, os.Args, env)
	syscall.Close(rfd)
	return fmt.Errorf("exec: %w", err)
}

func writeFully(fd int, b []byte) error {
	for len(b) > 0 {
		n, err := syscall.Write(fd, b)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}
