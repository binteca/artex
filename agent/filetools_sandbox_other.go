//go:build !darwin

package agent

import (
	"errors"
	"fmt"
	"os"
)

// StartDarwinFileToolSandbox is macOS-only.
func StartDarwinFileToolSandbox(profilePath, execHome string) (FileToolSandbox, error) {
	return nil, errors.New("Seatbelt file-tool sandbox is supported on macOS only")
}

// RunFileToolSandboxHelperMain exits with an error on non-darwin platforms.
func RunFileToolSandboxHelperMain() {
	fmt.Fprintln(os.Stderr, "artex: file-tool sandbox helper is supported on macOS only")
	os.Exit(126)
}
