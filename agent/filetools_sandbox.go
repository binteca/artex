package agent

import (
	"encoding/json"
	"os"
	"sync"

	actool "github.com/Autumn-27/norma/tool"
)

// FileToolSandboxArg is the argv marker used to launch the persistent
// kernel-sandboxed file-tool helper process on macOS (Seatbelt MAC).
const FileToolSandboxArg = "__artex-file-helper"

// FileToolSandbox executes agent file-tool operations inside a kernel-confined
// helper process (macOS Seatbelt) so even the file tools cannot open server
// secrets or write outside run directories.
type FileToolSandbox interface {
	RunConfined(toolName, base, workDir string, input json.RawMessage, maxOutput int) (res actool.Result, captured bool, err error)
	OpenBbotOutput(base, workDir, p string) (*os.File, error)
	OpenScanOutput(base, workDir, p string) (*os.File, error)
	ProbeRead(path string) (diag string, err error)
	Close() error
}

var (
	fileToolSandboxMu sync.RWMutex
	fileToolSandbox   FileToolSandbox
)

// SetFileToolSandbox sets the active sandboxed file-tool helper; nil disables it.
func SetFileToolSandbox(sb FileToolSandbox) {
	fileToolSandboxMu.Lock()
	fileToolSandbox = sb
	fileToolSandboxMu.Unlock()
}

// CurrentFileToolSandbox returns the active sandboxed file-tool helper, or nil.
func CurrentFileToolSandbox() FileToolSandbox {
	fileToolSandboxMu.RLock()
	sb := fileToolSandbox
	fileToolSandboxMu.RUnlock()
	return sb
}
