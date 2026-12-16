//go:build darwin

package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func testSBPLQuote(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), `"`, `\"`)
}

func testSBPLRegex(s string) string {
	return strings.ReplaceAll(regexp.QuoteMeta(s), `"`, `\"`)
}

func TestDarwinFileToolSandboxEnforcesKernelIsolation(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	keysDir := filepath.Join(root, "keys")
	dataDir := filepath.Join(root, "data")
	workDir := filepath.Join(dataDir, "tasks", "t1", "main")
	execHome := filepath.Join(dataDir, "exec-home")
	for _, d := range []string{keysDir, workDir, execHome} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	secretPath := filepath.Join(keysDir, "jwt.key")
	if err := os.WriteFile(secretPath, []byte("TOP-SECRET-JWT"), 0o600); err != nil {
		t.Fatal(err)
	}
	workFile := filepath.Join(workDir, "scan.jsonl")
	if err := os.WriteFile(workFile, []byte("{\"type\":\"DNS_NAME\",\"data\":\"example.com\"}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	profile := fmt.Sprintf(`(version 1)
(allow default)
(deny file-read* (subpath "%s"))
(deny file-write* (subpath "%s"))
(allow file-write*
    (regex #"^%s/.+$")
    (regex #"^%s/tasks/[^/]+/(main|i[0-9]+)/.+$"))
`, testSBPLQuote(keysDir), testSBPLQuote(root), testSBPLRegex(execHome), testSBPLRegex(dataDir))

	profilePath := filepath.Join(root, "test.sb")
	if err := os.WriteFile(profilePath, []byte(profile), 0o600); err != nil {
		t.Fatal(err)
	}

	sb, err := StartDarwinFileToolSandbox(profilePath, execHome)
	if err != nil {
		t.Fatalf("StartDarwinFileToolSandbox: %v", err)
	}
	defer sb.Close()
	SetFileToolSandbox(sb)
	t.Cleanup(func() { SetFileToolSandbox(nil) })

	// 1. Kernel MUST deny ProbeRead on secret key and key dir.
	for _, secret := range []string{keysDir, secretPath} {
		diag, err := sb.ProbeRead(secret)
		if err != nil {
			t.Fatalf("ProbeRead(%s) unexpected error: %v", secret, err)
		}
		if diag != "" {
			t.Fatalf("ProbeRead(%s) leaked: %s", secret, diag)
		}
	}
	// ProbeRead on an allowed file MUST report that it was opened (non-vacuous check).
	if diag, err := sb.ProbeRead(workFile); err != nil || !strings.Contains(diag, "opened") {
		t.Fatalf("ProbeRead(%s) = diag %q err %v, want opened diagnostic", workFile, diag, err)
	}

	// 2. Confined Write/Read/Edit/LS/Glob/Grep work inside workDir via the sandboxed helper.
	tools := map[string]actool.CoreTool{}
	for _, ct := range defaultTools(dataDir) {
		tools[ct.Name()] = ct
	}
	tc := &actool.ToolContext{WorkingDir: workDir}
	call := func(name string, args map[string]any) actool.Result {
		t.Helper()
		raw, _ := json.Marshal(args)
		res, err := tools[name].Call(context.Background(), raw, tc)
		if err != nil {
			t.Fatalf("%s error: %v", name, err)
		}
		return res
	}

	if res := call("Write", map[string]any{"file_path": "notes.txt", "content": "hello world\nsecond line\n"}); res.IsError {
		t.Fatalf("Write failed: %s", res.Flatten())
	}
	if res := call("Read", map[string]any{"file_path": "notes.txt"}); res.IsError || !strings.Contains(res.Flatten(), "hello world") {
		t.Fatalf("Read failed: %s", res.Flatten())
	}
	if res := call("Edit", map[string]any{"file_path": "notes.txt", "old_string": "world", "new_string": "seatbelt"}); res.IsError {
		t.Fatalf("Edit failed: %s", res.Flatten())
	}
	if res := call("Grep", map[string]any{"pattern": "seatbelt", "output_mode": "content"}); res.IsError || !strings.Contains(res.Flatten(), "seatbelt") {
		t.Fatalf("Grep failed: %s", res.Flatten())
	}
	if res := call("LS", map[string]any{"path": ""}); res.IsError || !strings.Contains(res.Flatten(), "notes.txt") {
		t.Fatalf("LS failed: %s", res.Flatten())
	}
	if res := call("Glob", map[string]any{"pattern": "*.txt"}); res.IsError || !strings.Contains(res.Flatten(), "notes.txt") {
		t.Fatalf("Glob failed: %s", res.Flatten())
	}

	// 3. Confined Read refuses reading the secret by absolute path, traversal, and symlink.
	if res := call("Read", map[string]any{"file_path": secretPath}); !res.IsError {
		t.Fatalf("Read secret by absolute path succeeded: %s", res.Flatten())
	}
	if res := call("Read", map[string]any{"file_path": "../../../keys/jwt.key"}); !res.IsError {
		t.Fatalf("Read secret by traversal succeeded: %s", res.Flatten())
	}
	linkPath := filepath.Join(workDir, "link.key")
	if err := os.Symlink(secretPath, linkPath); err != nil {
		t.Fatal(err)
	}
	if res := call("Read", map[string]any{"file_path": "link.key"}); !res.IsError {
		t.Fatalf("Read secret via symlink succeeded: %s", res.Flatten())
	}

	// 4. OpenBbotOutput and OpenScanOutput pass real FDs via SCM_RIGHTS and refuse secrets.
	f, err := openBbotOutput(dataDir, workDir, "scan.jsonl")
	if err != nil {
		t.Fatalf("openBbotOutput: %v", err)
	}
	got, err := io.ReadAll(f)
	f.Close()
	if err != nil || !strings.Contains(string(got), "example.com") {
		t.Fatalf("openBbotOutput content = %q err=%v", got, err)
	}
	if _, err := openBbotOutput(dataDir, workDir, secretPath); err == nil {
		t.Fatal("openBbotOutput must refuse secretPath")
	}

	sf, err := openScanOutputInBase(dataDir, workDir, "scan.jsonl")
	if err != nil {
		t.Fatalf("openScanOutputInBase: %v", err)
	}
	got, err = io.ReadAll(sf)
	sf.Close()
	if err != nil || !strings.Contains(string(got), "example.com") {
		t.Fatalf("openScanOutputInBase content = %q err=%v", got, err)
	}
	if _, err := openScanOutputInBase(dataDir, workDir, secretPath); err == nil {
		t.Fatal("openScanOutputInBase must refuse secretPath")
	}
}
