//go:build darwin

package server

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

const sealHelperEnv = "ARTEX_SEAL_TEST_HELPER"

func sealHelper() {
	SealProcessEnv()
	// Verify via ps eww (KERN_PROCARGS2) that secrets are absent from the kernel env block.
	proc, err := exec.Command("/bin/ps", "eww", "-p", strconv.Itoa(os.Getpid())).Output()
	if err != nil {
		fmt.Printf("SEAL error ps: %v\n", err)
		return
	}
	fmt.Printf("SEAL proc %x\n", proc)
	for _, k := range secretEnv {
		v, ok := os.LookupEnv(k)
		if ok {
			fmt.Printf("SEAL value %s %x true\n", k, v)
		}
	}
	ScrubSecretEnv()
	child, err := exec.Command("/usr/bin/env").Output()
	if err != nil {
		fmt.Printf("SEAL error env: %v\n", err)
		return
	}
	fmt.Printf("SEAL child %x\n", child)
	fmt.Println("SEAL done")
}

func TestSealedEnvironmentHandoffDarwin(t *testing.T) {
	if os.Getenv(sealHelperEnv) == "1" {
		sealHelper()
		return
	}
	want := map[string]string{
		"ARTEX_PG_DSN":       "postgres://artex:p@ss@db.internal/artex?sslmode=disable\nsecond line\twith tab",
		"ARTEX_PG_PASSWORD":  "p/ss w@rd?#%",
		"ARTEX_SECRET_KEY":   "",
		"ANTHROPIC_API_KEY":  "sk-ant-test",
		"OPENAI_API_KEY":     "=leading-equals",
		"ARTEX_ZEUS_API_KEY": "zeus-secret-token",
	}
	env := os.Environ()
	for k, v := range want {
		env = append(env, k+"="+v)
	}
	env = append(env, sealHelperEnv+"=1")
	cmd := exec.Command(os.Args[0], "-test.run=^TestSealedEnvironmentHandoffDarwin$")
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("helper failed: %v\n%s", err, out)
	}

	var proc, child []byte
	got := map[string]string{}
	done := false
	for line := range strings.SplitSeq(string(out), "\n") {
		if !strings.HasPrefix(line, "SEAL ") {
			continue
		}
		f := strings.Split(line, " ")
		switch f[1] {
		case "error":
			t.Fatalf("helper: %s", line)
		case "proc":
			proc = mustHexDarwin(t, f[2])
		case "child":
			child = mustHexDarwin(t, f[2])
		case "value":
			name := f[2]
			hexPart := ""
			if len(f) == 5 {
				hexPart = f[3]
			}
			got[name] = string(mustHexDarwin(t, hexPart))
		case "done":
			done = true
		}
	}
	if !done {
		t.Fatalf("helper did not finish:\n%s", out)
	}
	for name, w := range want {
		v, ok := got[name]
		if !ok {
			t.Errorf("%s missing after sealing", name)
			continue
		}
		if v != w {
			t.Errorf("%s restored as %q, want %q", name, v, w)
		}
		if bytes.Contains(proc, []byte(name+"=")) {
			t.Errorf("KERN_PROCARGS2 (ps eww) still holds %s", name)
		}
		if bytes.Contains(child, []byte(name+"=")) {
			t.Errorf("child process environment holds %s", name)
		}
	}
}

func mustHexDarwin(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}
