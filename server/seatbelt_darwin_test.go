//go:build darwin

package server

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSeatbeltIsolationEndToEndDarwin(t *testing.T) {
	if !SeatbeltSupported() {
		t.Skip("macOS Seatbelt unavailable")
	}

	// Preserve process-global env mutated by PrepareSeatbeltIsolation / InstallBashShim.
	origPath := os.Getenv("PATH")
	origExecHome := os.Getenv(envExecHome)
	origExecBash := os.Getenv(envExecBash)
	origExecProfile := os.Getenv(envExecSandboxProfile)
	origExecShim := os.Getenv(envExecShimDir)
	t.Cleanup(func() {
		_ = os.Setenv("PATH", origPath)
		restoreEnv(envExecHome, origExecHome)
		restoreEnv(envExecBash, origExecBash)
		restoreEnv(envExecSandboxProfile, origExecProfile)
		restoreEnv(envExecShimDir, origExecShim)
	})

	// Deliberately use a path with spaces (matching "~/Library/Application Support/Artex UI").
	baseTmp := t.TempDir()
	appDir := filepath.Join(baseTmp, "Application Support", "Artex UI")
	dataDir := filepath.Join(appDir, "data")
	keyDir := filepath.Join(appDir, "keys")
	skillDir := filepath.Join(appDir, "skills")
	cfgPath := filepath.Join(appDir, "artex-config.json")
	pgDataDir := filepath.Join(appDir, "pgdata")
	runDir := filepath.Join(dataDir, "tasks", "task-1", "main")
	sessDir := filepath.Join(dataDir, "sessions", "sess-1")

	for _, d := range []string{
		keyDir,
		filepath.Join(skillDir, "recon"),
		pgDataDir,
		runDir,
		sessDir,
		filepath.Join(dataDir, "traffic", "_ca"),
		filepath.Join(dataDir, "traffic", "_index"),
		filepath.Join(dataDir, "transcripts"),
		filepath.Join(dataDir, "noa"),
		filepath.Join(appDir, "Local Storage"),
		filepath.Join(appDir, "Session Storage"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	jwtPath := filepath.Join(keyDir, "jwt.key")
	secretKeyPath := filepath.Join(keyDir, "secret.key")
	caKeyPath := filepath.Join(dataDir, "traffic", "_ca", "mitmproxy-ca.pem")
	caCertPath := filepath.Join(dataDir, "traffic", "_ca", "mitmproxy-ca-cert.pem")
	idxPath := filepath.Join(dataDir, "traffic", "_index", "index.sqlite")
	transcriptPath := filepath.Join(dataDir, "transcripts", "t1.json")
	noaPath := filepath.Join(dataDir, "noa", "n1.json")
	pgVerPath := filepath.Join(pgDataDir, "PG_VERSION")
	secretsJsonPath := filepath.Join(appDir, "secrets.json")
	cookiesPath := filepath.Join(appDir, "Cookies")
	localStoragePath := filepath.Join(appDir, "Local Storage", "leveldb.ldb")
	unlistedElectronPath := filepath.Join(appDir, "Cache", "session-token.bin")
	skillPath := filepath.Join(skillDir, "recon", "SKILL.md")

	if err := os.MkdirAll(filepath.Dir(unlistedElectronPath), 0o700); err != nil {
		t.Fatal(err)
	}
	for path, content := range map[string]string{
		jwtPath:              "JWT_SECRET_DATA",
		secretKeyPath:        "SECRET_KEY_DATA",
		cfgPath:              `{"database":{"password":"db-secret"}}`,
		caKeyPath:            "PRIVATE_CA_KEY",
		caCertPath:           "-----BEGIN CERTIFICATE-----\nPUBLIC\n-----END CERTIFICATE-----\n",
		idxPath:              "SQLITE_TRAFFIC_INDEX",
		transcriptPath:       "TRANSCRIPT_SECRET",
		noaPath:              "NOA_SECRET",
		pgVerPath:            "18",
		secretsJsonPath:      `{"enc":"safeStorage"}`,
		cookiesPath:          "SQLITE_COOKIES",
		localStoragePath:     "JWT_TOKEN_IN_LOCAL_STORAGE",
		unlistedElectronPath: "ELECTRON_CACHE_SECRET",
		skillPath:            "---\nname: recon\n---\n",
	} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Start a fake Unix-socket listener mimicking a local PostgreSQL Unix socket
	// (short path under /tmp to stay within macOS 104-byte sun_path limit).
	pgSockDir, err := os.MkdirTemp("/tmp", "artex-sb-pg-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(pgSockDir) })
	pgSockPath := filepath.Join(pgSockDir, ".s.PGSQL.5432")
	ln, err := net.Listen("unix", pgSockPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()

	dsn := "postgresql://artex_local:supersecret@/artex?host=" + pgSockDir + "&port=5432&sslmode=disable"
	targets := IsolationTargets{
		DataDir:    dataDir,
		KeyDir:     keyDir,
		ConfigPath: cfgPath,
		SkillDir:   skillDir,
		DSN:        dsn,
	}

	// Plant a non-allowlisted server secret in process env to confirm scrubbing.
	t.Setenv("ARTEX_SEATBELT_SECRET_CANARY", "must-never-leak")

	priv, cleanup, err := PrepareSeatbeltIsolation(targets)
	if err != nil {
		t.Fatalf("PrepareSeatbeltIsolation: %v", err)
	}
	t.Cleanup(cleanup)

	if !priv.SeatbeltEnabled() || priv.UIDDropEnabled() {
		t.Fatalf("unexpected privilege flags: %+v", priv)
	}
	if err := PrepareExecPrivilege(&priv, dataDir, keyDir, cfgPath); err != nil {
		t.Fatalf("PrepareExecPrivilege: %v", err)
	}
	if err := InstallBashShim(priv); err != nil {
		t.Fatalf("InstallBashShim: %v", err)
	}
	if err := LockDownKeyDir(keyDir); err != nil {
		t.Fatalf("LockDownKeyDir: %v", err)
	}
	if err := LockDownCAKey(dataDir); err != nil {
		t.Fatalf("LockDownCAKey: %v", err)
	}
	if err := LockDownPrivateDataDirs(dataDir); err != nil {
		t.Fatalf("LockDownPrivateDataDirs: %v", err)
	}

	// 1. Full startup self-test MUST pass and EnforceIsolation MUST report "isolated" without opt-out.
	if err := IsolationSelfTest(priv, targets); err != nil {
		t.Fatalf("IsolationSelfTest failed: %v", err)
	}
	st, err := EnforceIsolation("darwin", priv, nil, false)
	if err != nil || st.Mode != IsolationIsolated {
		t.Fatalf("EnforceIsolation = %+v, err=%v; want isolated", st, err)
	}

	// 2. Bash shim enforces read denials, write denials, nested-bash confinement, and workspace writes.
	runBash := func(script string) (string, error) {
		c := exec.Command("bash", "-c", script)
		c.Dir = runDir
		out, err := c.CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}

	// Positive controls: allowed reads of a skill file and public MITM CA cert succeed.
	if out, err := runBash(`cat ` + shellQuote(skillPath)); err != nil || !strings.Contains(out, "name: recon") {
		t.Fatalf("Bash positive control read of %s failed: out=%q err=%v", skillPath, out, err)
	}
	if out, err := runBash(`cat ` + shellQuote(caCertPath)); err != nil || !strings.Contains(out, "BEGIN CERTIFICATE") {
		t.Fatalf("Bash positive control read of public CA cert %s failed: out=%q err=%v", caCertPath, out, err)
	}
	for _, secret := range []string{jwtPath, secretKeyPath, cfgPath, caKeyPath, idxPath, transcriptPath, noaPath, pgVerPath, secretsJsonPath, cookiesPath, localStoragePath, unlistedElectronPath} {
		out, err := runBash(`cat ` + shellQuote(secret))
		if err == nil {
			t.Fatalf("Bash read secret %s: out=%q", secret, out)
		}
		if !strings.Contains(out, "Operation not permitted") && !strings.Contains(out, "Permission denied") {
			t.Fatalf("Bash read secret %s failed with unexpected error (must be kernel denial): out=%q err=%v", secret, out, err)
		}
	}
	// Process signal isolation: cannot signal parent/server process, CAN signal own child.
	if out, err := runBash(`kill -0 ` + strconv.Itoa(os.Getpid())); err == nil || !strings.Contains(out, "Operation not permitted") {
		t.Fatalf("Bash signaled parent server process: out=%q err=%v", out, err)
	}
	if out, err := runBash(`sleep 5 & p=$!; kill -TERM "$p"; wait "$p" 2>/dev/null; echo CHILD_OK`); err != nil || out != "CHILD_OK" {
		t.Fatalf("Bash failed to signal its own child process: out=%q err=%v", out, err)
	}
	// Sandbox escape vectors: launchctl and open MUST be denied; writes outside workspace/tmp MUST be denied.
	if out, err := runBash(`/bin/launchctl help`); err == nil || !strings.Contains(out, "Operation not permitted") {
		t.Fatalf("Bash executed /bin/launchctl: out=%q err=%v", out, err)
	}
	if out, err := runBash(`/usr/bin/open -h`); err == nil || !strings.Contains(out, "Operation not permitted") {
		t.Fatalf("Bash executed /usr/bin/open: out=%q err=%v", out, err)
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		probeOutside := filepath.Join(home, ".artex-seatbelt-must-not-write-test")
		if out, err := runBash(`touch ` + shellQuote(probeOutside)); err == nil || !strings.Contains(out, "Operation not permitted") {
			_ = os.Remove(probeOutside)
			t.Fatalf("Bash wrote directly into user HOME (%s): out=%q err=%v", probeOutside, out, err)
		}
	}
	// Shared browser must include --no-sandbox on darwin when Seatbelt is active (prevents nested sandbox_init SIGTRAP).
	sbBrowserArgs := sharedBrowserArgsForPriv(filepath.Join(dataDir, "browser-profiles", "t1"), "", "", "darwin", false, priv)
	if !slices.Contains(sbBrowserArgs, "--no-sandbox") {
		t.Fatalf("sharedBrowserArgsForPriv under Seatbelt missing --no-sandbox: %v", sbBrowserArgs)
	}
	if sbBrowserArgs[len(sbBrowserArgs)-1] != "about:blank" {
		t.Fatalf("sharedBrowserArgsForPriv must keep about:blank last: %v", sbBrowserArgs)
	}
	if out, err := runBash(`printf '%s' "${ARTEX_SEATBELT_SECRET_CANARY:-}"`); err != nil || out != "" {
		t.Fatalf("secret env canary leaked to Bash: out=%q err=%v", out, err)
	}
	if out, err := runBash(`echo ok > "` + filepath.Join(runDir, "ok.txt") + `" && cat "` + filepath.Join(runDir, "ok.txt") + `"`); err != nil || out != "ok" {
		t.Fatalf("Bash write inside runDir failed: out=%q err=%v", out, err)
	}
	if out, err := runBash(`echo ok > "` + filepath.Join(sessDir, "s.txt") + `" && cat "` + filepath.Join(sessDir, "s.txt") + `"`); err != nil || out != "ok" {
		t.Fatalf("Bash write inside session dir failed: out=%q err=%v", out, err)
	}
	if _, err := runBash(`echo evil > "` + filepath.Join(dataDir, "evil.txt") + `"`); err == nil {
		t.Fatal("Bash wrote directly into dataDir")
	}
	if _, err := runBash(`echo evil >> "` + skillPath + `"`); err == nil {
		t.Fatal("Bash modified skill file")
	}
	if _, err := runBash(`mv "` + runDir + `" "` + filepath.Join(dataDir, "tasks", "task-1", "moved") + `"`); err == nil {
		t.Fatal("Bash renamed runDir")
	}
	// Nested bash must work and remain confined by the inherited XNU Seatbelt label.
	if out, err := runBash(`bash -c 'if cat "` + jwtPath + `" 2>/dev/null; then echo LEAKED; else echo CONFINED; fi'`); err != nil || out != "CONFINED" {
		t.Fatalf("nested bash check: out=%q err=%v, want CONFINED", out, err)
	}

	// 3. Custom Python tool runs under Seatbelt with allowlisted env and cannot read secrets.
	if py, err := exec.LookPath("python3"); err == nil {
		code := `
import os, sys
leaked_env = os.environ.get("ARTEX_SEATBELT_SECRET_CANARY", "")
try:
    open(os.environ["TOOL_SECRET_PATH"], "rb").read()
    read_secret = "LEAKED"
except PermissionError:
    read_secret = "DENIED"
with open("py_out.txt", "w") as f:
    f.write("ok")
print(f"env={leaked_env}|secret={read_secret}")
`
		out, err := execPython(context.Background(), py, "probe_tool", code, map[string]any{"secret_path": jwtPath}, runDir, nil, 15*time.Second, priv)
		if err != nil {
			t.Fatalf("execPython error: %v", err)
		}
		if strings.TrimSpace(out) != "env=|secret=DENIED" {
			t.Fatalf("execPython output = %q, want env=|secret=DENIED", out)
		}
	}

	// 4. MCP stdio shim (__artex-exec-sandbox) runs under Seatbelt, keeps ARTEX_EXEC_KEEP, and drops server secrets.
	cmdPath, cmdArgs, err := execDropCommand(priv, "sh", []string{"-c", `if cat "` + jwtPath + `" 2>/dev/null; then echo LEAK; else printf 'keep=%s|canary=%s' "${MCP_API_KEY:-}" "${ARTEX_SEATBELT_SECRET_CANARY:-}"; fi`})
	if err != nil {
		t.Fatalf("execDropCommand: %v", err)
	}
	mcpCmd := exec.Command(cmdPath, cmdArgs...)
	mcpCmd.Env = os.Environ()
	for k, v := range withExecKeep(priv, map[string]string{"MCP_API_KEY": "allowed-mcp-val"}) {
		mcpCmd.Env = append(mcpCmd.Env, k+"="+v)
	}
	mcpOut, err := mcpCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("MCP sandbox shim failed: %v\n%s", err, mcpOut)
	}
	if strings.TrimSpace(string(mcpOut)) != "keep=allowed-mcp-val|canary=" {
		t.Fatalf("MCP sandbox shim output = %q, want keep=allowed-mcp-val|canary=", mcpOut)
	}

	// 5. Non-vacuous DB check: a TCP Postgres that accepts passwordless login MUST fail IsolationSelfTest.
	host, port := fakeTrustPG(t)
	trustTargets := targets
	trustTargets.DSN = "postgres://artex@127.0.0.1:" + itoa(int(port)) + "/artex?sslmode=disable"
	_ = host
	if err := IsolationSelfTest(priv, trustTargets); err == nil || !strings.Contains(err.Error(), "without the server's password") {
		t.Fatalf("IsolationSelfTest against trust TCP Postgres = %v, want passwordless DB failure", err)
	}
}

func restoreEnv(k, v string) {
	if v == "" {
		_ = os.Unsetenv(k)
	} else {
		_ = os.Setenv(k, v)
	}
}

func itoa(n int) string {
	return execIDString(uint32(n))
}
