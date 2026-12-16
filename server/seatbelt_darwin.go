//go:build darwin

package server

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"

	"github.com/Autumn-27/artex/agent"
	"github.com/jackc/pgx/v5"
)

const seatbeltSandboxExec = "/usr/bin/sandbox-exec"

// SeatbeltSupported reports whether macOS Seatbelt (/usr/bin/sandbox-exec) is
// present on this host.
func SeatbeltSupported() bool {
	fi, err := os.Stat(seatbeltSandboxExec)
	return err == nil && !fi.IsDir() && fi.Mode().Perm()&0o111 != 0
}

type seatbeltPaths struct {
	AppDir          string
	DataDir         string
	KeyDir          string
	ConfigPath      string
	ConfigDir       string
	SkillDir        string
	ExecHome        string
	ShimDir         string
	ProfileDir      string
	NormaDir        string
	TmpDir          string
	SelfExe         string
	PGSocketDirs    []string
	PGSocketPaths   []string
	PGDataDir       string
	AppLogsDir      string
	AppSettingsPath string
	AppPrivateDirs  []string
	AppPrivateFiles []string
	UserHome        string
	UserKeychains   string
	LocalServiceLog string
}

// PrepareSeatbeltIsolation sets up kernel-enforced macOS Seatbelt MAC isolation
// for non-root darwin servers:
//   - creates exec-home, exec-scripts, spill, tasks, sessions, and <tmp>/norma;
//   - generates an SBPL profile denying reads of server secrets (keys, config,
//     MITM CA key, traffic index/blobs, transcripts, noa, pgdata, PG Unix sockets,
//     and macOS Keychains) and denying writes outside run directories, exec-home,
//     and browser profile scopes;
//   - starts the persistent Seatbelt-sandboxed file-tool helper process so agent
//     file tools (Read/Write/Edit/MultiEdit/LS/Glob/Grep, ingest_bbot,
//     ingest_scan_output) run under both os.Root and XNU Seatbelt MAC.
func PrepareSeatbeltIsolation(targets IsolationTargets) (ExecPrivilege, func(), error) {
	if !SeatbeltSupported() {
		return ExecPrivilege{}, nil, errors.New("macOS Seatbelt (/usr/bin/sandbox-exec) is not available")
	}
	// Verify we can actually apply a Seatbelt profile (nested sandbox-exec inside
	// a Mac App Store App Sandbox returns EPERM).
	probe := exec.Command(seatbeltSandboxExec, "-p", "(version 1) (allow default)", "/usr/bin/true")
	if out, err := probe.CombinedOutput(); err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return ExecPrivilege{}, nil, fmt.Errorf("macOS Seatbelt cannot be applied (process may already be inside an App Sandbox): %s (%w)", msg, err)
		}
		return ExecPrivilege{}, nil, fmt.Errorf("macOS Seatbelt cannot be applied: %w", err)
	}

	if err := restrictConfigFile(targets.ConfigPath, false); err != nil {
		return ExecPrivilege{}, nil, err
	}

	absDataDir, err := filepath.Abs(targets.DataDir)
	if err != nil {
		return ExecPrivilege{}, nil, fmt.Errorf("resolve data dir: %w", err)
	}
	if err := os.MkdirAll(absDataDir, 0o755); err != nil {
		return ExecPrivilege{}, nil, fmt.Errorf("create data dir: %w", err)
	}
	execHome := filepath.Join(absDataDir, execHomeDir)
	if err := os.MkdirAll(execHome, 0o700); err != nil {
		return ExecPrivilege{}, nil, fmt.Errorf("create executor home: %w", err)
	}
	if err := os.Chmod(execHome, 0o700); err != nil {
		return ExecPrivilege{}, nil, fmt.Errorf("chmod executor home: %w", err)
	}
	scriptDir := filepath.Join(absDataDir, execScriptDir)
	if err := os.MkdirAll(scriptDir, 0o755); err != nil {
		return ExecPrivilege{}, nil, fmt.Errorf("create executor script dir: %w", err)
	}
	for _, sub := range []string{"tasks", "sessions", "spill"} {
		if err := os.MkdirAll(filepath.Join(absDataDir, sub), 0o755); err != nil {
			return ExecPrivilege{}, nil, fmt.Errorf("create %s dir: %w", sub, err)
		}
	}

	normaDir := filepath.Join(os.TempDir(), "norma")
	if err := os.Mkdir(normaDir, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
		return ExecPrivilege{}, nil, fmt.Errorf("create norma temp dir: %w", err)
	}
	if fi, err := os.Lstat(normaDir); err != nil {
		return ExecPrivilege{}, nil, fmt.Errorf("lstat norma temp dir: %w", err)
	} else if fi.Mode()&fs.ModeSymlink != 0 || !fi.IsDir() {
		return ExecPrivilege{}, nil, fmt.Errorf("%s must be a real directory, not %s", normaDir, fi.Mode().Type())
	}

	profileDir, err := os.MkdirTemp("", "artex-sb-")
	if err != nil {
		return ExecPrivilege{}, nil, fmt.Errorf("create seatbelt profile dir: %w", err)
	}
	if err := os.Chmod(profileDir, 0o700); err != nil {
		os.RemoveAll(profileDir)
		return ExecPrivilege{}, nil, err
	}

	shimDir, err := os.MkdirTemp("", "artex-exec-")
	if err != nil {
		os.RemoveAll(profileDir)
		return ExecPrivilege{}, nil, fmt.Errorf("create bash shim dir: %w", err)
	}
	if err := os.Chmod(shimDir, 0o755); err != nil {
		os.RemoveAll(profileDir)
		os.RemoveAll(shimDir)
		return ExecPrivilege{}, nil, err
	}

	paths := collectSeatbeltPaths(targets, absDataDir, execHome, shimDir, profileDir, normaDir)
	profileBody := buildSeatbeltProfile(paths)
	profilePath := filepath.Join(profileDir, "artex-agent.sb")
	if err := os.WriteFile(profilePath, []byte(profileBody), 0o600); err != nil {
		os.RemoveAll(profileDir)
		os.RemoveAll(shimDir)
		return ExecPrivilege{}, nil, fmt.Errorf("write seatbelt profile: %w", err)
	}

	if err := os.Setenv(envExecHome, execHome); err != nil {
		os.RemoveAll(profileDir)
		os.RemoveAll(shimDir)
		return ExecPrivilege{}, nil, err
	}
	if err := os.Setenv(envExecSandboxProfile, profilePath); err != nil {
		os.RemoveAll(profileDir)
		os.RemoveAll(shimDir)
		return ExecPrivilege{}, nil, err
	}
	if err := os.Setenv(envExecShimDir, shimDir); err != nil {
		os.RemoveAll(profileDir)
		os.RemoveAll(shimDir)
		return ExecPrivilege{}, nil, err
	}

	sbHelper, err := agent.StartDarwinFileToolSandbox(profilePath, execHome)
	if err != nil {
		os.Unsetenv(envExecSandboxProfile)
		os.Unsetenv(envExecShimDir)
		os.RemoveAll(profileDir)
		os.RemoveAll(shimDir)
		return ExecPrivilege{}, nil, fmt.Errorf("start seatbelt file-tool sandbox: %w", err)
	}
	agent.SetFileToolSandbox(sbHelper)
	agent.SetRunDirMaker(makeSeatbeltLeafDir)
	agent.SetSpillDirMaker(makeSeatbeltLeafDir, nil)

	cleanup := func() {
		agent.SetFileToolSandbox(nil)
		agent.SetRunDirMaker(nil)
		agent.SetSpillDirMaker(nil, nil)
		_ = sbHelper.Close()
		os.Unsetenv(envExecSandboxProfile)
		os.Unsetenv(envExecShimDir)
		_ = os.RemoveAll(profileDir)
		_ = os.RemoveAll(shimDir)
	}

	log.Printf("[exec] macOS Seatbelt MAC isolation active: agent shells, custom tools, MCP servers and file tools confined to %s", filepath.Join(absDataDir, "tasks"))
	return ExecPrivilege{
		Enabled:        true,
		SandboxProfile: profilePath,
		ScriptDir:      scriptDir,
	}, cleanup, nil
}

func makeSeatbeltLeafDir(base, leaf string) error {
	rel, err := filepath.Rel(base, leaf)
	if err != nil || rel == "." || !filepath.IsLocal(rel) {
		return fmt.Errorf("%s is not below %s", leaf, base)
	}
	dir := base
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		dir = filepath.Join(dir, part)
		if err := os.Mkdir(dir, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		fi, err := os.Lstat(dir)
		if err != nil {
			return err
		}
		if fi.Mode()&fs.ModeSymlink != 0 || !fi.IsDir() {
			return fmt.Errorf("%s is not a real directory", dir)
		}
	}
	return nil
}

func collectSeatbeltPaths(t IsolationTargets, absDataDir, execHome, shimDir, profileDir, normaDir string) seatbeltPaths {
	p := seatbeltPaths{
		DataDir:    canonicalPath(absDataDir),
		ExecHome:   canonicalPath(execHome),
		ShimDir:    canonicalPath(shimDir),
		ProfileDir: canonicalPath(profileDir),
		NormaDir:   canonicalPath(normaDir),
		TmpDir:     canonicalPath(os.TempDir()),
	}
	if exe, err := os.Executable(); err == nil && exe != "" {
		p.SelfExe = canonicalPath(exe)
	}
	if t.KeyDir != "" {
		p.KeyDir = canonicalPath(t.KeyDir)
	}
	if t.ConfigPath != "" {
		p.ConfigPath = canonicalPath(t.ConfigPath)
		cfgDir := filepath.Dir(p.ConfigPath)
		if !isSharedSystemDir(cfgDir) {
			p.ConfigDir = cfgDir
		}
	}
	if t.SkillDir != "" {
		p.SkillDir = canonicalPath(t.SkillDir)
	}

	// Private sibling paths in the local app support directory (e.g. Artex UI),
	// including Electron/Chromium session stores holding desktop operator tokens.
	appDir := filepath.Dir(p.DataDir)
	if !isSharedSystemDir(appDir) {
		p.AppDir = appDir
		p.PGDataDir = filepath.Join(appDir, "pgdata")
		p.AppLogsDir = filepath.Join(appDir, "logs")
		p.AppSettingsPath = filepath.Join(appDir, "settings.json")
		p.AppPrivateDirs = []string{
			filepath.Join(appDir, "Local Storage"),
			filepath.Join(appDir, "Session Storage"),
			filepath.Join(appDir, "IndexedDB"),
			filepath.Join(appDir, "blob_storage"),
			filepath.Join(appDir, "Network"),
			filepath.Join(appDir, "Partitions"),
		}
		p.AppPrivateFiles = []string{
			filepath.Join(appDir, "secrets.json"),
			filepath.Join(appDir, "Cookies"),
			filepath.Join(appDir, "Cookies-journal"),
			filepath.Join(appDir, "Network Persistent State"),
			filepath.Join(appDir, "Trust Tokens"),
			filepath.Join(appDir, "Trust Tokens-journal"),
			filepath.Join(appDir, "SharedStorage"),
			filepath.Join(appDir, "SharedStorage-wal"),
			filepath.Join(appDir, "Preferences"),
			filepath.Join(appDir, "Local State"),
		}
	}

	if home, err := os.UserHomeDir(); err == nil && home != "" {
		realHome := canonicalPath(home)
		p.UserHome = realHome
		p.UserKeychains = filepath.Join(realHome, "Library", "Keychains")
		p.LocalServiceLog = filepath.Join(realHome, "Library", "Logs", "artex-local.log")
	}

	if t.DSN != "" {
		if cfg, err := pgx.ParseConfig(t.DSN); err == nil {
			for _, db := range dsnProbeHosts(cfg) {
				if strings.HasPrefix(db.Host, "/") {
					sockDir := canonicalPath(db.Host)
					if !isSharedSystemDir(sockDir) && !slices.Contains(p.PGSocketDirs, sockDir) {
						p.PGSocketDirs = append(p.PGSocketDirs, sockDir)
					}
					sockPath := filepath.Join(sockDir, fmt.Sprintf(".s.PGSQL.%d", db.Port))
					if !slices.Contains(p.PGSocketPaths, sockPath) {
						p.PGSocketPaths = append(p.PGSocketPaths, sockPath)
					}
				}
			}
		}
	}
	return p
}

// isSharedSystemDir reports directories too broad to deny as a whole subpath
// (denying /tmp or / or $HOME would break normal tool execution).
func isSharedSystemDir(dir string) bool {
	c := canonicalPath(dir)
	switch c {
	case "", "/", "/tmp", "/private/tmp", "/var", "/private/var", "/var/tmp", "/private/var/tmp", "/Users", "/opt":
		return true
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" && c == canonicalPath(home) {
		return true
	}
	if tmp := os.TempDir(); tmp != "" && c == canonicalPath(tmp) {
		return true
	}
	return false
}

// canonicalPath resolves symlinks on the longest existing prefix of p so
// macOS aliases (/tmp -> /private/tmp, /var -> /private/var) match the vnode
// paths XNU Seatbelt checks, even for files that do not exist yet.
func canonicalPath(p string) string {
	if strings.TrimSpace(p) == "" {
		return ""
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		abs = filepath.Clean(p)
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return resolved
	}
	var tail []string
	cur := abs
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return abs
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return resolved
		}
	}
}

func sbplQuote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return s
}

func sbplRegexEscape(s string) string {
	// QuoteMeta escapes POSIX ERE metacharacters (\.+*?()|[]{}^$) while leaving
	// spaces unescaped (SBPL regexes treat spaces literally and reject `\ `).
	return strings.ReplaceAll(regexp.QuoteMeta(s), `"`, `\"`)
}

func buildSeatbeltProfile(p seatbeltPaths) string {
	var b strings.Builder
	b.WriteString("(version 1)\n")
	b.WriteString("(allow default)\n")

	addUnique := func(dst *[]string, v string) {
		if v != "" && !slices.Contains(*dst, v) {
			*dst = append(*dst, v)
		}
	}

	// 1. Deny reading the entire parent app support directory (covering every
	//    current and future Electron/Chromium store, logs, pgdata, keys, config),
	//    plus host credential stores and private server trees.
	var readDenySubpaths, readDenyLiterals []string
	addUnique(&readDenySubpaths, p.AppDir)
	addUnique(&readDenySubpaths, p.KeyDir)
	addUnique(&readDenyLiterals, p.ConfigPath)
	if p.DataDir != "" {
		addUnique(&readDenyLiterals, filepath.Join(p.DataDir, "traffic", "_ca", "mitmproxy-ca.pem"))
		addUnique(&readDenySubpaths, filepath.Join(p.DataDir, "traffic", "_index"))
		addUnique(&readDenySubpaths, filepath.Join(p.DataDir, "traffic", "_blobs"))
		addUnique(&readDenySubpaths, filepath.Join(p.DataDir, "transcripts"))
		addUnique(&readDenySubpaths, filepath.Join(p.DataDir, "noa"))
		addUnique(&readDenySubpaths, filepath.Join(p.DataDir, ".exec-permissions-v1"))
	}
	for _, d := range p.PGSocketDirs {
		addUnique(&readDenySubpaths, d)
	}
	for _, s := range p.PGSocketPaths {
		addUnique(&readDenyLiterals, s)
	}
	addUnique(&readDenySubpaths, p.PGDataDir)
	addUnique(&readDenySubpaths, p.AppLogsDir)
	addUnique(&readDenyLiterals, p.AppSettingsPath)
	for _, d := range p.AppPrivateDirs {
		addUnique(&readDenySubpaths, d)
	}
	for _, f := range p.AppPrivateFiles {
		addUnique(&readDenyLiterals, f)
	}
	addUnique(&readDenySubpaths, p.UserKeychains)
	addUnique(&readDenySubpaths, "/Library/Keychains")
	if p.UserHome != "" {
		addUnique(&readDenySubpaths, filepath.Join(p.UserHome, "Library", "LaunchAgents"))
		addUnique(&readDenySubpaths, filepath.Join(p.UserHome, "Library", "Cookies"))
		addUnique(&readDenySubpaths, filepath.Join(p.UserHome, ".ssh"))
		addUnique(&readDenySubpaths, filepath.Join(p.UserHome, ".aws"))
		addUnique(&readDenySubpaths, filepath.Join(p.UserHome, ".gnupg"))
		addUnique(&readDenySubpaths, filepath.Join(p.UserHome, ".kube"))
		addUnique(&readDenyLiterals, filepath.Join(p.UserHome, ".netrc"))
		addUnique(&readDenyLiterals, filepath.Join(p.UserHome, ".pgpass"))
	}
	addUnique(&readDenyLiterals, p.LocalServiceLog)
	addUnique(&readDenySubpaths, p.ProfileDir)

	if len(readDenySubpaths) > 0 || len(readDenyLiterals) > 0 {
		b.WriteString("(deny file-read*\n")
		for _, s := range readDenySubpaths {
			fmt.Fprintf(&b, "    (subpath \"%s\")\n", sbplQuote(s))
		}
		for _, l := range readDenyLiterals {
			fmt.Fprintf(&b, "    (literal \"%s\")\n", sbplQuote(l))
		}
		b.WriteString(")\n")
	}

	// Re-allow traversal metadata on AppDir and reads strictly on agent-safe
	// runtime subtrees (skills, wordlists, workspaces, spills, public MITM CA cert).
	if p.AppDir != "" {
		fmt.Fprintf(&b, "(allow file-read-metadata (literal \"%s\"))\n", sbplQuote(p.AppDir))
	}
	var readAllowSubpaths, readAllowLiterals []string
	if p.DataDir != "" {
		// Literal DataDir allows os.OpenRoot(DataDir) inside the file-tool helper
		// without permitting reads of private DataDir children.
		addUnique(&readAllowLiterals, p.DataDir)
		addUnique(&readAllowSubpaths, p.ExecHome)
		addUnique(&readAllowSubpaths, filepath.Join(p.DataDir, execScriptDir))
		addUnique(&readAllowSubpaths, filepath.Join(p.DataDir, "spill"))
		addUnique(&readAllowSubpaths, filepath.Join(p.DataDir, "tasks"))
		addUnique(&readAllowSubpaths, filepath.Join(p.DataDir, "sessions"))
		addUnique(&readAllowSubpaths, filepath.Join(p.DataDir, "browser-profiles"))
		addUnique(&readAllowLiterals, filepath.Join(p.DataDir, "traffic"))
		addUnique(&readAllowLiterals, filepath.Join(p.DataDir, "traffic", "_ca"))
		addUnique(&readAllowLiterals, filepath.Join(p.DataDir, "traffic", "_ca", "mitmproxy-ca-cert.pem"))
		addUnique(&readAllowLiterals, filepath.Join(p.DataDir, "traffic", "_ca", "mitmproxy-ca-cert.cer"))
	}
	addUnique(&readAllowSubpaths, p.SkillDir)
	if p.AppDir != "" {
		addUnique(&readAllowSubpaths, filepath.Join(p.AppDir, "wordlists"))
	}
	if len(readAllowSubpaths) > 0 || len(readAllowLiterals) > 0 {
		b.WriteString("(allow file-read*\n")
		for _, s := range readAllowSubpaths {
			fmt.Fprintf(&b, "    (subpath \"%s\")\n", sbplQuote(s))
		}
		for _, l := range readAllowLiterals {
			fmt.Fprintf(&b, "    (literal \"%s\")\n", sbplQuote(l))
		}
		b.WriteString(")\n")
	}

	// Final read-deny backstop on explicit secrets so unusual directory nesting
	// can never re-expose keys, config, traffic index/blobs, transcripts, or PG.
	var secretReadSubpaths, secretReadLiterals []string
	addUnique(&secretReadSubpaths, p.KeyDir)
	addUnique(&secretReadLiterals, p.ConfigPath)
	addUnique(&secretReadSubpaths, p.ProfileDir)
	addUnique(&secretReadSubpaths, p.PGDataDir)
	for _, d := range p.PGSocketDirs {
		addUnique(&secretReadSubpaths, d)
	}
	for _, s := range p.PGSocketPaths {
		addUnique(&secretReadLiterals, s)
	}
	if p.DataDir != "" {
		addUnique(&secretReadLiterals, filepath.Join(p.DataDir, "traffic", "_ca", "mitmproxy-ca.pem"))
		addUnique(&secretReadSubpaths, filepath.Join(p.DataDir, "traffic", "_index"))
		addUnique(&secretReadSubpaths, filepath.Join(p.DataDir, "traffic", "_blobs"))
		addUnique(&secretReadSubpaths, filepath.Join(p.DataDir, "transcripts"))
		addUnique(&secretReadSubpaths, filepath.Join(p.DataDir, "noa"))
		addUnique(&secretReadSubpaths, filepath.Join(p.DataDir, ".exec-permissions-v1"))
	}
	if len(secretReadSubpaths) > 0 || len(secretReadLiterals) > 0 {
		b.WriteString("(deny file-read*\n")
		for _, s := range secretReadSubpaths {
			fmt.Fprintf(&b, "    (subpath \"%s\")\n", sbplQuote(s))
		}
		for _, l := range secretReadLiterals {
			fmt.Fprintf(&b, "    (literal \"%s\")\n", sbplQuote(l))
		}
		b.WriteString(")\n")
	}

	// 2. Deny connecting to local PostgreSQL Unix domain sockets.
	if len(p.PGSocketDirs) > 0 || len(p.PGSocketPaths) > 0 {
		b.WriteString("(deny network-outbound\n")
		for _, d := range p.PGSocketDirs {
			fmt.Fprintf(&b, "    (subpath \"%s\")\n", sbplQuote(d))
		}
		for _, s := range p.PGSocketPaths {
			fmt.Fprintf(&b, "    (literal \"%s\")\n", sbplQuote(s))
		}
		b.WriteString(")\n")
	}

	// 3. Deny ALL file writes by default so an agent cannot tamper with the
	//    server binary, LaunchAgents, wrapper scripts, shell rc files, or host
	//    trees. Re-allow only scratch temp dirs and standard /dev endpoints.
	b.WriteString("(deny file-write*)\n")
	b.WriteString("(allow file-write*\n")
	b.WriteString("    (subpath \"/private/tmp\")\n")
	b.WriteString("    (subpath \"/private/var/tmp\")\n")
	if p.TmpDir != "" && p.TmpDir != "/private/tmp" && p.TmpDir != "/private/var/tmp" {
		fmt.Fprintf(&b, "    (subpath \"%s\")\n", sbplQuote(p.TmpDir))
	}
	b.WriteString("    (literal \"/dev/null\")\n")
	b.WriteString("    (literal \"/dev/zero\")\n")
	b.WriteString("    (literal \"/dev/dtracehelper\")\n")
	b.WriteString("    (literal \"/dev/tty\")\n")
	b.WriteString("    (literal \"/dev/ptmx\")\n")
	b.WriteString("    (literal \"/dev/stdout\")\n")
	b.WriteString("    (literal \"/dev/stderr\")\n")
	b.WriteString("    (subpath \"/dev/fd\")\n")
	b.WriteString("    (regex #\"^/dev/ttys[0-9]+$\")\n")
	b.WriteString(")\n")

	// 4. Explicitly deny writes across all server-controlled trees (even when
	//    located beneath /tmp or TMPDIR in tests or ephemeral runs).
	var writeDenySubpaths, writeDenyLiterals []string
	addUnique(&writeDenySubpaths, p.AppDir)
	addUnique(&writeDenySubpaths, p.DataDir)
	addUnique(&writeDenySubpaths, p.KeyDir)
	addUnique(&writeDenySubpaths, p.SkillDir)
	addUnique(&writeDenyLiterals, p.ConfigPath)
	addUnique(&writeDenySubpaths, p.ConfigDir)
	addUnique(&writeDenySubpaths, p.ShimDir)
	addUnique(&writeDenySubpaths, p.ProfileDir)
	addUnique(&writeDenySubpaths, p.NormaDir)
	for _, d := range p.PGSocketDirs {
		addUnique(&writeDenySubpaths, d)
	}
	for _, s := range p.PGSocketPaths {
		addUnique(&writeDenyLiterals, s)
	}
	addUnique(&writeDenySubpaths, p.PGDataDir)
	addUnique(&writeDenySubpaths, p.AppLogsDir)
	addUnique(&writeDenySubpaths, p.UserKeychains)
	addUnique(&writeDenyLiterals, p.SelfExe)

	if len(writeDenySubpaths) > 0 || len(writeDenyLiterals) > 0 {
		b.WriteString("(deny file-write*\n")
		for _, s := range writeDenySubpaths {
			fmt.Fprintf(&b, "    (subpath \"%s\")\n", sbplQuote(s))
		}
		for _, l := range writeDenyLiterals {
			fmt.Fprintf(&b, "    (literal \"%s\")\n", sbplQuote(l))
		}
		b.WriteString(")\n")
	}

	// 5. Re-allow writes strictly INSIDE leaf run directories, exec-home, and
	//    browser profile scopes (SBPL last-match wins). The leaf directory itself
	//    remains non-writable so the agent cannot rmdir, chmod, or rename it.
	b.WriteString("(allow file-write*\n")
	if p.ExecHome != "" {
		fmt.Fprintf(&b, "    (regex #\"^%s/.+$\")\n", sbplRegexEscape(p.ExecHome))
	}
	if p.DataDir != "" {
		reData := sbplRegexEscape(p.DataDir)
		fmt.Fprintf(&b, "    (regex #\"^%s/tasks/[^/]+/(main|i[0-9]+)/.+$\")\n", reData)
		fmt.Fprintf(&b, "    (regex #\"^%s/sessions/[^/]+/.+$\")\n", reData)
		fmt.Fprintf(&b, "    (regex #\"^%s/browser-profiles/[^/]+/.+$\")\n", reData)
	}
	b.WriteString(")\n")

	// Final write-deny backstop on critical runtime/secret paths.
	var writeBackstopSubpaths, writeBackstopLiterals []string
	addUnique(&writeBackstopSubpaths, p.KeyDir)
	addUnique(&writeBackstopLiterals, p.ConfigPath)
	addUnique(&writeBackstopSubpaths, p.ShimDir)
	addUnique(&writeBackstopSubpaths, p.ProfileDir)
	addUnique(&writeBackstopSubpaths, p.NormaDir)
	addUnique(&writeBackstopLiterals, p.SelfExe)
	for _, d := range p.PGSocketDirs {
		addUnique(&writeBackstopSubpaths, d)
	}
	if len(writeBackstopSubpaths) > 0 || len(writeBackstopLiterals) > 0 {
		b.WriteString("(deny file-write*\n")
		for _, s := range writeBackstopSubpaths {
			fmt.Fprintf(&b, "    (subpath \"%s\")\n", sbplQuote(s))
		}
		for _, l := range writeBackstopLiterals {
			fmt.Fprintf(&b, "    (literal \"%s\")\n", sbplQuote(l))
		}
		b.WriteString(")\n")
	}

	// 6. Isolate processes and block macOS sandbox-escape IPC/job surfaces:
	//    - cannot inspect or signal the server, postgres, or sibling processes
	//      outside this sandbox (child signaling inside the same sandbox works);
	//    - cannot create launchd jobs, launch external apps via LaunchServices,
	//      send AppleEvents, or talk to Keychain/launchd XPC escape daemons.
	b.WriteString("(deny process-info* (target others))\n")
	b.WriteString("(deny signal)\n")
	b.WriteString("(allow signal (target self))\n")
	b.WriteString("(allow signal (target children))\n")
	b.WriteString("(deny job-creation)\n")
	b.WriteString("(deny lsopen)\n")
	b.WriteString("(deny appleevent-send)\n")
	b.WriteString("(deny mach-lookup\n")
	b.WriteString("    (global-name \"com.apple.security.agent\")\n")
	b.WriteString("    (global-name \"com.apple.security.authhost\")\n")
	b.WriteString("    (global-name \"com.apple.securityd.xpc\")\n")
	b.WriteString("    (global-name \"com.apple.systemevents.agent\")\n")
	b.WriteString("    (global-name \"com.apple.pasteboard.1\")\n")
	b.WriteString("    (global-name-prefix \"com.apple.applescript.\")\n")
	b.WriteString("    (global-name-prefix \"com.apple.xpc.launchd.\")\n")
	b.WriteString(")\n")
	b.WriteString("(deny process-exec\n")
	b.WriteString("    (literal \"/bin/launchctl\")\n")
	b.WriteString("    (literal \"/usr/bin/open\")\n")
	b.WriteString("    (literal \"/usr/bin/crontab\")\n")
	b.WriteString("    (literal \"/usr/bin/at\")\n")
	b.WriteString(")\n")
	return b.String()
}

// wrapCmdWithSeatbelt rewrites c to launch via /usr/bin/sandbox-exec -f profile -- <orig>.
func wrapCmdWithSeatbelt(c *exec.Cmd, profilePath string) {
	origPath := c.Path
	var origArgs []string
	if len(c.Args) > 1 {
		origArgs = c.Args[1:]
	}
	c.Path = seatbeltSandboxExec
	args := make([]string, 0, 5+len(origArgs))
	args = append(args, seatbeltSandboxExec, "-f", profilePath, "--", origPath)
	args = append(args, origArgs...)
	c.Args = args
}

// execInSeatbelt replaces the current process with target confined by profilePath.
func execInSeatbelt(profilePath, target string, argv []string) {
	execArgs := make([]string, 0, 5+len(argv))
	execArgs = append(execArgs, seatbeltSandboxExec, "-f", profilePath, "--", target)
	if len(argv) > 1 {
		execArgs = append(execArgs, argv[1:]...)
	}
	err := syscall.Exec(seatbeltSandboxExec, execArgs, os.Environ())
	shimFail(fmt.Errorf("exec seatbelt %s: %w", target, err))
}
