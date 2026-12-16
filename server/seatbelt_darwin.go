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
	DataDir         string
	KeyDir          string
	ConfigPath      string
	ConfigDir       string
	SkillDir        string
	ExecHome        string
	ShimDir         string
	ProfileDir      string
	NormaDir        string
	PGSocketDirs    []string
	PGSocketPaths   []string
	PGDataDir       string
	AppLogsDir      string
	AppSettingsPath string
	AppPrivateDirs  []string
	AppPrivateFiles []string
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
		p.PGDataDir = filepath.Join(appDir, "pgdata")
		p.AppLogsDir = filepath.Join(appDir, "logs")
		p.AppSettingsPath = filepath.Join(appDir, "settings.json")
		p.AppPrivateDirs = []string{
			filepath.Join(appDir, "Local Storage"),
			filepath.Join(appDir, "Session Storage"),
			filepath.Join(appDir, "IndexedDB"),
			filepath.Join(appDir, "blob_storage"),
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
		}
	}

	if home, err := os.UserHomeDir(); err == nil && home != "" {
		realHome := canonicalPath(home)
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

	// 1. Deny reading server secrets, private data stores, PG sockets/data, and Keychains.
	var readSubpaths, readLiterals []string
	addUnique := func(dst *[]string, v string) {
		if v != "" && !slices.Contains(*dst, v) {
			*dst = append(*dst, v)
		}
	}
	addUnique(&readSubpaths, p.KeyDir)
	addUnique(&readLiterals, p.ConfigPath)
	if p.DataDir != "" {
		addUnique(&readLiterals, filepath.Join(p.DataDir, "traffic", "_ca", "mitmproxy-ca.pem"))
		addUnique(&readSubpaths, filepath.Join(p.DataDir, "traffic", "_index"))
		addUnique(&readSubpaths, filepath.Join(p.DataDir, "traffic", "_blobs"))
		addUnique(&readSubpaths, filepath.Join(p.DataDir, "transcripts"))
		addUnique(&readSubpaths, filepath.Join(p.DataDir, "noa"))
	}
	for _, d := range p.PGSocketDirs {
		addUnique(&readSubpaths, d)
	}
	for _, s := range p.PGSocketPaths {
		addUnique(&readLiterals, s)
	}
	addUnique(&readSubpaths, p.PGDataDir)
	addUnique(&readSubpaths, p.AppLogsDir)
	addUnique(&readLiterals, p.AppSettingsPath)
	for _, d := range p.AppPrivateDirs {
		addUnique(&readSubpaths, d)
	}
	for _, f := range p.AppPrivateFiles {
		addUnique(&readLiterals, f)
	}
	addUnique(&readSubpaths, p.UserKeychains)
	addUnique(&readLiterals, p.LocalServiceLog)
	addUnique(&readSubpaths, p.ProfileDir)

	if len(readSubpaths) > 0 || len(readLiterals) > 0 {
		b.WriteString("(deny file-read*\n")
		for _, s := range readSubpaths {
			fmt.Fprintf(&b, "    (subpath \"%s\")\n", sbplQuote(s))
		}
		for _, l := range readLiterals {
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

	// 3. Deny writing across server-controlled trees (including parent app dir,
	//    data root, tasks/<id>, skills, keys, scripts, spills, shims, norma temp).
	var writeSubpaths, writeLiterals []string
	addUnique(&writeSubpaths, p.DataDir)
	addUnique(&writeSubpaths, p.KeyDir)
	addUnique(&writeSubpaths, p.SkillDir)
	addUnique(&writeLiterals, p.ConfigPath)
	addUnique(&writeSubpaths, p.ConfigDir)
	addUnique(&writeSubpaths, p.ShimDir)
	addUnique(&writeSubpaths, p.ProfileDir)
	addUnique(&writeSubpaths, p.NormaDir)
	for _, d := range p.PGSocketDirs {
		addUnique(&writeSubpaths, d)
	}
	addUnique(&writeSubpaths, p.PGDataDir)
	addUnique(&writeSubpaths, p.AppLogsDir)
	addUnique(&writeSubpaths, p.UserKeychains)

	if len(writeSubpaths) > 0 || len(writeLiterals) > 0 {
		b.WriteString("(deny file-write*\n")
		for _, s := range writeSubpaths {
			fmt.Fprintf(&b, "    (subpath \"%s\")\n", sbplQuote(s))
		}
		for _, l := range writeLiterals {
			fmt.Fprintf(&b, "    (literal \"%s\")\n", sbplQuote(l))
		}
		b.WriteString(")\n")
	}

	// 4. Re-allow writes strictly INSIDE leaf run directories, exec-home, and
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

	// 5. Block inspecting other processes (prevents reading server args/env).
	b.WriteString("(deny process-info* (target others))\n")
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
