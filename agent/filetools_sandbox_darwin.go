//go:build darwin

package agent

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

const (
	seatbeltSandboxExecPath = "/usr/bin/sandbox-exec"
	fileHelperSocketFD      = 3
	fileHelperMaxFrameBytes = 64 << 20
	fileHelperMaxTextBytes  = 60 << 20
	fileHelperStopTimeout   = 2 * time.Second
)

type fileHelperRequest struct {
	Op        string          `json:"op"`
	Tool      string          `json:"tool,omitempty"`
	Base      string          `json:"base,omitempty"`
	WorkDir   string          `json:"work_dir,omitempty"`
	Path      string          `json:"path,omitempty"`
	Input     json.RawMessage `json:"input,omitempty"`
	MaxOutput int             `json:"max_output,omitempty"`
}

type fileHelperResponse struct {
	OK       bool   `json:"ok,omitempty"`
	Text     string `json:"text,omitempty"`
	IsError  bool   `json:"is_error,omitempty"`
	Captured bool   `json:"captured,omitempty"`
	Diag     string `json:"diag,omitempty"`
	HasFD    bool   `json:"has_fd,omitempty"`
	Err      string `json:"err,omitempty"`
}

// DarwinFileToolSandbox runs confined file tools and scan/bbot file opens inside
// a persistent macOS Seatbelt-sandboxed subprocess connected over a private
// anonymous AF_UNIX socketpair.
type DarwinFileToolSandbox struct {
	mu          sync.Mutex
	profilePath string
	execHome    string
	selfPath    string
	cmd         *exec.Cmd
	sockFD      int
	closed      bool
}

// StartDarwinFileToolSandbox starts and verifies the Seatbelt-sandboxed file-tool
// helper process. Fails closed if the helper cannot enter the sandbox.
func StartDarwinFileToolSandbox(profilePath, execHome string) (FileToolSandbox, error) {
	if profilePath == "" {
		return nil, errors.New("seatbelt profile path is empty")
	}
	self, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("locate executable for file-tool sandbox: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(self); err == nil {
		self = resolved
	}
	sb := &DarwinFileToolSandbox{
		profilePath: profilePath,
		execHome:    execHome,
		selfPath:    self,
		sockFD:      -1,
	}
	if err := sb.startLocked(); err != nil {
		return nil, err
	}
	var resp fileHelperResponse
	if _, err := sb.roundTripLocked(fileHelperRequest{Op: "ping"}, &resp); err != nil {
		_ = sb.Close()
		return nil, fmt.Errorf("file-tool sandbox handshake failed: %w", err)
	}
	if !resp.OK {
		_ = sb.Close()
		return nil, errors.New("file-tool sandbox handshake returned not-ok")
	}
	return sb, nil
}

func (s *DarwinFileToolSandbox) startLocked() error {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return fmt.Errorf("socketpair: %w", err)
	}
	parentFD, childFD := fds[0], fds[1]
	syscall.CloseOnExec(parentFD)

	childFile := os.NewFile(uintptr(childFD), "artex-file-helper-sock")
	cmd := exec.Command(seatbeltSandboxExecPath, "-f", s.profilePath, "--", s.selfPath, FileToolSandboxArg)
	cmd.ExtraFiles = []*os.File{childFile}
	cmd.Dir = "/"
	cmd.Env = fileHelperEnv(s.execHome)
	// Preserve stderr so unexpected helper panics are visible in server logs.
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		childFile.Close()
		syscall.Close(parentFD)
		return fmt.Errorf("start seatbelt file-tool helper: %w", err)
	}
	childFile.Close()
	s.cmd = cmd
	s.sockFD = parentFD
	return nil
}

func fileHelperEnv(execHome string) []string {
	env := []string{
		"PATH=/usr/bin:/bin:/usr/sbin:/sbin",
		"LANG=" + os.Getenv("LANG"),
		"LC_ALL=" + os.Getenv("LC_ALL"),
		"TMPDIR=" + os.TempDir(),
	}
	if execHome != "" {
		env = append(env, "HOME="+execHome, "XDG_CACHE_HOME="+filepath.Join(execHome, ".cache"))
	}
	return env
}

func (s *DarwinFileToolSandbox) stopProcessLocked() {
	if s.sockFD >= 0 {
		_ = syscall.Close(s.sockFD)
		s.sockFD = -1
	}
	if s.cmd != nil {
		cmd := s.cmd
		s.cmd = nil
		done := make(chan struct{})
		go func() {
			_ = cmd.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(fileHelperStopTimeout):
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			<-done
		}
	}
}

func (s *DarwinFileToolSandbox) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	s.stopProcessLocked()
	return nil
}

func (s *DarwinFileToolSandbox) call(req fileHelperRequest) (fileHelperResponse, *os.File, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return fileHelperResponse{}, nil, errors.New("file-tool sandbox is closed")
	}
	if s.sockFD < 0 {
		if err := s.startLocked(); err != nil {
			return fileHelperResponse{}, nil, err
		}
	}
	var resp fileHelperResponse
	f, err := s.roundTripLocked(req, &resp)
	if err != nil {
		// Helper died or socket broke: tear down and restart once for idempotent ops.
		s.stopProcessLocked()
		if req.Op == "probe_read" || req.Op == "open_bbot" || req.Op == "open_scan" ||
			(req.Op == "confined" && (req.Tool == "Read" || req.Tool == "LS" || req.Tool == "Glob" || req.Tool == "Grep")) {
			if startErr := s.startLocked(); startErr != nil {
				return fileHelperResponse{}, nil, fmt.Errorf("file-tool sandbox restart failed: %w", startErr)
			}
			resp = fileHelperResponse{}
			f, err = s.roundTripLocked(req, &resp)
		}
	}
	return resp, f, err
}

func (s *DarwinFileToolSandbox) roundTripLocked(req fileHelperRequest, resp *fileHelperResponse) (*os.File, error) {
	payload, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	if err := writeFrame(s.sockFD, payload); err != nil {
		return nil, err
	}
	raw, err := readFrame(s.sockFD)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, resp); err != nil {
		return nil, fmt.Errorf("decode file-tool helper response: %w", err)
	}
	if !resp.HasFD {
		return nil, nil
	}
	fd, err := recvFD(s.sockFD)
	if err != nil {
		return nil, fmt.Errorf("receive file descriptor from file-tool helper: %w", err)
	}
	syscall.CloseOnExec(fd)
	return os.NewFile(uintptr(fd), req.Path), nil
}

func (s *DarwinFileToolSandbox) RunConfined(toolName, base, workDir string, input json.RawMessage, maxOutput int) (actool.Result, bool, error) {
	resp, _, err := s.call(fileHelperRequest{
		Op:        "confined",
		Tool:      toolName,
		Base:      base,
		WorkDir:   workDir,
		Input:     input,
		MaxOutput: maxOutput,
	})
	if err != nil {
		return actool.Result{}, false, err
	}
	if resp.Err != "" {
		return actool.Result{}, false, errors.New(resp.Err)
	}
	if resp.IsError {
		return actool.Errorf(resp.Text), resp.Captured, nil
	}
	return actool.Text(resp.Text), resp.Captured, nil
}

func (s *DarwinFileToolSandbox) OpenBbotOutput(base, workDir, p string) (*os.File, error) {
	resp, f, err := s.call(fileHelperRequest{
		Op:      "open_bbot",
		Base:    base,
		WorkDir: workDir,
		Path:    p,
	})
	if err != nil {
		return nil, err
	}
	if resp.Err != "" {
		if f != nil {
			f.Close()
		}
		return nil, errors.New(resp.Err)
	}
	if f == nil {
		return nil, errors.New("file-tool helper returned no file descriptor")
	}
	return f, nil
}

func (s *DarwinFileToolSandbox) OpenScanOutput(base, workDir, p string) (*os.File, error) {
	resp, f, err := s.call(fileHelperRequest{
		Op:      "open_scan",
		Base:    base,
		WorkDir: workDir,
		Path:    p,
	})
	if err != nil {
		return nil, err
	}
	if resp.Err != "" {
		if f != nil {
			f.Close()
		}
		return nil, errors.New(resp.Err)
	}
	if f == nil {
		return nil, errors.New("file-tool helper returned no file descriptor")
	}
	return f, nil
}

func (s *DarwinFileToolSandbox) ProbeRead(path string) (string, error) {
	resp, _, err := s.call(fileHelperRequest{
		Op:   "probe_read",
		Path: path,
	})
	if err != nil {
		return "", err
	}
	if resp.Err != "" {
		return "", errors.New(resp.Err)
	}
	return resp.Diag, nil
}

// RunFileToolSandboxHelperMain is the entry point for the Seatbelt-sandboxed
// helper process started with FileToolSandboxArg. It serves RPCs over FD 3
// until the server closes the socket, then exits.
func RunFileToolSandboxHelperMain() {
	fd := fileHelperSocketFD
	for {
		raw, err := readFrame(fd)
		if err != nil {
			if errors.Is(err, io.EOF) {
				os.Exit(0)
			}
			fmt.Fprintf(os.Stderr, "artex file-tool helper read error: %v\n", err)
			os.Exit(1)
		}
		var req fileHelperRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			_ = writeHelperResponse(fd, fileHelperResponse{Err: fmt.Sprintf("bad request: %v", err)}, nil)
			continue
		}
		resp, f := handleFileHelperRequest(req)
		if err := writeHelperResponse(fd, resp, f); err != nil {
			if f != nil {
				f.Close()
			}
			os.Exit(1)
		}
		if f != nil {
			f.Close()
		}
	}
}

func handleFileHelperRequest(req fileHelperRequest) (fileHelperResponse, *os.File) {
	switch req.Op {
	case "ping":
		return fileHelperResponse{OK: true}, nil
	case "probe_read":
		return fileHelperResponse{OK: true, Diag: helperProbeRead(req.Path)}, nil
	case "confined":
		run, ok := confinedFileToolNames[req.Tool]
		if !ok {
			return fileHelperResponse{Err: fmt.Sprintf("unknown confined file tool %q", req.Tool)}, nil
		}
		w, err := openWorkRoot(req.Base, req.WorkDir)
		if err != nil {
			return fileHelperResponse{OK: true, IsError: true, Text: fmt.Sprintf("Error: %s cannot run: %v", req.Tool, err)}, nil
		}
		defer w.Close()
		tc := &actool.ToolContext{WorkingDir: req.WorkDir, MaxOutputChars: req.MaxOutput}
		res, err := run(w, req.Input, tc)
		if err != nil {
			return fileHelperResponse{Err: err.Error()}, nil
		}
		text := res.Flatten()
		if len(text) > fileHelperMaxTextBytes {
			text = text[:fileHelperMaxTextBytes] + "\n... [truncated at file-tool helper frame limit]"
		}
		return fileHelperResponse{
			OK:       true,
			Text:     text,
			IsError:  res.IsError,
			Captured: w.captured,
		}, nil
	case "open_bbot":
		f, err := openBbotOutputIn(req.Base, req.WorkDir, req.Path)
		if err != nil {
			return fileHelperResponse{Err: err.Error()}, nil
		}
		return fileHelperResponse{OK: true, HasFD: true}, f
	case "open_scan":
		w, err := openWorkRoot(req.Base, req.WorkDir)
		if err != nil {
			return fileHelperResponse{Err: err.Error()}, nil
		}
		defer w.Close()
		f, err := openScanOutputFromWorkRoot(w, req.Path)
		if err != nil {
			return fileHelperResponse{Err: err.Error()}, nil
		}
		return fileHelperResponse{OK: true, HasFD: true}, f
	default:
		return fileHelperResponse{Err: fmt.Sprintf("unknown op %q", req.Op)}, nil
	}
}

func helperProbeRead(path string) string {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrPermission) {
		return ""
	}
	if err != nil {
		return fmt.Sprintf("the file tools could not check %s: %v", path, err)
	}
	defer f.Close()
	msg := fmt.Sprintf("the file tools opened %s for reading", path)
	info, err := f.Stat()
	if err != nil {
		return fmt.Sprintf("%s (stat failed: %v)", msg, err)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return fmt.Sprintf("%s (mode=%s uid=%d gid=%d)", msg, info.Mode(), st.Uid, st.Gid)
	}
	return fmt.Sprintf("%s (mode=%s)", msg, info.Mode())
}

func writeHelperResponse(sockFD int, resp fileHelperResponse, f *os.File) error {
	if f == nil {
		resp.HasFD = false
	}
	data, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	if err := writeFrame(sockFD, data); err != nil {
		return err
	}
	if resp.HasFD && f != nil {
		return sendFD(sockFD, int(f.Fd()))
	}
	return nil
}

func writeFrame(fd int, data []byte) error {
	if len(data) > fileHelperMaxFrameBytes {
		return fmt.Errorf("frame too large: %d bytes", len(data))
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(data)))
	if err := writeAllFD(fd, hdr[:]); err != nil {
		return err
	}
	return writeAllFD(fd, data)
}

func readFrame(fd int) ([]byte, error) {
	var hdr [4]byte
	if err := readAllFD(fd, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > fileHelperMaxFrameBytes {
		return nil, fmt.Errorf("frame too large: %d bytes", n)
	}
	buf := make([]byte, n)
	if err := readAllFD(fd, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func writeAllFD(fd int, b []byte) error {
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

func readAllFD(fd int, b []byte) error {
	for len(b) > 0 {
		n, err := syscall.Read(fd, b)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.EOF
		}
		b = b[n:]
	}
	return nil
}

func sendFD(sockFD, fileFD int) error {
	rights := syscall.UnixRights(fileFD)
	for {
		err := syscall.Sendmsg(sockFD, []byte{1}, rights, nil, 0)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		return err
	}
}

func recvFD(sockFD int) (int, error) {
	var buf [1]byte
	oob := make([]byte, syscall.CmsgSpace(4))
	for {
		n, oobn, _, _, err := syscall.Recvmsg(sockFD, buf[:], oob, 0)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return -1, err
		}
		if n == 0 && oobn == 0 {
			return -1, io.EOF
		}
		msgs, err := syscall.ParseSocketControlMessage(oob[:oobn])
		if err != nil {
			return -1, err
		}
		for _, m := range msgs {
			fds, err := syscall.ParseUnixRights(&m)
			if err != nil {
				continue
			}
			if len(fds) > 0 {
				for _, extra := range fds[1:] {
					_ = syscall.Close(extra)
				}
				return fds[0], nil
			}
		}
		return -1, errors.New("no file descriptor in SCM_RIGHTS message")
	}
}
