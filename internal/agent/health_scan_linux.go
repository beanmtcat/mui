//go:build linux

package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"mui/internal/shared"
)

type linuxHealthEnv struct {
	nicePath   string
	ionicePath string
}

func newLinuxHealthEnv(ctx context.Context) *linuxHealthEnv {
	env := &linuxHealthEnv{}
	// Probe nice and ionice once per scan so low-priority execution is used
	// whenever supported without breaking in restricted containers (e.g. LXC).
	if p, err := lookupSystemBinary("nice"); err == nil {
		if _, err := runFixedCommand(ctx, 5*time.Second, p, "-n", "19", "true"); err == nil {
			env.nicePath = p
		}
	}
	if p, err := lookupSystemBinary("ionice"); err == nil {
		if _, err := runFixedCommand(ctx, 5*time.Second, p, "-c", "3", "true"); err == nil {
			env.ionicePath = p
		}
	}
	return env
}

func lookupSystemBinary(name string) (string, error) {
	if p, err := exec.LookPath(name); err == nil {
		return p, nil
	}
	for _, dir := range []string{"/usr/sbin", "/sbin", "/usr/bin", "/bin"} {
		cand := filepath.Join(dir, name)
		info, err := os.Stat(cand)
		if err == nil && !info.IsDir() && info.Mode()&0111 != 0 {
			return cand, nil
		}
	}
	return "", exec.ErrNotFound
}

func (e *linuxHealthEnv) LookPath(name string) (string, error) {
	return lookupSystemBinary(name)
}

func (e *linuxHealthEnv) Run(ctx context.Context, name string, args ...string) (string, error) {
	bin := name
	cmdArgs := append([]string(nil), args...)
	if e.nicePath != "" {
		cmdArgs = append([]string{"-n", "19", bin}, cmdArgs...)
		bin = e.nicePath
	}
	if e.ionicePath != "" {
		cmdArgs = append([]string{"-c", "3", bin}, cmdArgs...)
		bin = e.ionicePath
	}
	return runFixedCommand(ctx, healthScanCommandTimeout, bin, cmdArgs...)
}

func (e *linuxHealthEnv) ReadFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, healthMaxFileBytes))
}

func (e *linuxHealthEnv) ReadDir(path string) ([]string, error) {
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(entries))
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		out = append(out, ent.Name())
	}
	return out, nil
}

func (e *linuxHealthEnv) StatExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func (e *linuxHealthEnv) IsOpenRC() bool {
	return openRC()
}

func (e *linuxHealthEnv) RunningProcesses() ([]string, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []string
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		name := ent.Name()
		if len(name) == 0 || name[0] < '0' || name[0] > '9' {
			continue
		}
		raw, err := os.ReadFile(filepath.Join("/proc", name, "comm"))
		if err != nil {
			continue
		}
		comm := strings.TrimSpace(string(raw))
		if comm != "" && !seen[comm] {
			seen[comm] = true
			out = append(out, comm)
		}
	}
	return out, nil
}

// runFixedCommand runs a binary directly without a shell, enforcing a per-command
// timeout, process-group kill on cancellation, LC_ALL=C locale, and bounded output.
func runFixedCommand(parent context.Context, timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	cmd.WaitDelay = time.Second

	var buf limitedBuffer
	buf.limit = healthMaxOutputBytes
	cmd.Stdout = &buf
	cmd.Stderr = &buf

	err := cmd.Run()
	out := buf.buf.String()
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return out, fmt.Errorf("%s 超时（%s）", filepath.Base(name), timeout)
		}
		return out, fmt.Errorf("%s: %w: %s", filepath.Base(name), err, strings.TrimSpace(out))
	}
	return out, nil
}

type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.limit <= 0 {
		return len(p), nil
	}
	remain := l.limit - l.buf.Len()
	if remain > 0 {
		if len(p) <= remain {
			_, _ = l.buf.Write(p)
		} else {
			_, _ = l.buf.Write(p[:remain])
		}
	}
	return len(p), nil
}

func runHealthScan() shared.HealthFacts {
	ctx, cancel := context.WithTimeout(context.Background(), healthScanTotalTimeout)
	defer cancel()
	env := newLinuxHealthEnv(ctx)
	return collectHealthFacts(ctx, env)
}
