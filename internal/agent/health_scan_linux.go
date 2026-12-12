//go:build linux

package agent

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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
	// Read one extra byte past healthMaxFileBytes so callers can reliably
	// distinguish exact-limit files from truncated reads.
	return io.ReadAll(io.LimitReader(f, healthMaxFileBytes+1))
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

func (e *linuxHealthEnv) ReadLink(path string) (string, error) {
	return os.Readlink(path)
}

func (e *linuxHealthEnv) SelfExePath() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil && resolved != "" {
		return resolved
	}
	return exe
}

func (e *linuxHealthEnv) FindDockerSocket() string {
	return findDockerSocketOS()
}

func (e *linuxHealthEnv) NonLoopbackAddr(ipv6 bool) string {
	return selectLocalNonLoopbackAddr(ipv6)
}

func (e *linuxHealthEnv) ProbeRedis(ctx context.Context, localAddr, targetAddr string, port int) string {
	return probeRedisTCPFrom(ctx, localAddr, targetAddr, port)
}

func (e *linuxHealthEnv) ListProcPIDs() ([]string, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	var out []string
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		name := ent.Name()
		if len(name) == 0 {
			continue
		}
		allDigits := true
		for i := 0; i < len(name); i++ {
			if name[i] < '0' || name[i] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			out = append(out, name)
		}
	}
	return out, nil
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
	return runFixedCommandEnv(parent, timeout, nil, name, args...)
}

type limitedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.limit <= 0 {
		if len(p) > 0 {
			l.truncated = true
		}
		return len(p), nil
	}
	remain := l.limit - l.buf.Len()
	if remain > 0 {
		if len(p) <= remain {
			_, _ = l.buf.Write(p)
		} else {
			_, _ = l.buf.Write(p[:remain])
			l.truncated = true
		}
	} else if len(p) > 0 {
		l.truncated = true
	}
	return len(p), nil
}

func runHealthScan(state shared.DesiredState, raw []byte) (shared.HealthFacts, error) {
	if err := verifyDesiredSignature(state, raw); err != nil {
		return shared.HealthFacts{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), healthScanTotalTimeout)
	defer cancel()
	env := newLinuxHealthEnv(ctx)
	return collectHealthFactsWithOptions(ctx, env, state.HealthScan), nil
}
