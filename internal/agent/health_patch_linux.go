//go:build linux

package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func (e *linuxHealthEnv) StateDir() string {
	return HelperHealthStateDir
}

func (e *linuxHealthEnv) Now() time.Time {
	return time.Now()
}

func (e *linuxHealthEnv) MkdirAll(path string, perm os.FileMode) error {
	if err := os.MkdirAll(path, perm); err != nil {
		return err
	}
	// Explicitly enforce strict root-only permissions on private directories
	// even if the directory already existed with looser permissions from an older Agent.
	if perm == 0700 {
		return os.Chmod(path, perm)
	}
	return nil
}

func (e *linuxHealthEnv) WriteFile(path string, data []byte, perm os.FileMode) error {
	return writeFileAtomic(path, data, perm)
}

func (e *linuxHealthEnv) Remove(path string) error {
	err := os.Remove(path)
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

func (e *linuxHealthEnv) ChownAPT(path string) error {
	u, err := user.Lookup("_apt")
	if err != nil {
		return nil
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return nil
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return nil
	}
	return os.Chown(path, uid, gid)
}

func (e *linuxHealthEnv) StatSize(path string) (int64, bool) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return 0, false
	}
	return info.Size(), true
}

func (e *linuxHealthEnv) StatModTime(path string) (time.Time, bool) {
	info, err := os.Stat(path)
	if err != nil {
		return time.Time{}, false
	}
	return info.ModTime(), true
}

func (e *linuxHealthEnv) StatFSFree(path string) (uint64, uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0, err
	}
	var dev uint64
	if info, err := os.Stat(path); err == nil {
		if sys, ok := info.Sys().(*syscall.Stat_t); ok {
			dev = uint64(sys.Dev)
		}
	}
	var bsize uint64
	if st.Bsize > 0 {
		bsize = uint64(st.Bsize)
	}
	return st.Bavail * bsize, dev, nil
}

func (e *linuxHealthEnv) KernelRelease() (string, error) {
	if raw, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		if rel := strings.TrimSpace(string(raw)); rel != "" {
			return rel, nil
		}
	}
	out, err := runFixedCommand(context.Background(), 5*time.Second, "uname", "-r")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(out), nil
}

// ReadRegularFileLimit opens path non-blocking, verifies it is a regular file
// (never blocking on FIFOs/devices), and reads at most maxBytes bytes.
func (e *linuxHealthEnv) ReadRegularFileLimit(path string, maxBytes int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, os.ErrInvalid
	}
	if maxBytes <= 0 {
		maxBytes = healthMaxFileBytes
	}
	return io.ReadAll(io.LimitReader(f, maxBytes))
}

func (e *linuxHealthEnv) ReadAuthorizedKeyFile(path string, maxBytes int64) healthKeyFileRead {
	return readAuthorizedKeyFileOS(path, maxBytes)
}

// CheckPOSIXLock tests with F_GETLK whether another process holds a conflicting
// POSIX lock on path (e.g. /var/lib/dpkg/lock-frontend) without ever acquiring
// a lock itself.
func (e *linuxHealthEnv) CheckPOSIXLock(path string) (bool, error) {
	f, err := os.OpenFile(path, os.O_RDONLY, 0)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	defer f.Close()
	lk := syscall.Flock_t{
		Type:   syscall.F_WRLCK,
		Whence: io.SeekStart,
		Start:  0,
		Len:    0,
	}
	if err := syscall.FcntlFlock(f.Fd(), syscall.F_GETLK, &lk); err != nil {
		return false, err
	}
	return lk.Type != syscall.F_UNLCK, nil
}

// CheckProcLock performs a purely read-only check against /proc/locks to test
// whether any process currently holds a FLOCK or POSIX lock on path (such as
// Alpine's /lib/apk/db/lock) without acquiring any lock.
func (e *linuxHealthEnv) CheckProcLock(path string) (bool, error) {
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false, nil
	}
	dev := uint64(st.Dev)
	major := linuxDevMajor(dev)
	minor := linuxDevMinor(dev)
	target := fmt.Sprintf("%02x:%02x:%d", major, minor, st.Ino)

	raw, err := os.ReadFile("/proc/locks")
	if err != nil {
		return false, err
	}
	return procLocksHasTarget(string(raw), target), nil
}

func linuxDevMajor(dev uint64) uint32 {
	return uint32(((dev >> 8) & 0xfff) | ((dev >> 32) &^ 0xfff))
}

func linuxDevMinor(dev uint64) uint32 {
	return uint32((dev & 0xff) | ((dev >> 12) &^ 0xff))
}

func procLocksHasTarget(content, target string) bool {
	// Format: "13: FLOCK  ADVISORY  WRITE 13 00:40:1192065 0 EOF"
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		if fields[5] == target {
			return true
		}
		// Handle minor hex width variations (e.g. "00:40:123" vs "0:40:123").
		parts := strings.Split(fields[5], ":")
		tparts := strings.Split(target, ":")
		if len(parts) == 3 && len(tparts) == 3 && parts[2] == tparts[2] {
			m1, e1 := strconv.ParseUint(parts[0], 16, 32)
			n1, e2 := strconv.ParseUint(parts[1], 16, 32)
			m2, e3 := strconv.ParseUint(tparts[0], 16, 32)
			n2, e4 := strconv.ParseUint(tparts[1], 16, 32)
			if e1 == nil && e2 == nil && e3 == nil && e4 == nil && m1 == m2 && n1 == n2 {
				return true
			}
		}
	}
	return false
}

func (e *linuxHealthEnv) RunWithOptions(ctx context.Context, timeout time.Duration, extraEnv []string, name string, args ...string) (string, error) {
	out, _, err := e.RunWithLimit(ctx, timeout, healthMaxOutputBytes, extraEnv, name, args...)
	return out, err
}

func (e *linuxHealthEnv) RunWithLimit(ctx context.Context, timeout time.Duration, maxBytes int, extraEnv []string, name string, args ...string) (string, bool, error) {
	if timeout <= 0 {
		timeout = healthScanCommandTimeout
	}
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
	return runFixedCommandEnvLimit(ctx, timeout, maxBytes, extraEnv, bin, cmdArgs...)
}

func runFixedCommandEnv(parent context.Context, timeout time.Duration, extraEnv []string, name string, args ...string) (string, error) {
	out, _, err := runFixedCommandEnvLimit(parent, timeout, healthMaxOutputBytes, extraEnv, name, args...)
	return out, err
}

func runFixedCommandEnvLimit(parent context.Context, timeout time.Duration, maxBytes int, extraEnv []string, name string, args ...string) (string, bool, error) {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, name, args...)
	env := append(os.Environ(), "LC_ALL=C", "LANG=C")
	if len(extraEnv) > 0 {
		env = append(env, extraEnv...)
	}
	cmd.Env = env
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

	if maxBytes <= 0 {
		maxBytes = healthMaxOutputBytes
	}
	var buf limitedBuffer
	// Keep one extra byte past maxBytes so callers can detect output truncation.
	buf.limit = maxBytes + 1
	cmd.Stdout = &buf
	cmd.Stderr = &buf

	err := cmd.Run()
	out := buf.buf.String()
	truncated := buf.truncated || len(out) > maxBytes
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return out, truncated, fmt.Errorf("%s 超时（%s）", filepath.Base(name), timeout)
		}
		return out, truncated, fmt.Errorf("%s: %w: %s", filepath.Base(name), err, strings.TrimSpace(out))
	}
	return out, truncated, nil
}
