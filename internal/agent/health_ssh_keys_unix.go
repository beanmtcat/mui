//go:build unix

package agent

import (
	"errors"
	"io"
	"os"
	"syscall"

	"mui/internal/shared"
)

// readAuthorizedKeyFileOS opens path non-blocking, stats the open descriptor
// (never stat-before-open), classifies ENOENT/ENOTDIR as Missing, non-regular
// targets (directories, FIFOs, devices, sockets, or symlinks to them) as
// NotRegular, and reads up to maxBytes bytes while recording Oversized + Size
// whenever the file exceeds maxBytes.
func readAuthorizedKeyFileOS(path string, maxBytes int64) healthKeyFileRead {
	if maxBytes <= 0 {
		maxBytes = healthMaxAuthorizedKeyFileBytes
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ENOTDIR) {
			return healthKeyFileRead{Missing: true}
		}
		if errors.Is(err, syscall.EISDIR) {
			return healthKeyFileRead{NotRegular: true}
		}
		// Opening a Unix domain socket or unconnected FIFO/device can return
		// ENXIO or EOPNOTSUPP on Unix kernels; classify non-regular targets
		// cleanly instead of reporting a generic read error.
		if errors.Is(err, syscall.ENXIO) || errors.Is(err, syscall.EOPNOTSUPP) {
			if info, serr := os.Stat(path); serr == nil && !info.Mode().IsRegular() {
				return healthKeyFileRead{NotRegular: true}
			}
		}
		return healthKeyFileRead{ErrorKind: classifySafeKeyReadError(err)}
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return healthKeyFileRead{ErrorKind: classifySafeKeyReadError(err)}
	}
	if !info.Mode().IsRegular() {
		return healthKeyFileRead{NotRegular: true}
	}

	size := info.Size()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return healthKeyFileRead{ErrorKind: classifySafeKeyReadError(err)}
	}
	oversized := size > maxBytes || int64(len(data)) > maxBytes
	if int64(len(data)) > maxBytes {
		if size <= maxBytes {
			size = int64(len(data))
		}
		data = data[:maxBytes]
	}
	return healthKeyFileRead{
		Data:      data,
		Size:      size,
		Oversized: oversized,
	}
}

func classifySafeKeyReadError(err error) string {
	if err == nil {
		return ""
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return shared.SanitizeHealthField(errno.Error(), 64)
	}
	if errors.Is(err, os.ErrPermission) {
		return "permission denied"
	}
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return "unexpected EOF"
	}
	return "read error"
}
