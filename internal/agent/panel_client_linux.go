//go:build linux

package agent

import (
	"syscall"
	"time"
)

// tcpUserTimeout is Linux TCP_USER_TIMEOUT (RFC 5482, uapi/linux/tcp.h).
// Without it, a half-open socket with unacknowledged bytes in Send-Q stays
// ESTAB for 15-30 minutes under default tcp_retries2=15, starving HTTP/2
// requests multiplexed onto that connection.
const tcpUserTimeout = 0x12

func configurePanelSocket(network, _ string, c syscall.RawConn) error {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil
	}
	// Best-effort: older or restricted kernels may reject TCP_USER_TIMEOUT;
	// HTTP/2 PING and client-level transport reset still protect the session.
	_ = c.Control(func(fd uintptr) {
		_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpUserTimeout, int(panelTCPUserTimeout/time.Millisecond))
	})
	return nil
}
