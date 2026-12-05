//go:build !linux

package agent

import "syscall"

func configurePanelSocket(_, _ string, _ syscall.RawConn) error { return nil }
