//go:build !linux

package forward

import (
	"net"
	"net/netip"

	"mui/internal/shared"
)

const (
	udpOOBMaxSize   = 0
	udpMsgTruncFlag = 0
)

var udpOOBInitSize = 0

func listenUDP(spec shared.ForwardRule) (*net.UDPConn, bool, error) {
	pc, err := net.ListenPacket("udp", forwardAddress(spec))
	if err != nil {
		return nil, false, err
	}
	return pc.(*net.UDPConn), false, nil
}

func parseUDPLocalAddr(_ []byte, _ int) (netip.Addr, bool) {
	return netip.Addr{}, false
}

func buildUDPReplyOOB(_ netip.AddrPort, _ netip.Addr) []byte {
	return nil
}
