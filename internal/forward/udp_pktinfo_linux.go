//go:build linux

package forward

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"

	"mui/internal/shared"
)

const (
	udpOOBMaxSize   = 4096
	udpMsgTruncFlag = unix.MSG_TRUNC
)

// Variable rather than constant so tests can exercise MSG_CTRUNC growth.
var udpOOBInitSize = 128

func listenUDP(spec shared.ForwardRule) (*net.UDPConn, bool, error) {
	address := forwardAddress(spec)
	pktInfo := isWildcardListen(spec.Listen)
	var lc net.ListenConfig
	if pktInfo {
		lc.Control = enableUDPPktInfoControl
	}
	pc, err := lc.ListenPacket(context.Background(), "udp", address)
	if err != nil {
		return nil, false, err
	}
	return pc.(*net.UDPConn), pktInfo, nil
}

func enableUDPPktInfoControl(network, _ string, rawConn syscall.RawConn) error {
	var sockErr error
	if err := rawConn.Control(func(fd uintptr) {
		switch network {
		case "udp4":
			sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_PKTINFO, 1)
		case "udp6":
			if err := unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1); err != nil {
				sockErr = err
				return
			}
			// Go binds wildcard UDP listeners as dual-stack AF_INET6 sockets
			// (IPV6_V6ONLY=0) on Linux. IPv4 packets delivered on that socket
			// emit SOL_IP/IP_PKTINFO rather than IPV6_PKTINFO, so enable both.
			v6only, err := unix.GetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_V6ONLY)
			if err != nil || v6only == 0 {
				if err := unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_PKTINFO, 1); err != nil {
					sockErr = err
					return
				}
			}
		}
	}); err != nil {
		return err
	}
	return sockErr
}

// parseUDPLocalAddr extracts the packet's local unicast destination IP from
// recvmsg ancillary control data. It returns truncated=true when MSG_CTRUNC is
// set so the caller can ignore truncated control data and grow its OOB buffer.
func parseUDPLocalAddr(oob []byte, flags int) (netip.Addr, bool) {
	if flags&unix.MSG_CTRUNC != 0 {
		return netip.Addr{}, true
	}
	cmsgMin := unix.CmsgLen(0)
	for b := oob; len(b) >= cmsgMin; {
		hdr, data, rest, err := unix.ParseOneSocketControlMessage(b)
		if err != nil {
			return netip.Addr{}, false
		}
		b = rest
		switch {
		case hdr.Level == unix.IPPROTO_IP && hdr.Type == unix.IP_PKTINFO:
			if len(data) < unix.SizeofInet4Pktinfo {
				return netip.Addr{}, false
			}
			// On receive, in_pktinfo.Addr (bytes 8..12) holds the IP header
			// destination address, whereas Spec_dst holds the route's preferred
			// source (typically the primary address).
			addr := netip.AddrFrom4([4]byte(data[8:12]))
			if !validLocalUnicast(addr) {
				return netip.Addr{}, false
			}
			return addr, false
		case hdr.Level == unix.IPPROTO_IPV6 && hdr.Type == unix.IPV6_PKTINFO:
			if len(data) < unix.SizeofInet6Pktinfo {
				return netip.Addr{}, false
			}
			addr := netip.AddrFrom16([16]byte(data[0:16]))
			ifindex := binary.NativeEndian.Uint32(data[16:20])
			if addr.Is4In6() {
				addr = addr.Unmap()
				if !validLocalUnicast(addr) {
					return netip.Addr{}, false
				}
				return addr, false
			}
			if !validLocalUnicast(addr) {
				return netip.Addr{}, false
			}
			if addr.IsLinkLocalUnicast() {
				if ifindex == 0 {
					return netip.Addr{}, false
				}
				addr = addr.WithZone(strconv.FormatUint(uint64(ifindex), 10))
			}
			return addr, false
		}
	}
	return netip.Addr{}, false
}

// buildUDPReplyOOB builds an immutable ancillary control message pinning the
// reply source IP to local. For IPv4 (including IPv4-mapped clients on a
// dual-stack socket), Spec_dst sets the source IP while leaving Ifindex zero so
// the kernel does not override it with the interface's primary IP.
func buildUDPReplyOOB(client netip.AddrPort, local netip.Addr) []byte {
	if !validUDPReplySource(client, local) {
		return nil
	}
	localAddr := local.Unmap()
	if localAddr.Is4() {
		return unix.PktInfo4(&unix.Inet4Pktinfo{
			Spec_dst: localAddr.As4(),
		})
	}
	var ifindex uint32
	if localAddr.IsLinkLocalUnicast() {
		idx, ok := parseZoneIfindex(localAddr.Zone())
		if !ok {
			return nil
		}
		ifindex = idx
	}
	return unix.PktInfo6(&unix.Inet6Pktinfo{
		Addr:    localAddr.As16(),
		Ifindex: ifindex,
	})
}

func parseZoneIfindex(zone string) (uint32, bool) {
	if zone == "" {
		return 0, false
	}
	if idx, err := strconv.ParseUint(zone, 10, 32); err == nil && idx > 0 {
		return uint32(idx), true
	}
	iface, err := net.InterfaceByName(zone)
	if err != nil || iface.Index <= 0 {
		return 0, false
	}
	return uint32(iface.Index), true
}
