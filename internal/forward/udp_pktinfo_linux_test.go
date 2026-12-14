//go:build linux

package forward

import (
	"bytes"
	"context"
	"encoding/binary"
	"log"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"mui/internal/shared"
)

func freeWildcardUDPPort(t *testing.T, listen string) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", forwardAddress(shared.ForwardRule{Listen: listen, Port: 0}))
	if err != nil {
		t.Fatalf("bind wildcard %q: %v", listen, err)
	}
	defer pc.Close()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func makeRawCmsg(level, typ int32, payload []byte) []byte {
	b := make([]byte, unix.CmsgSpace(len(payload)))
	hdr := (*unix.Cmsghdr)(unsafe.Pointer(&b[0]))
	hdr.Level = level
	hdr.Type = typ
	hdr.SetLen(unix.CmsgLen(len(payload)))
	copy(b[unix.CmsgLen(0):], payload)
	return b
}

func TestUDPPktInfoParseAndBuild(t *testing.T) {
	t.Run("ipv4 uses header Addr on receive and Spec_dst with zero Ifindex on send", func(t *testing.T) {
		rx := unix.PktInfo4(&unix.Inet4Pktinfo{
			Ifindex:  7,
			Spec_dst: [4]byte{192, 0, 2, 10}, // primary IP on interface
			Addr:     [4]byte{192, 0, 2, 20}, // secondary IP that received packet
		})
		local, truncated := parseUDPLocalAddr(rx, 0)
		if truncated {
			t.Fatal("unexpected truncated=true")
		}
		wantLocal := netip.MustParseAddr("192.0.2.20")
		if local != wantLocal {
			t.Fatalf("parseUDPLocalAddr = %v, want %v", local, wantLocal)
		}

		// Overwriting the receive OOB slice must not affect extracted local or reply OOB.
		replyOOB := buildUDPReplyOOB(netip.MustParseAddrPort("[::ffff:198.51.100.5]:40000"), local)
		copy(rx, bytes.Repeat([]byte{0xff}, len(rx)))
		if local != wantLocal {
			t.Fatalf("local mutated after rx buffer overwrite: %v", local)
		}
		msgs, err := unix.ParseSocketControlMessage(replyOOB)
		if err != nil || len(msgs) != 1 {
			t.Fatalf("ParseSocketControlMessage(replyOOB) = %v, %v", msgs, err)
		}
		if msgs[0].Header.Level != unix.SOL_IP || msgs[0].Header.Type != unix.IP_PKTINFO {
			t.Fatalf("unexpected cmsg header: %+v", msgs[0].Header)
		}
		if len(msgs[0].Data) != unix.SizeofInet4Pktinfo {
			t.Fatalf("unexpected IP_PKTINFO data len %d", len(msgs[0].Data))
		}
		ifindex := int32(binary.NativeEndian.Uint32(msgs[0].Data[0:4]))
		if ifindex != 0 {
			t.Fatalf("reply IP_PKTINFO Ifindex = %d, want 0", ifindex)
		}
		if got := [4]byte(msgs[0].Data[4:8]); got != [4]byte{192, 0, 2, 20} {
			t.Fatalf("reply IP_PKTINFO Spec_dst = %v, want [192 0 2 20]", got)
		}
		if got := [4]byte(msgs[0].Data[8:12]); got != [4]byte{0, 0, 0, 0} {
			t.Fatalf("reply IP_PKTINFO Addr = %v, want zero", got)
		}
	})

	t.Run("ipv6 global omits ifindex while link-local preserves zone and ifindex", func(t *testing.T) {
		globalAddr := netip.MustParseAddr("2001:db8::2")
		rxGlobal := unix.PktInfo6(&unix.Inet6Pktinfo{
			Addr:    globalAddr.As16(),
			Ifindex: 5,
		})
		local, truncated := parseUDPLocalAddr(rxGlobal, 0)
		if truncated || local != globalAddr || local.Zone() != "" {
			t.Fatalf("global parse = (%v, %v), want (%v, false) with empty zone", local, truncated, globalAddr)
		}
		replyGlobal := buildUDPReplyOOB(netip.MustParseAddrPort("[2001:db8::9]:50000"), local)
		msgs, err := unix.ParseSocketControlMessage(replyGlobal)
		if err != nil || len(msgs) != 1 {
			t.Fatalf("ParseSocketControlMessage(replyGlobal) = %v, %v", msgs, err)
		}
		if msgs[0].Header.Level != unix.SOL_IPV6 || msgs[0].Header.Type != unix.IPV6_PKTINFO {
			t.Fatalf("unexpected global header: %+v", msgs[0].Header)
		}
		if got := netip.AddrFrom16([16]byte(msgs[0].Data[0:16])); got != globalAddr {
			t.Fatalf("reply IPV6_PKTINFO Addr = %v, want %v", got, globalAddr)
		}
		if idx := binary.NativeEndian.Uint32(msgs[0].Data[16:20]); idx != 0 {
			t.Fatalf("global reply IPV6_PKTINFO Ifindex = %d, want 0", idx)
		}

		llAddr := netip.MustParseAddr("fe80::2")
		rxLL := unix.PktInfo6(&unix.Inet6Pktinfo{
			Addr:    llAddr.As16(),
			Ifindex: 5,
		})
		localLL, truncated := parseUDPLocalAddr(rxLL, 0)
		wantLL := llAddr.WithZone("5")
		if truncated || localLL != wantLL {
			t.Fatalf("link-local parse = (%v, %v), want (%v, false)", localLL, truncated, wantLL)
		}
		replyLL := buildUDPReplyOOB(netip.MustParseAddrPort("[fe80::9%5]:50000"), localLL)
		msgs, err = unix.ParseSocketControlMessage(replyLL)
		if err != nil || len(msgs) != 1 {
			t.Fatalf("ParseSocketControlMessage(replyLL) = %v, %v", msgs, err)
		}
		if got := netip.AddrFrom16([16]byte(msgs[0].Data[0:16])); got != llAddr {
			t.Fatalf("link-local reply Addr = %v, want %v", got, llAddr)
		}
		if idx := binary.NativeEndian.Uint32(msgs[0].Data[16:20]); idx != 5 {
			t.Fatalf("link-local reply Ifindex = %d, want 5", idx)
		}

		// Link-local without ifindex/zone is rejected safely.
		rxLLZero := unix.PktInfo6(&unix.Inet6Pktinfo{Addr: llAddr.As16(), Ifindex: 0})
		if got, _ := parseUDPLocalAddr(rxLLZero, 0); got.IsValid() {
			t.Fatalf("link-local with zero ifindex should be ignored, got %v", got)
		}
		if got := buildUDPReplyOOB(netip.MustParseAddrPort("[fe80::9%5]:50000"), llAddr); got != nil {
			t.Fatalf("link-local without zone should return nil OOB, got %x", got)
		}
	})

	t.Run("ipv4-mapped inside IPV6_PKTINFO unmaps to IPv4 IP_PKTINFO", func(t *testing.T) {
		mapped := netip.MustParseAddr("::ffff:192.0.2.30")
		rx := unix.PktInfo6(&unix.Inet6Pktinfo{Addr: mapped.As16(), Ifindex: 3})
		local, truncated := parseUDPLocalAddr(rx, 0)
		if truncated || local != netip.MustParseAddr("192.0.2.30") {
			t.Fatalf("parse mapped IPV6_PKTINFO = (%v, %v), want (192.0.2.30, false)", local, truncated)
		}
		replyOOB := buildUDPReplyOOB(netip.MustParseAddrPort("198.51.100.5:40000"), local)
		msgs, err := unix.ParseSocketControlMessage(replyOOB)
		if err != nil || len(msgs) != 1 || msgs[0].Header.Level != unix.SOL_IP || msgs[0].Header.Type != unix.IP_PKTINFO {
			t.Fatalf("expected SOL_IP/IP_PKTINFO reply, got %+v err=%v", msgs, err)
		}
	})

	t.Run("truncation, missing, unrelated, non-unicast, and family mismatch", func(t *testing.T) {
		validV4 := unix.PktInfo4(&unix.Inet4Pktinfo{Addr: [4]byte{127, 0, 0, 2}})

		if addr, truncated := parseUDPLocalAddr(validV4, unix.MSG_CTRUNC); addr.IsValid() || !truncated {
			t.Fatalf("MSG_CTRUNC = (%v, %v), want (invalid, true)", addr, truncated)
		}
		if addr, truncated := parseUDPLocalAddr(nil, 0); addr.IsValid() || truncated {
			t.Fatalf("empty OOB = (%v, %v), want (invalid, false)", addr, truncated)
		}
		if addr, truncated := parseUDPLocalAddr(validV4[:4], 0); addr.IsValid() || truncated {
			t.Fatalf("short header OOB = (%v, %v), want (invalid, false)", addr, truncated)
		}
		shortV4 := makeRawCmsg(unix.SOL_IP, unix.IP_PKTINFO, []byte{1, 2, 3, 4})
		if addr, truncated := parseUDPLocalAddr(shortV4, 0); addr.IsValid() || truncated {
			t.Fatalf("short IP_PKTINFO = (%v, %v), want (invalid, false)", addr, truncated)
		}
		shortV6 := makeRawCmsg(unix.SOL_IPV6, unix.IPV6_PKTINFO, []byte{1, 2, 3, 4})
		if addr, truncated := parseUDPLocalAddr(shortV6, 0); addr.IsValid() || truncated {
			t.Fatalf("short IPV6_PKTINFO = (%v, %v), want (invalid, false)", addr, truncated)
		}
		unrelated := makeRawCmsg(unix.SOL_SOCKET, unix.SO_TIMESTAMP, make([]byte, 16))
		combined := append(append([]byte(nil), unrelated...), validV4...)
		if addr, truncated := parseUDPLocalAddr(combined, 0); truncated || addr != netip.MustParseAddr("127.0.0.2") {
			t.Fatalf("unrelated+IP_PKTINFO = (%v, %v), want (127.0.0.2, false)", addr, truncated)
		}
		for _, bad := range []netip.Addr{
			netip.MustParseAddr("0.0.0.0"),
			netip.MustParseAddr("255.255.255.255"),
			netip.MustParseAddr("224.0.0.1"),
		} {
			rx := unix.PktInfo4(&unix.Inet4Pktinfo{Spec_dst: [4]byte{127, 0, 0, 1}, Addr: bad.As4()})
			if addr, _ := parseUDPLocalAddr(rx, 0); addr.IsValid() {
				t.Fatalf("non-unicast %v should be rejected, got %v", bad, addr)
			}
		}
		if oob := buildUDPReplyOOB(netip.MustParseAddrPort("[2001:db8::1]:1234"), netip.MustParseAddr("127.0.0.2")); oob != nil {
			t.Fatalf("mismatched client/local family should return nil OOB, got %x", oob)
		}
	})
}

func TestLinuxUDPMultiIPReplySourceAndSessionIsolation(t *testing.T) {
	// Echo backend returns "<upstreamAddr>|<payload>" so the test can verify
	// both payload integrity and whether two requests hit isolated sessions.
	backend, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := backend.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			reply := from.String() + "|" + string(buf[:n])
			_, _ = backend.WriteToUDPAddrPort([]byte(reply), from)
		}
	}()
	backendPort := backend.LocalAddr().(*net.UDPAddr).Port

	hasIPv6 := false
	if probe, err := net.ListenPacket("udp6", "[::1]:0"); err == nil {
		hasIPv6 = true
		_ = probe.Close()
	}

	for _, listen := range []string{"0.0.0.0", "::"} {
		t.Run("listen_"+listen, func(t *testing.T) {
			port := freeWildcardUDPPort(t, listen)
			spec := shared.ForwardRule{
				ID:             "multi-ip-" + listen,
				Name:           "multi-ip-" + listen,
				Network:        "udp",
				Listen:         listen,
				Port:           port,
				Targets:        []shared.ForwardTarget{{Host: "127.0.0.1", Port: backendPort}},
				ObserveClients: true,
				RouteID:        "route-multi",
				ClientNodeID:   "node-multi",
				Enabled:        true,
			}
			svc, err := Start([]shared.ForwardRule{spec})
			if err != nil {
				t.Fatal(err)
			}
			defer svc.Close()

			// Single client socket bound to one source IP and port alternating
			// requests to 127.0.0.1:<port> and 127.0.0.2:<port>.
			client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			clientAddrPort := client.LocalAddr().(*net.UDPAddr).AddrPort()
			clientAddrPort = netip.AddrPortFrom(clientAddrPort.Addr().Unmap(), clientAddrPort.Port())

			ip1 := netip.MustParseAddr("127.0.0.1")
			ip2 := netip.MustParseAddr("127.0.0.2")
			dst1 := netip.AddrPortFrom(ip1, uint16(port))
			dst2 := netip.AddrPortFrom(ip2, uint16(port))

			exchange := func(dst netip.AddrPort, payload string) string {
				t.Helper()
				_ = client.SetDeadline(time.Now().Add(2 * time.Second))
				if _, err := client.WriteToUDPAddrPort([]byte(payload), dst); err != nil {
					t.Fatalf("write to %s: %v", dst, err)
				}
				buf := make([]byte, 256)
				n, from, err := client.ReadFromUDPAddrPort(buf)
				if err != nil {
					t.Fatalf("read reply for %s (%q): %v", dst, payload, err)
				}
				gotFrom := netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
				if gotFrom != dst {
					t.Fatalf("reply source %s != request destination %s (payload=%q)", gotFrom, dst, payload)
				}
				upstream, echoed, ok := strings.Cut(string(buf[:n]), "|")
				if !ok || echoed != payload {
					t.Fatalf("unexpected reply %q for payload %q", buf[:n], payload)
				}
				return upstream
			}

			up1a := exchange(dst1, "req-1-a")
			up2a := exchange(dst2, "req-2-a")
			if up1a == up2a {
				t.Fatalf("same client %s hitting %s and %s reused one session (%s); want isolated sessions", clientAddrPort, ip1, ip2, up1a)
			}
			for i, msg := range []string{"b", "c", "d"} {
				if got := exchange(dst1, "req-1-"+msg); got != up1a {
					t.Fatalf("round %d to %s changed session: got %s, want %s", i, ip1, got, up1a)
				}
				if got := exchange(dst2, "req-2-"+msg); got != up2a {
					t.Fatalf("round %d to %s changed session: got %s, want %s", i, ip2, got, up2a)
				}
			}

			// A connected UDP client talking to the secondary address 127.0.0.2
			// must also succeed (this fails/times out when replies leave from 127.0.0.1).
			connected, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(dst2))
			if err != nil {
				t.Fatal(err)
			}
			defer connected.Close()
			_ = connected.SetDeadline(time.Now().Add(2 * time.Second))
			if _, err := connected.Write([]byte("connected-secondary")); err != nil {
				t.Fatal(err)
			}
			cbuf := make([]byte, 256)
			cn, err := connected.Read(cbuf)
			if err != nil {
				t.Fatalf("connected client to %s timed out/failed: %v", dst2, err)
			}
			if _, echoed, ok := strings.Cut(string(cbuf[:cn]), "|"); !ok || echoed != "connected-secondary" {
				t.Fatalf("unexpected connected reply: %q", cbuf[:cn])
			}

			// Verify session map keys, perSource counting, and client observations.
			r := svc.rules[spec.ID+"\x00udp"]
			r.mu.Lock()
			s1 := r.sessions[makeUDPSessionKey(clientAddrPort, ip1)]
			s2 := r.sessions[makeUDPSessionKey(clientAddrPort, ip2)]
			perSrcV4 := r.perSource[ip1]
			sessionCount := len(r.sessions)
			r.mu.Unlock()
			if s1 == nil || s2 == nil || s1 == s2 {
				t.Fatalf("expected two distinct sessions for %s -> (%s, %s), got s1=%p s2=%p", clientAddrPort, ip1, ip2, s1, s2)
			}
			if sessionCount != 3 {
				t.Fatalf("expected 3 IPv4 sessions (2 alternating + 1 connected), got %d", sessionCount)
			}
			if perSrcV4 != 3 {
				t.Fatalf("expected perSource[127.0.0.1]=3, got %d", perSrcV4)
			}

			// Dual-stack IPv6 check on the same wildcard port when the listener
			// is a dual-stack AF_INET6 socket.
			testV6 := hasIPv6 && r.listener.(*net.UDPConn).LocalAddr().(*net.UDPAddr).IP.To4() == nil
			if testV6 {
				client6, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback, Port: 0})
				if err != nil {
					t.Fatalf("listen ipv6 client: %v", err)
				}
				defer client6.Close()
				dst6 := netip.AddrPortFrom(netip.MustParseAddr("::1"), uint16(port))
				_ = client6.SetDeadline(time.Now().Add(2 * time.Second))
				if _, err := client6.WriteToUDPAddrPort([]byte("req-v6"), dst6); err != nil {
					t.Fatalf("write ipv6 to %s: %v", dst6, err)
				}
				v6buf := make([]byte, 256)
				n6, from6, err := client6.ReadFromUDPAddrPort(v6buf)
				if err != nil {
					t.Fatalf("read ipv6 reply from %s: %v", dst6, err)
				}
				if from6 != dst6 {
					t.Fatalf("ipv6 reply source %s != %s", from6, dst6)
				}
				if _, echoed, ok := strings.Cut(string(v6buf[:n6]), "|"); !ok || echoed != "req-v6" {
					t.Fatalf("unexpected ipv6 reply %q", v6buf[:n6])
				}

				client6AddrPort := client6.LocalAddr().(*net.UDPAddr).AddrPort()
				r.mu.Lock()
				s6 := r.sessions[makeUDPSessionKey(client6AddrPort, netip.MustParseAddr("::1"))]
				perSrcV6 := r.perSource[netip.MustParseAddr("::1")]
				r.mu.Unlock()
				if s6 == nil || len(s6.replyOOB) == 0 {
					t.Fatalf("expected IPv6 session with IPV6_PKTINFO replyOOB, got %+v", s6)
				}
				if perSrcV6 != 1 {
					t.Fatalf("expected perSource[::1]=1, got %d", perSrcV6)
				}
			}

			snap := svc.ConnectionSnapshot()
			seen := map[string]bool{}
			for _, p := range snap {
				seen[p.IP] = true
			}
			if !seen["127.0.0.1"] {
				t.Fatalf("ConnectionSnapshot missing 127.0.0.1: %+v", snap)
			}
			if testV6 && !seen["::1"] {
				t.Fatalf("ConnectionSnapshot missing ::1: %+v", snap)
			}
		})
	}
}

func TestLinuxUDPPktInfoOnPureIPv4WildcardSocket(t *testing.T) {
	lc := net.ListenConfig{Control: enableUDPPktInfoControl}
	pc, err := lc.ListenPacket(context.Background(), "udp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	server := pc.(*net.UDPConn)
	port := uint16(server.LocalAddr().(*net.UDPAddr).Port)

	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 256)
		oob := make([]byte, udpOOBInitSize)
		for range 2 {
			n, oobn, flags, client, err := server.ReadMsgUDPAddrPort(buf, oob)
			if err != nil {
				return
			}
			local, truncated := parseUDPLocalAddr(oob[:oobn], flags)
			clear(oob[:oobn])
			if truncated || !local.IsValid() {
				return
			}
			replyOOB := buildUDPReplyOOB(client, local)
			_, _, _ = server.WriteMsgUDPAddrPort(buf[:n], replyOOB, client)
		}
	}()

	client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	for _, ipStr := range []string{"127.0.0.2", "127.0.0.1"} {
		dst := netip.AddrPortFrom(netip.MustParseAddr(ipStr), port)
		_ = client.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := client.WriteToUDPAddrPort([]byte(ipStr), dst); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 64)
		n, from, err := client.ReadFromUDPAddrPort(buf)
		if err != nil {
			t.Fatalf("read from %s: %v", dst, err)
		}
		got := netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		if got != dst || string(buf[:n]) != ipStr {
			t.Fatalf("got (%s, %q), want (%s, %q)", got, buf[:n], dst, ipStr)
		}
	}
	<-done
}

func TestLinuxUDPExplicitBindKeepsLocalAddressWithoutPktInfo(t *testing.T) {
	backend, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	go func() {
		buf := make([]byte, 128)
		for {
			n, from, err := backend.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = backend.WriteTo(buf[:n], from)
		}
	}()

	port := freeWildcardUDPPort(t, "127.0.0.2")
	spec := shared.ForwardRule{
		ID:      "explicit-v4",
		Name:    "explicit-v4",
		Network: "udp",
		Listen:  "127.0.0.2",
		Port:    port,
		Targets: []shared.ForwardTarget{{Host: "127.0.0.1", Port: backend.LocalAddr().(*net.UDPAddr).Port}},
		Enabled: true,
	}
	svc, err := Start([]shared.ForwardRule{spec})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	dst := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.2"), uint16(port))
	_ = client.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := client.WriteToUDPAddrPort([]byte("explicit"), dst); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, from, err := client.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatal(err)
	}
	got := netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
	if got != dst || string(buf[:n]) != "explicit" {
		t.Fatalf("explicit bind reply = (%s, %q), want (%s, %q)", got, buf[:n], dst, "explicit")
	}

	r := svc.rules[spec.ID+"\x00udp"]
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.sessions) != 1 {
		t.Fatalf("expected 1 session, got %d", len(r.sessions))
	}
	for k, s := range r.sessions {
		if k.local.IsValid() || len(s.replyOOB) != 0 {
			t.Fatalf("explicit bind should not populate pktinfo local/OOB: key=%+v oob=%x", k, s.replyOOB)
		}
	}
}

func TestLinuxUDPPktInfoFallsBackAndRecoversAfterCtrunc(t *testing.T) {
	backend, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	go func() {
		buf := make([]byte, 128)
		for {
			n, from, err := backend.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			_, _ = backend.WriteToUDPAddrPort(buf[:n], from)
		}
	}()
	backendPort := backend.LocalAddr().(*net.UDPAddr).Port

	t.Run("missing pktinfo forwards by client and warns once per rule", func(t *testing.T) {
		var logs bytes.Buffer
		previous := log.Writer()
		log.SetOutput(&logs)
		defer log.SetOutput(previous)
		rawListener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		svc := &Service{rules: map[string]*rule{}}
		r := &rule{
			svc:       svc,
			spec:      shared.ForwardRule{ID: "missing-oob", Name: "missing-oob", Network: "udp", Listen: "0.0.0.0"},
			stats:     &counter{},
			targets:   []*target{newTarget("127.0.0.1", backendPort)},
			listener:  rawListener,
			done:      make(chan struct{}),
			sessions:  map[udpSessionKey]*udpSession{},
			perSource: map[netip.Addr]int{},
		}
		svc.wg.Add(1)
		go r.serveUDP(rawListener, true)
		defer func() {
			r.stop()
			svc.wg.Wait()
		}()

		client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		dst := rawListener.LocalAddr().(*net.UDPAddr).AddrPort()
		exchange := func(payload string) {
			t.Helper()
			_ = client.SetDeadline(time.Now().Add(2 * time.Second))
			if _, err := client.WriteToUDPAddrPort([]byte(payload), dst); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 64)
			n, from, err := client.ReadFromUDPAddrPort(buf)
			if err != nil || from != dst || string(buf[:n]) != payload {
				t.Fatalf("fallback reply = (%s, %q, %v), want (%s, %q, nil)", from, buf[:n], err, dst, payload)
			}
		}
		exchange("first")
		exchange("second")
		key := makeUDPSessionKey(client.LocalAddr().(*net.UDPAddr).AddrPort(), netip.Addr{})
		r.mu.Lock()
		session, sessions, count := r.sessions[key], len(r.sessions), r.count
		r.mu.Unlock()
		if session == nil || session.replyOOB != nil || sessions != 1 || count != 1 || svc.udpTotal.Load() != 1 {
			t.Fatalf("expected one client-only session without reply OOB: sessions=%d count=%d total=%d", sessions, count, svc.udpTotal.Load())
		}
		// Exercise openSession independently with a key for which the reply
		// control message cannot be constructed. A second session must not log again.
		other := makeUDPSessionKey(netip.MustParseAddrPort("127.0.0.1:40000"), netip.MustParseAddr("::1"))
		if s := r.openSession(rawListener, other, true); s == nil || s.replyOOB != nil {
			t.Fatal("failed to open a fallback session for mismatched address families")
		}
		// Later packets with a destination must not reuse a client-only session.
		raw, err := rawListener.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		if err := enableUDPPktInfoControl("udp4", "", raw); err != nil {
			t.Fatal(err)
		}
		exchange("recovered")
		r.mu.Lock()
		pinned := r.sessions[makeUDPSessionKey(key.client, dst.Addr())]
		r.mu.Unlock()
		if pinned == nil || len(pinned.replyOOB) == 0 || pinned == session {
			t.Fatal("recovered pktinfo did not create a separate pinned session")
		}
		const warning = `转发 "missing-oob" 未取得 UDP 目标地址，回包源地址交由系统选择`
		if strings.Count(logs.String(), warning) != 1 {
			t.Fatalf("expected one fallback warning, got %q", logs.String())
		}
	})

	t.Run("MSG_CTRUNC drops truncated packets, grows OOB, and replies from exact secondary IP", func(t *testing.T) {
		prevInit := udpOOBInitSize
		udpOOBInitSize = 8 // Smaller than CmsgSpace(SizeofInet4Pktinfo) to force initial MSG_CTRUNC.
		t.Cleanup(func() { udpOOBInitSize = prevInit })

		port := freeWildcardUDPPort(t, "0.0.0.0")
		spec := shared.ForwardRule{
			ID:      "ctrunc-grow",
			Name:    "ctrunc-grow",
			Network: "udp",
			Listen:  "0.0.0.0",
			Port:    port,
			Targets: []shared.ForwardTarget{{Host: "127.0.0.1", Port: backendPort}},
			Enabled: true,
		}
		svc, err := Start([]shared.ForwardRule{spec})
		if err != nil {
			t.Fatal(err)
		}
		defer svc.Close()

		client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		dst := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.2"), uint16(port))

		buf := make([]byte, 64)
		gotReply := false
		for i := range 6 {
			if _, err := client.WriteToUDPAddrPort([]byte("probe"), dst); err != nil {
				t.Fatalf("attempt %d write: %v", i, err)
			}
			_ = client.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			n, from, err := client.ReadFromUDPAddrPort(buf)
			if err != nil {
				continue
			}
			got := netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
			if got != dst || string(buf[:n]) != "probe" {
				t.Fatalf("reply after ctrunc = (%s, %q), want (%s, %q)", got, buf[:n], dst, "probe")
			}
			gotReply = true
			break
		}
		if !gotReply {
			t.Fatalf("listener never recovered after MSG_CTRUNC OOB growth")
		}

		r := svc.rules[spec.ID+"\x00udp"]
		if r.udpFallbackLogged.Load() {
			t.Fatal("truncated control data must not trigger fallback")
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		if len(r.sessions) != 1 {
			t.Fatalf("expected exactly 1 pinned session (no empty-local fallback), got %d: %+v", len(r.sessions), r.sessions)
		}
		for k := range r.sessions {
			if k.local != netip.MustParseAddr("127.0.0.2") {
				t.Fatalf("unexpected session local IP %v, want 127.0.0.2", k.local)
			}
		}
	})
}
