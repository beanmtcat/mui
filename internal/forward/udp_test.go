package forward

import (
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"mui/internal/shared"
)

func TestUDPSessionKeyCanonicalizationAndIsolation(t *testing.T) {
	c4 := netip.MustParseAddrPort("127.0.0.1:40000")
	c4Mapped := netip.MustParseAddrPort("[::ffff:127.0.0.1]:40000")
	l1 := netip.MustParseAddr("127.0.0.1")
	l1Mapped := netip.MustParseAddr("::ffff:127.0.0.1")
	l2 := netip.MustParseAddr("127.0.0.2")

	k1 := makeUDPSessionKey(c4, l1)
	k1Mapped := makeUDPSessionKey(c4Mapped, l1Mapped)
	k2 := makeUDPSessionKey(c4, l2)
	kNoLocal := makeUDPSessionKey(c4, netip.Addr{})

	if k1 != k1Mapped {
		t.Fatalf("IPv4-mapped addresses did not canonicalize: %+v vs %+v", k1, k1Mapped)
	}
	if k1 == k2 {
		t.Fatalf("distinct local destination IPs collided in session key: %+v", k1)
	}
	if k1 == kNoLocal {
		t.Fatalf("explicit local IP collided with empty local IP: %+v", k1)
	}

	c6 := netip.MustParseAddrPort("[fe80::2%2]:40000")
	llZone2 := netip.MustParseAddr("fe80::1%2")
	llZone3 := netip.MustParseAddr("fe80::1%3")
	if makeUDPSessionKey(c6, llZone2) == makeUDPSessionKey(c6, llZone3) {
		t.Fatal("distinct IPv6 zones collided in session key")
	}
}

func TestIsWildcardListenAndValidLocalUnicast(t *testing.T) {
	for addr, want := range map[string]bool{
		"":               true,
		"0.0.0.0":        true,
		"::":             true,
		"::ffff:0.0.0.0": true,
		"127.0.0.1":      false,
		"127.0.0.2":      false,
		"::1":            false,
		"192.0.2.10":     false,
		"2001:db8::1":    false,
	} {
		if got := isWildcardListen(addr); got != want {
			t.Errorf("isWildcardListen(%q) = %v, want %v", addr, got, want)
		}
	}

	for addr, want := range map[string]bool{
		"127.0.0.1":         true,
		"127.0.0.2":         true,
		"192.0.2.20":        true,
		"::ffff:192.0.2.20": true,
		"::1":               true,
		"2001:db8::2":       true,
		"fe80::1%2":         true,
		"0.0.0.0":           false,
		"::":                false,
		"::ffff:0.0.0.0":    false,
		"255.255.255.255":   false,
		"224.0.0.1":         false,
		"ff02::1":           false,
	} {
		if got := validLocalUnicast(netip.MustParseAddr(addr)); got != want {
			t.Errorf("validLocalUnicast(%q) = %v, want %v", addr, got, want)
		}
	}
	if validLocalUnicast(netip.Addr{}) {
		t.Error("validLocalUnicast(zero) = true, want false")
	}

	c4 := netip.MustParseAddrPort("127.0.0.1:40000")
	c4Mapped := netip.MustParseAddrPort("[::ffff:127.0.0.1]:40000")
	c6 := netip.MustParseAddrPort("[::1]:40000")
	c6LL := netip.MustParseAddrPort("[fe80::2%2]:40000")
	for _, tc := range []struct {
		name   string
		client netip.AddrPort
		local  netip.Addr
		want   bool
	}{
		{"missing local", c4, netip.Addr{}, false},
		{"non-unicast local", c4, netip.MustParseAddr("255.255.255.255"), false},
		{"v4 client with v6 local", c4, netip.MustParseAddr("::1"), false},
		{"v6 client with v4 local", c6, netip.MustParseAddr("127.0.0.2"), false},
		{"v6 link-local missing zone", c6LL, netip.MustParseAddr("fe80::1"), false},
		{"v4 valid", c4, netip.MustParseAddr("127.0.0.2"), true},
		{"v4 link-local valid", c4, netip.MustParseAddr("169.254.1.2"), true},
		{"v4 mapped client valid", c4Mapped, netip.MustParseAddr("127.0.0.2"), true},
		{"v6 valid", c6, netip.MustParseAddr("::1"), true},
		{"v6 link-local with zone", c6LL, netip.MustParseAddr("fe80::1%2"), true},
	} {
		if got := validUDPReplySource(tc.client, tc.local); got != tc.want {
			t.Errorf("validUDPReplySource(%s) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestUDPPerSourceAndClientObservationsWithMultiLocalSessions(t *testing.T) {
	svc := &Service{rules: map[string]*rule{}}
	spec := shared.ForwardRule{
		ID:             "entry-udp",
		Name:           "entry-udp",
		Network:        "udp",
		Listen:         "0.0.0.0",
		Port:           50094,
		ObserveClients: true,
		RouteID:        "route-1",
		ClientNodeID:   "node-1",
		Enabled:        true,
	}
	r := &rule{
		svc:       svc,
		spec:      spec,
		sessions:  map[udpSessionKey]*udpSession{},
		perSource: map[netip.Addr]int{},
	}
	svc.rules[spec.ID+"\x00udp"] = r

	client := netip.MustParseAddrPort("203.0.113.9:51234")
	src := client.Addr()
	k1 := makeUDPSessionKey(client, netip.MustParseAddr("198.51.100.10"))
	k2 := makeUDPSessionKey(client, netip.MustParseAddr("198.51.100.20"))

	if !r.admit(src, &svc.udpTotal, maxUDPTotal, maxUDPPerRule, 2) {
		t.Fatal("first admit unexpectedly failed")
	}
	if !r.admit(src, &svc.udpTotal, maxUDPTotal, maxUDPPerRule, 2) {
		t.Fatal("second admit unexpectedly failed")
	}
	if r.admit(src, &svc.udpTotal, maxUDPTotal, maxUDPPerRule, 2) {
		t.Fatal("perSource limit must bound sessions by client source IP across local destination IPs")
	}

	now := time.Now()
	s1 := &udpSession{}
	s1.last.Store(now.Add(-5 * time.Second).UnixNano())
	s2 := &udpSession{}
	s2.last.Store(now.UnixNano())

	r.mu.Lock()
	r.sessions[k1] = s1
	r.sessions[k2] = s2
	r.mu.Unlock()

	if r.perSource[src] != 2 || r.count != 2 || svc.udpTotal.Load() != 2 {
		t.Fatalf("unexpected counts: perSource=%d count=%d total=%d", r.perSource[src], r.count, svc.udpTotal.Load())
	}

	snap := svc.ConnectionSnapshot()
	if len(snap) != 1 || snap[0].IP != src.String() || snap[0].RouteID != "route-1" || snap[0].NodeID != "node-1" {
		t.Fatalf("unexpected client snapshot: %+v", snap)
	}

	r.mu.Lock()
	delete(r.sessions, k1)
	r.mu.Unlock()
	r.release(src, &svc.udpTotal)

	if len(r.sessions) != 1 || r.sessions[k2] != s2 {
		t.Fatalf("removing k1 disturbed k2: %+v", r.sessions)
	}
	if r.perSource[src] != 1 || r.count != 1 || svc.udpTotal.Load() != 1 {
		t.Fatalf("unexpected counts after single release: perSource=%d count=%d total=%d", r.perSource[src], r.count, svc.udpTotal.Load())
	}

	r.mu.Lock()
	delete(r.sessions, k2)
	r.mu.Unlock()
	r.release(src, &svc.udpTotal)

	if _, exists := r.perSource[src]; exists || r.count != 0 || svc.udpTotal.Load() != 0 {
		t.Fatalf("perSource entry leaked after releasing all sessions: perSource=%v count=%d total=%d", r.perSource, r.count, svc.udpTotal.Load())
	}
}

func TestUDPWildcardAndExplicitBindForwarding(t *testing.T) {
	backend, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	go func() {
		buf := make([]byte, 256)
		for {
			n, from, err := backend.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = backend.WriteTo(buf[:n], from)
		}
	}()
	backendPort := backend.LocalAddr().(*net.UDPAddr).Port

	for _, listen := range []string{"0.0.0.0", "127.0.0.1"} {
		t.Run(listen, func(t *testing.T) {
			port := freePort(t, "udp")
			spec := shared.ForwardRule{
				ID:      "u-" + listen,
				Name:    "u-" + listen,
				Network: "udp",
				Listen:  listen,
				Port:    port,
				Targets: []shared.ForwardTarget{{Host: "127.0.0.1", Port: backendPort}},
				Enabled: true,
			}
			svc, err := Start([]shared.ForwardRule{spec})
			if err != nil {
				t.Fatal(err)
			}
			defer svc.Close()

			c, err := net.Dial("udp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(2 * time.Second))
			if _, err := c.Write([]byte("hello")); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 32)
			n, err := c.Read(buf)
			if err != nil || string(buf[:n]) != "hello" {
				t.Fatalf("echo = %q, err = %v", buf[:n], err)
			}
		})
	}
}
