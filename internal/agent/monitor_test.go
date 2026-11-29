package agent

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	komariunit "github.com/komari-monitor/komari-agent/monitoring/unit"

	"mui/internal/shared"
)

func TestCollectMonitorSampleAndHostPopulation(t *testing.T) {
	now := time.Date(2026, 11, 14, 7, 0, 0, 0, time.UTC)
	sample := buildMonitorSample(
		now,
		komariunit.CpuInfo{CPUUsage: 37.5},
		komariunit.LoadInfo{Load1: 0.42, Load5: 0.35, Load15: 0.28},
		komariunit.RamInfo{Used: 2 << 30, Total: 8 << 30},
		komariunit.RamInfo{Used: 128 << 20, Total: 1 << 30},
		komariunit.DiskInfo{Used: 20 << 30, Total: 80 << 30},
		100_000_000, 250_000_000, 12_000, 48_000,
		42, 7, 130,
		86_400,
	)
	if !sample.At.Equal(now) || sample.CPU != 37.5 || sample.Load1 != 0.42 || sample.RAMUsed != 2<<30 || sample.RAMTotal != 8<<30 ||
		sample.NetUp != 12_000 || sample.NetDown != 48_000 || sample.NetTotalUp != 100_000_000 || sample.NetTotalDown != 250_000_000 ||
		sample.TCP != 42 || sample.UDP != 7 || sample.Process != 130 || sample.Uptime != 86_400 {
		t.Fatalf("unexpected MonitorSample population: %+v", sample)
	}

	host := buildMonitorHost(
		komariunit.CpuInfo{CPUName: "AMD EPYC 7763", CPUCores: 4, CPUPhysicalCores: 2},
		komariunit.RamInfo{Total: 8 << 30},
		komariunit.RamInfo{Total: 1 << 30},
		komariunit.DiskInfo{Total: 80 << 30},
		"amd64", "Debian GNU/Linux 13", "6.12.0-amd64", "kvm",
	)
	if host.CPUName != "AMD EPYC 7763" || host.CPUCores != 4 || host.CPUPhysicalCores != 2 ||
		host.Arch != "amd64" || host.OS != "Debian GNU/Linux 13" || host.Kernel != "6.12.0-amd64" ||
		host.Virtualization != "kvm" || host.MemTotal != 8<<30 || host.SwapTotal != 1<<30 || host.DiskTotal != 80<<30 {
		t.Fatalf("unexpected MonitorHost population: %+v", host)
	}
}

func TestMonitorPollIntervalBackoffAndClip(t *testing.T) {
	if got := monitorPollInterval(0); got != 5*time.Second {
		t.Fatalf("expected 5s normal interval, got %v", got)
	}
	if got := monitorPollInterval(1); got != 5*time.Second {
		t.Fatalf("expected single failure to keep 5s before consecutive failures, got %v", got)
	}
	if got := monitorPollInterval(2); got != 30*time.Second {
		t.Fatalf("expected consecutive failures to back off to 30s, got %v", got)
	}
	if got := monitorPollInterval(10); got != 30*time.Second {
		t.Fatalf("expected backoff to stay at 30s, got %v", got)
	}

	// Sanitize NaN / Inf and UTF-8 boundary clipping.
	if got := sanitizeAgentFloat(math.NaN(), 0, 100); got != 0 {
		t.Fatalf("NaN should sanitize to 0, got %v", got)
	}
	if got := sanitizeAgentFloat(150, 0, 100); got != 100 {
		t.Fatalf("expected clamp to 100, got %v", got)
	}
	clipped := clipAgentUTF8Bytes(strings.Repeat("测", 60), 128)
	if len(clipped) > 128 || clipped == "" {
		t.Fatalf("unexpected clipped UTF-8 length %d", len(clipped))
	}

	// Ping result buffer holds at least 10 minutes for 3 tasks at 30s intervals (60)
	// and does not grow unboundedly when the panel is unreachable.
	if maxPendingPingResults < 60 {
		t.Fatalf("expected maxPendingPingResults >= 60, got %d", maxPendingPingResults)
	}
	runner := newMonitorPingRunner(func(context.Context, string) ([]int, int) { return []int{12}, 1 })
	for i := 0; i < maxPendingPingResults+36; i++ {
		runner.record(shared.PingResult{TaskID: "t1", At: time.Now(), Ms: i})
	}
	drained := runner.drain()
	if len(drained) != maxPendingPingResults {
		t.Fatalf("expected bounded %d results, got %d", maxPendingPingResults, len(drained))
	}
	if len(runner.drain()) != 0 {
		t.Fatal("expected drain to clear pending results without resending")
	}
}

func TestMonitorTCPPingRejectsInternalMixedAndDNSRebinding(t *testing.T) {
	lookup := func(_ context.Context, _, host string) ([]netip.Addr, error) {
		switch host {
		case "public.example":
			return []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("2606:4700:4700::1111")}, nil
		case "mixed.example":
			return []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("10.0.0.1")}, nil
		case "private.example":
			return []netip.Addr{netip.MustParseAddr("192.168.1.10")}, nil
		default:
			return nil, errors.New("no such host")
		}
	}
	for _, target := range []string{
		"",
		"127.0.0.1:80",
		"[::1]:80",
		"10.0.0.1:443",
		"172.16.0.1:443",
		"192.168.1.1:22",
		"100.64.0.1:80",
		"169.254.169.254:80",
		"[fe80::1]:80",
		"[fc00::1]:80",
		"[::ffff:127.0.0.1]:80",
		"private.example:443",
		"mixed.example:443",
		"public.example:0",
		"public.example:70000",
		"http://public.example:443",
	} {
		if addresses, err := resolveMonitorTCPTarget(context.Background(), target, lookup); err == nil {
			t.Fatalf("target %q resolved to %v, expected rejection", target, addresses)
		}
	}

	for _, test := range []struct {
		target string
		want   []string
	}{
		{"1.1.1.1:443", []string{"1.1.1.1:443"}},
		{"1.1.1.1", []string{"1.1.1.1:80"}},
		{"2606:4700:4700::1111", []string{"[2606:4700:4700::1111]:80"}},
		{"public.example:443", []string{"1.1.1.1:443", "[2606:4700:4700::1111]:443"}},
	} {
		addresses, err := resolveMonitorTCPTarget(context.Background(), test.target, lookup)
		if err != nil || !slices.Equal(addresses, test.want) {
			t.Fatalf("resolveMonitorTCPTarget(%q) = %v, %v; want %v", test.target, addresses, err, test.want)
		}
	}

	if okMs, sent := tcpPingMonitor(context.Background(), "169.254.169.254:80"); len(okMs) != 0 || sent != monitorPingBurst {
		t.Fatalf("metadata link-local ping returned okMs=%v sent=%d, want empty/%d", okMs, sent, monitorPingBurst)
	}

	// DNS rebinding guard: lookup is invoked once per burst, and Dial receives the
	// approved literal IP rather than the hostname (so a changed DNS record at
	// dial time cannot redirect the connection to 127.0.0.1).
	var lookups atomic.Int32
	rebindLookup := func(_ context.Context, _, _ string) ([]netip.Addr, error) {
		if lookups.Add(1) == 1 {
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	var dialed []string
	fakeDial := func(_ context.Context, _, addr string) (net.Conn, error) {
		dialed = append(dialed, addr)
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}
	firstOK, firstSent := tcpPingMonitorBurstWith(context.Background(), "rebind.example:443", monitorPingBurst, 0, rebindLookup, fakeDial)
	wantFirstDialed := []string{
		"93.184.216.34:443",
		"93.184.216.34:443",
		"93.184.216.34:443",
		"93.184.216.34:443",
		"93.184.216.34:443",
	}
	if firstSent != monitorPingBurst || len(firstOK) != monitorPingBurst || lookups.Load() != 1 || !slices.Equal(dialed, wantFirstDialed) {
		t.Fatalf("expected 5 literal public IP dials with 1 lookup, got ok=%v sent=%d lookups=%d dialed=%v", firstOK, firstSent, lookups.Load(), dialed)
	}
	secondOK, secondSent := tcpPingMonitorBurstWith(context.Background(), "rebind.example:443", monitorPingBurst, 0, rebindLookup, fakeDial)
	if secondSent != monitorPingBurst || len(secondOK) != 0 || len(dialed) != monitorPingBurst {
		t.Fatalf("expected rebound private answer to be rejected without dialing, got ok=%v sent=%d dialed=%v", secondOK, secondSent, dialed)
	}
}

func TestMonitorTCPPingDialTimeoutAndErrors(t *testing.T) {
	lookup := func(_ context.Context, _, _ string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
	}

	t.Run("first SYN succeeds in 150ms", func(t *testing.T) {
		dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
			timer := time.NewTimer(150 * time.Millisecond)
			defer timer.Stop()
			select {
			case <-timer.C:
				c1, c2 := net.Pipe()
				_ = c2.Close()
				return c1, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		okMs, sent := tcpPingMonitorBurstWith(context.Background(), "1.1.1.1:443", 1, 0, lookup, dial)
		ms, lost := summarizePingBurst(okMs, sent)
		if sent != 1 || lost != 0 || ms < 120 || ms > 500 {
			t.Fatalf("expected ~150ms latency with 0 loss, got ms=%d sent=%d lost=%d", ms, sent, lost)
		}
	})

	t.Run("dial blocking 1.2s for SYN retransmit counts as loss", func(t *testing.T) {
		var observedDeadline time.Duration
		dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
			if dl, ok := ctx.Deadline(); ok {
				observedDeadline = time.Until(dl)
			}
			timer := time.NewTimer(1200 * time.Millisecond)
			defer timer.Stop()
			select {
			case <-timer.C:
				c1, c2 := net.Pipe()
				_ = c2.Close()
				return c1, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		start := time.Now()
		okMs, sent := tcpPingMonitorBurstWith(context.Background(), "1.1.1.1:443", 1, 0, lookup, dial)
		elapsed := time.Since(start)
		ms, lost := summarizePingBurst(okMs, sent)
		if ms != -1 || sent != 1 || lost != 1 {
			t.Fatalf("expected -1/1/1 on 1.2s delayed dial, got ms=%d sent=%d lost=%d", ms, sent, lost)
		}
		if observedDeadline <= 0 || observedDeadline > 1100*time.Millisecond {
			t.Fatalf("expected per-dial deadline around 1000ms, got %v", observedDeadline)
		}
		if elapsed > 1500*time.Millisecond {
			t.Fatalf("expected timeout around 1000ms, took %v", elapsed)
		}
	})

	t.Run("immediate dial error counts as loss", func(t *testing.T) {
		dial := func(_ context.Context, _, _ string) (net.Conn, error) {
			return nil, errors.New("connection refused")
		}
		okMs, sent := tcpPingMonitorBurstWith(context.Background(), "1.1.1.1:443", 1, 0, lookup, dial)
		ms, lost := summarizePingBurst(okMs, sent)
		if ms != -1 || sent != 1 || lost != 1 {
			t.Fatalf("expected -1/1/1 on dial error, got ms=%d sent=%d lost=%d", ms, sent, lost)
		}
	})
}

func TestMonitorTCPPingBurst(t *testing.T) {
	t.Run("5 probes all succeed with averaged latency", func(t *testing.T) {
		delays := []time.Duration{
			100 * time.Millisecond,
			110 * time.Millisecond,
			120 * time.Millisecond,
			130 * time.Millisecond,
			140 * time.Millisecond,
		}
		var idx atomic.Int32
		var lookups atomic.Int32
		lookup := func(_ context.Context, _, _ string) ([]netip.Addr, error) {
			lookups.Add(1)
			return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
		}
		dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
			i := int(idx.Add(1) - 1)
			timer := time.NewTimer(delays[i])
			defer timer.Stop()
			select {
			case <-timer.C:
				c1, c2 := net.Pipe()
				_ = c2.Close()
				return c1, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		okMs, sent := tcpPingMonitorBurstWith(context.Background(), "burst.example:443", monitorPingBurst, 5*time.Millisecond, lookup, dial)
		ms, lost := summarizePingBurst(okMs, sent)
		if sent != 5 || lost != 0 || len(okMs) != 5 {
			t.Fatalf("expected sent=5 lost=0, got sent=%d lost=%d okMs=%v", sent, lost, okMs)
		}
		if ms < 110 || ms > 165 {
			t.Fatalf("expected avg around 120ms, got %d (okMs=%v)", ms, okMs)
		}
		if lookups.Load() != 1 {
			t.Fatalf("expected exactly 1 DNS lookup per burst, got %d", lookups.Load())
		}
		// Verify exact rounding helper on deterministic latencies [100,110,120,130,140] -> 120.
		if exactMs, exactLost := summarizePingBurst([]int{100, 110, 120, 130, 140}, 5); exactMs != 120 || exactLost != 0 {
			t.Fatalf("summarizePingBurst exact = (%d, %d), want (120, 0)", exactMs, exactLost)
		}
	})

	t.Run("2nd and 4th probes block 1.2s and count as loss", func(t *testing.T) {
		var idx atomic.Int32
		lookup := func(_ context.Context, _, _ string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
		}
		dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
			n := int(idx.Add(1))
			d := 40 * time.Millisecond
			if n == 2 || n == 4 {
				d = 1200 * time.Millisecond
			}
			timer := time.NewTimer(d)
			defer timer.Stop()
			select {
			case <-timer.C:
				c1, c2 := net.Pipe()
				_ = c2.Close()
				return c1, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		okMs, sent := tcpPingMonitorBurstWith(context.Background(), "1.1.1.1:443", monitorPingBurst, 10*time.Millisecond, lookup, dial)
		ms, lost := summarizePingBurst(okMs, sent)
		if sent != 5 || lost != 2 || len(okMs) != 3 {
			t.Fatalf("expected sent=5 lost=2 len(okMs)=3, got sent=%d lost=%d okMs=%v", sent, lost, okMs)
		}
		wantAvg := int(math.Round(float64(okMs[0]+okMs[1]+okMs[2]) / 3.0))
		if ms != wantAvg {
			t.Fatalf("expected avg %d of surviving probes %v, got %d", wantAvg, okMs, ms)
		}
	})

	t.Run("all 5 probes fail immediately", func(t *testing.T) {
		var calls atomic.Int32
		lookup := func(_ context.Context, _, _ string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
		}
		dial := func(_ context.Context, _, _ string) (net.Conn, error) {
			calls.Add(1)
			return nil, errors.New("connection refused")
		}
		okMs, sent := tcpPingMonitorBurstWith(context.Background(), "1.1.1.1:443", monitorPingBurst, 5*time.Millisecond, lookup, dial)
		ms, lost := summarizePingBurst(okMs, sent)
		if sent != 5 || lost != 5 || ms != -1 || calls.Load() != 5 {
			t.Fatalf("expected sent=5 lost=5 ms=-1 calls=5, got sent=%d lost=%d ms=%d calls=%d", sent, lost, ms, calls.Load())
		}
	})

	t.Run("DNS failure reports sent=5 lost=5 ms=-1 with single lookup", func(t *testing.T) {
		var lookups atomic.Int32
		var dials atomic.Int32
		lookup := func(_ context.Context, _, _ string) ([]netip.Addr, error) {
			lookups.Add(1)
			return nil, errors.New("no such host")
		}
		dial := func(_ context.Context, _, _ string) (net.Conn, error) {
			dials.Add(1)
			return nil, errors.New("should not dial")
		}
		okMs, sent := tcpPingMonitorWith(context.Background(), "nxdomain.example:443", lookup, dial)
		ms, lost := summarizePingBurst(okMs, sent)
		if sent != 5 || lost != 5 || ms != -1 || lookups.Load() != 1 || dials.Load() != 0 {
			t.Fatalf("expected sent=5 lost=5 ms=-1 lookups=1 dials=0, got sent=%d lost=%d ms=%d lookups=%d dials=%d", sent, lost, ms, lookups.Load(), dials.Load())
		}
	})

	t.Run("context cancelled on 3rd probe produces no result", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		var calls atomic.Int32
		lookup := func(_ context.Context, _, _ string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
		}
		dial := func(_ context.Context, _, _ string) (net.Conn, error) {
			if calls.Add(1) == 3 {
				cancel()
				return nil, context.Canceled
			}
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		}
		runner := newMonitorPingRunner(func(c context.Context, target string) ([]int, int) {
			return tcpPingMonitorBurstWith(c, target, monitorPingBurst, 5*time.Millisecond, lookup, dial)
		})
		done := make(chan struct{})
		go func() {
			runner.loopTask(ctx, shared.PingTask{ID: "t-cancel", Target: "1.1.1.1:443", IntervalSeconds: 30})
			close(done)
		}()
		<-done
		if got := runner.drain(); len(got) != 0 {
			t.Fatalf("expected no partial result when cancelled mid-burst, got %+v", got)
		}
	})

	t.Run("hostname resolved once across all 5 probes", func(t *testing.T) {
		var lookups atomic.Int32
		var dials atomic.Int32
		lookup := func(_ context.Context, _, _ string) ([]netip.Addr, error) {
			lookups.Add(1)
			return []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("1.0.0.1")}, nil
		}
		dial := func(_ context.Context, _, _ string) (net.Conn, error) {
			dials.Add(1)
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		}
		okMs, sent := tcpPingMonitorBurstWith(context.Background(), "one-dns.example:443", monitorPingBurst, 5*time.Millisecond, lookup, dial)
		if sent != 5 || len(okMs) != 5 || lookups.Load() != 1 || dials.Load() != 5 {
			t.Fatalf("expected 1 lookup and 5 dials, got sent=%d ok=%d lookups=%d dials=%d", sent, len(okMs), lookups.Load(), dials.Load())
		}
	})

	t.Run("dual-stack IP sorting and reachable address pinning across burst", func(t *testing.T) {
		v6a := netip.MustParseAddr("2606:4700:4700::1111")
		v4a := netip.MustParseAddr("1.1.1.1")
		v6b := netip.MustParseAddr("2606:4700:4700::1001")
		v4b := netip.MustParseAddr("1.0.0.1")
		input := []netip.Addr{v6a, v4a, v6b, v4b}

		gotV4 := sortMonitorPingIPs(input, true)
		wantV4 := []netip.Addr{v4a, v4b, v6a, v6b}
		if !slices.Equal(gotV4, wantV4) {
			t.Fatalf("sortMonitorPingIPs(preferV4=true) = %v, want %v", gotV4, wantV4)
		}
		gotV6 := sortMonitorPingIPs(input, false)
		wantV6 := []netip.Addr{v6a, v6b, v4a, v4b}
		if !slices.Equal(gotV6, wantV6) {
			t.Fatalf("sortMonitorPingIPs(preferV4=false) = %v, want %v", gotV6, wantV6)
		}

		// When the first resolved address fails immediately and the second succeeds,
		// subsequent probes in the same burst should dial the reachable address directly.
		lookup := func(_ context.Context, _, _ string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("1.0.0.1")}, nil
		}
		var dialed []string
		dial := func(_ context.Context, _, addr string) (net.Conn, error) {
			dialed = append(dialed, addr)
			if addr == "1.1.1.1:443" {
				return nil, errors.New("connection refused")
			}
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		}
		okMs, sent := tcpPingMonitorBurstWith(context.Background(), "dual.example:443", monitorPingBurst, 0, lookup, dial)
		wantDialed := []string{
			"1.1.1.1:443",
			"1.0.0.1:443",
			"1.0.0.1:443",
			"1.0.0.1:443",
			"1.0.0.1:443",
			"1.0.0.1:443",
		}
		if sent != 5 || len(okMs) != 5 || !slices.Equal(dialed, wantDialed) {
			t.Fatalf("expected reachable address pinned after probe 1: sent=%d ok=%d dialed=%v want=%v", sent, len(okMs), dialed, wantDialed)
		}
	})
}

func TestMonitorPingRequeueOrderOverflowAndGone(t *testing.T) {
	base := time.Date(2026, 11, 29, 4, 0, 0, 0, time.UTC)

	t.Run("send failure requeues at front and delivers in order on retry", func(t *testing.T) {
		runner := newMonitorPingRunner(func(context.Context, string) ([]int, int) { return []int{20}, 5 })
		now := base.Add(2 * time.Minute)
		runner.nowFn = func() time.Time { return now }

		p1 := shared.PingResult{TaskID: "t1", At: base, Ms: 11, Sent: 5}
		p2 := shared.PingResult{TaskID: "t1", At: base.Add(time.Minute), Ms: 22, Sent: 5}
		p3 := shared.PingResult{TaskID: "t1", At: base.Add(2 * time.Minute), Ms: 33, Sent: 5}
		runner.record(p1)
		runner.record(p2)

		keep, ok, err := sendMonitorBatch(context.Background(), runner, shared.MonitorSample{At: now}, nil,
			func(_ context.Context, req shared.MonitorRequest) (shared.MonitorResponse, error) {
				if !req.SentAt.Equal(now) {
					t.Fatalf("expected SentAt=%v, got %v", now, req.SentAt)
				}
				if len(req.Pings) != 2 || req.Pings[0].Ms != 11 || req.Pings[1].Ms != 22 {
					t.Fatalf("unexpected initial pings: %+v", req.Pings)
				}
				runner.record(p3)
				return shared.MonitorResponse{}, &serverStatusError{Status: http.StatusBadGateway, Body: "bad gateway"}
			},
		)
		if !keep || ok || err == nil {
			t.Fatalf("expected transient failure (keep=true ok=false err!=nil), got keep=%v ok=%v err=%v", keep, ok, err)
		}

		now = base.Add(2*time.Minute + 5*time.Second)
		var received shared.MonitorRequest
		keep, ok, err = sendMonitorBatch(context.Background(), runner, shared.MonitorSample{At: now}, nil,
			func(_ context.Context, req shared.MonitorRequest) (shared.MonitorResponse, error) {
				received = req
				return shared.MonitorResponse{}, nil
			},
		)
		if !keep || !ok || err != nil {
			t.Fatalf("expected retry success, got keep=%v ok=%v err=%v", keep, ok, err)
		}
		if !received.SentAt.Equal(now) {
			t.Fatalf("expected retry SentAt=%v, got %v", now, received.SentAt)
		}
		if len(received.Pings) != 3 || received.Pings[0].Ms != 11 || received.Pings[1].Ms != 22 || received.Pings[2].Ms != 33 {
			t.Fatalf("expected [11, 22, 33] in chronological order, got %+v", received.Pings)
		}
		if rem := runner.drain(); len(rem) != 0 {
			t.Fatalf("expected empty queue after successful send, got %+v", rem)
		}
	})

	t.Run("repeated failures overflowing queue drop only oldest entries", func(t *testing.T) {
		runner := newMonitorPingRunner(func(context.Context, string) ([]int, int) { return []int{20}, 5 })
		total := maxPendingPingResults + 25
		nextIdx := 0
		for round := 0; round < 5; round++ {
			for j := 0; j < total/5+1 && nextIdx < total; j++ {
				runner.record(shared.PingResult{
					TaskID: "t1",
					At:     base.Add(time.Duration(nextIdx) * time.Minute),
					Ms:     nextIdx,
					Sent:   5,
				})
				nextIdx++
			}
			keep, ok, _ := sendMonitorBatch(context.Background(), runner, shared.MonitorSample{}, nil,
				func(_ context.Context, _ shared.MonitorRequest) (shared.MonitorResponse, error) {
					if nextIdx < total {
						runner.record(shared.PingResult{
							TaskID: "t1",
							At:     base.Add(time.Duration(nextIdx) * time.Minute),
							Ms:     nextIdx,
							Sent:   5,
						})
						nextIdx++
					}
					return shared.MonitorResponse{}, errors.New("network timeout")
				},
			)
			if !keep || ok {
				t.Fatalf("round %d: expected keep=true ok=false, got keep=%v ok=%v", round, keep, ok)
			}
		}

		kept := runner.drain()
		if len(kept) != maxPendingPingResults {
			t.Fatalf("expected %d kept results, got %d", maxPendingPingResults, len(kept))
		}
		wantFirst := nextIdx - maxPendingPingResults
		for i, res := range kept {
			want := wantFirst + i
			if res.Ms != want {
				t.Fatalf("index %d: got Ms=%d, want %d (only oldest should be dropped)", i, res.Ms, want)
			}
		}
	})

	t.Run("410 Gone does not requeue", func(t *testing.T) {
		runner := newMonitorPingRunner(func(context.Context, string) ([]int, int) { return []int{20}, 5 })
		runner.record(shared.PingResult{TaskID: "t1", At: base, Ms: 42, Sent: 5})

		keep, ok, err := sendMonitorBatch(context.Background(), runner, shared.MonitorSample{}, nil,
			func(_ context.Context, _ shared.MonitorRequest) (shared.MonitorResponse, error) {
				return shared.MonitorResponse{}, &serverStatusError{Status: http.StatusGone, Body: "gone"}
			},
		)
		if keep || ok || err == nil {
			t.Fatalf("expected keep=false ok=false err!=nil on 410, got keep=%v ok=%v err=%v", keep, ok, err)
		}
		if rem := runner.drain(); len(rem) != 0 {
			t.Fatalf("expected no requeue on 410 Gone, got %+v", rem)
		}
	})

	t.Run("HTTP 502 then 200 via sendJSON preserves pings and 410 drops", func(t *testing.T) {
		var attempts atomic.Int32
		var mu sync.Mutex
		var delivered []shared.PingResult
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := attempts.Add(1)
			switch n {
			case 1:
				w.WriteHeader(http.StatusBadGateway)
				_, _ = w.Write([]byte("upstream error"))
			case 2:
				var req shared.MonitorRequest
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				mu.Lock()
				delivered = append(delivered, req.Pings...)
				mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"pings":[]}`))
			default:
				w.WriteHeader(http.StatusGone)
			}
		}))
		defer srv.Close()

		runner := newMonitorPingRunner(func(context.Context, string) ([]int, int) { return []int{15}, 5 })
		runner.record(shared.PingResult{TaskID: "t1", At: base, Ms: 88, Sent: 5})

		post := func(ctx context.Context, req shared.MonitorRequest) (shared.MonitorResponse, error) {
			var resp shared.MonitorResponse
			if err := sendJSON(ctx, srv.Client(), http.MethodPost, srv.URL, req, nil, &resp, "tok"); err != nil {
				return shared.MonitorResponse{}, err
			}
			return resp, nil
		}

		if keep, ok, _ := sendMonitorBatch(context.Background(), runner, shared.MonitorSample{}, nil, post); !keep || ok {
			t.Fatalf("502 attempt: got keep=%v ok=%v", keep, ok)
		}
		if keep, ok, err := sendMonitorBatch(context.Background(), runner, shared.MonitorSample{}, nil, post); !keep || !ok || err != nil {
			t.Fatalf("200 retry: got keep=%v ok=%v err=%v", keep, ok, err)
		}
		mu.Lock()
		if len(delivered) != 1 || delivered[0].Ms != 88 {
			t.Fatalf("expected requeued ping Ms=88 delivered on 200, got %+v", delivered)
		}
		mu.Unlock()

		runner.record(shared.PingResult{TaskID: "t1", At: base.Add(time.Minute), Ms: 99, Sent: 5})
		if keep, ok, _ := sendMonitorBatch(context.Background(), runner, shared.MonitorSample{}, nil, post); keep || ok {
			t.Fatalf("410 attempt: expected keep=false ok=false, got keep=%v ok=%v", keep, ok)
		}
		if rem := runner.drain(); len(rem) != 0 {
			t.Fatalf("expected empty queue after 410, got %+v", rem)
		}
	})
}

func TestMonitorPingLoopTaskUsesStartTimestampWithoutDrift(t *testing.T) {
	t.Run("4-second slow probe keeps exact 60-second At spacing", func(t *testing.T) {
		const interval = 60 * time.Second
		const probeDuration = 4 * time.Second

		base := time.Date(2026, 11, 29, 4, 0, 58, 0, time.UTC)
		var clockMu sync.Mutex
		now := base
		advance := func(d time.Duration) {
			clockMu.Lock()
			now = now.Add(d)
			clockMu.Unlock()
		}
		tickCh := make(chan time.Time)
		probeDone := make(chan struct{}, 10)
		var gotInterval atomic.Int64

		runner := newMonitorPingRunner(func(_ context.Context, _ string) ([]int, int) {
			advance(probeDuration)
			probeDone <- struct{}{}
			return []int{180, 190, 200, 210, 220}, 5
		})
		runner.nowFn = func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		}
		runner.tickerFn = func(d time.Duration) (<-chan time.Time, func()) {
			gotInterval.Store(int64(d))
			return tickCh, func() {}
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			runner.loopTask(ctx, shared.PingTask{ID: "t-slow", Target: "1.1.1.1:443", IntervalSeconds: 60})
			close(done)
		}()

		<-probeDone
		for k := 1; k <= 3; k++ {
			tickAt := base.Add(time.Duration(k) * interval)
			clockMu.Lock()
			now = tickAt
			clockMu.Unlock()
			tickCh <- tickAt
			<-probeDone
		}

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			runner.mu.Lock()
			n := len(runner.results)
			runner.mu.Unlock()
			if n >= 4 {
				break
			}
			time.Sleep(time.Millisecond)
		}
		cancel()
		<-done

		if time.Duration(gotInterval.Load()) != interval {
			t.Fatalf("expected ticker interval %v, got %v", interval, time.Duration(gotInterval.Load()))
		}
		got := runner.drain()
		if len(got) != 4 {
			t.Fatalf("expected 4 results, got %d: %+v", len(got), got)
		}
		for i, res := range got {
			wantAt := base.Add(time.Duration(i) * interval)
			if !res.At.Equal(wantAt) {
				t.Fatalf("result[%d].At = %v, want exact start time %v", i, res.At, wantAt)
			}
			if i > 0 && res.At.Sub(got[i-1].At) != interval {
				t.Fatalf("spacing[%d] = %v, want strictly %v", i, res.At.Sub(got[i-1].At), interval)
			}
		}
	})

	t.Run("real ticker starts before initial slow probe", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		runner := newMonitorPingRunner(func(_ context.Context, _ string) ([]int, int) {
			time.Sleep(120 * time.Millisecond)
			return []int{50, 50, 50, 50, 50}, 5
		})
		runner.tickerFn = func(_ time.Duration) (<-chan time.Time, func()) {
			tk := time.NewTicker(300 * time.Millisecond)
			return tk.C, tk.Stop
		}
		done := make(chan struct{})
		go func() {
			runner.loopTask(ctx, shared.PingTask{ID: "t-real", Target: "1.1.1.1:443", IntervalSeconds: 60})
			close(done)
		}()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			runner.mu.Lock()
			n := len(runner.results)
			runner.mu.Unlock()
			if n >= 2 {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		cancel()
		<-done

		got := runner.drain()
		if len(got) < 2 {
			t.Fatalf("expected at least 2 results, got %d", len(got))
		}
		delta := got[1].At.Sub(got[0].At)
		if delta < 250*time.Millisecond || delta > 390*time.Millisecond {
			t.Fatalf("expected delta ~= 300ms (unaffected by 120ms probe), got %v", delta)
		}
	})
}
