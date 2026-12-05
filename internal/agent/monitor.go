package agent

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	komariunit "github.com/komari-monitor/komari-agent/monitoring/unit"

	"mui/internal/shared"
)

const (
	monitorNormalInterval  = 5 * time.Second
	monitorBackoffInterval = 30 * time.Second
	monitorHostInterval    = 10 * time.Minute
	maxMonitorValue        = int64(1) << 53
	// Capacity sizing: 3 ping tasks × up to 2 probes/min (30s minimum interval) × 10 min = 60.
	// Using 96 comfortably buffers >=16 min at 30s intervals (or 32 min at 60s intervals,
	// spanning the full 30-minute public status window) and matches server maxMonitorPingsBatch.
	maxPendingPingResults = 96
	maxAgentMonitorTasks  = 32
)

func clampMonitorUint64(v uint64) int64 {
	if v > uint64(maxMonitorValue) {
		return maxMonitorValue
	}
	return int64(v)
}

func sanitizeAgentFloat(v, minV, maxV float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	if v < minV {
		return minV
	}
	if v > maxV {
		return maxV
	}
	return v
}

func clipAgentUTF8Bytes(s string, limit int) string {
	s = strings.TrimSpace(s)
	if len(s) <= limit {
		return s
	}
	s = s[:limit]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

func buildMonitorSample(
	now time.Time,
	cpu komariunit.CpuInfo,
	load komariunit.LoadInfo,
	ram, swap komariunit.RamInfo,
	disk komariunit.DiskInfo,
	totalUp, totalDown, upSpeed, downSpeed uint64,
	tcpCount, udpCount, procCount int,
	uptime uint64,
) shared.MonitorSample {
	if tcpCount < 0 {
		tcpCount = 0
	}
	if udpCount < 0 {
		udpCount = 0
	}
	if procCount < 0 {
		procCount = 0
	}
	return shared.MonitorSample{
		At:           now.UTC(),
		CPU:          sanitizeAgentFloat(cpu.CPUUsage, 0, 100),
		Load1:        sanitizeAgentFloat(load.Load1, 0, 1_000_000),
		Load5:        sanitizeAgentFloat(load.Load5, 0, 1_000_000),
		Load15:       sanitizeAgentFloat(load.Load15, 0, 1_000_000),
		RAMUsed:      clampMonitorUint64(ram.Used),
		RAMTotal:     clampMonitorUint64(ram.Total),
		SwapUsed:     clampMonitorUint64(swap.Used),
		SwapTotal:    clampMonitorUint64(swap.Total),
		DiskUsed:     clampMonitorUint64(disk.Used),
		DiskTotal:    clampMonitorUint64(disk.Total),
		NetUp:        clampMonitorUint64(upSpeed),
		NetDown:      clampMonitorUint64(downSpeed),
		NetTotalUp:   clampMonitorUint64(totalUp),
		NetTotalDown: clampMonitorUint64(totalDown),
		TCP:          tcpCount,
		UDP:          udpCount,
		Process:      procCount,
		Uptime:       clampMonitorUint64(uptime),
	}
}

func collectMonitorSample(now time.Time) shared.MonitorSample {
	cpu := komariunit.Cpu()
	load := komariunit.Load()
	ram := komariunit.Ram()
	swap := komariunit.Swap()
	disk := komariunit.Disk()
	totalUp, totalDown, upSpeed, downSpeed, _ := komariunit.NetworkSpeed()
	tcpCount, udpCount, _ := komariunit.ConnectionsCount()
	procCount := komariunit.ProcessCount()
	uptime, _ := komariunit.Uptime()
	return buildMonitorSample(now, cpu, load, ram, swap, disk, totalUp, totalDown, upSpeed, downSpeed, tcpCount, udpCount, procCount, uptime)
}

func buildMonitorHost(
	cpu komariunit.CpuInfo,
	ram, swap komariunit.RamInfo,
	disk komariunit.DiskInfo,
	arch, osName, kernel, virt string,
) shared.MonitorHost {
	cores := cpu.CPUCores
	if cores < 0 {
		cores = 0
	}
	phys := cpu.CPUPhysicalCores
	if phys < 0 {
		phys = 0
	}
	return shared.MonitorHost{
		CPUName:          clipAgentUTF8Bytes(cpu.CPUName, 128),
		CPUCores:         cores,
		CPUPhysicalCores: phys,
		Arch:             clipAgentUTF8Bytes(arch, 128),
		OS:               clipAgentUTF8Bytes(osName, 128),
		Kernel:           clipAgentUTF8Bytes(kernel, 128),
		Virtualization:   clipAgentUTF8Bytes(virt, 128),
		MemTotal:         clampMonitorUint64(ram.Total),
		SwapTotal:        clampMonitorUint64(swap.Total),
		DiskTotal:        clampMonitorUint64(disk.Total),
	}
}

func collectMonitorHost() shared.MonitorHost {
	return buildMonitorHost(
		komariunit.CpuStaticInfo(),
		komariunit.Ram(),
		komariunit.Swap(),
		komariunit.Disk(),
		runtime.GOARCH,
		komariunit.OSName(),
		komariunit.KernelVersion(),
		komariunit.Virtualized(),
	)
}

func monitorPollInterval(consecutiveFailures int) time.Duration {
	if consecutiveFailures >= 2 {
		return monitorBackoffInterval
	}
	return monitorNormalInterval
}

type runningPingTask struct {
	spec shared.PingTask
	stop context.CancelFunc
}

type monitorPingRunner struct {
	mu       sync.Mutex
	tasks    map[string]runningPingTask
	results  []shared.PingResult
	pingFn   func(context.Context, string) ([]int, int)
	nowFn    func() time.Time
	tickerFn func(time.Duration) (<-chan time.Time, func())
}

func newMonitorPingRunner(pingFn func(context.Context, string) ([]int, int)) *monitorPingRunner {
	if pingFn == nil {
		pingFn = tcpPingMonitor
	}
	return &monitorPingRunner{
		tasks:  map[string]runningPingTask{},
		pingFn: pingFn,
	}
}

func (r *monitorPingRunner) now() time.Time {
	if r.nowFn != nil {
		return r.nowFn()
	}
	return time.Now()
}

func (r *monitorPingRunner) newTicker(d time.Duration) (<-chan time.Time, func()) {
	if r.tickerFn != nil {
		return r.tickerFn(d)
	}
	t := time.NewTicker(d)
	return t.C, t.Stop
}

func (r *monitorPingRunner) stopAll() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, t := range r.tasks {
		t.stop()
		delete(r.tasks, id)
	}
}

func (r *monitorPingRunner) update(parent context.Context, list []shared.PingTask) {
	if len(list) > maxAgentMonitorTasks {
		list = list[:maxAgentMonitorTasks]
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	keep := make(map[string]shared.PingTask, len(list))
	for _, item := range list {
		if item.ID == "" || strings.TrimSpace(item.Target) == "" {
			continue
		}
		if item.IntervalSeconds < 30 {
			item.IntervalSeconds = 30
		}
		if item.IntervalSeconds > 3600 {
			item.IntervalSeconds = 3600
		}
		keep[item.ID] = item
	}
	for id, cur := range r.tasks {
		next, ok := keep[id]
		if !ok || next.Target != cur.spec.Target || next.IntervalSeconds != cur.spec.IntervalSeconds {
			cur.stop()
			delete(r.tasks, id)
		}
	}
	for id, spec := range keep {
		if _, exists := r.tasks[id]; exists {
			continue
		}
		taskCtx, cancel := context.WithCancel(parent)
		r.tasks[id] = runningPingTask{spec: spec, stop: cancel}
		go r.loopTask(taskCtx, spec)
	}
}

func (r *monitorPingRunner) loopTask(ctx context.Context, spec shared.PingTask) {
	runOnce := func(startedAt time.Time) {
		okMs, sent := r.pingFn(ctx, spec.Target)
		if ctx.Err() != nil || sent <= 0 {
			return
		}
		ms, lost := summarizePingBurst(okMs, sent)
		r.record(shared.PingResult{
			TaskID: spec.ID,
			At:     startedAt.UTC(),
			Ms:     ms,
			Sent:   sent,
			Lost:   lost,
		})
	}
	// Start the ticker at the same anchor as the initial probe so every cycle's
	// timestamp advances by the exact task interval rather than drifting by burst duration.
	startedAt := r.now()
	tickCh, stopTicker := r.newTicker(time.Duration(spec.IntervalSeconds) * time.Second)
	defer stopTicker()
	runOnce(startedAt)
	for {
		if ctx.Err() != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case tickAt := <-tickCh:
			if ctx.Err() != nil {
				return
			}
			runOnce(tickAt)
		}
	}
}

func (r *monitorPingRunner) record(res shared.PingResult) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.results) >= maxPendingPingResults {
		copy(r.results, r.results[1:])
		r.results[len(r.results)-1] = res
		return
	}
	r.results = append(r.results, res)
}

// requeue puts an unsent batch back at the front of the pending queue in its
// original chronological order, trimming only the oldest entries if capacity is exceeded.
func (r *monitorPingRunner) requeue(results []shared.PingResult) {
	if len(results) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	total := len(results) + len(r.results)
	if total <= maxPendingPingResults {
		combined := make([]shared.PingResult, 0, total)
		combined = append(combined, results...)
		combined = append(combined, r.results...)
		r.results = combined
		return
	}
	drop := total - maxPendingPingResults
	kept := make([]shared.PingResult, 0, maxPendingPingResults)
	if drop < len(results) {
		kept = append(kept, results[drop:]...)
		kept = append(kept, r.results...)
	} else {
		kept = append(kept, r.results[drop-len(results):]...)
	}
	r.results = kept
}

func (r *monitorPingRunner) drain() []shared.PingResult {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.results) == 0 {
		return nil
	}
	out := make([]shared.PingResult, len(r.results))
	copy(out, r.results)
	r.results = r.results[:0]
	return out
}

// sendMonitorBatch drains pending ping results, stamps SentAt on the agent clock,
// and posts the payload. On transient failures (anything except 410 Gone) the
// drained pings are returned to the front of the queue so no measurement is lost.
func sendMonitorBatch(
	ctx context.Context,
	pings *monitorPingRunner,
	sample shared.MonitorSample,
	host *shared.MonitorHost,
	post func(context.Context, shared.MonitorRequest) (shared.MonitorResponse, error),
) (keepRunning bool, ok bool, err error) {
	sentPings := pings.drain()
	req := shared.MonitorRequest{
		SentAt: pings.now().UTC(),
		Sample: sample,
		Host:   host,
		Pings:  sentPings,
	}
	resp, err := post(ctx, req)
	if err != nil {
		var statusErr *serverStatusError
		if errors.As(err, &statusErr) && statusErr.Status == http.StatusGone {
			return false, false, err
		}
		pings.requeue(sentPings)
		return true, false, err
	}
	pings.update(ctx, resp.Pings)
	return true, true, nil
}

// runMonitorLoop samples local host metrics and posts them to /agent/monitor on
// its own timer, completely isolated from job polling and /agent/report.
func runMonitorLoop(ctx context.Context, c Config) {
	client, err := panelHTTPClient(c.AgentProxy, 10*time.Second)
	if err != nil {
		fmt.Fprintln(os.Stderr, "monitor client:", err)
		return
	}
	defer func() { client.CloseIdleConnections() }()

	refreshClient := func() {
		next, err := ReadConfig()
		if err != nil {
			return
		}
		if next.URL != c.URL || next.ServerID != c.ServerID || next.Token != c.Token {
			return
		}
		if proxyEqual(next.AgentProxy, c.AgentProxy) {
			return
		}
		replacement, err := panelHTTPClient(next.AgentProxy, 10*time.Second)
		if err != nil {
			return
		}
		client.CloseIdleConnections()
		client, c = replacement, next
	}

	pings := newMonitorPingRunner(tcpPingMonitor)
	defer pings.stopAll()

	var lastHostAt time.Time
	consecutiveFailures := 0
	endpoint := strings.TrimRight(c.URL, "/") + "/agent/monitor"

	sendOnce := func() bool {
		refreshClient()
		now := time.Now()
		sample := collectMonitorSample(now)
		var host *shared.MonitorHost
		includeHost := lastHostAt.IsZero() || now.Sub(lastHostAt) >= monitorHostInterval
		if includeHost {
			h := collectMonitorHost()
			host = &h
		}
		headers := map[string]string{
			"X-Server-ID":   c.ServerID,
			"Authorization": "Bearer " + c.Token,
		}
		keepRunning, ok, err := sendMonitorBatch(ctx, pings, sample, host, func(parent context.Context, req shared.MonitorRequest) (shared.MonitorResponse, error) {
			callCtx, cancel := context.WithTimeout(parent, 10*time.Second)
			defer cancel()
			var resp shared.MonitorResponse
			if err := sendJSON(callCtx, client, http.MethodPost, endpoint, req, headers, &resp, c.Token); err != nil {
				return shared.MonitorResponse{}, err
			}
			return resp, nil
		})
		if !keepRunning {
			return false
		}
		if !ok {
			consecutiveFailures++
			if shouldResetPanelClient(ctx, err) {
				client = resetPanelClient(client, c.AgentProxy, 10*time.Second)
			}
			if consecutiveFailures == 1 {
				fmt.Fprintln(os.Stderr, "monitor:", err)
			}
			return true
		}
		consecutiveFailures = 0
		if includeHost {
			lastHostAt = now
		}
		return true
	}

	if !sendOnce() {
		return
	}
	timer := time.NewTimer(monitorPollInterval(consecutiveFailures))
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			if !sendOnce() {
				return
			}
			timer.Reset(monitorPollInterval(consecutiveFailures))
		}
	}
}

var (
	preferMonitorIPv4Once sync.Once
	monitorHostHasIPv4    bool
)

// preferMonitorIPv4First mirrors komari-agent/dnsresolver's interface check so
// dual-stack hostnames dial IPv4 first when the host has a non-loopback IPv4
// address, and IPv6 first on IPv6-only hosts.
func preferMonitorIPv4First() bool {
	preferMonitorIPv4Once.Do(func() {
		ifaces, err := net.Interfaces()
		if err != nil {
			monitorHostHasIPv4 = true
			return
		}
		for _, iface := range ifaces {
			if (iface.Flags&net.FlagUp) == 0 || (iface.Flags&net.FlagLoopback) != 0 {
				continue
			}
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, a := range addrs {
				var ip net.IP
				switch v := a.(type) {
				case *net.IPNet:
					ip = v.IP
				case *net.IPAddr:
					ip = v.IP
				}
				if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
					continue
				}
				if ip.To4() != nil {
					monitorHostHasIPv4 = true
					return
				}
			}
		}
		monitorHostHasIPv4 = false
	})
	return monitorHostHasIPv4
}

func sortMonitorPingIPs(ips []netip.Addr, preferV4 bool) []netip.Addr {
	if len(ips) <= 1 {
		return ips
	}
	preferred := make([]netip.Addr, 0, len(ips))
	others := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		isV4 := ip.Unmap().Is4()
		if (preferV4 && isV4) || (!preferV4 && !isV4) {
			preferred = append(preferred, ip)
		} else {
			others = append(others, ip)
		}
	}
	return append(preferred, others...)
}

// Resolve once, inspect every answer, then dial only the approved literal IP.
// Rejecting a mixed public/private answer prevents a panel-controlled name
// from selecting an internal address or changing DNS between check and dial.
func resolveMonitorTCPTarget(ctx context.Context, target string, lookup func(context.Context, string, string) ([]netip.Addr, error)) ([]string, error) {
	target = strings.TrimSpace(target)
	if target == "" || strings.ContainsAny(target, "/@% \t\r\n") {
		return nil, errors.New("invalid target")
	}
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		if ip, parseErr := netip.ParseAddr(target); parseErr == nil && ip.Zone() == "" {
			host, port = ip.String(), "80"
		} else if strings.Contains(target, ":") {
			return nil, errors.New("invalid host or port")
		} else {
			host, port = target, "80"
		}
	}
	if host == "" {
		return nil, errors.New("empty host")
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return nil, errors.New("invalid port")
	}
	var ips []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		ips = []netip.Addr{ip}
	} else {
		ips, err = lookup(ctx, "ip", host)
		if err != nil || len(ips) == 0 {
			return nil, errors.New("DNS lookup failed")
		}
		ips = sortMonitorPingIPs(ips, preferMonitorIPv4First())
	}
	addresses := make([]string, 0, len(ips))
	for _, ip := range ips {
		if !shared.AllowedPingPublicIP(ip) {
			return nil, errors.New("target address is not public")
		}
		addresses = append(addresses, net.JoinHostPort(ip.Unmap().String(), port))
	}
	return addresses, nil
}

const (
	// Each probe cycle sends 5 sequential TCP probes separated by 200ms (never
	// concurrent, to avoid looking like a port scan). Each probe times out at 1s
	// (below Linux's ~1s initial SYN retransmission timeout), so a dropped initial
	// SYN or genuine RTT >= 1s is recorded as packet loss rather than a ~1s spike.
	// Worst-case burst duration: 5 * 1s + 4 * 0.2s = 5.8s (plus bounded DNS lookup),
	// well inside the 30s minimum cycle interval.
	monitorPingBurst           = 5
	monitorPingBurstGap        = 200 * time.Millisecond
	monitorTCPPingDialTimeout  = 1000 * time.Millisecond
	monitorTCPPingTotalTimeout = 3 * time.Second
)

func summarizePingBurst(okMs []int, sent int) (ms, lost int) {
	if sent <= 0 {
		return -1, 0
	}
	okCount := len(okMs)
	if okCount > sent {
		okCount = sent
	}
	lost = sent - okCount
	if okCount == 0 {
		return -1, sent
	}
	var sum int64
	for _, v := range okMs[:okCount] {
		if v < 0 {
			v = 0
		}
		sum += int64(v)
	}
	return int(math.Round(float64(sum) / float64(okCount))), lost
}

func tcpPingAddressesOnce(
	ctx context.Context,
	addresses []string,
	dial func(context.Context, string, string) (net.Conn, error),
) (int, int) {
	probeCtx, probeCancel := context.WithTimeout(ctx, monitorTCPPingDialTimeout)
	defer probeCancel()
	for idx, address := range addresses {
		if probeCtx.Err() != nil {
			break
		}
		start := time.Now()
		conn, err := dial(probeCtx, "tcp", address)
		timedOut := probeCtx.Err() != nil
		if err == nil {
			_ = conn.Close()
			if timedOut {
				continue
			}
			ms := int(time.Since(start).Milliseconds())
			if ms < 0 {
				ms = 0
			}
			return ms, idx
		}
	}
	return -1, -1
}

func tcpPingMonitorBurstWith(
	ctx context.Context,
	target string,
	burst int,
	gap time.Duration,
	lookup func(context.Context, string, string) ([]netip.Addr, error),
	dial func(context.Context, string, string) (net.Conn, error),
) ([]int, int) {
	if burst <= 0 {
		burst = monitorPingBurst
	}
	if ctx.Err() != nil {
		return nil, 0
	}
	dnsCtx, dnsCancel := context.WithTimeout(ctx, monitorTCPPingTotalTimeout)
	addresses, err := resolveMonitorTCPTarget(dnsCtx, target, lookup)
	dnsCancel()
	if ctx.Err() != nil {
		return nil, 0
	}
	if err != nil {
		return nil, burst
	}
	okMs := make([]int, 0, burst)
	for i := 0; i < burst; i++ {
		if i > 0 && gap > 0 {
			timer := time.NewTimer(gap)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, 0
			case <-timer.C:
			}
		}
		if ctx.Err() != nil {
			return nil, 0
		}
		ms, hitIdx := tcpPingAddressesOnce(ctx, addresses, dial)
		if ctx.Err() != nil {
			return nil, 0
		}
		if ms >= 0 {
			okMs = append(okMs, ms)
			if hitIdx > 0 {
				// Pin the first reachable address to the front for the remaining probes in this burst.
				winner := addresses[hitIdx]
				copy(addresses[1:hitIdx+1], addresses[0:hitIdx])
				addresses[0] = winner
			}
		}
	}
	return okMs, burst
}

func tcpPingMonitorWith(
	ctx context.Context,
	target string,
	lookup func(context.Context, string, string) ([]netip.Addr, error),
	dial func(context.Context, string, string) (net.Conn, error),
) ([]int, int) {
	return tcpPingMonitorBurstWith(ctx, target, monitorPingBurst, monitorPingBurstGap, lookup, dial)
}

func tcpPingMonitor(ctx context.Context, target string) ([]int, int) {
	return tcpPingMonitorWith(ctx, target, net.DefaultResolver.LookupNetIP, (&net.Dialer{}).DialContext)
}
