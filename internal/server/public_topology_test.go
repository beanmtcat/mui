package server

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"mui/internal/shared"
)

func TestPublicTopologyGatingHiddenTransitFoldingAndSanitization(t *testing.T) {
	t.Setenv("MUI_STATUS_LISTEN", "127.0.0.1:18088")
	t.Setenv("MUI_STATUS_URL", "https://status.example.test")
	p := newTestMui(t)
	now := time.Now().UTC().Truncate(time.Second)
	p.app.monitorNow = func() time.Time { return now }
	statusMux := p.app.StatusHandler()

	// Create 4 servers:
	//   pubEntry  (public: "SZ-Entry")
	//   hidden1   (hidden private relay: "secret-relay-alpha")
	//   hidden2   (hidden private relay: "secret-relay-beta")
	//   pubExit   (public: "US-LA-Exit")
	pubEntryID, _, _ := enrollMonitorTestServer(t, p, "internal-entry-01")
	hidden1ID, _, _ := enrollMonitorTestServer(t, p, "secret-relay-alpha")
	hidden2ID, _, _ := enrollMonitorTestServer(t, p, "secret-relay-beta")
	pubExitID, _, _ := enrollMonitorTestServer(t, p, "internal-exit-01")

	patchServer := func(id string, body map[string]any) {
		t.Helper()
		code, out, _ := p.do("PATCH", "/api/servers/"+id, body, nil)
		if code != 200 {
			t.Fatalf("patch server %s: %d %v", id, code, out)
		}
	}
	patchServer(pubEntryID, map[string]any{
		"name":          "internal-entry-01",
		"roles":         []string{"entry"},
		"country":       "CN",
		"city":          "Shenzhen",
		"ipv4":          "203.0.113.10",
		"publicVisible": true,
		"publicName":    "SZ-Entry",
	})
	patchServer(hidden1ID, map[string]any{
		"name":          "secret-relay-alpha",
		"roles":         []string{"transit"},
		"country":       "HK",
		"city":          "Hong Kong",
		"ipv4":          "198.51.100.77",
		"publicVisible": false,
	})
	patchServer(hidden2ID, map[string]any{
		"name":          "secret-relay-beta",
		"roles":         []string{"transit"},
		"country":       "JP",
		"city":          "Tokyo",
		"ipv4":          "198.51.100.88",
		"publicVisible": false,
	})
	patchServer(pubExitID, map[string]any{
		"name":          "internal-exit-01",
		"roles":         []string{"exit"},
		"country":       "US",
		"city":          "Los Angeles",
		"ipv4":          "203.0.113.99",
		"publicVisible": true,
		"publicName":    "US-LA-Exit",
	})

	// Mark all 4 servers online with recent LastSeen and live monitor samples.
	for _, id := range []string{pubEntryID, hidden1ID, hidden2ID, pubExitID} {
		srv, err := p.store.Server(id)
		if err != nil {
			t.Fatalf("load server %s: %v", id, err)
		}
		seen := now
		srv.LastSeen = &seen
		srv.ForwardSupport = true
		srv.ForwardTCPUDP = true
		if err := p.store.PutServer(srv); err != nil {
			t.Fatalf("put server %s: %v", id, err)
		}
	}

	// Create exit node and a multi-hop route: pubEntry -> [hidden1, hidden2] -> pubExit.
	exitNode := shared.Node{
		ID:       "node-exit-secret",
		ServerID: pubExitID,
		Name:     "secret-node-name",
		Protocol: "vless",
		Port:     18443,
		Enabled:  true,
	}
	if err := p.store.PutNode(exitNode, ""); err != nil {
		t.Fatalf("put node: %v", err)
	}
	rt := shared.Route{
		ID:            "route-secret-1",
		Name:          "secret-route-name",
		EntryServerID: pubEntryID,
		Hops: []shared.RouteHop{
			{ServerIDs: []string{hidden1ID, hidden2ID}, Balance: "failover"},
		},
		NodeID:  exitNode.ID,
		Port:    28443,
		Enabled: true,
	}
	if err := p.store.PutRoute(rt); err != nil {
		t.Fatalf("put route: %v", err)
	}
	if err := p.app.syncRoutes(); err != nil {
		t.Fatalf("sync routes: %v", err)
	}

	// Mark generated forwards active and attach latencies:
	//   pubEntry -> hidden1 (down/not OK), pubEntry -> hidden2 (12ms OK), hidden2 -> pubExit (115ms OK)
	forwards, err := p.store.Forwards("")
	if err != nil {
		t.Fatalf("list forwards: %v", err)
	}
	var entryTCPForwardID, h2TCPForwardID string
	for _, f := range forwards {
		f.Status = "active"
		if err := p.store.PutForward(f); err != nil {
			t.Fatalf("put forward: %v", err)
		}
		if f.ServerID == pubEntryID && f.Network == "tcp" {
			entryTCPForwardID = f.ID
		}
		if f.ServerID == hidden2ID && f.Network == "tcp" {
			h2TCPForwardID = f.ID
		}
	}
	if entryTCPForwardID == "" || h2TCPForwardID == "" {
		t.Fatalf("missing expected route forwards: entry=%q h2=%q", entryTCPForwardID, h2TCPForwardID)
	}

	// Attach latencies onto pubEntry and hidden2 servers.
	if srv, err := p.store.Server(pubEntryID); err == nil {
		srv.RouteLatencies = []shared.RouteLatency{
			{ForwardID: entryTCPForwardID, Host: "198.51.100.77", Port: 28443, TCPMs: 0, OK: false, At: now},
			{ForwardID: entryTCPForwardID, Host: "198.51.100.88", Port: 28443, TCPMs: 12, OK: true, At: now},
		}
		_ = p.store.PutServer(srv)
	}
	if srv, err := p.store.Server(hidden2ID); err == nil {
		srv.RouteLatencies = []shared.RouteLatency{
			{ForwardID: h2TCPForwardID, Host: "203.0.113.99", Port: 18443, TCPMs: 115, OK: true, At: now},
		}
		_ = p.store.PutServer(srv)
	}

	// Seed forward traffic delta on entry forward: 10 MB in 10s = ~1 MB/s.
	p.app.recordForwardTrafficRates(pubEntryID, []shared.ForwardTrafficPoint{
		{ForwardID: entryTCPForwardID, InstanceID: "inst-1", Uplink: 1_000_000, Downlink: 2_000_000},
	}, now.Add(-10*time.Second))
	p.app.recordForwardTrafficRates(pubEntryID, []shared.ForwardTrafficPoint{
		{ForwardID: entryTCPForwardID, InstanceID: "inst-1", Uplink: 5_000_000, Downlink: 8_000_000},
	}, now)

	// 1. Status page enabled, but showTopology=false -> /api/public/topology must return 404 identical to unknown route.
	code, _, _ := p.do("PUT", "/api/settings/status-page", map[string]any{
		"enabled":             true,
		"showTopology":        false,
		"topologyDefaultView": true,
		"topologyShowLatency": true,
	}, nil)
	if code != 200 {
		t.Fatalf("PUT settings: %d", code)
	}
	notFoundRef := statusServe(statusMux, "GET", "/nonexistent", nil, "198.51.100.10:12345")
	topoRec := statusServe(statusMux, "GET", "/api/public/topology", nil, "198.51.100.10:12345")
	if topoRec.Code != 404 || topoRec.Body.String() != notFoundRef.Body.String() {
		t.Fatalf("expected 404 when showTopology=false, got %d %q", topoRec.Code, topoRec.Body.String())
	}
	// Public status must force topologyDefaultView/topologyShowLatency false while showTopology is false.
	stRec := statusServe(statusMux, "GET", "/api/public/status", nil, "198.51.100.10:12345")
	var stResp PublicStatusResponse
	if err := json.Unmarshal(stRec.Body.Bytes(), &stResp); err != nil {
		t.Fatal(err)
	}
	if stResp.ShowTopology || stResp.TopologyDefaultView || stResp.TopologyShowLatency {
		t.Fatalf("expected topology flags false when showTopology=false, got %+v", stResp)
	}

	// 2. Enable showTopology with topologyShowLatency=false -> folded arc present, latencyMs omitted!
	code, cfgOut, _ := p.do("PUT", "/api/settings/status-page", map[string]any{
		"enabled":             true,
		"showTopology":        true,
		"topologyDefaultView": true,
		"topologyShowLatency": false,
	}, nil)
	if code != 200 || cfgOut["showTopology"] != true || cfgOut["topologyDefaultView"] != true || cfgOut["topologyShowLatency"] != false {
		t.Fatalf("unexpected settings response: %d %v", code, cfgOut)
	}

	topoRec = statusServe(statusMux, "GET", "/api/public/topology", nil, "198.51.100.10:12345")
	if topoRec.Code != 200 {
		t.Fatalf("GET /api/public/topology: %d %s", topoRec.Code, topoRec.Body.String())
	}
	rawBody := topoRec.Body.String()

	// Strict zero-leak check: no internal IDs, hidden names, route names, IPs, or ports anywhere in response.
	for _, forbidden := range []string{
		pubEntryID, hidden1ID, hidden2ID, pubExitID,
		"secret-relay-alpha", "secret-relay-beta", "secret-route-name", "secret-node-name",
		"route-secret-1", "node-exit-secret",
		"203.0.113.10", "198.51.100.77", "198.51.100.88", "203.0.113.99",
		"28443", "18443", "latencyMs",
	} {
		if strings.Contains(rawBody, forbidden) {
			t.Fatalf("topology response leaked forbidden token %q: %s", forbidden, rawBody)
		}
	}

	var rawTopo map[string]any
	if err := json.Unmarshal(topoRec.Body.Bytes(), &rawTopo); err != nil {
		t.Fatalf("unmarshal raw topology: %v", err)
	}
	assertOnlyAllowedKeys(t, "topology", rawTopo, "generatedAt", "showLatency", "arcs")
	if rawArcs, ok := rawTopo["arcs"].([]any); ok && len(rawArcs) > 0 {
		assertOnlyAllowedKeys(t, "topology.arcs[0]", rawArcs[0].(map[string]any), "id", "from", "to", "status", "flowBps", "upBps", "downBps")
	}

	var topoResp PublicTopologyResponse
	if err := json.Unmarshal(topoRec.Body.Bytes(), &topoResp); err != nil {
		t.Fatalf("unmarshal topology: %v", err)
	}
	if topoResp.ShowLatency {
		t.Fatalf("expected showLatency=false")
	}
	if len(topoResp.Arcs) != 1 {
		t.Fatalf("expected 1 folded logical arc, got %d: %+v", len(topoResp.Arcs), topoResp.Arcs)
	}
	arc := topoResp.Arcs[0]
	wantFrom := p.store.Fingerprint("status-page", pubEntryID)
	wantTo := p.store.Fingerprint("status-page", pubExitID)
	if arc.From != wantFrom || arc.To != wantTo {
		t.Fatalf("unexpected arc endpoints: got %s->%s, want %s->%s", arc.From, arc.To, wantFrom, wantTo)
	}
	// Hidden1 was down, hidden2 was healthy -> failover branch keeps logical arc normal!
	if arc.Status != "normal" {
		t.Fatalf("expected failover branch to keep arc normal, got %q", arc.Status)
	}
	if arc.UpBps != 400_000 || arc.DownBps != 600_000 || arc.FlowBps != 1_000_000 {
		t.Fatalf("expected directional rates up=400000 down=600000 flow=1000000, got up=%d down=%d flow=%d", arc.UpBps, arc.DownBps, arc.FlowBps)
	}
	if arc.LatencyMs != nil {
		t.Fatalf("expected nil latencyMs when topologyShowLatency=false, got %v", *arc.LatencyMs)
	}

	// 3. Enable topologyShowLatency=true -> folded latency = 12 + 115 = 127 ms!
	code, _, _ = p.do("PUT", "/api/settings/status-page", map[string]any{
		"topologyShowLatency": true,
	}, nil)
	if code != 200 {
		t.Fatalf("enable latency: %d", code)
	}
	topoRec = statusServe(statusMux, "GET", "/api/public/topology", nil, "198.51.100.10:12345")
	if err := json.Unmarshal(topoRec.Body.Bytes(), &topoResp); err != nil {
		t.Fatal(err)
	}
	if !topoResp.ShowLatency || len(topoResp.Arcs) != 1 || topoResp.Arcs[0].LatencyMs == nil || *topoResp.Arcs[0].LatencyMs != 127 {
		t.Fatalf("expected folded latency 127ms, got %+v", topoResp)
	}

	// 4. Verify 2s snapshot cache avoids redundant builds.
	before := p.app.statusTopologyBuilds.Load()
	_ = statusServe(statusMux, "GET", "/api/public/topology", nil, "198.51.100.10:12345")
	if got := p.app.statusTopologyBuilds.Load(); got != before {
		t.Fatalf("expected cached topology snapshot hit, builds increased from %d to %d", before, got)
	}
	now = now.Add(3 * time.Second)
	_ = statusServe(statusMux, "GET", "/api/public/topology", nil, "198.51.100.10:12345")
	if got := p.app.statusTopologyBuilds.Load(); got != before+1 {
		t.Fatalf("expected topology snapshot rebuild after TTL, got %d (before=%d)", got, before)
	}
}

func TestPublicTopologyDirectionalUpDownRates(t *testing.T) {
	t.Setenv("MUI_STATUS_LISTEN", "127.0.0.1:18089")
	t.Setenv("MUI_STATUS_URL", "https://status.example.test")
	p := newTestMui(t)
	now := time.Now().UTC().Truncate(time.Second)
	p.app.monitorNow = func() time.Time { return now }
	statusMux := p.app.StatusHandler()

	entryID, _, _ := enrollMonitorTestServer(t, p, "dir-entry")
	exitID, _, _ := enrollMonitorTestServer(t, p, "dir-exit")
	for _, item := range []struct {
		id, name, role, country, city, ip string
	}{
		{entryID, "Entry-CN", "entry", "CN", "Shanghai", "203.0.113.21"},
		{exitID, "Exit-JP", "exit", "JP", "Tokyo", "203.0.113.22"},
	} {
		code, out, _ := p.do("PATCH", "/api/servers/"+item.id, map[string]any{
			"name":          item.name,
			"roles":         []string{item.role},
			"country":       item.country,
			"city":          item.city,
			"ipv4":          item.ip,
			"publicVisible": true,
			"publicName":    item.name,
		}, nil)
		if code != 200 {
			t.Fatalf("patch %s: %d %v", item.name, code, out)
		}
		srv, err := p.store.Server(item.id)
		if err != nil {
			t.Fatal(err)
		}
		seen := now
		srv.LastSeen = &seen
		srv.ForwardSupport = true
		srv.ForwardTCPUDP = true
		if err := p.store.PutServer(srv); err != nil {
			t.Fatal(err)
		}
	}

	if err := p.store.PutNode(shared.Node{
		ID: "node-dir-exit", ServerID: exitID, Name: "n1", Protocol: "vless", Port: 20443, Enabled: true,
	}, ""); err != nil {
		t.Fatal(err)
	}
	if err := p.store.PutRoute(shared.Route{
		ID: "route-dir-1", Name: "r1", EntryServerID: entryID, NodeID: "node-dir-exit", Port: 21443, Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := p.app.syncRoutes(); err != nil {
		t.Fatal(err)
	}
	forwards, err := p.store.Forwards("")
	if err != nil {
		t.Fatal(err)
	}
	var entryFwdID string
	for _, f := range forwards {
		f.Status = "active"
		_ = p.store.PutForward(f)
		if f.ServerID == entryID && f.Network == "tcp" {
			entryFwdID = f.ID
		}
	}
	if entryFwdID == "" {
		t.Fatalf("missing entry forward")
	}

	// Report Uplink = 1000 B/s and Downlink = 3000 B/s over a 10s interval.
	p.app.recordForwardTrafficRates(entryID, []shared.ForwardTrafficPoint{
		{ForwardID: entryFwdID, InstanceID: "inst-dir", Uplink: 5_000, Downlink: 10_000},
	}, now.Add(-10*time.Second))
	p.app.recordForwardTrafficRates(entryID, []shared.ForwardTrafficPoint{
		{ForwardID: entryFwdID, InstanceID: "inst-dir", Uplink: 15_000, Downlink: 40_000},
	}, now)

	code, _, _ := p.do("PUT", "/api/settings/status-page", map[string]any{
		"enabled":      true,
		"showTopology": true,
	}, nil)
	if code != 200 {
		t.Fatalf("enable status page: %d", code)
	}

	rec := statusServe(statusMux, "GET", "/api/public/topology", nil, "198.51.100.10:12345")
	if rec.Code != 200 {
		t.Fatalf("GET /api/public/topology: %d %s", rec.Code, rec.Body.String())
	}
	var resp PublicTopologyResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Arcs) != 1 {
		t.Fatalf("expected 1 arc, got %d", len(resp.Arcs))
	}
	arc := resp.Arcs[0]
	if arc.UpBps != 1000 || arc.DownBps != 3000 || arc.FlowBps != 4000 {
		t.Fatalf("expected upBps=1000 downBps=3000 flowBps=4000, got %+v", arc)
	}
}
