package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"mui/internal/shared"
)

func TestServerFaultMarkAPIValidationAuthAuditAndTransitRejection(t *testing.T) {
	l := newRouteLab(t)
	p := l.p

	// Unauthenticated requests must be rejected with 401.
	for _, method := range []string{http.MethodPut, http.MethodDelete} {
		req := httptest.NewRequest(method, "/api/servers/"+l.entry+"/fault", strings.NewReader(`{"note":"down"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Requested-With", "XMLHttpRequest")
		rec := httptest.NewRecorder()
		p.handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("unauth %s fault: got %d, want 401", method, rec.Code)
		}
	}

	// Pure transit server (only transit role, no nodes) → 400.
	code, out, _ := p.do("PUT", "/api/servers/"+l.t1+"/fault", map[string]any{"note": "test"}, nil)
	if code != http.StatusBadRequest || out["error"] != "中转服务器请使用中转故障设置" {
		t.Fatalf("pure transit fault mark: got %d %v", code, out)
	}

	// Note > 200 runes → 400.
	code, out, _ = p.do("PUT", "/api/servers/"+l.entry+"/fault", map[string]any{"note": strings.Repeat("故", 201)}, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("long note: got %d %v", code, out)
	}

	// Until in the past → 400.
	past := time.Now().Add(-time.Minute).UTC()
	code, out, _ = p.do("PUT", "/api/servers/"+l.entry+"/fault", map[string]any{"note": "x", "until": past}, nil)
	if code != http.StatusBadRequest || out["error"] != "到期时间必须在将来" {
		t.Fatalf("past until: got %d %v", code, out)
	}

	// Valid PUT on entry server with future until.
	future := time.Now().Add(2 * time.Hour).UTC()
	code, out, _ = p.do("PUT", "/api/servers/"+l.entry+"/fault", map[string]any{"note": "机房断电", "until": future}, nil)
	if code != http.StatusOK {
		t.Fatalf("set entry fault: %d %v", code, out)
	}
	srv, _ := p.store.Server(l.entry)
	if !shared.ServerFaultActive(srv, time.Now()) || srv.FaultMark.Note != "机房断电" {
		t.Fatalf("stored faultMark = %+v", srv.FaultMark)
	}

	// Transit server that carries a node IS eligible for server fault mark.
	t1Srv, _ := p.store.Server(l.t1)
	t1Srv.CoreBuild = "sing-box-test"
	if err := p.store.PutServer(t1Srv); err != nil {
		t.Fatal(err)
	}
	code, tNode, _ := p.do("POST", "/api/nodes", map[string]any{
		"serverId": l.t1, "name": "t1-ss", "protocol": "ss", "port": 50020, "method": "2022-blake3-aes-128-gcm",
	}, nil)
	if code != http.StatusCreated {
		t.Fatalf("create node on transit: %d %v", code, tNode)
	}
	code, out, _ = p.do("PUT", "/api/servers/"+l.t1+"/fault", map[string]any{"note": "落地故障"}, nil)
	if code != http.StatusOK {
		t.Fatalf("node-bearing transit fault mark: got %d %v", code, out)
	}

	// Expired faultMark is hidden by GET /api/servers without needing a cron job.
	t1Srv, _ = p.store.Server(l.t1)
	expiredAt := time.Now().Add(-time.Second).UTC()
	t1Srv.FaultMark = &shared.ServerFaultMark{Note: "已过期", Since: expiredAt.Add(-time.Hour), Until: &expiredAt}
	if err := p.store.PutServer(t1Srv); err != nil {
		t.Fatal(err)
	}
	code, srvListRes, _ := p.do("GET", "/api/servers?limit=100", nil, nil)
	if code != http.StatusOK {
		t.Fatalf("GET /api/servers: %d %v", code, srvListRes)
	}
	for _, raw := range srvListRes["items"].([]any) {
		m := raw.(map[string]any)
		if m["id"] == l.t1 && m["faultMark"] != nil {
			t.Fatalf("expired faultMark leaked in GET /api/servers: %v", m["faultMark"])
		}
	}

	// DELETE clears fault mark.
	code, out, _ = p.do("DELETE", "/api/servers/"+l.entry+"/fault", nil, nil)
	if code != http.StatusOK {
		t.Fatalf("clear entry fault: %d %v", code, out)
	}
	srv, _ = p.store.Server(l.entry)
	if srv.FaultMark != nil {
		t.Fatalf("expected faultMark cleared, got %+v", srv.FaultMark)
	}

	// Verify audit logs contain server.fault.set and server.fault.clear.
	code, auditRes, _ := p.do("GET", "/api/audit?page=1&pageSize=100", nil, nil)
	if code != http.StatusOK {
		t.Fatalf("GET /api/audit: %d %v", code, auditRes)
	}
	var sawSet, sawClear bool
	for _, raw := range auditRes["items"].([]any) {
		entry := raw.(map[string]any)
		if entry["action"] == "server.fault.set" && entry["target"] == l.entry {
			sawSet = true
		}
		if entry["action"] == "server.fault.clear" && entry["target"] == l.entry {
			sawClear = true
		}
	}
	if !sawSet || !sawClear {
		t.Fatalf("audit logs missing fault events: sawSet=%v sawClear=%v", sawSet, sawClear)
	}
}

func TestRouteHealthLabelAllRulesAndPriority(t *testing.T) {
	now := time.Now().UTC()
	past := now.Add(-time.Minute)
	future := now.Add(time.Hour)

	makeServer := func(id, name string, roles []string, ip string) shared.Server {
		return shared.Server{
			ID: id, Name: name, Roles: roles, IPv4: ip,
			AgentVersion: shared.RelayHealthVersion, ForwardSupport: true,
		}
	}

	entry := makeServer("entry", "HK-Entry", []string{shared.RoleEntry}, "198.51.100.1")
	t1 := makeServer("t1", "JP-A", []string{shared.RoleTransit}, "198.51.100.2")
	t2 := makeServer("t2", "JP-B", []string{shared.RoleTransit}, "198.51.100.3")
	exit := makeServer("exit", "US-Exit", []string{shared.RoleExit}, "198.51.100.4")
	// Dual-role server: entry for one route, transit for another.
	dual := makeServer("dual", "SG-Dual", []string{shared.RoleEntry, shared.RoleTransit}, "198.51.100.5")

	node := shared.Node{ID: "node1", ServerID: exit.ID, Name: "us-ss", Protocol: "ss", Port: 50010, Enabled: true}
	rtBalanced := shared.Route{
		ID: "rt-bal", Name: "香港-IEPL", EntryServerID: entry.ID, NodeID: node.ID, Port: 50010, Enabled: true,
		Hops: []shared.RouteHop{{ServerIDs: []string{t1.ID, t2.ID}, Balance: "failover"}},
	}
	rtSingle := shared.Route{
		ID: "rt-one", Name: "香港-单跳", EntryServerID: entry.ID, NodeID: node.ID, Port: 50011, Enabled: true,
		Hops: []shared.RouteHop{{ServerIDs: []string{t1.ID}, Balance: "failover"}},
	}
	rtDualAsEntry := shared.Route{
		ID: "rt-dual-entry", Name: "新加坡入口", EntryServerID: dual.ID, NodeID: node.ID, Port: 50012, Enabled: true,
	}
	rtDualAsTransit := shared.Route{
		ID: "rt-dual-transit", Name: "经新加坡中转", EntryServerID: entry.ID, NodeID: node.ID, Port: 50013, Enabled: true,
		Hops: []shared.RouteHop{{ServerIDs: []string{dual.ID}, Balance: "failover"}},
	}

	baseWorld := func() routeWorld {
		w := routeWorld{
			servers: map[string]shared.Server{
				entry.ID: entry, t1.ID: t1, t2.ID: t2, exit.ID: exit, dual.ID: dual,
			},
			nodes:  map[string]shared.Node{node.ID: node},
			routes: []shared.Route{rtBalanced, rtSingle, rtDualAsEntry, rtDualAsTransit},
		}
		return w
	}

	addReport := func(w *routeWorld, fromID, rtID, toID, host string, port int, state string, reportedAt time.Time) {
		s := w.servers[fromID]
		s.RelayStates = append(s.RelayStates, shared.RelayStateSample{
			RelayState: shared.RelayState{
				ForwardID: routeForwardID(rtID, fromID, "tcp"),
				ServerID:  toID,
				Host:      host,
				Port:      port,
				State:     state,
				AutoState: state,
				Source:    "auto",
				Reason:    "probe_failed",
				Since:     reportedAt,
			},
			ReportedAt: reportedAt,
		})
		w.servers[fromID] = s
	}

	// 1. Healthy baseline → "".
	w := baseWorld()
	if lbl, _ := routeHealthLabel(rtBalanced, w, relayOverrides{}, now, downstreamTopology{}); lbl != "" {
		t.Fatalf("healthy baseline = %q", lbl)
	}

	// 2. Entry marked fault → "fault"; expired mark → "".
	w = baseWorld()
	eSrv := w.servers[entry.ID]
	eSrv.FaultMark = &shared.ServerFaultMark{Note: "维护", Since: past, Until: &future}
	w.servers[entry.ID] = eSrv
	if lbl, reasons := routeHealthLabel(rtBalanced, w, relayOverrides{}, now, downstreamTopology{}); lbl != RouteHealthFault || len(reasons) == 0 {
		t.Fatalf("entry fault = %q %v", lbl, reasons)
	}
	eSrv.FaultMark = &shared.ServerFaultMark{Note: "已过期", Since: past.Add(-time.Hour), Until: &past}
	w.servers[entry.ID] = eSrv
	if lbl, _ := routeHealthLabel(rtBalanced, w, relayOverrides{}, now, downstreamTopology{}); lbl != "" {
		t.Fatalf("expired entry fault = %q, want empty", lbl)
	}

	// 3. Exit marked fault → "fault".
	w = baseWorld()
	xSrv := w.servers[exit.ID]
	xSrv.FaultMark = &shared.ServerFaultMark{Note: "落地故障", Since: past}
	w.servers[exit.ID] = xSrv
	if lbl, _ := routeHealthLabel(rtBalanced, w, relayOverrides{}, now, downstreamTopology{}); lbl != RouteHealthFault {
		t.Fatalf("exit fault = %q, want fault", lbl)
	}

	// 4. Dual-role server marked fault: affects route where it is entry, NOT route where it is transit.
	w = baseWorld()
	dSrv := w.servers[dual.ID]
	dSrv.FaultMark = &shared.ServerFaultMark{Note: "入口维护", Since: past}
	w.servers[dual.ID] = dSrv
	if lbl, _ := routeHealthLabel(rtDualAsEntry, w, relayOverrides{}, now, downstreamTopology{}); lbl != RouteHealthFault {
		t.Fatalf("dual as entry = %q, want fault", lbl)
	}
	if lbl, _ := routeHealthLabel(rtDualAsTransit, w, relayOverrides{}, now, downstreamTopology{}); lbl != "" {
		t.Fatalf("dual as transit should not use server faultMark, got %q", lbl)
	}

	// 5. 2-member hop: 1 manually overridden down → "partial".
	w = baseWorld()
	ov := relayOverrides{relayLine{"", t1.ID}: {ToServerID: t1.ID, State: shared.RelayDown}}
	if lbl, _ := routeHealthLabel(rtBalanced, w, ov, now, downstreamTopology{}); lbl != RouteHealthPartial {
		t.Fatalf("1 of 2 manual down = %q, want partial", lbl)
	}

	// 6. 2-member hop: both reported down → "fault".
	w = baseWorld()
	addReport(&w, entry.ID, rtBalanced.ID, t1.ID, t1.IPv4, rtBalanced.Port, shared.RelayDown, now.Add(-10*time.Second))
	addReport(&w, entry.ID, rtBalanced.ID, t2.ID, t2.IPv4, rtBalanced.Port, shared.RelayDown, now.Add(-10*time.Second))
	if lbl, _ := routeHealthLabel(rtBalanced, w, relayOverrides{}, now, downstreamTopology{}); lbl != RouteHealthFault {
		t.Fatalf("2 of 2 auto down = %q, want fault", lbl)
	}

	// 7. 1-member hop: reported down → "fault".
	w = baseWorld()
	addReport(&w, entry.ID, rtSingle.ID, t1.ID, t1.IPv4, rtSingle.Port, shared.RelayDown, now.Add(-10*time.Second))
	if lbl, _ := routeHealthLabel(rtSingle, w, relayOverrides{}, now, downstreamTopology{}); lbl != RouteHealthFault {
		t.Fatalf("1 of 1 auto down = %q, want fault", lbl)
	}

	// 8. Probation counts as fault; degraded does NOT; stale or offline/upgrade Agent does NOT.
	w = baseWorld()
	addReport(&w, entry.ID, rtSingle.ID, t1.ID, t1.IPv4, rtSingle.Port, shared.RelayProbation, now.Add(-10*time.Second))
	if lbl, _ := routeHealthLabel(rtSingle, w, relayOverrides{}, now, downstreamTopology{}); lbl != RouteHealthFault {
		t.Fatalf("probation = %q, want fault", lbl)
	}

	w = baseWorld()
	addReport(&w, entry.ID, rtSingle.ID, t1.ID, t1.IPv4, rtSingle.Port, shared.RelayDegraded, now.Add(-10*time.Second))
	if lbl, _ := routeHealthLabel(rtSingle, w, relayOverrides{}, now, downstreamTopology{}); lbl != "" {
		t.Fatalf("degraded = %q, want empty", lbl)
	}

	w = baseWorld()
	addReport(&w, entry.ID, rtSingle.ID, t1.ID, t1.IPv4, rtSingle.Port, shared.RelayDown, now.Add(-routeLatencyFreshness-time.Second))
	if lbl, _ := routeHealthLabel(rtSingle, w, relayOverrides{}, now, downstreamTopology{}); lbl != "" {
		t.Fatalf("stale report = %q, want empty", lbl)
	}

	w = baseWorld()
	addReport(&w, entry.ID, rtSingle.ID, t1.ID, t1.IPv4, rtSingle.Port, shared.RelayDown, now.Add(-10*time.Second))
	offlineEntry := w.servers[entry.ID]
	offlineEntry.ManagementMode = "offline"
	w.servers[entry.ID] = offlineEntry
	if lbl, _ := routeHealthLabel(rtSingle, w, relayOverrides{}, now, downstreamTopology{}); lbl != "" {
		t.Fatalf("offline managed sender = %q, want empty", lbl)
	}

	// 9. Landing edge: all edges from last hop to exit are down → "fault".
	w = baseWorld()
	addReport(&w, t1.ID, rtBalanced.ID, exit.ID, exit.IPv4, node.Port, shared.RelayDown, now.Add(-10*time.Second))
	addReport(&w, t2.ID, rtBalanced.ID, exit.ID, exit.IPv4, node.Port, shared.RelayDown, now.Add(-10*time.Second))
	if lbl, _ := routeHealthLabel(rtBalanced, w, relayOverrides{}, now, downstreamTopology{}); lbl != RouteHealthFault {
		t.Fatalf("landing edges all down = %q, want fault", lbl)
	}

	// 10. Priority: both partial (1 of 2 down) AND entry fault → single "fault" suffix.
	w = baseWorld()
	eSrv = w.servers[entry.ID]
	eSrv.FaultMark = &shared.ServerFaultMark{Note: "机房割接", Since: past}
	w.servers[entry.ID] = eSrv
	ov = relayOverrides{relayLine{"", t1.ID}: {ToServerID: t1.ID, State: shared.RelayDown}}
	lbl, reasons := routeHealthLabel(rtBalanced, w, ov, now, downstreamTopology{})
	if lbl != RouteHealthFault || len(reasons) < 2 {
		t.Fatalf("priority fault over partial: got %q %v", lbl, reasons)
	}
	if got := applySubscriptionHealthSuffix(rtBalanced.Name, lbl); got != "香港-IEPL（故障）" {
		t.Fatalf("suffixed name = %q", got)
	}
}

func TestSubscriptionFaultSuffixSortingDirectNodesAndByteParity(t *testing.T) {
	l := newRouteLab(t)
	p := l.p

	// Create a second exit server + direct node, plus 3 routes in order:
	//   A (will become full fault via entry mark)
	//   B (will become partial fault via 1/2 transit override)
	//   C (will remain healthy)
	// And a direct node D (will become full fault via exit2 mark) + direct node E (healthy).
	entryFault, aEntryFault := p.enrollAs("HK-FaultEntry", []string{"entry"}, map[string]any{"ipv4": "198.51.100.11", "domain": "hk-fault.example.com"})
	exit2, aExit2 := p.enrollAs("SG-Exit2", []string{"exit"}, map[string]any{"ipv4": "198.51.100.12", "domain": "sg-exit.example.com"})
	exit3, aExit3 := p.enrollAs("JP-Exit3", []string{"exit"}, map[string]any{"ipv4": "198.51.100.13", "domain": "jp-exit.example.com"})
	l.agents = append(l.agents, aEntryFault, aExit2, aExit3)

	mkDirectNode := func(serverID, name string, port int) string {
		code, out, _ := p.do("POST", "/api/nodes", map[string]any{
			"serverId": serverID, "name": name, "protocol": "ss", "port": port,
			"method": "2022-blake3-aes-128-gcm", "direct": true,
		}, nil)
		if code != http.StatusCreated {
			t.Fatalf("node %s: %d %v", name, code, out)
		}
		return out["id"].(string)
	}
	dirFault := mkDirectNode(exit2, "新加坡-直连", 50101)
	dirOK := mkDirectNode(exit3, "东京-直连", 50102)

	mkRoute := func(name, entryID string, hops []map[string]any) string {
		code, out := l.route(map[string]any{
			"name": name, "entryServerId": entryID, "nodeId": l.nodeID, "enabled": true, "hops": hops,
		})
		if code != http.StatusCreated {
			t.Fatalf("route %s: %d %v", name, code, out)
		}
		return out["id"].(string)
	}
	rtFault := mkRoute("香港-故障线", entryFault, []map[string]any{})
	rtPartial := mkRoute("香港-IEPL", l.entry, []map[string]any{{"serverIds": []string{l.t1, l.t2}, "balance": "failover"}})
	rtOK := mkRoute("日本-专线", l.entry, []map[string]any{})

	mkSub := func(name, format string) shared.Subscription {
		code, out, _ := p.do("POST", "/api/subscriptions", map[string]any{
			"name": name, "format": format,
			"nodeIds":  []string{dirFault, dirOK},
			"routeIds": []string{rtFault, rtPartial, rtOK},
			"enabled":  true,
		}, nil)
		if code != http.StatusCreated {
			t.Fatalf("sub %s: %d %v", format, code, out)
		}
		l.applyAll()
		subs, _ := p.store.Subscriptions()
		for _, s := range subs {
			if s.ID == out["id"].(string) {
				return s
			}
		}
		t.Fatal("sub not found")
		return shared.Subscription{}
	}

	subSurge := mkSub("sub-surge", "surge")
	subSB := mkSub("sub-sb", "sing-box")
	subV2 := mkSub("sub-v2", "v2rayn")

	// Byte-for-byte parity when no marks / no faults exist.
	for _, sub := range []shared.Subscription{subSurge, subSB, subV2} {
		items, skipped, _, err := p.app.subscriptionItems(sub, nil)
		if err != nil || len(skipped) != 0 || len(items) != 5 {
			t.Fatalf("%s baseline: items=%d skipped=%v err=%v", sub.Format, len(items), skipped, err)
		}
		gotBytes, excluded, err := shared.RenderSubscription(sub.Format, items)
		if err != nil || len(excluded) != 0 {
			t.Fatalf("%s render: excluded=%v err=%v", sub.Format, excluded, err)
		}
		// Ensure no fault suffixes appear and order matches original insertion.
		for _, it := range items {
			if strings.Contains(it.Node.Name, "故障") && it.Node.Name != "香港-故障线" {
				t.Fatalf("unexpected fault suffix on healthy item: %q", it.Node.Name)
			}
		}
		// Re-render same items independently and assert byte-exact match.
		wantBytes, _, err := shared.RenderSubscription(sub.Format, items)
		if err != nil || !bytes.Equal(gotBytes, wantBytes) {
			t.Fatalf("%s non-deterministic render", sub.Format)
		}
	}

	// Now apply faults:
	// - entryFault marked fault → rtFault gets （故障）
	// - exit2 marked fault → dirFault gets （故障）
	// - t1 overridden down → rtPartial gets （部分故障）
	if code, out, _ := p.do("PUT", "/api/servers/"+entryFault+"/fault", map[string]any{"note": "机房断电"}, nil); code != 200 {
		t.Fatalf("mark entryFault: %d %v", code, out)
	}
	if code, out, _ := p.do("PUT", "/api/servers/"+exit2+"/fault", map[string]any{"note": "母鸡重启"}, nil); code != 200 {
		t.Fatalf("mark exit2: %d %v", code, out)
	}
	if code, out, _ := p.do("PUT", "/api/relay-overrides", shared.RelayOverride{ToServerID: l.t1, State: shared.RelayDown}, nil); code != 200 {
		t.Fatalf("override t1 down: %d %v", code, out)
	}

	// Check GET /api/routes returns matching healthLabel & healthReasons.
	code, routesRes, _ := p.do("GET", "/api/routes?limit=100", nil, nil)
	if code != 200 {
		t.Fatalf("GET /api/routes: %d %v", code, routesRes)
	}
	healthByID := map[string]string{}
	for _, raw := range routesRes["items"].([]any) {
		m := raw.(map[string]any)
		if lbl, ok := m["healthLabel"].(string); ok {
			healthByID[m["id"].(string)] = lbl
		}
	}
	if healthByID[rtFault] != RouteHealthFault || healthByID[rtPartial] != RouteHealthPartial || healthByID[rtOK] != "" {
		t.Fatalf("GET /api/routes healthLabels = %v", healthByID)
	}

	// Expected sorted order:
	//   Normal (rank 0): 东京-直连, 日本-专线
	//   Partial (rank 1): 香港-IEPL（部分故障）
	//   Fault (rank 2): 新加坡-直连（故障）, 香港-故障线（故障）
	wantOrder := []string{
		"东京-直连",
		"日本-专线",
		"香港-IEPL（部分故障）",
		"新加坡-直连（故障）",
		"香港-故障线（故障）",
	}

	// 1. Surge
	surgeItems, _, _, err := p.app.subscriptionItems(subSurge, nil)
	if err != nil {
		t.Fatal(err)
	}
	var gotOrder []string
	for _, it := range surgeItems {
		gotOrder = append(gotOrder, it.Node.Name)
	}
	if strings.Join(gotOrder, "|") != strings.Join(wantOrder, "|") {
		t.Fatalf("sorted order = %v, want %v", gotOrder, wantOrder)
	}
	surgeBody, surgeExcluded, err := shared.RenderSubscription("surge", surgeItems)
	if err != nil || len(surgeExcluded) != 0 {
		t.Fatalf("surge render with fault suffixes: excluded=%v err=%v", surgeExcluded, err)
	}
	t.Logf("Sample Surge subscription:\n%s", string(surgeBody))

	// 2. sing-box
	sbItems, _, _, err := p.app.subscriptionItems(subSB, nil)
	if err != nil {
		t.Fatal(err)
	}
	sbBody, sbExcluded, err := shared.RenderSubscription("sing-box", sbItems)
	if err != nil || len(sbExcluded) != 0 {
		t.Fatalf("sing-box render: excluded=%v err=%v", sbExcluded, err)
	}
	var sbDoc struct {
		Outbounds []struct {
			Tag string `json:"tag"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(sbBody, &sbDoc); err != nil {
		t.Fatal(err)
	}
	for i, want := range wantOrder {
		if sbDoc.Outbounds[i].Tag != want {
			t.Fatalf("sing-box[%d] = %q, want %q", i, sbDoc.Outbounds[i].Tag, want)
		}
	}

	// 3. v2rayN
	v2Items, _, _, err := p.app.subscriptionItems(subV2, nil)
	if err != nil {
		t.Fatal(err)
	}
	v2Body, v2Excluded, err := shared.RenderSubscription("v2rayn", v2Items)
	if err != nil || len(v2Excluded) != 0 {
		t.Fatalf("v2rayn render: excluded=%v err=%v", v2Excluded, err)
	}
	v2Raw, err := base64.StdEncoding.DecodeString(string(v2Body))
	if err != nil {
		t.Fatal(err)
	}
	v2Lines := strings.Split(strings.TrimSpace(string(v2Raw)), "\n")
	if len(v2Lines) != len(wantOrder) {
		t.Fatalf("v2rayn lines = %d, want %d", len(v2Lines), len(wantOrder))
	}
}
