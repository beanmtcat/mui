package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func reenrollTestServer(t *testing.T, p *testMui, id string) map[string]string {
	t.Helper()
	code, guide, _ := p.do("POST", "/api/servers/"+id+"/enrollment", nil, nil)
	if code != 200 {
		t.Fatalf("enrollment: %d %v", code, guide)
	}
	code, enrolled, _ := p.do("POST", "/agent/enroll", map[string]any{
		"serverId": id,
		"token":    guide["enrollToken"],
	}, nil)
	if code != 200 {
		t.Fatalf("reenroll: %d %v", code, enrolled)
	}
	return map[string]string{
		"X-Server-ID":   id,
		"Authorization": "Bearer " + enrolled["agentToken"].(string),
	}
}

func TestReenrollTransitServerAutoReappliesWhenUFWActive(t *testing.T) {
	l := newRouteLab(t)
	code, rt := l.route(map[string]any{
		"name":          "transit-recover",
		"entryServerId": l.entry,
		"hops":          []map[string]any{{"serverIds": []string{l.t1}}},
		"nodeId":        l.nodeID,
		"port":          31234,
		"enabled":       true,
	})
	if code != 201 {
		t.Fatalf("create route: %d %v", code, rt)
	}
	l.applyAll()

	beforeForwards := l.forwards(l.t1)
	if len(beforeForwards) == 0 || beforeForwards[0].Status != "active" {
		t.Fatalf("expected active transit forward before reinstall: %+v", beforeForwards)
	}

	// Simulate OS + Agent reinstall on the transit server with the same Agent version.
	newAuth := reenrollTestServer(t, l.p, l.t1)
	srv, err := l.p.store.Server(l.t1)
	if err != nil {
		t.Fatal(err)
	}
	if !srv.ReapplyPending || srv.AppliedRevision != 0 || srv.UFWStatus != "unknown" {
		t.Fatalf("expected pending recovery state after reenroll: %+v", srv)
	}
	for _, f := range l.forwards(l.t1) {
		if f.Status != "pending" {
			t.Fatalf("transit forward stayed %q after reenroll", f.Status)
		}
	}

	// First heartbeat reports same capabilities and active UFW.
	l.p.newAgent(newAuth)
	code, job, _ := l.p.do("GET", "/agent/job", nil, newAuth)
	if code != 200 || job["kind"] != "forwards.apply" {
		t.Fatalf("expected automatic forwards.apply after reenroll, got %d %v", code, job)
	}
	state := job["state"].(map[string]any)
	jobForwards := state["forwards"].([]any)
	if len(jobForwards) != len(beforeForwards) {
		t.Fatalf("expected %d forwards in recovery job, got %d", len(beforeForwards), len(jobForwards))
	}
	if int(jobForwards[0].(map[string]any)["port"].(float64)) != 31234 {
		t.Fatalf("wrong port in recovery job: %+v", jobForwards[0])
	}

	// Complete the job and verify route forward returns to active.
	if code, out, _ := l.p.do("POST", "/agent/report", map[string]any{
		"jobId":        job["id"],
		"jobStatus":    "success",
		"fencingToken": job["fencingToken"],
		"ufwStatus":    "active",
	}, newAuth); code != 200 {
		t.Fatalf("finish recovery job: %d %v", code, out)
	}
	srv, _ = l.p.store.Server(l.t1)
	if srv.ReapplyPending {
		t.Fatal("ReapplyPending stayed true after recovery apply succeeded")
	}
	for _, f := range l.forwards(l.t1) {
		if f.Status != "active" {
			t.Fatalf("transit forward not active after recovery: %+v", f)
		}
	}
}

func TestReenrollTransitServerWaitsForUFWInitThenRestores(t *testing.T) {
	l := newRouteLab(t)
	code, rt := l.route(map[string]any{
		"name":          "transit-ufw-wait",
		"entryServerId": l.entry,
		"hops":          []map[string]any{{"serverIds": []string{l.t1}}},
		"nodeId":        l.nodeID,
		"port":          31235,
		"enabled":       true,
	})
	if code != 201 {
		t.Fatalf("create route: %d %v", code, rt)
	}
	l.applyAll()

	newAuth := reenrollTestServer(t, l.p, l.t1)
	report := map[string]any{
		"agentVersion":          "0.6.11",
		"forwardSupport":        true,
		"forwardTcpUdp":         true,
		"manualFirewallSupport": true,
		"multiUserStats":        true,
		"nodeFirewallPolicies":  true,
		"shadowTlsAuth":         true,
		"snellFixedPort":        true,
		"snellV6":               true,
		"hostReported":          true,
		"ufwStatus":             "inactive",
	}
	if code, out, _ := l.p.do("POST", "/agent/report", report, newAuth); code != 200 {
		t.Fatalf("report inactive UFW: %d %v", code, out)
	}
	// Must NOT queue a doomed apply while UFW is inactive.
	if code, job, _ := l.p.do("GET", "/agent/job", nil, newAuth); code != 204 {
		t.Fatalf("expected 204 while UFW inactive, got %d %v", code, job)
	}
	srv, _ := l.p.store.Server(l.t1)
	if !srv.ReapplyPending {
		t.Fatal("ReapplyPending cleared before UFW became active")
	}
	// Manual reapply endpoint should also explain UFW must be initialized first.
	if code, out, _ := l.p.do("POST", "/api/servers/"+l.t1+"/apply", nil, nil); code != 409 {
		t.Fatalf("expected 409 for manual reapply while UFW inactive, got %d %v", code, out)
	}

	// Admin initializes UFW; completing ufw.init must automatically queue full apply.
	if code, out, _ := l.p.do("POST", "/api/servers/"+l.t1+"/ufw/init", nil, nil); code != 202 {
		t.Fatalf("ufw.init: %d %v", code, out)
	}
	code, initJob, _ := l.p.do("GET", "/agent/job", nil, newAuth)
	if code != 200 || initJob["kind"] != "ufw.init" {
		t.Fatalf("expected ufw.init job, got %d %v", code, initJob)
	}
	if code, out, _ := l.p.do("POST", "/agent/report", map[string]any{
		"jobId":        initJob["id"],
		"jobStatus":    "success",
		"fencingToken": initJob["fencingToken"],
		"hostReported": true,
		"ufwStatus":    "active",
	}, newAuth); code != 200 {
		t.Fatalf("finish ufw.init: %d %v", code, out)
	}
	code, applyJob, _ := l.p.do("GET", "/agent/job", nil, newAuth)
	if code != 200 || applyJob["kind"] != "nodes.apply" {
		t.Fatalf("expected follow-up nodes.apply after ufw.init, got %d %v", code, applyJob)
	}
	if len(applyJob["state"].(map[string]any)["forwards"].([]any)) == 0 {
		t.Fatalf("follow-up apply missing transit forwards: %v", applyJob)
	}
	if code, out, _ := l.p.do("POST", "/agent/report", map[string]any{
		"jobId":        applyJob["id"],
		"jobStatus":    "success",
		"fencingToken": applyJob["fencingToken"],
		"ufwStatus":    "active",
	}, newAuth); code != 200 {
		t.Fatalf("finish follow-up apply: %d %v", code, out)
	}
	srv, _ = l.p.store.Server(l.t1)
	if srv.ReapplyPending {
		t.Fatal("ReapplyPending still set after ufw.init + apply")
	}
	for _, f := range l.forwards(l.t1) {
		if f.Status != "active" {
			t.Fatalf("transit forward not restored: %+v", f)
		}
	}
}

func TestReenrollTransitServerAutoReappliesWhenUFWManuallyEnabled(t *testing.T) {
	l := newRouteLab(t)
	code, rt := l.route(map[string]any{
		"name":          "transit-ufw-manual-enable",
		"entryServerId": l.entry,
		"hops":          []map[string]any{{"serverIds": []string{l.t1}}},
		"nodeId":        l.nodeID,
		"port":          31236,
		"enabled":       true,
	})
	if code != 201 {
		t.Fatalf("create route: %d %v", code, rt)
	}
	l.applyAll()

	newAuth := reenrollTestServer(t, l.p, l.t1)
	baseReport := map[string]any{
		"agentVersion":          "0.6.11",
		"forwardSupport":        true,
		"forwardTcpUdp":         true,
		"manualFirewallSupport": true,
		"multiUserStats":        true,
		"nodeFirewallPolicies":  true,
		"shadowTlsAuth":         true,
		"snellFixedPort":        true,
		"snellV6":               true,
		"hostReported":          true,
		"ufwStatus":             "inactive",
	}
	if code, out, _ := l.p.do("POST", "/agent/report", baseReport, newAuth); code != 200 {
		t.Fatalf("inactive report: %d %v", code, out)
	}
	if code, _, _ := l.p.do("GET", "/agent/job", nil, newAuth); code != 204 {
		t.Fatalf("expected 204 before UFW enabled, got %d", code)
	}

	// Admin enables UFW manually on the host; next heartbeat reports ufwStatus=active.
	baseReport["ufwStatus"] = "active"
	if code, out, _ := l.p.do("POST", "/agent/report", baseReport, newAuth); code != 200 {
		t.Fatalf("active report: %d %v", code, out)
	}
	code, job, _ := l.p.do("GET", "/agent/job", nil, newAuth)
	if code != 200 || job["kind"] != "forwards.apply" {
		t.Fatalf("expected auto forwards.apply once UFW active, got %d %v", code, job)
	}
	// If that job fails, subsequent heartbeats must not infinite-loop re-queue.
	if code, out, _ := l.p.do("POST", "/agent/report", map[string]any{
		"jobId":        job["id"],
		"jobStatus":    "failed",
		"jobError":     "address already in use",
		"fencingToken": job["fencingToken"],
		"ufwStatus":    "active",
	}, newAuth); code != 200 {
		t.Fatalf("fail job report: %d %v", code, out)
	}
	if code, out, _ := l.p.do("POST", "/agent/report", baseReport, newAuth); code != 200 {
		t.Fatalf("follow-up report: %d %v", code, out)
	}
	if code, extra, _ := l.p.do("GET", "/agent/job", nil, newAuth); code != 204 {
		t.Fatalf("expected no repeated auto-requeue after failure, got %d %v", code, extra)
	}
}

func TestReenrollManualFirewallServerAutoReappliesImmediately(t *testing.T) {
	l := newRouteLab(t)
	s, _ := l.p.store.Server(l.t1)
	s.FirewallMode = "manual"
	if err := l.p.store.PutServer(s); err != nil {
		t.Fatal(err)
	}
	code, rt := l.route(map[string]any{
		"name":          "transit-manual-fw",
		"entryServerId": l.entry,
		"hops":          []map[string]any{{"serverIds": []string{l.t1}}},
		"nodeId":        l.nodeID,
		"port":          31237,
		"enabled":       true,
	})
	if code != 201 {
		t.Fatalf("create route: %d %v", code, rt)
	}
	l.applyAll()

	newAuth := reenrollTestServer(t, l.p, l.t1)
	if code, out, _ := l.p.do("POST", "/agent/report", map[string]any{
		"agentVersion":          "0.6.11",
		"forwardSupport":        true,
		"forwardTcpUdp":         true,
		"manualFirewallSupport": true,
		"multiUserStats":        true,
		"nodeFirewallPolicies":  true,
		"shadowTlsAuth":         true,
		"snellFixedPort":        true,
		"snellV6":               true,
		"hostReported":          true,
		"ufwStatus":             "inactive",
	}, newAuth); code != 200 {
		t.Fatalf("manual fw report: %d %v", code, out)
	}
	code, job, _ := l.p.do("GET", "/agent/job", nil, newAuth)
	if code != 200 || job["kind"] != "forwards.apply" {
		t.Fatalf("expected immediate forwards.apply for manual firewall server, got %d %v", code, job)
	}
}

func TestReenrollExitServerWaitsForSingBoxIfMissing(t *testing.T) {
	l := newRouteLab(t)
	l.applyAll()

	newAuth := reenrollTestServer(t, l.p, l.exit)
	report := map[string]any{
		"agentVersion":          "0.6.11",
		"forwardSupport":        true,
		"forwardTcpUdp":         true,
		"manualFirewallSupport": true,
		"multiUserStats":        true,
		"nodeFirewallPolicies":  true,
		"shadowTlsAuth":         true,
		"snellFixedPort":        true,
		"snellV6":               true,
		"hostReported":          true,
		"ufwStatus":             "active",
		"coreVersion":           "unavailable",
		"coreBuild":             "",
	}
	if code, out, _ := l.p.do("POST", "/agent/report", report, newAuth); code != 200 {
		t.Fatalf("missing core report: %d %v", code, out)
	}
	if code, job, _ := l.p.do("GET", "/agent/job", nil, newAuth); code != 204 {
		t.Fatalf("expected 204 while sing-box missing, got %d %v", code, job)
	}
	srv, _ := l.p.store.Server(l.exit)
	if !srv.ReapplyPending {
		t.Fatal("ReapplyPending cleared while sing-box missing")
	}

	// Once sing-box is installed and reported, panel automatically queues nodes.apply.
	report["coreVersion"] = "1.14.4"
	report["coreBuild"] = strings.Repeat("b", 64)
	if code, out, _ := l.p.do("POST", "/agent/report", report, newAuth); code != 200 {
		t.Fatalf("core installed report: %d %v", code, out)
	}
	code, job, _ := l.p.do("GET", "/agent/job", nil, newAuth)
	if code != 200 || job["kind"] != "nodes.apply" {
		t.Fatalf("expected nodes.apply once sing-box reported, got %d %v", code, job)
	}
}

func TestManualReapplyEndpoint(t *testing.T) {
	l := newRouteLab(t)
	code, rt := l.route(map[string]any{
		"name":          "manual-reapply",
		"entryServerId": l.entry,
		"hops":          []map[string]any{{"serverIds": []string{l.t1}}},
		"nodeId":        l.nodeID,
		"port":          31238,
		"enabled":       true,
	})
	if code != 201 {
		t.Fatalf("create route: %d %v", code, rt)
	}
	l.applyAll()

	// Unauthenticated request rejected.
	req := httptest.NewRequest(http.MethodPost, "/api/servers/"+l.t1+"/apply", nil)
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	rec := httptest.NewRecorder()
	l.p.handler.ServeHTTP(rec, req)
	if rec.Code != 401 {
		t.Fatalf("expected 401 without admin session, got %d", rec.Code)
	}

	// Mark forward as errored to verify manual reapply resets it to pending and queues forwards.apply.
	fs := l.forwards(l.t1)
	fs[0].Status, fs[0].Error = "error", "previous failure"
	if err := l.p.store.PutForward(fs[0]); err != nil {
		t.Fatal(err)
	}

	code, out, _ := l.p.do("POST", "/api/servers/"+l.t1+"/apply", nil, nil)
	if code != 202 || out["queued"] != true || out["kind"] != "forwards.apply" {
		t.Fatalf("manual reapply: %d %v", code, out)
	}
	if updated := l.forwards(l.t1); updated[0].Status != "pending" || updated[0].Error != "" {
		t.Fatalf("errored forward not reset to pending: %+v", updated[0])
	}
	code, job, _ := l.p.do("GET", "/agent/job", nil, l.agents[1])
	if code != 200 || job["kind"] != "forwards.apply" {
		t.Fatalf("expected queued forwards.apply job, got %d %v", code, job)
	}
	var auditCount int
	if err := l.p.store.DB.QueryRow(`SELECT COUNT(*) FROM mui_audit WHERE action='server.reapply' AND target=$1`, l.t1).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("expected server.reapply audit log, got count=%d err=%v", auditCount, err)
	}

	// Rejects offline-managed server.
	offlineID := createOfflineServer(l.p, "offline-reapply", "198.51.100.77")
	if code, out, _ := l.p.do("POST", "/api/servers/"+offlineID+"/apply", nil, nil); code != 409 {
		t.Fatalf("expected 409 for offline server, got %d %v", code, out)
	}

	// Rejects revoked server.
	if code, out, _ := l.p.do("POST", "/api/servers/"+l.t1+"/revoke", nil, nil); code != 200 {
		t.Fatalf("revoke: %d %v", code, out)
	}
	if code, out, _ := l.p.do("POST", "/api/servers/"+l.t1+"/apply", nil, nil); code != 409 {
		t.Fatalf("expected 409 for revoked server, got %d %v", code, out)
	}

	// Rejects server with firewall conflict.
	s2, _ := l.p.store.Server(l.t2)
	s2.FirewallConflict = "firewalld"
	if err := l.p.store.PutServer(s2); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := l.p.do("POST", "/api/servers/"+l.t2+"/apply", nil, nil); code != 409 {
		t.Fatalf("expected 409 for firewall conflict, got %d %v", code, out)
	}
	// Switching to manual firewall clears the conflict restriction.
	s2.FirewallMode = "manual"
	if err := l.p.store.PutServer(s2); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := l.p.do("POST", "/api/servers/"+l.t2+"/apply", nil, nil); code != 202 {
		t.Fatalf("expected 202 for manual firewall server, got %d %v", code, out)
	}
}
