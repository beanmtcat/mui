package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"mui/internal/shared"
)

func insertBatchTestServer(t *testing.T, p *testMui, name, mode, agentVer string) shared.Server {
	t.Helper()
	srv := shared.Server{
		ID: ID(), Name: name, Status: "online", ManagementMode: mode,
		AgentVersion: agentVer, FirewallMode: "ufw",
	}
	if mode == "offline" {
		srv.Status = "offline"
	} else {
		seen := p.app.healthClockNow()
		srv.LastSeen = &seen
	}
	if _, err := p.store.DB.Exec(`INSERT INTO mui_servers(id,data,revision) VALUES($1,$2,$3)`, srv.ID, Marshal(srv), srv.Revision); err != nil {
		t.Fatalf("insert server %s: %v", name, err)
	}
	return srv
}

func setBatchTestServerLastSeen(t *testing.T, p *testMui, serverID string, lastSeen *time.Time) {
	t.Helper()
	srv, err := p.store.Server(serverID)
	if err != nil {
		t.Fatalf("load server %s: %v", serverID, err)
	}
	srv.LastSeen = lastSeen
	if err := p.store.PutServer(srv); err != nil {
		t.Fatalf("update server %s lastSeen: %v", serverID, err)
	}
}

func TestHealthBatchScanConcurrencySkipRestartAndPrune(t *testing.T) {
	p := newTestMui(t)
	now := time.Now().UTC().Truncate(time.Second)
	p.app.healthNow = func() time.Time { return now }

	// Create 12 supported servers + 1 offline + 1 old agent + 1 already-scanning server.
	var supported []shared.Server
	for i := 1; i <= 12; i++ {
		supported = append(supported, insertBatchTestServer(t, p, fmt.Sprintf("srv-%02d", i), "online", "0.6.37"))
	}
	offlineSrv := insertBatchTestServer(t, p, "srv-offline", "offline", "")
	oldSrv := insertBatchTestServer(t, p, "srv-old", "online", "0.6.36")
	busySrv := insertBatchTestServer(t, p, "srv-busy", "online", "0.6.37")

	// Start a single-server scan on busySrv first -> takes 1 of the 5 global slots.
	code, body := healthAPICall(p, "POST", "/api/servers/"+busySrv.ID+"/health/scan", nil)
	if code != 202 {
		t.Fatalf("single scan busySrv: want 202, got %d %s", code, body)
	}
	var busyOp shared.Operation
	_ = json.Unmarshal([]byte(body), &busyOp)

	// Reject > 200 servers.
	tooMany := make([]string, 201)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("s-%d", i)
	}
	if code, _ := healthAPICall(p, "POST", "/api/health/scan", map[string]any{"serverIds": tooMany}); code != 400 {
		t.Fatalf(">200 servers: want 400, got %d", code)
	}

	// Enqueue all 12 supported + offline + old + busy + nonexistent.
	ids := make([]string, 0, 16)
	for _, s := range supported {
		ids = append(ids, s.ID)
	}
	ids = append(ids, offlineSrv.ID, oldSrv.ID, busySrv.ID, "nonexistent-server-id")

	code, body = healthAPICall(p, "POST", "/api/health/scan", map[string]any{"serverIds": ids})
	if code != 202 {
		t.Fatalf("batch scan: want 202, got %d %s", code, body)
	}
	var resp shared.HealthBatchScanResponse
	if err := json.Unmarshal([]byte(body), &resp); err != nil {
		t.Fatalf("decode batch resp: %v", err)
	}
	if len(resp.Queued) != 12 {
		t.Fatalf("want 12 queued, got %d (%+v)", len(resp.Queued), resp)
	}
	if len(resp.Skipped) != 4 {
		t.Fatalf("want 4 skipped (offline, old, busy, nonexistent), got %d: %+v", len(resp.Skipped), resp.Skipped)
	}
	skipByID := map[string]string{}
	for _, sk := range resp.Skipped {
		skipByID[sk.ServerID] = sk.Reason
	}
	if !strings.Contains(skipByID[offlineSrv.ID], "离线") || !strings.Contains(skipByID[oldSrv.ID], "0.6.37") || !strings.Contains(skipByID[busySrv.ID], "进行中") {
		t.Fatalf("unexpected skip reasons: %+v", skipByID)
	}

	// Single scan on busySrv occupies 1 slot, so batch should dispatch exactly 4 (4 + 1 = 5 global)!
	if resp.Batch == nil || resp.Batch.Total != 12 || resp.Batch.Running != 4 || resp.Batch.Waiting != 8 {
		t.Fatalf("expected 4 running + 8 waiting (with 1 single scan active), got %+v", resp.Batch)
	}

	// Finish busySrv single scan -> next dequeue should fill the 5th slot so 5 batch items run concurrently!
	if err := p.store.FinishJob(busyOp.ID, "success", ""); err != nil {
		t.Fatalf("finish busyOp: %v", err)
	}
	dispatched := p.app.ProcessHealthScanQueue()
	if dispatched != 1 {
		t.Fatalf("expected 1 more dispatched after single scan finished, got %d", dispatched)
	}

	// GET /api/health returns batch with total=12, running=5, waiting=7.
	code, overBody := healthAPICall(p, "GET", "/api/health", nil)
	if code != 200 {
		t.Fatalf("overview: %d %s", code, overBody)
	}
	var over shared.HealthOverviewResponse
	_ = json.Unmarshal([]byte(overBody), &over)
	if over.Batch == nil || over.Batch.BatchID != resp.BatchID || over.Batch.Total != 12 || over.Batch.Running != 5 || over.Batch.Waiting != 7 {
		t.Fatalf("unexpected overview batch: %+v", over.Batch)
	}

	// Re-submitting an already-waiting server must NOT enqueue a duplicate!
	code, dupBody := healthAPICall(p, "POST", "/api/health/scan", map[string]any{"serverIds": []string{supported[11].ID}})
	if code != 200 {
		t.Fatalf("re-submit waiting server: want 200 (0 queued), got %d %s", code, dupBody)
	}
	var dupResp shared.HealthBatchScanResponse
	_ = json.Unmarshal([]byte(dupBody), &dupResp)
	if len(dupResp.Queued) != 0 || len(dupResp.Skipped) != 1 {
		t.Fatalf("waiting server should be skipped, got %+v", dupResp)
	}

	// Switch waiting server #10 (index 9) to offline before it is dequeued -> must be marked skipped without stalling!
	srv10, _ := p.store.Server(supported[9].ID)
	srv10.ManagementMode = "offline"
	if err := p.store.PutServer(srv10); err != nil {
		t.Fatalf("update srv10 offline: %v", err)
	}

	// Simulate panel restart: create a brand-new App backed by the same Store!
	restartedApp, err := NewApp(p.store, "https://panel.example.com")
	if err != nil {
		t.Fatalf("restart app: %v", err)
	}
	restartedApp.healthNow = func() time.Time { return now }

	// Finish all 11 runnable servers one by one using the restarted App; each completion refills 1 slot!
	completed := 0
	for step := 0; step < 20; step++ {
		activeOps, err := p.store.AllActiveHealthScanOps()
		if err != nil {
			t.Fatalf("load active ops: %v", err)
		}
		if len(activeOps) == 0 {
			break
		}
		if len(activeOps) > 5 {
			t.Fatalf("concurrency exceeded 5: %d active ops", len(activeOps))
		}
		// Finish one active op (mark 1 as failed to verify failed counting too).
		for _, ref := range activeOps {
			status := "success"
			msg := ""
			if completed == 2 {
				status = "failed"
				msg = "helper timeout"
			}
			if err := p.store.FinishJob(ref.ID, status, msg); err != nil {
				t.Fatalf("finish job %s: %v", ref.ID, err)
			}
			completed++
			break
		}
		restartedApp.ProcessHealthScanQueue()
	}
	if completed != 11 {
		t.Fatalf("expected 11 completed (12th skipped when offline), got %d", completed)
	}

	// After completion, GET /api/health MUST omit batch!
	code, overBody = healthAPICall(p, "GET", "/api/health", nil)
	over = shared.HealthOverviewResponse{}
	_ = json.Unmarshal([]byte(overBody), &over)
	if over.Batch != nil {
		t.Fatalf("completed batch must NOT be returned in GET /api/health, got %+v", over.Batch)
	}

	// GET /api/health/scan/{batchId} returns exact final counts: done=10, failed=1, skipped=1.
	code, detailBody := healthAPICall(p, "GET", "/api/health/scan/"+resp.BatchID, nil)
	if code != 200 {
		t.Fatalf("batch detail: %d %s", code, detailBody)
	}
	var finalBatch shared.HealthBatchStatus
	_ = json.Unmarshal([]byte(detailBody), &finalBatch)
	if finalBatch.Done != 10 || finalBatch.Failed != 1 || finalBatch.Skipped != 1 || finalBatch.Running != 0 || finalBatch.Waiting != 0 {
		t.Fatalf("unexpected final batch status: %+v", finalBatch)
	}
	if len(finalBatch.SkippedItems) != 1 || finalBatch.SkippedItems[0].ServerID != supported[9].ID {
		t.Fatalf("expected srv10 in skippedItems, got %+v", finalBatch.SkippedItems)
	}

	// Prune: batch < 7 days old stays; once > 7 days old, PruneHealthScanQueue removes it!
	if err := p.store.PruneHealthScanQueue(now.Add(-1 * time.Hour)); err != nil {
		t.Fatalf("prune recent: %v", err)
	}
	var cnt int
	_ = p.store.DB.QueryRow(`SELECT COUNT(*) FROM mui_health_scan_queue WHERE batch_id=$1`, resp.BatchID).Scan(&cnt)
	if cnt != 12 {
		t.Fatalf("recent batch should not be pruned, got %d rows", cnt)
	}
	if err := p.store.PruneHealthScanQueue(now.Add(8 * 24 * time.Hour)); err != nil {
		t.Fatalf("prune old: %v", err)
	}
	_ = p.store.DB.QueryRow(`SELECT COUNT(*) FROM mui_health_scan_queue WHERE batch_id=$1`, resp.BatchID).Scan(&cnt)
	if cnt != 0 {
		t.Fatalf("old completed batch should be pruned, got %d rows", cnt)
	}
}

func TestHealthBatchConcurrentDequeueNoDuplicates(t *testing.T) {
	p := newTestMui(t)
	now := time.Now().UTC().Truncate(time.Second)
	p.app.healthNow = func() time.Time { return now }

	var ids []string
	for i := 1; i <= 12; i++ {
		ids = append(ids, insertBatchTestServer(t, p, fmt.Sprintf("conc-%02d", i), "online", "0.6.37").ID)
	}
	batchID := ID()
	if err := p.store.EnqueueHealthScanBatch(batchID, ids, now); err != nil {
		t.Fatalf("enqueue: %v", err)
	}

	// Simulate two separate App instances racing to dequeue simultaneously.
	app2, err := NewApp(p.store, "https://panel.example.com")
	if err != nil {
		t.Fatalf("second app: %v", err)
	}
	app2.healthNow = func() time.Time { return now }

	var wg sync.WaitGroup
	start := make(chan struct{})
	for _, inst := range []*App{p.app, app2, p.app, app2} {
		wg.Add(1)
		go func(a *App) {
			defer wg.Done()
			<-start
			a.ProcessHealthScanQueue()
		}(inst)
	}
	close(start)
	wg.Wait()

	// Exactly 5 active ops total, ZERO duplicate ops for any server.
	rows, err := p.store.DB.Query(`SELECT server_id, data FROM mui_operations`)
	if err != nil {
		t.Fatalf("query ops: %v", err)
	}
	defer rows.Close()
	countsByServer := map[string]int{}
	totalHealthOps := 0
	for rows.Next() {
		var sid, raw string
		if err := rows.Scan(&sid, &raw); err != nil {
			t.Fatal(err)
		}
		var op shared.Operation
		if json.Unmarshal([]byte(raw), &op) == nil && op.Kind == "health.scan" {
			totalHealthOps++
			countsByServer[sid]++
		}
	}
	if totalHealthOps != 5 {
		t.Fatalf("want exactly 5 dispatched health.scan ops, got %d", totalHealthOps)
	}
	for sid, c := range countsByServer {
		if c != 1 {
			t.Fatalf("duplicate dispatch for server %s: %d ops", sid, c)
		}
	}
}

func TestHealthBatchSkipsOfflineServersAndCompletesOnline(t *testing.T) {
	p := newTestMui(t)
	now := time.Now().UTC().Truncate(time.Second)
	p.app.healthNow = func() time.Time { return now }

	// 12 servers total: 5 offline (2 LastSeen=nil, 3 LastSeen > 90s ago) + 7 online (including exactly 90s ago).
	var offlineIDs, onlineIDs, allIDs []string
	for i := 1; i <= 5; i++ {
		srv := insertBatchTestServer(t, p, fmt.Sprintf("off-%02d", i), "online", "0.6.37")
		switch i {
		case 1, 2:
			setBatchTestServerLastSeen(t, p, srv.ID, nil)
		case 3:
			stale := now.Add(-91 * time.Second)
			setBatchTestServerLastSeen(t, p, srv.ID, &stale)
		case 4:
			stale := now.Add(-5 * time.Minute)
			setBatchTestServerLastSeen(t, p, srv.ID, &stale)
		case 5:
			stale := now.Add(-2 * time.Hour)
			setBatchTestServerLastSeen(t, p, srv.ID, &stale)
		}
		offlineIDs = append(offlineIDs, srv.ID)
		allIDs = append(allIDs, srv.ID)
	}
	for i := 1; i <= 7; i++ {
		srv := insertBatchTestServer(t, p, fmt.Sprintf("on-%02d", i), "online", "0.6.37")
		if i == 7 {
			edge := now.Add(-90 * time.Second) // exactly 90s -> still online
			setBatchTestServerLastSeen(t, p, srv.ID, &edge)
		}
		onlineIDs = append(onlineIDs, srv.ID)
		allIDs = append(allIDs, srv.ID)
	}

	code, body := healthAPICall(p, "POST", "/api/health/scan", map[string]any{"serverIds": allIDs})
	if code != 202 {
		t.Fatalf("batch scan: want 202, got %d %s", code, body)
	}
	var resp shared.HealthBatchScanResponse
	if err := json.Unmarshal([]byte(body), &resp); err != nil {
		t.Fatalf("decode resp: %v", err)
	}
	if len(resp.Queued) != 7 {
		t.Fatalf("want 7 online queued, got %d (%+v)", len(resp.Queued), resp)
	}
	if len(resp.Skipped) != 5 {
		t.Fatalf("want 5 offline skipped, got %d (%+v)", len(resp.Skipped), resp.Skipped)
	}
	skipMap := map[string]string{}
	for _, sk := range resp.Skipped {
		skipMap[sk.ServerID] = sk.Reason
	}
	for _, id := range offlineIDs {
		if skipMap[id] != healthAgentOfflineReason {
			t.Fatalf("offline server %s: want reason %q, got %q", id, healthAgentOfflineReason, skipMap[id])
		}
	}
	if resp.Batch == nil || resp.Batch.Total != 7 || resp.Batch.Running != 5 || resp.Batch.Waiting != 2 {
		t.Fatalf("want 5 running + 2 waiting, got %+v", resp.Batch)
	}

	// Finish all 7 online scans in waves of 5 -> remaining 2 fill in and complete.
	for round := 0; round < 5; round++ {
		active, err := p.store.AllActiveHealthScanOps()
		if err != nil {
			t.Fatal(err)
		}
		if len(active) == 0 {
			break
		}
		if len(active) > 5 {
			t.Fatalf("concurrency exceeded 5: %d", len(active))
		}
		for _, ref := range active {
			if err := p.store.FinishJob(ref.ID, "success", ""); err != nil {
				t.Fatalf("finish %s: %v", ref.ID, err)
			}
		}
		p.app.ProcessHealthScanQueue()
	}

	code, detailBody := healthAPICall(p, "GET", "/api/health/scan/"+resp.BatchID, nil)
	if code != 200 {
		t.Fatalf("batch detail: %d %s", code, detailBody)
	}
	var st shared.HealthBatchStatus
	_ = json.Unmarshal([]byte(detailBody), &st)
	if st.Total != 7 || st.Done != 7 || st.Failed != 0 || st.Skipped != 0 || st.Running != 0 || st.Waiting != 0 {
		t.Fatalf("want all 7 online done, got %+v", st)
	}
}

func TestHealthBatchSkipsServerGoingOfflineBeforeDequeue(t *testing.T) {
	p := newTestMui(t)
	now := time.Now().UTC().Truncate(time.Second)
	p.app.healthNow = func() time.Time { return now }

	var srvs []shared.Server
	var ids []string
	for i := 1; i <= 7; i++ {
		s := insertBatchTestServer(t, p, fmt.Sprintf("wave-%02d", i), "online", "0.6.37")
		srvs = append(srvs, s)
		ids = append(ids, s.ID)
	}

	code, body := healthAPICall(p, "POST", "/api/health/scan", map[string]any{"serverIds": ids})
	if code != 202 {
		t.Fatalf("batch scan: want 202, got %d %s", code, body)
	}
	var resp shared.HealthBatchScanResponse
	_ = json.Unmarshal([]byte(body), &resp)
	if resp.Batch == nil || resp.Batch.Running != 5 || resp.Batch.Waiting != 2 {
		t.Fatalf("want 5 running + 2 waiting, got %+v", resp.Batch)
	}

	// Server #6 (first waiting) goes offline BEFORE dequeue.
	stale := now.Add(-95 * time.Second)
	setBatchTestServerLastSeen(t, p, srvs[5].ID, &stale)

	// Finish server #1 so 1 slot opens. ProcessHealthScanQueue should skip #6 and dispatch #7.
	op1, err := p.store.ActiveHealthScanOp(srvs[0].ID)
	if err != nil || op1 == nil {
		t.Fatalf("expected active op on srvs[0]: op=%+v err=%v", op1, err)
	}
	if err := p.store.FinishJob(op1.ID, "success", ""); err != nil {
		t.Fatal(err)
	}
	dispatched := p.app.ProcessHealthScanQueue()
	if dispatched != 1 {
		t.Fatalf("want 1 dispatched (#7 after skipping offline #6), got %d", dispatched)
	}

	code, detailBody := healthAPICall(p, "GET", "/api/health/scan/"+resp.BatchID, nil)
	if code != 200 {
		t.Fatalf("batch detail: %d %s", code, detailBody)
	}
	var st shared.HealthBatchStatus
	_ = json.Unmarshal([]byte(detailBody), &st)
	if st.Done != 1 || st.Running != 5 || st.Waiting != 0 || st.Skipped != 1 {
		t.Fatalf("expected done=1 running=5 waiting=0 skipped=1, got %+v", st)
	}
	if len(st.SkippedItems) != 1 || st.SkippedItems[0].ServerID != srvs[5].ID || st.SkippedItems[0].Reason != healthAgentOfflineReason {
		t.Fatalf("unexpected skippedItems: %+v", st.SkippedItems)
	}
	if op6, _ := p.store.ActiveHealthScanOp(srvs[5].ID); op6 != nil {
		t.Fatalf("offline server #6 should not have an active op: %+v", op6)
	}
	if op7, _ := p.store.ActiveHealthScanOp(srvs[6].ID); op7 == nil {
		t.Fatalf("online server #7 should have been dispatched")
	}
}

func TestSingleHealthScanRejectsOfflineWith400ButKeepsSupported(t *testing.T) {
	p := newTestMui(t)
	now := time.Now().UTC().Truncate(time.Second)
	p.app.healthNow = func() time.Time { return now }

	srvNil := insertBatchTestServer(t, p, "off-nil", "online", "0.6.37")
	setBatchTestServerLastSeen(t, p, srvNil.ID, nil)

	srvStale := insertBatchTestServer(t, p, "off-stale", "online", "0.6.37")
	stale := now.Add(-91 * time.Second)
	setBatchTestServerLastSeen(t, p, srvStale.ID, &stale)

	for _, s := range []shared.Server{srvNil, srvStale} {
		code, body := healthAPICall(p, "POST", "/api/servers/"+s.ID+"/health/scan", nil)
		if code != 400 || !strings.Contains(body, healthAgentOfflineReason) {
			t.Fatalf("single scan on offline %s: want 400 with %q, got %d %s", s.Name, healthAgentOfflineReason, code, body)
		}
		// Offline must NOT turn the server into "unsupported" in health endpoints.
		dCode, dBody := healthAPICall(p, "GET", "/api/servers/"+s.ID+"/health", nil)
		if dCode != 200 {
			t.Fatalf("detail %s: %d %s", s.Name, dCode, dBody)
		}
		var rep shared.ServerHealthReport
		_ = json.Unmarshal([]byte(dBody), &rep)
		if !rep.Supported || rep.Grade == shared.HealthGradeUnsupported {
			t.Fatalf("offline server %s must stay supported, got supported=%v grade=%s", s.Name, rep.Supported, rep.Grade)
		}
	}
}

func TestHealthScanExpiresStuckQueuedAndRunningFreesSlotsAndIgnoresOtherKinds(t *testing.T) {
	p := newTestMui(t)
	base := time.Now().UTC().Truncate(time.Second)
	now := base
	p.app.healthNow = func() time.Time { return now }

	// Seed 7 online servers.
	var srvs []shared.Server
	var ids []string
	for i := 1; i <= 7; i++ {
		s := insertBatchTestServer(t, p, fmt.Sprintf("stuck-%02d", i), "online", "0.6.37")
		srvs = append(srvs, s)
		ids = append(ids, s.ID)
	}

	// Put unrelated queued nodes.apply and running agent.upgrade ops (>30m old) that must NEVER be touched.
	otherSrv := insertBatchTestServer(t, p, "other-ops-srv", "online", "0.6.37")
	oldTime := base.Add(-30 * time.Minute)
	applyOp := shared.Operation{
		ID: ID(), ServerID: otherSrv.ID, Kind: "nodes.apply", Status: "queued",
		CreatedAt: oldTime, UpdatedAt: oldTime,
	}
	if err := p.store.PutOperation(applyOp, shared.DesiredState{}); err != nil {
		t.Fatal(err)
	}
	upgradeOp := shared.Operation{
		ID: ID(), ServerID: otherSrv.ID, Kind: "agent.upgrade", Status: "running",
		CreatedAt: oldTime, UpdatedAt: oldTime,
	}
	if err := p.store.PutOperation(upgradeOp, shared.DesiredState{}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.store.DB.Exec(`UPDATE mui_operations SET claimed_at=$1 WHERE id=$2`, oldTime.UnixMilli(), upgradeOp.ID); err != nil {
		t.Fatal(err)
	}

	// Enqueue first 6 servers: 5 dispatched (status=queued), #6 waiting.
	code, body := healthAPICall(p, "POST", "/api/health/scan", map[string]any{"serverIds": ids[:6]})
	if code != 202 {
		t.Fatalf("batch enqueue: %d %s", code, body)
	}
	var resp shared.HealthBatchScanResponse
	_ = json.Unmarshal([]byte(body), &resp)
	if resp.Batch == nil || resp.Batch.Running != 5 || resp.Batch.Waiting != 1 {
		t.Fatalf("want 5 running + 1 waiting, got %+v", resp.Batch)
	}

	// Record the 5 queued op IDs.
	firstOps := make([]shared.Operation, 5)
	for i := 0; i < 5; i++ {
		op, err := p.store.ActiveHealthScanOp(srvs[i].ID)
		if err != nil || op == nil || op.Status != "queued" {
			t.Fatalf("expected queued op for srvs[%d]: op=%+v err=%v", i, op, err)
		}
		firstOps[i] = *op
	}

	// 1. At 9m59s: queued ops must NOT expire yet!
	now = base.Add(9*time.Minute + 59*time.Second)
	for _, s := range srvs {
		seen := now
		setBatchTestServerLastSeen(t, p, s.ID, &seen)
	}
	if dispatched := p.app.ProcessHealthScanQueue(); dispatched != 0 {
		t.Fatalf("at 9m59s want 0 dispatched, got %d", dispatched)
	}
	for i, op := range firstOps {
		cur, err := p.store.Operation(op.ID)
		if err != nil || cur.Status != "queued" {
			t.Fatalf("at 9m59s op %d should still be queued, got %+v err=%v", i, cur, err)
		}
	}

	// 2. At 10m01s: all 5 queued ops expire -> failed, slots freed, #6 dispatched!
	now = base.Add(10*time.Minute + time.Second)
	for _, s := range srvs {
		seen := now
		setBatchTestServerLastSeen(t, p, s.ID, &seen)
	}
	if dispatched := p.app.ProcessHealthScanQueue(); dispatched != 1 {
		t.Fatalf("at 10m01s want 1 dispatched (#6), got %d", dispatched)
	}
	for i, op := range firstOps {
		cur, claimedAt, err := p.store.operationWithClaimedAt(op.ID)
		if err != nil {
			t.Fatal(err)
		}
		if cur.Status != "failed" || cur.Error != healthScanQueuedErrMsg || claimedAt != -1 {
			t.Fatalf("expired queued op %d: status=%s err=%q claimedAt=%d", i, cur.Status, cur.Error, claimedAt)
		}
	}
	code, detailBody := healthAPICall(p, "GET", "/api/health/scan/"+resp.BatchID, nil)
	if code != 200 {
		t.Fatalf("batch detail: %d %s", code, detailBody)
	}
	var st shared.HealthBatchStatus
	_ = json.Unmarshal([]byte(detailBody), &st)
	if st.Failed != 5 || st.Running != 1 || st.Waiting != 0 || len(st.FailedItems) != 5 {
		t.Fatalf("want 5 failed + 1 running (#6), got %+v", st)
	}
	if st.FailedItems[0].Reason != healthScanQueuedErrMsg {
		t.Fatalf("want failed reason %q, got %q", healthScanQueuedErrMsg, st.FailedItems[0].Reason)
	}

	// Verify audit logs recorded server name, op ID, and reason for expired queued ops.
	var queuedAuditDetail string
	if err := p.store.DB.QueryRow(`SELECT detail FROM mui_audit WHERE action='health.scan.timeout' AND target=$1`, srvs[0].ID).Scan(&queuedAuditDetail); err != nil {
		t.Fatalf("missing audit log for expired queued scan %s: %v", srvs[0].Name, err)
	}
	if !strings.Contains(queuedAuditDetail, srvs[0].Name) || !strings.Contains(queuedAuditDetail, firstOps[0].ID) || !strings.Contains(queuedAuditDetail, healthScanQueuedErrMsg) {
		t.Fatalf("unexpected queued timeout audit detail: %q", queuedAuditDetail)
	}

	// 3. Test running timeout (15m): Agent claims #6's op -> status=running, claimed_at > 0.
	job6, err := p.store.ClaimJob(srvs[5].ID, true)
	if err != nil || job6 == nil {
		t.Fatalf("claim job6: job=%+v err=%v", job6, err)
	}
	_, claimedMs6, err := p.store.operationWithClaimedAt(job6.ID)
	if err != nil || claimedMs6 <= 0 {
		t.Fatalf("expected positive claimed_at on running job6, got %d err=%v", claimedMs6, err)
	}
	startedAt6 := time.UnixMilli(claimedMs6).UTC()

	// Fill 4 other active health.scan ops so #6 is holding the 5th slot, and enqueue #7 as waiting.
	now = startedAt6
	for _, s := range srvs {
		seen := now
		setBatchTestServerLastSeen(t, p, s.ID, &seen)
	}
	for i := 0; i < 4; i++ {
		if _, _, err := p.app.queueHealthScan(srvs[i].ID, ""); err != nil {
			t.Fatalf("queue filler %d: %v", i, err)
		}
	}
	// Make filler ops fresh relative to startedAt6+15m so only #6 expires!
	// Advance them by claiming them at startedAt6 + 10m later, OR simply push their CreatedAt forward.
	code, b2Body := healthAPICall(p, "POST", "/api/health/scan", map[string]any{"serverIds": []string{srvs[6].ID}})
	if code != 202 {
		t.Fatalf("enqueue #7: %d %s", code, b2Body)
	}
	var resp2 shared.HealthBatchScanResponse
	_ = json.Unmarshal([]byte(b2Body), &resp2)
	if resp2.Batch == nil || resp2.Batch.Waiting != 1 || resp2.Batch.Running != 0 {
		t.Fatalf("expected #7 waiting because 5 slots are full, got %+v", resp2.Batch)
	}

	// Claim the 4 filler ops and set their claimed_at to startedAt6 + 5m so they are NOT expired at +15m01s.
	for i := 0; i < 4; i++ {
		j, err := p.store.ClaimJob(srvs[i].ID, true)
		if err != nil || j == nil {
			t.Fatalf("claim filler %d: %+v %v", i, j, err)
		}
		later := startedAt6.Add(5 * time.Minute)
		if _, err := p.store.DB.Exec(`UPDATE mui_operations SET claimed_at=$1 WHERE id=$2`, later.UnixMilli(), j.ID); err != nil {
			t.Fatal(err)
		}
	}

	// At 14m59s after #6 claimed_at: NOT expired, #7 still waiting.
	now = startedAt6.Add(14*time.Minute + 59*time.Second)
	for _, s := range srvs {
		seen := now
		setBatchTestServerLastSeen(t, p, s.ID, &seen)
	}
	if dispatched := p.app.ProcessHealthScanQueue(); dispatched != 0 {
		t.Fatalf("at 14m59s want 0 dispatched, got %d", dispatched)
	}
	cur6, _, _ := p.store.operationWithClaimedAt(job6.ID)
	if cur6.Status != "running" {
		t.Fatalf("at 14m59s job6 should stay running, got %+v", cur6)
	}

	// At 15m01s after #6 claimed_at: #6 expires -> failed, slot freed, #7 dispatched!
	now = startedAt6.Add(15*time.Minute + time.Second)
	for _, s := range srvs {
		seen := now
		setBatchTestServerLastSeen(t, p, s.ID, &seen)
	}
	if dispatched := p.app.ProcessHealthScanQueue(); dispatched != 1 {
		t.Fatalf("at 15m01s want 1 dispatched (#7), got %d", dispatched)
	}
	cur6, claimed6After, err := p.store.operationWithClaimedAt(job6.ID)
	if err != nil {
		t.Fatal(err)
	}
	if cur6.Status != "failed" || cur6.Error != healthScanRunningErrMsg || claimed6After != -1 {
		t.Fatalf("expired running job6: status=%s err=%q claimedAt=%d", cur6.Status, cur6.Error, claimed6After)
	}
	if op7, _ := p.store.ActiveHealthScanOp(srvs[6].ID); op7 == nil {
		t.Fatalf("expected #7 dispatched after #6 expired")
	}

	// Batch #1 now has all 6 failed (5 queued timeout + 1 running timeout).
	code, detailBody = healthAPICall(p, "GET", "/api/health/scan/"+resp.BatchID, nil)
	_ = json.Unmarshal([]byte(detailBody), &st)
	if st.Failed != 6 || st.Running != 0 || st.Waiting != 0 {
		t.Fatalf("want batch1 all 6 failed, got %+v", st)
	}
	foundRunningReason := false
	for _, fi := range st.FailedItems {
		if fi.ServerID == srvs[5].ID && fi.Reason == healthScanRunningErrMsg {
			foundRunningReason = true
		}
	}
	if !foundRunningReason {
		t.Fatalf("expected running timeout reason on srvs[5] in FailedItems: %+v", st.FailedItems)
	}

	// Audit log contains server name, job6 ID, and running timeout reason.
	var runningAuditDetail string
	if err := p.store.DB.QueryRow(`SELECT detail FROM mui_audit WHERE action='health.scan.timeout' AND target=$1`, srvs[5].ID).Scan(&runningAuditDetail); err != nil {
		t.Fatalf("missing audit log for expired running scan %s: %v", srvs[5].Name, err)
	}
	if !strings.Contains(runningAuditDetail, srvs[5].Name) || !strings.Contains(runningAuditDetail, job6.ID) || !strings.Contains(runningAuditDetail, healthScanRunningErrMsg) {
		t.Fatalf("unexpected running timeout audit detail: %q", runningAuditDetail)
	}

	// 4. Other operation kinds (nodes.apply, agent.upgrade) must remain completely untouched!
	gotApply, applyClaimed, err := p.store.operationWithClaimedAt(applyOp.ID)
	if err != nil || gotApply.Status != "queued" || applyClaimed != 0 {
		t.Fatalf("nodes.apply was wrongly modified: op=%+v claimed=%d err=%v", gotApply, applyClaimed, err)
	}
	gotUpgrade, upgClaimed, err := p.store.operationWithClaimedAt(upgradeOp.ID)
	if err != nil || gotUpgrade.Status != "running" || upgClaimed <= 0 {
		t.Fatalf("agent.upgrade was wrongly modified: op=%+v claimed=%d err=%v", gotUpgrade, upgClaimed, err)
	}
}

func TestExpiredHealthScanRejectsLateUploadAndIgnoresLateAgentReport(t *testing.T) {
	p := newTestMui(t)
	base := time.Now().UTC().Truncate(time.Second)
	now := base
	p.app.healthNow = func() time.Time { return now }

	token := "late-upload-agent-token"
	// 1. Seed a clean existing report (grade: good).
	srv := seedHealthServerAndUpload(t, p, "srv-late", token, cleanPhaseCFacts(now), now, "50000000000000000000000000000001")
	code, rep1Body := healthAPICall(p, "GET", "/api/servers/"+srv.ID+"/health", nil)
	if code != 200 {
		t.Fatalf("get initial report: %d %s", code, rep1Body)
	}
	var repBefore shared.ServerHealthReport
	_ = json.Unmarshal([]byte(rep1Body), &repBefore)
	if repBefore.Grade != shared.HealthGradeGood || repBefore.ScannedAt == nil {
		t.Fatalf("want initial good report, got %+v", repBefore)
	}

	// 2. Start a batch scan for srv, Agent claims it, then it expires (>15m).
	code, bBody := healthAPICall(p, "POST", "/api/health/scan", map[string]any{"serverIds": []string{srv.ID}})
	if code != 202 {
		t.Fatalf("batch enqueue: %d %s", code, bBody)
	}
	var bResp shared.HealthBatchScanResponse
	_ = json.Unmarshal([]byte(bBody), &bResp)

	job, err := p.store.ClaimJob(srv.ID, true)
	if err != nil || job == nil {
		t.Fatalf("claim job: %+v %v", job, err)
	}
	_, claimedMs, err := p.store.operationWithClaimedAt(job.ID)
	if err != nil || claimedMs <= 0 {
		t.Fatalf("claimed_at: %d %v", claimedMs, err)
	}
	now = time.UnixMilli(claimedMs).UTC().Add(15*time.Minute + time.Second)
	p.app.ProcessHealthScanQueue()

	expiredOp, claimedAfter, err := p.store.operationWithClaimedAt(job.ID)
	if err != nil || expiredOp.Status != "failed" || expiredOp.Error != healthScanRunningErrMsg || claimedAfter != -1 {
		t.Fatalf("expected expired failed op, got %+v claimed=%d err=%v", expiredOp, claimedAfter, err)
	}

	// 3. Late POST /agent/health arrives with matching FencingToken and critical facts -> MUST be rejected (409)!
	badFacts := cleanPhaseCFacts(now)
	badFacts.SSH.Global["permitemptypasswords"] = "yes"
	lateUpload := shared.HealthScanUpload{
		JobID:        job.ID,
		FencingToken: job.FencingToken,
		ScannedAt:    now,
		AgentVersion: "0.6.37",
		Facts:        badFacts,
	}
	rawUpload, _ := json.Marshal(lateUpload)
	reqHealth := httptest.NewRequest("POST", "/agent/health", bytes.NewReader(rawUpload))
	signHealthAgentRequest(reqHealth, srv.ID, token, rawUpload, "50000000000000000000000000000002")
	recHealth := httptest.NewRecorder()
	p.handler.ServeHTTP(recHealth, reqHealth)
	if recHealth.Code != 409 {
		t.Fatalf("late POST /agent/health: want 409, got %d %s", recHealth.Code, recHealth.Body.String())
	}

	// Stored report must remain completely untouched!
	code, repAfterBody := healthAPICall(p, "GET", "/api/servers/"+srv.ID+"/health", nil)
	if code != 200 {
		t.Fatalf("get report after late upload: %d %s", code, repAfterBody)
	}
	var repAfter shared.ServerHealthReport
	_ = json.Unmarshal([]byte(repAfterBody), &repAfter)
	if repAfter.Grade != shared.HealthGradeGood || repAfter.ScannedAt == nil || !repAfter.ScannedAt.Equal(*repBefore.ScannedAt) {
		t.Fatalf("stored report changed after rejected late upload: before=%+v after=%+v", repBefore, repAfter)
	}

	// 4. Late POST /agent/report (both failed and success) must NOT mutate op status/error or batch counts!
	for idx, status := range []string{"failed", "success"} {
		lateReport := shared.AgentReport{
			JobID:        job.ID,
			JobKind:      "health.scan",
			JobStatus:    status,
			JobError:     "late helper error",
			FencingToken: job.FencingToken,
		}
		rawRep, _ := json.Marshal(lateReport)
		reqRep := httptest.NewRequest("POST", "/agent/report", bytes.NewReader(rawRep))
		signHealthAgentRequest(reqRep, srv.ID, token, rawRep, fmt.Sprintf("5000000000000000000000000000001%d", idx))
		recRep := httptest.NewRecorder()
		p.handler.ServeHTTP(recRep, reqRep)
		if recRep.Code != 200 {
			t.Fatalf("late POST /agent/report (%s): want 200 idempotent ack, got %d %s", status, recRep.Code, recRep.Body.String())
		}
	}

	opAfterReport, err := p.store.Operation(job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if opAfterReport.Status != "failed" || opAfterReport.Error != healthScanRunningErrMsg {
		t.Fatalf("late AgentReport mutated expired op: %+v", opAfterReport)
	}
	code, bDetail := healthAPICall(p, "GET", "/api/health/scan/"+bResp.BatchID, nil)
	if code != 200 {
		t.Fatalf("batch detail after late report: %d %s", code, bDetail)
	}
	var bSt shared.HealthBatchStatus
	_ = json.Unmarshal([]byte(bDetail), &bSt)
	if bSt.Total != 1 || bSt.Done != 0 || bSt.Failed != 1 || bSt.Skipped != 0 || bSt.Running != 0 || bSt.Waiting != 0 {
		t.Fatalf("late AgentReport altered batch counts: %+v", bSt)
	}
	if len(bSt.FailedItems) != 1 || bSt.FailedItems[0].Reason != healthScanRunningErrMsg {
		t.Fatalf("late AgentReport altered batch FailedItems: %+v", bSt.FailedItems)
	}
}
