package server

import (
	"encoding/json"
	"fmt"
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
	}
	if _, err := p.store.DB.Exec(`INSERT INTO mui_servers(id,data,revision) VALUES($1,$2,$3)`, srv.ID, Marshal(srv), srv.Revision); err != nil {
		t.Fatalf("insert server %s: %v", name, err)
	}
	return srv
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
