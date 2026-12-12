package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mui/internal/shared"
)

// runHealthPhaseCStoreSuite exercises all Phase C store operations (ignores,
// batch scan queue, settings, and cascade delete) against any Store driver
// (SQLite or PostgreSQL).
func runHealthPhaseCStoreSuite(t *testing.T, s *Store) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Millisecond)
	srvID := "store-srv-" + ID()

	// 1. Ignores CRUD + upsert + load all + delete.
	ig := storedHealthIgnore{
		ServerID:  srvID,
		CheckID:   "ssh.password_auth",
		Reason:    "internal bastion",
		Severity:  shared.HealthSeverityMedium,
		Until:     now.Add(30 * 24 * time.Hour),
		CreatedBy: "admin",
		CreatedAt: now,
	}
	if err := s.PutHealthIgnore(ig); err != nil {
		t.Fatalf("PutHealthIgnore: %v", err)
	}
	ig.Reason = "updated bastion reason"
	if err := s.PutHealthIgnore(ig); err != nil {
		t.Fatalf("PutHealthIgnore upsert: %v", err)
	}
	gotIg, err := s.GetHealthIgnore(srvID, "ssh.password_auth")
	if err != nil || gotIg == nil || gotIg.Reason != "updated bastion reason" || !gotIg.Active || gotIg.Revision < 2 {
		t.Fatalf("GetHealthIgnore: got=%+v err=%v", gotIg, err)
	}
	allIg, err := s.LoadAllHealthIgnores()
	if err != nil || allIg[srvID]["ssh.password_auth"].Reason != "updated bastion reason" {
		t.Fatalf("LoadAllHealthIgnores: %+v err=%v", allIg[srvID], err)
	}

	// 1b. Transactional CAS create -> revoke -> reject stale replay -> re-create on a fresh check.
	casIg := storedHealthIgnore{
		ServerID:  srvID,
		CheckID:   "patch.auto",
		Reason:    "cas test",
		Severity:  shared.HealthSeverityLow,
		Until:     now.Add(7 * 24 * time.Hour),
		CreatedBy: "admin",
		CreatedAt: now,
		Active:    true,
	}
	if idem, conflict, err := s.SaveHealthIgnoreCAS(casIg, "r0:none", now, 7*24*time.Hour); err != nil || idem || conflict {
		t.Fatalf("SaveHealthIgnoreCAS create: idem=%v conflict=%v err=%v", idem, conflict, err)
	}
	if _, notFound, conflict, err := s.RevokeHealthIgnoreCAS(srvID, "patch.auto", "r1:active", now.Add(time.Minute)); err != nil || notFound || conflict {
		t.Fatalf("RevokeHealthIgnoreCAS: notFound=%v conflict=%v err=%v", notFound, conflict, err)
	}
	if _, conflict, err := s.SaveHealthIgnoreCAS(casIg, "r0:none", now.Add(2*time.Minute), 7*24*time.Hour); err != nil || !conflict {
		t.Fatalf("SaveHealthIgnoreCAS stale replay after revoke should conflict: conflict=%v err=%v", conflict, err)
	}
	if idem, conflict, err := s.SaveHealthIgnoreCAS(casIg, "r2:revoked", now.Add(2*time.Minute), 7*24*time.Hour); err != nil || idem || conflict {
		t.Fatalf("SaveHealthIgnoreCAS re-create with r2:revoked: idem=%v conflict=%v err=%v", idem, conflict, err)
	}

	// 2. Batch scan queue enqueue + claim + complete + status + prune.
	batchID := "batch-" + ID()
	srvID2 := "store-srv2-" + ID()
	if err := s.EnqueueHealthScanBatch(batchID, []string{srvID, srvID2}, now); err != nil {
		t.Fatalf("EnqueueHealthScanBatch: %v", err)
	}
	item, err := s.claimNextHealthScanQueueItem(now, 5)
	if err != nil || item == nil || item.ServerID != srvID {
		t.Fatalf("claimNextHealthScanQueueItem: item=%+v err=%v", item, err)
	}
	opID := ID()
	if err := s.finishHealthScanQueueClaim(batchID, srvID, healthQueueStatusRunning, opID, "", now); err != nil {
		t.Fatalf("finishHealthScanQueueClaim: %v", err)
	}
	if err := s.SyncHealthScanQueueByOp(opID, "success", "", now); err != nil {
		t.Fatalf("SyncHealthScanQueueByOp: %v", err)
	}
	st, err := s.HealthBatchStatusByID(batchID, map[string]string{srvID: "one", srvID2: "two"})
	if err != nil || st == nil || st.Total != 2 || st.Done != 1 || st.Waiting != 1 {
		t.Fatalf("HealthBatchStatusByID: st=%+v err=%v", st, err)
	}

	// Finish 2nd item & verify prune removes old completed batches.
	item2, err := s.claimNextHealthScanQueueItem(now, 5)
	if err != nil || item2 == nil || item2.ServerID != srvID2 {
		t.Fatalf("claim 2nd: item=%+v err=%v", item2, err)
	}
	if err := s.finishHealthScanQueueClaim(batchID, srvID2, healthQueueStatusSkipped, "", "offline", now); err != nil {
		t.Fatalf("mark skipped: %v", err)
	}
	if err := s.PruneHealthScanQueue(now.Add(8 * 24 * time.Hour)); err != nil {
		t.Fatalf("PruneHealthScanQueue: %v", err)
	}
	stAfterPrune, err := s.HealthBatchStatusByID(batchID, nil)
	if err != nil || stAfterPrune != nil {
		t.Fatalf("expected pruned batch nil, got %+v err=%v", stAfterPrune, err)
	}

	// 3. Health settings load/save in mui_settings.
	customCfg := shared.HealthSettings{
		RefreshIndex: false,
		RiskyPorts:   []shared.HealthRiskyPort{{Port: 2375, Name: "Docker API"}, {Port: 9000, Name: "Sonar"}},
	}
	if err := s.saveHealthSettings(customCfg); err != nil {
		t.Fatalf("saveHealthSettings: %v", err)
	}
	loadedCfg, err := s.loadHealthSettings()
	if err != nil || loadedCfg.RefreshIndex || len(loadedCfg.RiskyPorts) != 2 {
		t.Fatalf("loadHealthSettings: %+v err=%v", loadedCfg, err)
	}
	// Restore defaults so shared PG database stays clean.
	if err := s.saveHealthSettings(defaultHealthSettings()); err != nil {
		t.Fatalf("restore default health settings: %v", err)
	}

	// 4. Stuck health.scan detection + FinishJob queue sync (failed items) on SQLite & PostgreSQL.
	srvID3 := "store-srv3-" + ID()
	srvID4 := "store-srv4-" + ID()
	batchStuck := "batch-stuck-" + ID()
	if err := s.EnqueueHealthScanBatch(batchStuck, []string{srvID3, srvID4}, now); err != nil {
		t.Fatalf("enqueue stuck batch: %v", err)
	}
	qItem3, err := s.claimNextHealthScanQueueItem(now, 5)
	if err != nil || qItem3 == nil || qItem3.ServerID != srvID3 {
		t.Fatalf("claim stuck srv3: %+v %v", qItem3, err)
	}
	queuedOp := shared.Operation{
		ID: ID(), ServerID: srvID3, Kind: "health.scan", Status: "queued",
		CreatedAt: now, UpdatedAt: now,
	}
	if err := s.PutOperation(queuedOp, shared.DesiredState{}); err != nil {
		t.Fatalf("PutOperation queued: %v", err)
	}
	if err := s.finishHealthScanQueueClaim(batchStuck, srvID3, healthQueueStatusRunning, queuedOp.ID, "", now); err != nil {
		t.Fatalf("attach queuedOp: %v", err)
	}

	qItem4, err := s.claimNextHealthScanQueueItem(now, 5)
	if err != nil || qItem4 == nil || qItem4.ServerID != srvID4 {
		t.Fatalf("claim stuck srv4: %+v %v", qItem4, err)
	}
	runningOp := shared.Operation{
		ID: ID(), ServerID: srvID4, Kind: "health.scan", Status: "running",
		CreatedAt: now, UpdatedAt: now,
	}
	if err := s.PutOperation(runningOp, shared.DesiredState{}); err != nil {
		t.Fatalf("PutOperation running: %v", err)
	}
	if _, err := s.DB.Exec(`UPDATE mui_operations SET claimed_at=$1 WHERE id=$2`, now.UnixMilli(), runningOp.ID); err != nil {
		t.Fatalf("set running claimed_at: %v", err)
	}
	if err := s.finishHealthScanQueueClaim(batchStuck, srvID4, healthQueueStatusRunning, runningOp.ID, "", now); err != nil {
		t.Fatalf("attach runningOp: %v", err)
	}

	// Non-health op (>30m old) must never appear in FindStuckHealthScanOps.
	otherOp := shared.Operation{
		ID: ID(), ServerID: srvID3, Kind: "nodes.apply", Status: "queued",
		CreatedAt: now.Add(-30 * time.Minute), UpdatedAt: now.Add(-30 * time.Minute),
	}
	if err := s.PutOperation(otherOp, shared.DesiredState{}); err != nil {
		t.Fatalf("PutOperation other: %v", err)
	}

	// At 9m59s: neither queued nor running health.scan is stuck.
	stuck, err := s.FindStuckHealthScanOps(now.Add(9*time.Minute + 59*time.Second))
	if err != nil {
		t.Fatalf("FindStuckHealthScanOps 9m59s: %v", err)
	}
	for _, c := range stuck {
		if c.Op.ID == queuedOp.ID || c.Op.ID == runningOp.ID || c.Op.ID == otherOp.ID {
			t.Fatalf("unexpected stuck op at 9m59s: %+v", c)
		}
	}
	// At 10m01s: queuedOp is stuck, runningOp is NOT (needs >15m).
	stuck, err = s.FindStuckHealthScanOps(now.Add(10*time.Minute + time.Second))
	if err != nil {
		t.Fatalf("FindStuckHealthScanOps 10m01s: %v", err)
	}
	foundQueued, foundRunning := false, false
	for _, c := range stuck {
		if c.Op.ID == queuedOp.ID && c.Reason == healthScanQueuedErrMsg {
			foundQueued = true
		}
		if c.Op.ID == runningOp.ID {
			foundRunning = true
		}
		if c.Op.ID == otherOp.ID {
			t.Fatalf("other op kind leaked into FindStuckHealthScanOps: %+v", c)
		}
	}
	if !foundQueued || foundRunning {
		t.Fatalf("at 10m01s want queued=true running=false, got queued=%v running=%v", foundQueued, foundRunning)
	}
	// At 15m01s: runningOp is stuck too.
	stuck, err = s.FindStuckHealthScanOps(now.Add(15*time.Minute + time.Second))
	if err != nil {
		t.Fatalf("FindStuckHealthScanOps 15m01s: %v", err)
	}
	for _, c := range stuck {
		if c.Op.ID == runningOp.ID && c.Reason == healthScanRunningErrMsg {
			foundRunning = true
		}
	}
	if !foundRunning {
		t.Fatalf("at 15m01s expected runningOp in FindStuckHealthScanOps")
	}

	// FinishJob marks op claimed_at=-1, syncs queue to failed, and repeated sync does not double count.
	if err := s.FinishJob(queuedOp.ID, "failed", healthScanQueuedErrMsg); err != nil {
		t.Fatalf("FinishJob queuedOp: %v", err)
	}
	if err := s.FinishJob(runningOp.ID, "failed", healthScanRunningErrMsg); err != nil {
		t.Fatalf("FinishJob runningOp: %v", err)
	}
	_ = s.SyncHealthScanQueueByOp(runningOp.ID, "failed", "late duplicate", now)
	stStuck, err := s.HealthBatchStatusByID(batchStuck, map[string]string{srvID3: "s3", srvID4: "s4"})
	if err != nil || stStuck == nil || stStuck.Failed != 2 || len(stStuck.FailedItems) != 2 {
		t.Fatalf("stuck batch status: st=%+v err=%v", stStuck, err)
	}
	if stStuck.FailedItems[0].Reason != healthScanQueuedErrMsg || stStuck.FailedItems[1].Reason != healthScanRunningErrMsg {
		t.Fatalf("stuck batch failed reasons: %+v", stStuck.FailedItems)
	}
	// Clean up ops and batch so shared PG DB stays tidy.
	_, _ = s.DB.Exec(`DELETE FROM mui_operations WHERE id IN ($1,$2,$3)`, queuedOp.ID, runningOp.ID, otherOp.ID)
	_, _ = s.DB.Exec(`DELETE FROM mui_health_scan_queue WHERE batch_id=$1`, batchStuck)

	// 5. DeleteServerHealthTx removes ignores and queue rows.
	batch2 := "batch-del-" + ID()
	if err := s.EnqueueHealthScanBatch(batch2, []string{srvID}, now); err != nil {
		t.Fatalf("enqueue batch2: %v", err)
	}
	tx, err := s.DB.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteServerHealthTx(tx, srvID); err != nil {
		_ = tx.Rollback()
		t.Fatalf("DeleteServerHealthTx: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetHealthIgnore(srvID, "ssh.password_auth"); err != nil || got != nil {
		t.Fatalf("ignore survived DeleteServerHealthTx: %+v err=%v", got, err)
	}
	if st2, err := s.HealthBatchStatusByID(batch2, nil); err != nil || st2 != nil {
		t.Fatalf("queue row survived DeleteServerHealthTx: %+v err=%v", st2, err)
	}
}

// runHealthImageScanStoreSuite exercises mui_image_scans storage, locking,
// caching, backoff, stale reclaim, startup reset, and stats against both
// SQLite and PostgreSQL.
func runHealthImageScanStoreSuite(t *testing.T, s *Store) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Millisecond)
	d1 := "sha256:" + strings.Repeat("1", 56) + ID()[:8]
	d2 := "sha256:" + strings.Repeat("2", 56) + ID()[:8]
	d3 := "sha256:" + strings.Repeat("3", 56) + ID()[:8]
	d4 := "sha256:" + strings.Repeat("4", 56) + ID()[:8]
	t.Cleanup(func() {
		_, _ = s.DB.Exec(`DELETE FROM mui_image_scans WHERE digest IN ($1,$2,$3,$4)`, d1, d2, d3, d4)
	})

	enq, err := s.EnqueueImageScan(d1, "linux/amd64", "docker.io/library/nginx@"+d1, now)
	if err != nil || !enq {
		t.Fatalf("enqueue d1: enq=%v err=%v", enq, err)
	}
	if enq2, err := s.EnqueueImageScan(d1, "linux/amd64", "docker.io/library/nginx@"+d1, now.Add(time.Minute)); err != nil || enq2 {
		t.Fatalf("duplicate queued enqueue should be false: enq=%v err=%v", enq2, err)
	}

	claimed, err := s.ClaimNextImageScan(now.Add(2*time.Minute), 2)
	if err != nil || claimed == nil || claimed.Digest != d1 || claimed.Attempts != 1 {
		t.Fatalf("claim d1: %+v err=%v", claimed, err)
	}
	res := &shared.HealthImageScanResult{CriticalFixable: 1, HighFixable: 2, Total: 3, JavaDBSkipped: true}
	if ok, err := s.CompleteImageScan(d1, "linux/amd64", shared.ImageScanStatusDone, "", "0.77.0", now, res, now.Add(3*time.Minute)); err != nil || !ok {
		t.Fatalf("complete d1: ok=%v err=%v", ok, err)
	}
	loaded, err := s.LoadImageScan(d1, "linux/amd64")
	if err != nil || loaded == nil || loaded.Status != shared.ImageScanStatusDone || loaded.Result == nil || loaded.Result.CriticalFixable != 1 {
		t.Fatalf("load d1: %+v err=%v", loaded, err)
	}
	// Within 24h -> cache hit.
	if enq, err := s.EnqueueImageScan(d1, "linux/amd64", "docker.io/library/nginx@"+d1, now.Add(12*time.Hour)); err != nil || enq {
		t.Fatalf("expected 24h cache hit: enq=%v err=%v", enq, err)
	}
	// After 25h -> re-enqueue snapshots previous result into prev_* columns, and completion clears prev_*.
	tExpired := now.Add(25 * time.Hour)
	if enq, err := s.EnqueueImageScan(d1, "linux/amd64", "docker.io/library/nginx@"+d1, tExpired); err != nil || !enq {
		t.Fatalf("expected re-enqueue after 24h: enq=%v err=%v", enq, err)
	}
	requeued, err := s.LoadImageScan(d1, "linux/amd64")
	if err != nil || requeued == nil || requeued.Status != shared.ImageScanStatusQueued || requeued.PrevResult == nil || requeued.PrevResult.CriticalFixable != 1 || requeued.PrevFinishedAt.IsZero() {
		t.Fatalf("expected prev_* populated on expired re-enqueue: %+v err=%v", requeued, err)
	}
	if c1b, err := s.ClaimNextImageScan(tExpired.Add(time.Minute), 2); err != nil || c1b == nil || c1b.Digest != d1 || c1b.PrevResult == nil {
		t.Fatalf("claim re-enqueued d1: %+v err=%v", c1b, err)
	}
	if ok, err := s.CompleteImageScan(d1, "linux/amd64", shared.ImageScanStatusDone, "", "0.77.0", tExpired, res, tExpired.Add(2*time.Minute)); err != nil || !ok {
		t.Fatalf("complete re-enqueued d1: ok=%v err=%v", ok, err)
	}
	cleared, err := s.LoadImageScan(d1, "linux/amd64")
	if err != nil || cleared == nil || cleared.PrevResult != nil || !cleared.PrevFinishedAt.IsZero() {
		t.Fatalf("expected prev_* cleared after completion: %+v err=%v", cleared, err)
	}

	// Unsupported record.
	if err := s.RecordUnsupportedImageScan(d2, "linux/arm64/v8", "evil.example.com/a@"+d2, "镜像仓库不在可扫描范围内（evil.example.com）", now); err != nil {
		t.Fatalf("RecordUnsupportedImageScan: %v", err)
	}
	uRow, err := s.LoadImageScan(d2, "linux/arm64/v8")
	if err != nil || uRow == nil || uRow.Status != shared.ImageScanStatusUnsupported {
		t.Fatalf("load unsupported: %+v err=%v", uRow, err)
	}

	// Running >15m reclaim and startup reset.
	if _, err := s.EnqueueImageScan(d3, "linux/amd64", "ghcr.io/x/y@"+d3, now); err != nil {
		t.Fatal(err)
	}
	if c3, err := s.ClaimNextImageScan(now, 2); err != nil || c3 == nil || c3.Digest != d3 {
		t.Fatalf("claim d3: %+v err=%v", c3, err)
	}
	if n, err := s.ResetRunningImageScansOnStartup(now.Add(time.Minute)); err != nil || n < 1 {
		t.Fatalf("ResetRunningImageScansOnStartup: n=%d err=%v", n, err)
	}
	if c3b, err := s.ClaimNextImageScan(now.Add(2*time.Minute), 2); err != nil || c3b == nil || c3b.Digest != d3 {
		t.Fatalf("re-claim d3 after reset: %+v err=%v", c3b, err)
	}
	reclaimed, err := s.ReclaimStaleRunningImageScans(now.Add(18 * time.Minute))
	if err != nil || len(reclaimed) == 0 {
		t.Fatalf("ReclaimStaleRunningImageScans: %+v err=%v", reclaimed, err)
	}
	// Backoff within 1h after failed reclaim (other error -> 1h backoff).
	if enq, err := s.EnqueueImageScan(d3, "linux/amd64", "ghcr.io/x/y@"+d3, now.Add(30*time.Minute)); err != nil || enq {
		t.Fatalf("expected 1h backoff after failed: enq=%v err=%v", enq, err)
	}
	if enq, err := s.EnqueueImageScan(d3, "linux/amd64", "ghcr.io/x/y@"+d3, now.Add(18*time.Minute+61*time.Minute)); err != nil || !enq {
		t.Fatalf("expected re-enqueue after 1h for non-not-found failed error: enq=%v err=%v", enq, err)
	}
	if c3c, err := s.ClaimNextImageScan(now.Add(80*time.Minute), 10); err != nil || c3c == nil || c3c.Digest != d3 {
		t.Fatalf("claim re-enqueued d3: %+v err=%v", c3c, err)
	}
	if ok, err := s.CompleteImageScan(d3, "linux/amd64", shared.ImageScanStatusDone, "", "0.77.0", now, res, now.Add(81*time.Minute)); err != nil || !ok {
		t.Fatalf("complete re-enqueued d3: ok=%v err=%v", ok, err)
	}

	// Remote-not-found failed error uses 24h backoff: blocked at +2h, re-enqueued at +25h.
	if _, err := s.EnqueueImageScan(d4, "linux/amd64", "docker.io/library/minio@"+d4, now); err != nil {
		t.Fatal(err)
	}
	if c4, err := s.ClaimNextImageScan(now.Add(time.Minute), 10); err != nil || c4 == nil || c4.Digest != d4 {
		t.Fatalf("claim d4: %+v err=%v", c4, err)
	}
	tFail4 := now.Add(2 * time.Minute)
	if ok, err := s.CompleteImageScan(d4, "linux/amd64", shared.ImageScanStatusFailed, imageScanErrRemoteNotFound, "0.77.0", now, nil, tFail4); err != nil || !ok {
		t.Fatalf("complete d4 failed: ok=%v err=%v", ok, err)
	}
	if enq, err := s.EnqueueImageScan(d4, "linux/amd64", "docker.io/library/minio@"+d4, tFail4.Add(2*time.Hour)); err != nil || enq {
		t.Fatalf("remote-not-found failed row must stay backed off at +2h: enq=%v err=%v", enq, err)
	}
	if enq, err := s.EnqueueImageScan(d4, "linux/amd64", "docker.io/library/minio@"+d4, tFail4.Add(25*time.Hour)); err != nil || !enq {
		t.Fatalf("remote-not-found failed row should re-enqueue after 24h (+25h): enq=%v err=%v", enq, err)
	}
	// Complete as failed again, then verify RecordUnsupportedImageScan overwrites failed -> unsupported.
	if c4b, err := s.ClaimNextImageScan(tFail4.Add(25*time.Hour+time.Minute), 10); err != nil || c4b == nil || c4b.Digest != d4 {
		t.Fatalf("claim d4 second time: %+v err=%v", c4b, err)
	}
	if ok, err := s.CompleteImageScan(d4, "linux/amd64", shared.ImageScanStatusFailed, imageScanErrRemoteNotFound, "0.77.0", now, nil, tFail4.Add(25*time.Hour+2*time.Minute)); err != nil || !ok {
		t.Fatalf("complete d4 failed second time: ok=%v err=%v", ok, err)
	}
	if err := s.RecordUnsupportedImageScan(d4, "linux/amd64", "mui-web:latest", "本地构建镜像，未从镜像仓库拉取，不支持远程扫描", tFail4.Add(26*time.Hour)); err != nil {
		t.Fatalf("RecordUnsupportedImageScan overwrite failed: %v", err)
	}
	row4, err := s.LoadImageScan(d4, "linux/amd64")
	if err != nil || row4 == nil || row4.Status != shared.ImageScanStatusUnsupported || !strings.Contains(row4.Error, "本地构建镜像") {
		t.Fatalf("expected failed row overwritten to unsupported, got %+v err=%v", row4, err)
	}
}

func TestHealthPhaseCStoreSQLite(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "mui.db"), "Test-Secret-With-32-Bytes-1234!Aa")
	if err != nil {
		t.Fatal(err)
	}
	defer store.DB.Close()
	runHealthPhaseCStoreSuite(t, store)
	runHealthImageScanStoreSuite(t, store)
}

func TestHealthPhaseCStorePostgres(t *testing.T) {
	dsn := os.Getenv("MUI_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("set MUI_TEST_PG_DSN to run PostgreSQL store tests")
	}
	store, err := NewStore(dsn, "Test-Secret-With-32-Bytes-1234!Aa")
	if err != nil {
		t.Fatal(err)
	}
	defer store.DB.Close()
	runHealthPhaseCStoreSuite(t, store)
	runHealthImageScanStoreSuite(t, store)
}
