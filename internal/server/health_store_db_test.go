package server

import (
	"os"
	"path/filepath"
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
	if err != nil || gotIg == nil || gotIg.Reason != "updated bastion reason" {
		t.Fatalf("GetHealthIgnore: got=%+v err=%v", gotIg, err)
	}
	allIg, err := s.LoadAllHealthIgnores()
	if err != nil || allIg[srvID]["ssh.password_auth"].Reason != "updated bastion reason" {
		t.Fatalf("LoadAllHealthIgnores: %+v err=%v", allIg[srvID], err)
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

	// 4. DeleteServerHealthTx removes ignores and queue rows.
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

func TestHealthPhaseCStoreSQLite(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "mui.db"), "Test-Secret-With-32-Bytes-1234!Aa")
	if err != nil {
		t.Fatal(err)
	}
	defer store.DB.Close()
	runHealthPhaseCStoreSuite(t, store)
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
}
