package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"mui/internal/shared"
)

const (
	maxHealthBatchServers    = 200
	maxHealthScanConcurrency = 5
	healthQueuePruneAge      = 7 * 24 * time.Hour
	healthQueueDispatchStale = 60 * time.Second
	healthQueuePGLockKey     = int64(0x4d55494845414c54)

	healthAgentOfflineReason = "Agent 离线，暂时无法体检"
	healthScanQueuedTimeout  = 10 * time.Minute
	healthScanRunningTimeout = 15 * time.Minute
	healthScanQueuedErrMsg   = "Agent 未领取体检任务（超过 10 分钟）"
	healthScanRunningErrMsg  = "Agent 未返回体检结果（超过 15 分钟）"

	healthQueueStatusWaiting     = "waiting"
	healthQueueStatusDispatching = "dispatching"
	healthQueueStatusRunning     = "running"
	healthQueueStatusDone        = "done"
	healthQueueStatusFailed      = "failed"
	healthQueueStatusSkipped     = "skipped"
)

type healthScanQueueItem struct {
	BatchID     string
	ServerID    string
	Seq         int
	Status      string
	OperationID string
	Reason      string
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

func (s *Store) EnqueueHealthScanBatch(batchID string, serverIDs []string, now time.Time) error {
	if len(serverIDs) == 0 {
		return nil
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	ms := now.UTC().UnixMilli()
	for i, sid := range serverIDs {
		if _, err := tx.Exec(
			`INSERT INTO mui_health_scan_queue(batch_id,server_id,seq,status,operation_id,reason,created_at,updated_at)
			 VALUES($1,$2,$3,$4,'','',$5,$6)`,
			batchID, sid, i, healthQueueStatusWaiting, ms, ms,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) ActiveQueuedHealthServers() (map[string]healthScanQueueItem, error) {
	rows, err := s.DB.Query(
		`SELECT batch_id,server_id,seq,status,operation_id,reason,created_at,updated_at
		 FROM mui_health_scan_queue
		 WHERE status IN ('waiting','dispatching','running')
		 ORDER BY created_at DESC, seq DESC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]healthScanQueueItem{}
	for rows.Next() {
		var item healthScanQueueItem
		var createdMs, updatedMs int64
		if err := rows.Scan(&item.BatchID, &item.ServerID, &item.Seq, &item.Status, &item.OperationID, &item.Reason, &createdMs, &updatedMs); err != nil {
			return nil, err
		}
		if _, exists := out[item.ServerID]; exists {
			continue
		}
		item.CreatedAt = time.UnixMilli(createdMs).UTC()
		item.UpdatedAt = time.UnixMilli(updatedMs).UTC()
		out[item.ServerID] = item
	}
	return out, rows.Err()
}

func (s *Store) SyncHealthScanQueueByOp(opID, opStatus, opErr string, now time.Time) error {
	if opID == "" {
		return nil
	}
	nextStatus := healthQueueStatusFailed
	reason := shared.SanitizeHealthField(opErr, 240)
	if opStatus == "success" {
		nextStatus = healthQueueStatusDone
		reason = ""
	}
	_, err := s.DB.Exec(
		`UPDATE mui_health_scan_queue
		 SET status=$1, reason=$2, updated_at=$3
		 WHERE operation_id=$4 AND status IN ('running','dispatching')`,
		nextStatus, reason, now.UTC().UnixMilli(), opID,
	)
	return err
}

func (s *Store) MarkServerHealthQueueFailed(serverID, reason string, now time.Time) error {
	_, err := s.DB.Exec(
		`UPDATE mui_health_scan_queue
		 SET status=$1, reason=$2, updated_at=$3
		 WHERE server_id=$4 AND status IN ('waiting','dispatching','running')`,
		healthQueueStatusFailed, shared.SanitizeHealthField(reason, 240), now.UTC().UnixMilli(), serverID,
	)
	return err
}

// SyncHealthScanQueue reconciles running queue items with mui_operations and
// recovers any dispatching items orphaned by a panel restart.
func (s *Store) SyncHealthScanQueue(now time.Time) error {
	nowMs := now.UTC().UnixMilli()
	staleCutoff := now.Add(-healthQueueDispatchStale).UTC().UnixMilli()

	// 1. Recover stale dispatching rows (panel crashed between claim and attach).
	dRows, err := s.DB.Query(
		`SELECT batch_id,server_id FROM mui_health_scan_queue WHERE status='dispatching' AND updated_at<$1`,
		staleCutoff,
	)
	if err != nil {
		return err
	}
	type pair struct{ batchID, serverID string }
	var stale []pair
	for dRows.Next() {
		var p pair
		if err := dRows.Scan(&p.batchID, &p.serverID); err != nil {
			dRows.Close()
			return err
		}
		stale = append(stale, p)
	}
	if err := dRows.Err(); err != nil {
		dRows.Close()
		return err
	}
	dRows.Close()

	for _, p := range stale {
		if op, err := s.ActiveHealthScanOp(p.serverID); err == nil && op != nil {
			_, _ = s.DB.Exec(
				`UPDATE mui_health_scan_queue SET status=$1, operation_id=$2, updated_at=$3
				 WHERE batch_id=$4 AND server_id=$5 AND status='dispatching'`,
				healthQueueStatusRunning, op.ID, nowMs, p.batchID, p.serverID,
			)
		} else {
			_, _ = s.DB.Exec(
				`UPDATE mui_health_scan_queue SET status=$1, updated_at=$2
				 WHERE batch_id=$3 AND server_id=$4 AND status='dispatching'`,
				healthQueueStatusWaiting, nowMs, p.batchID, p.serverID,
			)
		}
	}

	// 2. Reconcile running rows whose Operation has reached a terminal state.
	rows, err := s.DB.Query(
		`SELECT batch_id,server_id,operation_id FROM mui_health_scan_queue WHERE status='running'`,
	)
	if err != nil {
		return err
	}
	type runningItem struct{ batchID, serverID, opID string }
	var running []runningItem
	for rows.Next() {
		var r runningItem
		if err := rows.Scan(&r.batchID, &r.serverID, &r.opID); err != nil {
			rows.Close()
			return err
		}
		running = append(running, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	for _, r := range running {
		if r.opID == "" {
			_, _ = s.DB.Exec(
				`UPDATE mui_health_scan_queue SET status=$1, reason=$2, updated_at=$3
				 WHERE batch_id=$4 AND server_id=$5 AND status='running'`,
				healthQueueStatusFailed, "缺少关联体检任务", nowMs, r.batchID, r.serverID,
			)
			continue
		}
		op, err := s.Operation(r.opID)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				_, _ = s.DB.Exec(
					`UPDATE mui_health_scan_queue SET status=$1, reason=$2, updated_at=$3
					 WHERE batch_id=$4 AND server_id=$5 AND status='running'`,
					healthQueueStatusFailed, "体检任务记录不存在", nowMs, r.batchID, r.serverID,
				)
			}
			continue
		}
		switch op.Status {
		case "success":
			_, _ = s.DB.Exec(
				`UPDATE mui_health_scan_queue SET status=$1, reason='', updated_at=$2
				 WHERE batch_id=$3 AND server_id=$4 AND status='running'`,
				healthQueueStatusDone, nowMs, r.batchID, r.serverID,
			)
		case "failed", "superseded":
			_, _ = s.DB.Exec(
				`UPDATE mui_health_scan_queue SET status=$1, reason=$2, updated_at=$3
				 WHERE batch_id=$4 AND server_id=$5 AND status='running'`,
				healthQueueStatusFailed, shared.SanitizeHealthField(op.Error, 240), nowMs, r.batchID, r.serverID,
			)
		}
	}
	return nil
}

// claimNextHealthScanQueueItem atomically claims one waiting queue row inside
// a transaction with a conditional UPDATE (WHERE status='waiting') + RowsAffected
// check, enforcing the global concurrency cap across both batch and single scans.
func (s *Store) claimNextHealthScanQueueItem(now time.Time, maxConcurrent int) (*healthScanQueueItem, error) {
	tx, err := s.DB.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	if s.driver == "pgx" {
		if _, err := tx.Exec(`SELECT pg_advisory_xact_lock($1)`, healthQueuePGLockKey); err != nil {
			return nil, err
		}
	}

	// Count currently active health.scan operations across ALL servers (including single scans).
	opRows, err := tx.Query(`SELECT data FROM mui_operations WHERE claimed_at>=0`)
	if err != nil {
		return nil, err
	}
	activeOps := 0
	for opRows.Next() {
		var raw string
		if err := opRows.Scan(&raw); err != nil {
			opRows.Close()
			return nil, err
		}
		var op shared.Operation
		if json.Unmarshal([]byte(raw), &op) == nil && op.Kind == "health.scan" && (op.Status == "queued" || op.Status == "running") {
			activeOps++
		}
	}
	if err := opRows.Err(); err != nil {
		opRows.Close()
		return nil, err
	}
	opRows.Close()

	var dispatching int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM mui_health_scan_queue WHERE status='dispatching'`).Scan(&dispatching); err != nil {
		return nil, err
	}
	if activeOps+dispatching >= maxConcurrent {
		return nil, nil
	}

	var item healthScanQueueItem
	var createdMs int64
	err = tx.QueryRow(
		`SELECT batch_id,server_id,seq,created_at
		 FROM mui_health_scan_queue
		 WHERE status='waiting'
		 ORDER BY created_at ASC, seq ASC, batch_id ASC, server_id ASC
		 LIMIT 1`,
	).Scan(&item.BatchID, &item.ServerID, &item.Seq, &createdMs)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	nowMs := now.UTC().UnixMilli()
	res, err := tx.Exec(
		`UPDATE mui_health_scan_queue
		 SET status=$1, updated_at=$2
		 WHERE batch_id=$3 AND server_id=$4 AND status='waiting'`,
		healthQueueStatusDispatching, nowMs, item.BatchID, item.ServerID,
	)
	if err != nil {
		return nil, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return nil, err
	}
	if affected == 0 {
		return nil, nil
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	item.Status = healthQueueStatusDispatching
	item.CreatedAt = time.UnixMilli(createdMs).UTC()
	item.UpdatedAt = time.UnixMilli(nowMs).UTC()
	return &item, nil
}

func (s *Store) finishHealthScanQueueClaim(batchID, serverID, nextStatus, opID, reason string, now time.Time) error {
	_, err := s.DB.Exec(
		`UPDATE mui_health_scan_queue
		 SET status=$1, operation_id=$2, reason=$3, updated_at=$4
		 WHERE batch_id=$5 AND server_id=$6 AND status='dispatching'`,
		nextStatus, opID, shared.SanitizeHealthField(reason, 240), now.UTC().UnixMilli(), batchID, serverID,
	)
	return err
}

func (s *Store) PruneHealthScanQueue(before time.Time) error {
	_, err := s.DB.Exec(
		`DELETE FROM mui_health_scan_queue
		 WHERE batch_id IN (
		   SELECT batch_id FROM mui_health_scan_queue
		   GROUP BY batch_id
		   HAVING SUM(CASE WHEN status IN ('waiting','dispatching','running') THEN 1 ELSE 0 END) = 0
		      AND MAX(updated_at) < $1
		 )`,
		before.UTC().UnixMilli(),
	)
	return err
}

func (s *Store) HealthBatchStatusByID(batchID string, serverNames map[string]string) (*shared.HealthBatchStatus, error) {
	rows, err := s.DB.Query(
		`SELECT server_id,status,reason
		 FROM mui_health_scan_queue
		 WHERE batch_id=$1
		 ORDER BY seq ASC, server_id ASC`,
		batchID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	st := &shared.HealthBatchStatus{BatchID: batchID}
	found := false
	for rows.Next() {
		found = true
		var sid, status, reason string
		if err := rows.Scan(&sid, &status, &reason); err != nil {
			return nil, err
		}
		st.Total++
		switch status {
		case healthQueueStatusDone:
			st.Done++
		case healthQueueStatusFailed:
			st.Failed++
			st.FailedItems = append(st.FailedItems, shared.HealthBatchSkippedItem{
				ServerID:   sid,
				ServerName: serverNames[sid],
				Reason:     reason,
			})
		case healthQueueStatusSkipped:
			st.Skipped++
			st.SkippedItems = append(st.SkippedItems, shared.HealthBatchSkippedItem{
				ServerID:   sid,
				ServerName: serverNames[sid],
				Reason:     reason,
			})
		case healthQueueStatusRunning, healthQueueStatusDispatching:
			st.Running++
		default:
			st.Waiting++
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if !found {
		return nil, nil
	}
	return st, nil
}

func (s *Store) LatestIncompleteHealthBatch(serverNames map[string]string) (*shared.HealthBatchStatus, error) {
	var batchID string
	err := s.DB.QueryRow(
		`SELECT batch_id
		 FROM mui_health_scan_queue
		 WHERE status IN ('waiting','dispatching','running')
		 GROUP BY batch_id
		 ORDER BY MAX(created_at) DESC, batch_id DESC
		 LIMIT 1`,
	).Scan(&batchID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return s.HealthBatchStatusByID(batchID, serverNames)
}

type stuckHealthScanCandidate struct {
	Op        shared.Operation
	ClaimedAt int64
	Reason    string
}

func healthScanExpiredReason(op shared.Operation, claimedAt int64, now time.Time) (string, bool) {
	if op.Kind != "health.scan" {
		return "", false
	}
	switch op.Status {
	case "queued":
		if !op.CreatedAt.IsZero() && now.Sub(op.CreatedAt) > healthScanQueuedTimeout {
			return healthScanQueuedErrMsg, true
		}
	case "running":
		// Prefer the SQL claimed_at column written exclusively by ClaimJob when
		// transitioning to running; fall back to op.UpdatedAt / op.CreatedAt if unset.
		startedAt := op.UpdatedAt
		if claimedAt > 0 {
			startedAt = time.UnixMilli(claimedAt).UTC()
		} else if startedAt.IsZero() {
			startedAt = op.CreatedAt
		}
		if !startedAt.IsZero() && now.Sub(startedAt) > healthScanRunningTimeout {
			return healthScanRunningErrMsg, true
		}
	}
	return "", false
}

func (s *Store) operationWithClaimedAt(id string) (shared.Operation, int64, error) {
	var raw string
	var claimedAt int64
	err := s.DB.QueryRow(`SELECT data,claimed_at FROM mui_operations WHERE id=$1`, id).Scan(&raw, &claimedAt)
	var op shared.Operation
	if err == nil {
		err = json.Unmarshal([]byte(raw), &op)
	}
	return op, claimedAt, err
}

// FindStuckHealthScanOps returns all non-terminal health.scan operations that
// have exceeded their queued (10m) or running (15m) timeout as of now.
func (s *Store) FindStuckHealthScanOps(now time.Time) ([]stuckHealthScanCandidate, error) {
	rows, err := s.DB.Query(`SELECT data,claimed_at FROM mui_operations WHERE claimed_at>=0 ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []stuckHealthScanCandidate
	for rows.Next() {
		var raw string
		var claimedAt int64
		if err := rows.Scan(&raw, &claimedAt); err != nil {
			return nil, err
		}
		var op shared.Operation
		if json.Unmarshal([]byte(raw), &op) != nil {
			continue
		}
		if reason, expired := healthScanExpiredReason(op, claimedAt, now); expired {
			out = append(out, stuckHealthScanCandidate{
				Op:        op,
				ClaimedAt: claimedAt,
				Reason:    reason,
			})
		}
	}
	return out, rows.Err()
}

// ExpireStuckHealthScans fails health.scan operations that stayed queued >10m
// or running >15m via Store.FinishJob, freeing concurrency slots and writing an
// audit log entry per expired task. Other operation kinds are untouched.
func (a *App) ExpireStuckHealthScans() int {
	now := a.healthClockNow()
	candidates, err := a.Store.FindStuckHealthScanOps(now)
	if err != nil {
		log.Printf("find stuck health scans: %v", err)
		return 0
	}
	expired := 0
	for _, cand := range candidates {
		if a.expireStuckHealthScan(cand.Op.ServerID, cand.Op.ID, now) {
			expired++
		}
	}
	return expired
}

func (a *App) expireStuckHealthScan(serverID, opID string, now time.Time) bool {
	unlock := a.lockServer(serverID)
	defer unlock()

	op, claimedAt, err := a.Store.operationWithClaimedAt(opID)
	if err != nil || claimedAt < 0 {
		return false
	}
	reason, expired := healthScanExpiredReason(op, claimedAt, now)
	if !expired {
		return false
	}
	if err := a.Store.FinishJob(op.ID, "failed", reason); err != nil {
		log.Printf("expire stuck health scan %s: %v", op.ID, err)
		return false
	}
	serverName := serverID
	if srv, err := a.Store.Server(serverID); err == nil && srv.Name != "" {
		serverName = srv.Name
	}
	a.Store.Audit("health.scan.timeout", serverID, fmt.Sprintf("%s（任务 %s）：%s", serverName, op.ID, reason))
	return true
}

// ProcessHealthScanQueue expires stuck health.scan ops, syncs finished ops,
// prunes old completed batches, and dequeues waiting servers up to the global
// concurrency limit (5).
func (a *App) ProcessHealthScanQueue() int {
	a.ExpireStuckHealthScans()
	now := a.healthClockNow()
	if err := a.Store.SyncHealthScanQueue(now); err != nil {
		log.Printf("sync health scan queue: %v", err)
	}
	// Opportunistically prune completed batches older than 7 days at most once an hour.
	lastPrune := a.healthQueuePruneAt.Load()
	if now.Unix()-lastPrune >= 3600 && a.healthQueuePruneAt.CompareAndSwap(lastPrune, now.Unix()) {
		if err := a.Store.PruneHealthScanQueue(now.Add(-healthQueuePruneAge)); err != nil {
			log.Printf("prune health scan queue: %v", err)
		}
	}

	dispatched := 0
	for i := 0; i < maxHealthBatchServers; i++ {
		item, err := a.Store.claimNextHealthScanQueueItem(now, maxHealthScanConcurrency)
		if err != nil {
			log.Printf("claim health scan queue item: %v", err)
			break
		}
		if item == nil {
			break
		}
		op, _, qerr := a.queueHealthScan(item.ServerID, "")
		if qerr != nil {
			var unsup *healthUnsupportedError
			var offline *healthOfflineError
			if errors.As(qerr, &unsup) || errors.As(qerr, &offline) || errors.Is(qerr, sql.ErrNoRows) {
				reason := qerr.Error()
				if errors.Is(qerr, sql.ErrNoRows) {
					reason = "服务器不存在"
				}
				_ = a.Store.finishHealthScanQueueClaim(item.BatchID, item.ServerID, healthQueueStatusSkipped, "", reason, a.healthClockNow())
				continue
			}
			// Transient DB/system error: release back to waiting so queue won't lose it.
			log.Printf("dispatch queued health scan %s: %v", item.ServerID, qerr)
			_ = a.Store.finishHealthScanQueueClaim(item.BatchID, item.ServerID, healthQueueStatusWaiting, "", "", a.healthClockNow())
			break
		}
		if err := a.Store.finishHealthScanQueueClaim(item.BatchID, item.ServerID, healthQueueStatusRunning, op.ID, "", a.healthClockNow()); err != nil {
			log.Printf("mark health scan queue running %s: %v", item.ServerID, err)
		}
		dispatched++
	}
	return dispatched
}

// healthBatchScan handles POST /api/health/scan.
func (a *App) healthBatchScan(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ServerIDs []string `json:"serverIds"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if len(in.ServerIDs) == 0 {
		errorJSON(w, 400, "请至少选择一台服务器")
		return
	}
	if len(in.ServerIDs) > maxHealthBatchServers {
		errorJSON(w, 400, fmt.Sprintf("单次批量体检最多支持 %d 台服务器", maxHealthBatchServers))
		return
	}

	a.ExpireStuckHealthScans()
	now := a.healthClockNow()
	if err := a.Store.SyncHealthScanQueue(now); err != nil {
		log.Printf("sync health queue before batch enqueue: %v", err)
	}
	servers, err := a.Store.Servers()
	if err != nil {
		errorJSON(w, 500, err.Error())
		return
	}
	serverByID := make(map[string]shared.Server, len(servers))
	serverNames := make(map[string]string, len(servers))
	for _, s := range servers {
		serverByID[s.ID] = s
		serverNames[s.ID] = s.Name
	}
	activeOps, err := a.Store.AllActiveHealthScanOps()
	if err != nil {
		errorJSON(w, 500, err.Error())
		return
	}
	activeQueue, err := a.Store.ActiveQueuedHealthServers()
	if err != nil {
		errorJSON(w, 500, err.Error())
		return
	}

	seen := make(map[string]bool, len(in.ServerIDs))
	queued := make([]string, 0, len(in.ServerIDs))
	skipped := make([]shared.HealthBatchSkippedItem, 0)
	for _, raw := range in.ServerIDs {
		sid := strings.TrimSpace(raw)
		if sid == "" || seen[sid] {
			continue
		}
		seen[sid] = true
		srv, exists := serverByID[sid]
		if !exists {
			skipped = append(skipped, shared.HealthBatchSkippedItem{
				ServerID: sid,
				Reason:   "服务器不存在",
			})
			continue
		}
		if ok, reason := healthSupportCheck(srv); !ok {
			skipped = append(skipped, shared.HealthBatchSkippedItem{
				ServerID:   sid,
				ServerName: srv.Name,
				Reason:     reason,
			})
			continue
		}
		if !agentOnlineAt(srv, now) {
			skipped = append(skipped, shared.HealthBatchSkippedItem{
				ServerID:   sid,
				ServerName: srv.Name,
				Reason:     healthAgentOfflineReason,
			})
			continue
		}
		if activeOps[sid] != nil {
			skipped = append(skipped, shared.HealthBatchSkippedItem{
				ServerID:   sid,
				ServerName: srv.Name,
				Reason:     "已有体检任务在进行中",
			})
			continue
		}
		if _, inQueue := activeQueue[sid]; inQueue {
			skipped = append(skipped, shared.HealthBatchSkippedItem{
				ServerID:   sid,
				ServerName: srv.Name,
				Reason:     "已在体检排队队列中",
			})
			continue
		}
		queued = append(queued, sid)
	}

	batchID := ID()
	var batchStatus *shared.HealthBatchStatus
	if len(queued) > 0 {
		if err := a.Store.EnqueueHealthScanBatch(batchID, queued, now); err != nil {
			errorJSON(w, 500, err.Error())
			return
		}
		a.ProcessHealthScanQueue()
		batchStatus, _ = a.Store.HealthBatchStatusByID(batchID, serverNames)
	}

	a.auditRequest(r, "health.scan.batch", batchID, fmt.Sprintf(
		"批量体检：入队 %d 台，跳过 %d 台",
		len(queued), len(skipped),
	))
	status := http.StatusAccepted
	if len(queued) == 0 {
		status = http.StatusOK
	}
	writeJSON(w, status, shared.HealthBatchScanResponse{
		BatchID: batchID,
		Queued:  queued,
		Skipped: skipped,
		Batch:   batchStatus,
	})
}

// healthBatchDetail handles GET /api/health/scan/{batchId}.
func (a *App) healthBatchDetail(w http.ResponseWriter, r *http.Request) {
	batchID := strings.TrimSpace(r.PathValue("batchId"))
	if batchID == "" {
		errorJSON(w, 404, "批次不存在")
		return
	}
	_ = a.Store.SyncHealthScanQueue(a.healthClockNow())
	servers, err := a.Store.Servers()
	if err != nil {
		errorJSON(w, 500, err.Error())
		return
	}
	serverNames := make(map[string]string, len(servers))
	for _, s := range servers {
		serverNames[s.ID] = s.Name
	}
	st, err := a.Store.HealthBatchStatusByID(batchID, serverNames)
	if err != nil {
		errorJSON(w, 500, err.Error())
		return
	}
	if st == nil {
		errorJSON(w, 404, "批次不存在")
		return
	}
	writeJSON(w, 200, st)
}
