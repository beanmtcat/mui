package server

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"mui/internal/shared"
)

type storedHealthReport struct {
	ServerID         string
	ScannedAt        time.Time
	AgentVersion     string
	Facts            shared.HealthFacts
	Errors           map[string]string
	EnrollGeneration int64
}

func computeHealthReportVersion(rep *storedHealthReport, checks []shared.HealthCheckResult) string {
	if rep == nil {
		return ""
	}
	h := sha256.New()
	_, _ = h.Write([]byte(strconv.FormatInt(rep.EnrollGeneration, 10)))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(strconv.FormatInt(rep.ScannedAt.UTC().UnixMilli(), 10)))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(Marshal(rep.Facts)))
	for _, c := range checks {
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(c.ID))
		_, _ = h.Write([]byte{1})
		_, _ = h.Write([]byte(c.Status))
		_, _ = h.Write([]byte{1})
		_, _ = h.Write([]byte(c.Severity))
		_, _ = h.Write([]byte{1})
		_, _ = h.Write([]byte(c.Summary))
		_, _ = h.Write([]byte{1})
		_, _ = h.Write([]byte(c.Actual))
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}

func isHealthReportStaleAfterReenroll(srv shared.Server, reportEnrollGen int64) bool {
	return srv.EnrollGeneration > 0 && reportEnrollGen < srv.EnrollGeneration
}

type storedHealthResultRow struct {
	ServerID      string
	CheckID       string
	Status        string
	Severity      string
	Detail        shared.HealthCheckResult
	FirstFailedAt int64
}

func (s *Store) LoadHealthReport(serverID string) (*storedHealthReport, error) {
	var scannedMs, enrollGen int64
	var agentVer, factsRaw, errorsRaw string
	err := s.DB.QueryRow(
		`SELECT scanned_at,agent_version,facts,errors,enroll_generation FROM mui_health_reports WHERE server_id=$1`,
		serverID,
	).Scan(&scannedMs, &agentVer, &factsRaw, &errorsRaw, &enrollGen)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	rep := &storedHealthReport{
		ServerID:         serverID,
		ScannedAt:        time.UnixMilli(scannedMs).UTC(),
		AgentVersion:     agentVer,
		EnrollGeneration: enrollGen,
	}
	_ = json.Unmarshal([]byte(factsRaw), &rep.Facts)
	if errorsRaw != "" && errorsRaw != "{}" && errorsRaw != "null" {
		_ = json.Unmarshal([]byte(errorsRaw), &rep.Errors)
	}
	return rep, nil
}

type storedHealthReportMeta struct {
	ServerID         string
	ScannedAt        time.Time
	AgentVersion     string
	EnrollGeneration int64
}

func (s *Store) LoadAllHealthReportMeta() (map[string]storedHealthReportMeta, error) {
	rows, err := s.DB.Query(`SELECT server_id,scanned_at,agent_version,enroll_generation FROM mui_health_reports`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]storedHealthReportMeta{}
	for rows.Next() {
		var id, agentVer string
		var scannedMs, enrollGen int64
		if err := rows.Scan(&id, &scannedMs, &agentVer, &enrollGen); err != nil {
			return nil, err
		}
		out[id] = storedHealthReportMeta{
			ServerID:         id,
			ScannedAt:        time.UnixMilli(scannedMs).UTC(),
			AgentVersion:     agentVer,
			EnrollGeneration: enrollGen,
		}
	}
	return out, rows.Err()
}

func (s *Store) LoadAllHealthReports() (map[string]storedHealthReport, error) {
	rows, err := s.DB.Query(`SELECT server_id,scanned_at,agent_version,facts,errors,enroll_generation FROM mui_health_reports`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]storedHealthReport{}
	for rows.Next() {
		var id, agentVer, factsRaw, errorsRaw string
		var scannedMs, enrollGen int64
		if err := rows.Scan(&id, &scannedMs, &agentVer, &factsRaw, &errorsRaw, &enrollGen); err != nil {
			return nil, err
		}
		rep := storedHealthReport{
			ServerID:         id,
			ScannedAt:        time.UnixMilli(scannedMs).UTC(),
			AgentVersion:     agentVer,
			EnrollGeneration: enrollGen,
		}
		_ = json.Unmarshal([]byte(factsRaw), &rep.Facts)
		if errorsRaw != "" && errorsRaw != "{}" && errorsRaw != "null" {
			_ = json.Unmarshal([]byte(errorsRaw), &rep.Errors)
		}
		out[id] = rep
	}
	return out, rows.Err()
}

func (s *Store) LoadHealthResults(serverID string) ([]shared.HealthCheckResult, error) {
	rows, err := s.DB.Query(
		`SELECT check_id,status,severity,detail,first_failed_at FROM mui_health_results WHERE server_id=$1`,
		serverID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byID := map[string]shared.HealthCheckResult{}
	for rows.Next() {
		var checkID, status, severity, detailRaw string
		var firstFailedMs int64
		if err := rows.Scan(&checkID, &status, &severity, &detailRaw, &firstFailedMs); err != nil {
			return nil, err
		}
		var item shared.HealthCheckResult
		_ = json.Unmarshal([]byte(detailRaw), &item)
		item.ID = checkID
		item.Status = status
		item.Severity = severity
		if firstFailedMs > 0 {
			t := time.UnixMilli(firstFailedMs).UTC()
			item.FirstFailedAt = &t
		} else {
			item.FirstFailedAt = nil
		}
		byID[checkID] = item
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return sortHealthResults(byID), nil
}

func (s *Store) LoadAllHealthResults() (map[string][]shared.HealthCheckResult, error) {
	rows, err := s.DB.Query(`SELECT server_id,check_id,status,severity,detail,first_failed_at FROM mui_health_results`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	grouped := map[string]map[string]shared.HealthCheckResult{}
	for rows.Next() {
		var serverID, checkID, status, severity, detailRaw string
		var firstFailedMs int64
		if err := rows.Scan(&serverID, &checkID, &status, &severity, &detailRaw, &firstFailedMs); err != nil {
			return nil, err
		}
		if grouped[serverID] == nil {
			grouped[serverID] = map[string]shared.HealthCheckResult{}
		}
		var item shared.HealthCheckResult
		_ = json.Unmarshal([]byte(detailRaw), &item)
		item.ID = checkID
		item.Status = status
		item.Severity = severity
		if firstFailedMs > 0 {
			t := time.UnixMilli(firstFailedMs).UTC()
			item.FirstFailedAt = &t
		} else {
			item.FirstFailedAt = nil
		}
		grouped[serverID][checkID] = item
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make(map[string][]shared.HealthCheckResult, len(grouped))
	for serverID, byID := range grouped {
		out[serverID] = sortHealthResults(byID)
	}
	return out, nil
}

func sortHealthResults(byID map[string]shared.HealthCheckResult) []shared.HealthCheckResult {
	out := make([]shared.HealthCheckResult, 0, len(byID))
	seen := make(map[string]bool, len(byID))
	for _, id := range healthCheckOrder {
		if item, ok := byID[id]; ok {
			out = append(out, item)
			seen[id] = true
		}
	}
	var extra []string
	for id := range byID {
		if !seen[id] {
			extra = append(extra, id)
		}
	}
	slices.Sort(extra)
	for _, id := range extra {
		out = append(out, byID[id])
	}
	return out
}

func (s *Store) LoadHealthBaselines(serverID, kind string) (map[string]bool, error) {
	rows, err := s.DB.Query(
		`SELECT value FROM mui_health_baselines WHERE server_id=$1 AND kind=$2`,
		serverID, kind,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var val string
		if err := rows.Scan(&val); err != nil {
			return nil, err
		}
		out[val] = true
	}
	return out, rows.Err()
}

func (s *Store) LoadHealthBaselineState(serverID, kind string) (bool, error) {
	var one int
	err := s.DB.QueryRow(
		`SELECT 1 FROM mui_health_baseline_state WHERE server_id=$1 AND kind=$2`,
		serverID, kind,
	).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

type healthBaselineInit struct {
	Kind   string
	Values []string
}

type healthBaselinePrune struct {
	Kind   string
	Values []string
}

type healthUnsupportedError struct {
	msg string
}

func (e *healthUnsupportedError) Error() string { return e.msg }

type healthOfflineError struct {
	msg string
}

func (e *healthOfflineError) Error() string { return e.msg }

func (a *App) healthClockNow() time.Time {
	if a.healthNow != nil {
		return a.healthNow().UTC()
	}
	return time.Now().UTC()
}

func (s *Store) SaveHealthEvaluation(
	serverID string,
	scannedAt time.Time,
	agentVersion string,
	facts shared.HealthFacts,
	results []shared.HealthCheckResult,
	initBaselines []healthBaselineInit,
	pruneBaselines []healthBaselinePrune,
	enrollGeneration int64,
) error {
	scannedMs := scannedAt.UTC().UnixMilli()
	errsJSON := "{}"
	if len(facts.Errors) > 0 {
		errsJSON = Marshal(facts.Errors)
	}

	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.Exec(
		`INSERT INTO mui_health_reports(server_id,scanned_at,agent_version,facts,errors,enroll_generation) VALUES($1,$2,$3,$4,$5,$6)
		 ON CONFLICT(server_id) DO UPDATE SET scanned_at=excluded.scanned_at,agent_version=excluded.agent_version,facts=excluded.facts,errors=excluded.errors,enroll_generation=excluded.enroll_generation`,
		serverID, scannedMs, agentVersion, Marshal(facts), errsJSON, enrollGeneration,
	); err != nil {
		return err
	}

	if _, err := tx.Exec(`DELETE FROM mui_health_results WHERE server_id=$1`, serverID); err != nil {
		return err
	}
	for _, r := range results {
		var firstFailedMs int64
		if r.FirstFailedAt != nil && !r.FirstFailedAt.IsZero() {
			firstFailedMs = r.FirstFailedAt.UTC().UnixMilli()
		}
		if _, err := tx.Exec(
			`INSERT INTO mui_health_results(server_id,check_id,status,severity,detail,first_failed_at) VALUES($1,$2,$3,$4,$5,$6)`,
			serverID, r.ID, r.Status, r.Severity, Marshal(r), firstFailedMs,
		); err != nil {
			return err
		}
	}

	for _, init := range initBaselines {
		if init.Kind == "" {
			continue
		}
		if _, err := tx.Exec(
			`INSERT INTO mui_health_baseline_state(server_id,kind,initialized_at) VALUES($1,$2,$3)
			 ON CONFLICT(server_id,kind) DO NOTHING`,
			serverID, init.Kind, scannedMs,
		); err != nil {
			return err
		}
		for _, val := range init.Values {
			if val == "" {
				continue
			}
			if _, err := tx.Exec(
				`INSERT INTO mui_health_baselines(server_id,kind,value,accepted_at) VALUES($1,$2,$3,$4)
				 ON CONFLICT(server_id,kind,value) DO NOTHING`,
				serverID, init.Kind, val, scannedMs,
			); err != nil {
				return err
			}
		}
	}
	for _, prune := range pruneBaselines {
		if prune.Kind == "" || len(prune.Values) == 0 {
			continue
		}
		for _, val := range prune.Values {
			if val == "" {
				continue
			}
			if _, err := tx.Exec(
				`DELETE FROM mui_health_baselines WHERE server_id=$1 AND kind=$2 AND value=$3`,
				serverID, prune.Kind, val,
			); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// UpdateHealthCheckResultsTx atomically upserts a subset of evaluated checks
// (such as image.vuln and image.scan_failed on async scan writeback) inside a
// single transaction so GET /api/health, reportVersion, and ignores stay
// consistent with stored results.
func (s *Store) UpdateHealthCheckResultsTx(serverID string, updated []shared.HealthCheckResult) error {
	if len(updated) == 0 {
		return nil
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, r := range updated {
		var firstFailedMs int64
		if r.Status == shared.HealthStatusFail && r.FirstFailedAt != nil && !r.FirstFailedAt.IsZero() {
			firstFailedMs = r.FirstFailedAt.UTC().UnixMilli()
		}
		if _, err := tx.Exec(
			`INSERT INTO mui_health_results(server_id,check_id,status,severity,detail,first_failed_at)
			 VALUES($1,$2,$3,$4,$5,$6)
			 ON CONFLICT(server_id,check_id) DO UPDATE SET
			   status=excluded.status,
			   severity=excluded.severity,
			   detail=excluded.detail,
			   first_failed_at=excluded.first_failed_at`,
			serverID, r.ID, r.Status, r.Severity, Marshal(r), firstFailedMs,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) DeleteServerHealthTx(tx *sql.Tx, serverID string) error {
	for _, stmt := range []string{
		`DELETE FROM mui_health_reports WHERE server_id=$1`,
		`DELETE FROM mui_health_results WHERE server_id=$1`,
		`DELETE FROM mui_health_baselines WHERE server_id=$1`,
		`DELETE FROM mui_health_baseline_state WHERE server_id=$1`,
		`DELETE FROM mui_health_ignores WHERE server_id=$1`,
		`DELETE FROM mui_health_scan_queue WHERE server_id=$1`,
	} {
		if _, err := tx.Exec(stmt, serverID); err != nil {
			return err
		}
	}
	return nil
}

// ActiveHealthScanOp returns an in-flight (queued or running) health.scan
// operation for serverID, if any.
func (s *Store) ActiveHealthScanOp(serverID string) (*shared.Operation, error) {
	rows, err := s.DB.Query(
		`SELECT data FROM mui_operations WHERE server_id=$1 AND claimed_at>=0 ORDER BY id DESC LIMIT 20`,
		serverID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var op shared.Operation
		if json.Unmarshal([]byte(raw), &op) == nil && op.Kind == "health.scan" && (op.Status == "queued" || op.Status == "running") {
			return &op, nil
		}
	}
	return nil, rows.Err()
}

func (s *Store) AllActiveHealthScanOps() (map[string]*shared.HealthScanRef, error) {
	rows, err := s.DB.Query(`SELECT server_id,data FROM mui_operations WHERE claimed_at>=0 ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*shared.HealthScanRef{}
	for rows.Next() {
		var serverID, raw string
		if err := rows.Scan(&serverID, &raw); err != nil {
			return nil, err
		}
		if out[serverID] != nil {
			continue
		}
		var op shared.Operation
		if json.Unmarshal([]byte(raw), &op) == nil && op.Kind == "health.scan" && (op.Status == "queued" || op.Status == "running") {
			out[serverID] = &shared.HealthScanRef{
				ID:        op.ID,
				Status:    op.Status,
				Error:     op.Error,
				CreatedAt: op.CreatedAt,
				UpdatedAt: op.UpdatedAt,
			}
		}
	}
	return out, rows.Err()
}

func (s *Store) LastFailedHealthScanOp(serverID string) (*shared.HealthScanRef, error) {
	rows, err := s.DB.Query(
		`SELECT data FROM mui_operations WHERE server_id=$1 AND claimed_at=-1 ORDER BY id DESC LIMIT 30`,
		serverID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var op shared.Operation
		if json.Unmarshal([]byte(raw), &op) == nil && op.Kind == "health.scan" {
			if op.Status == "failed" {
				return &shared.HealthScanRef{
					ID:        op.ID,
					Status:    op.Status,
					Error:     op.Error,
					CreatedAt: op.CreatedAt,
					UpdatedAt: op.UpdatedAt,
				}, nil
			}
			// Latest finished scan succeeded; don't surface older failures.
			if op.Status == "success" {
				return nil, nil
			}
		}
	}
	return nil, rows.Err()
}

func healthSupportCheck(s shared.Server) (supported bool, reason string) {
	switch {
	case shared.OfflineManaged(s):
		return false, "离线管理，不支持体检"
	case shared.ExternalManaged(s):
		return false, "外部节点不支持安全体检"
	case s.Status == "revoked":
		return false, "Agent 凭据已吊销，请重新接入后再体检"
	case strings.TrimSpace(s.AgentVersion) == "":
		return false, "尚未接入在线 Agent，暂不支持体检"
	case !shared.VersionAtLeast(s.AgentVersion, shared.HealthMinAgentVersion):
		return false, fmt.Sprintf("需要升级 Agent 到 %s 或更高版本（当前 %s）", shared.HealthMinAgentVersion, s.AgentVersion)
	default:
		return true, ""
	}
}

func (a *App) queueHealthScan(serverID, ip string) (shared.Operation, bool, error) {
	unlock := a.lockServer(serverID)
	unlocked := false
	release := func() {
		if !unlocked {
			unlocked = true
			unlock()
		}
	}
	defer release()

	server, err := a.Store.Server(serverID)
	if err != nil {
		return shared.Operation{}, false, err
	}
	if ok, reason := healthSupportCheck(server); !ok {
		return shared.Operation{}, false, &healthUnsupportedError{msg: reason}
	}
	now := a.healthClockNow()
	if !agentOnlineAt(server, now) {
		return shared.Operation{}, false, &healthOfflineError{msg: healthAgentOfflineReason}
	}
	if active, err := a.Store.ActiveHealthScanOp(serverID); err != nil {
		return shared.Operation{}, false, err
	} else if active != nil {
		return *active, true, nil
	}

	healthCfg, err := a.Store.loadHealthSettings()
	if err != nil {
		log.Printf("health load settings for scan %s: %v", serverID, err)
		healthCfg = defaultHealthSettings()
	}
	state := shared.DesiredState{
		Revision:        server.Revision,
		ProtocolVersion: 1,
	}
	if !healthCfg.RefreshIndex {
		state.HealthScan = &shared.HealthScanOptions{SkipIndexRefresh: true}
	}
	signedState, err := a.signDesiredState(state)
	if err != nil {
		return shared.Operation{}, false, err
	}

	op := shared.Operation{
		ID:               ID(),
		ServerID:         serverID,
		Kind:             "health.scan",
		Status:           "queued",
		Revision:         server.Revision,
		EnrollGeneration: server.EnrollGeneration,
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	if err := a.Store.PutOperation(op, signedState); err != nil {
		return shared.Operation{}, false, err
	}
	a.Store.AuditWithIP("health.scan", serverID, fmt.Sprintf("%s queued", server.Name), ip)
	release()
	// Prefetch stale version data in the background after releasing the server lock
	// so queueing never blocks and /agent/health evaluation never touches the network.
	a.maybePrefetchVersionData()
	return op, false, nil
}

// serverHealthScan handles POST /api/servers/{id}/health/scan.
func (a *App) serverHealthScan(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !validServerID(id) || !a.serverExists(id) {
		errorJSON(w, 404, "服务器不存在")
		return
	}
	a.ExpireStuckHealthScans()
	op, existed, err := a.queueHealthScan(id, a.clientIP(r))
	if err != nil {
		var offline *healthOfflineError
		if errors.As(err, &offline) {
			errorJSON(w, http.StatusBadRequest, err.Error())
			return
		}
		errorJSON(w, http.StatusConflict, err.Error())
		return
	}
	status := http.StatusAccepted
	if existed {
		status = http.StatusOK
	}
	writeJSON(w, status, op)
}

// healthOverview handles GET /api/health.
func (a *App) healthOverview(w http.ResponseWriter, r *http.Request) {
	now := a.healthClockNow()
	if err := a.Store.SyncHealthScanQueue(now); err != nil {
		log.Printf("health sync scan queue: %v", err)
	}
	servers, err := a.Store.Servers()
	if err != nil {
		errorJSON(w, 500, err.Error())
		return
	}
	reports, err := a.Store.LoadAllHealthReportMeta()
	if err != nil {
		errorJSON(w, 500, err.Error())
		return
	}
	resultsByServer, err := a.Store.LoadAllHealthResults()
	if err != nil {
		errorJSON(w, 500, err.Error())
		return
	}
	ignoresByServer, err := a.Store.LoadAllHealthIgnores()
	if err != nil {
		errorJSON(w, 500, err.Error())
		return
	}
	activeScans, err := a.Store.AllActiveHealthScanOps()
	if err != nil {
		log.Printf("health load active scans: %v", err)
		activeScans = nil
	}
	queuedScans, err := a.Store.ActiveQueuedHealthServers()
	if err != nil {
		log.Printf("health load queued scans: %v", err)
		queuedScans = nil
	}

	serverNames := make(map[string]string, len(servers))
	out := make([]shared.ServerHealthSummary, 0, len(servers))
	for _, srv := range servers {
		serverNames[srv.ID] = srv.Name
		supported, unsupportedReason := healthSupportCheck(srv)
		active := activeScans[srv.ID]
		if active == nil {
			if q, ok := queuedScans[srv.ID]; ok {
				active = &shared.HealthScanRef{
					ID:        q.BatchID,
					Status:    "queued",
					CreatedAt: q.CreatedAt,
					UpdatedAt: q.UpdatedAt,
				}
			}
		}
		item := shared.ServerHealthSummary{
			ServerID:          srv.ID,
			Supported:         supported,
			UnsupportedReason: unsupportedReason,
			ActiveScan:        active,
		}
		rep, hasRep := reports[srv.ID]
		checks := applyHealthIgnores(resultsByServer[srv.ID], ignoresByServer[srv.ID], now, srv.EnrollGeneration)
		if !hasRep {
			if supported {
				item.Grade = shared.HealthGradeUnscanned
			} else {
				item.Grade = shared.HealthGradeUnsupported
			}
			out = append(out, item)
			continue
		}
		t := rep.ScannedAt
		item.ScannedAt = &t
		item.AgentVersion = rep.AgentVersion
		if isHealthReportStaleAfterReenroll(srv, rep.EnrollGeneration) {
			item.StaleAfterReenroll = true
			if supported {
				item.Grade = shared.HealthGradeUnscanned
			} else {
				item.Grade = shared.HealthGradeUnsupported
			}
			item.IncompleteReason = "服务器已重新接入，当前仅保留重接入前的历史体检记录，请重新体检"
			out = append(out, item)
			continue
		}
		grade, counts, incompleteReason := computeHealthGrade(checks)
		item.Grade = grade
		item.Counts = counts
		item.IncompleteReason = incompleteReason
		item.RebootSummary = buildOverviewRebootSummary(checks)
		out = append(out, item)
	}

	batch, err := a.Store.LatestIncompleteHealthBatch(serverNames)
	if err != nil {
		log.Printf("health load latest batch: %v", err)
	}
	writeJSON(w, 200, shared.HealthOverviewResponse{
		Servers: out,
		Batch:   batch,
	})
}

func (a *App) buildServerHealthReport(server shared.Server) (shared.ServerHealthReport, error) {
	id := server.ID
	now := a.healthClockNow()
	supported, unsupportedReason := healthSupportCheck(server)
	rep, err := a.Store.LoadHealthReport(id)
	if err != nil {
		return shared.ServerHealthReport{}, err
	}
	checks, err := a.Store.LoadHealthResults(id)
	if err != nil {
		return shared.ServerHealthReport{}, err
	}
	ignores, err := a.Store.LoadHealthIgnores(id)
	if err != nil {
		return shared.ServerHealthReport{}, err
	}
	// Backfill structured NewLoginUsers on legacy stored results so pre-Phase-C
	// reports still expose per-row baseline confirmation buttons before rescan,
	// and refresh patch.security / patch.reboot remediations & readiness so older
	// reports never keep showing unsafe dist-upgrade commands before the next scan.
	if rep != nil {
		a.refreshPanelHostIPsCache()
		isPanelHost := a.isPanelHostServer(server, &rep.Facts)
		for i := range checks {
			switch checks[i].ID {
			case "acct.new_login_user":
				if checks[i].Status == shared.HealthStatusFail && len(checks[i].NewLoginUsers) == 0 {
					if baseline, berr := a.Store.LoadHealthBaselines(id, shared.HealthBaselineLoginUser); berr == nil {
						for _, u := range extractLoginUserFindings(rep.Facts) {
							if !baseline[u.Name] {
								checks[i].NewLoginUsers = append(checks[i].NewLoginUsers, u)
							}
						}
					}
				}
			case "patch.security":
				if checks[i].Status == shared.HealthStatusFail {
					total := checks[i].PackagesTotal
					if total < len(checks[i].Packages) {
						total = len(checks[i].Packages)
					}
					var allUpdates []shared.HealthPackageUpdate
					totalUpdates := 0
					updatesTruncated := true
					simOutputTruncated := false
					if rep.Facts.Patches != nil {
						allUpdates = rep.Facts.Patches.Updates
						totalUpdates = rep.Facts.Patches.TotalUpdates
						updatesTruncated = rep.Facts.Patches.UpdatesTruncated
						simOutputTruncated = rep.Facts.Patches.SimulateOutputTruncated
					}
					rem, sshWarn := buildPatchSecurityRemediation(checks[i].Packages, total, allUpdates, totalUpdates, updatesTruncated, simOutputTruncated)
					checks[i].Remediation = rem
					if sshWarn {
						checks[i].SSHWarning = true
					}
				}
			case "patch.reboot":
				if checks[i].Status == shared.HealthStatusFail {
					if checks[i].RebootReadiness == nil || (rep.Facts.Patches != nil && hasAnyReadinessSignal(rep.Facts.Patches.Readiness)) {
						checks[i].RebootReadiness = evalRebootReadiness(rep.Facts, healthEvalContext{
							Server:      server,
							Now:         now,
							IsPanelHost: isPanelHost,
						})
					}
					checks[i].Remediation = buildPatchRebootRemediationForReadiness(checks[i].RebootReadiness, rep.Facts)
				}
			}
		}
	}
	checks = applyHealthIgnores(checks, ignores, now, server.EnrollGeneration)

	var activeRef *shared.HealthScanRef
	if op, err := a.Store.ActiveHealthScanOp(id); err == nil && op != nil {
		activeRef = &shared.HealthScanRef{
			ID:        op.ID,
			Status:    op.Status,
			Error:     op.Error,
			CreatedAt: op.CreatedAt,
			UpdatedAt: op.UpdatedAt,
		}
	} else if qMap, err := a.Store.ActiveQueuedHealthServers(); err == nil {
		if q, ok := qMap[id]; ok {
			activeRef = &shared.HealthScanRef{
				ID:        q.BatchID,
				Status:    "queued",
				CreatedAt: q.CreatedAt,
				UpdatedAt: q.UpdatedAt,
			}
		}
	}
	var lastFailed *shared.HealthScanRef
	if lf, err := a.Store.LastFailedHealthScanOp(id); err == nil {
		lastFailed = lf
	}

	out := shared.ServerHealthReport{
		ServerID:          id,
		Supported:         supported,
		UnsupportedReason: unsupportedReason,
		MinAgentVersion:   shared.HealthMinAgentVersion,
		Checks:            checks,
		ActiveScan:        activeRef,
		LastFailedScan:    lastFailed,
	}
	if out.Checks == nil {
		out.Checks = []shared.HealthCheckResult{}
	}
	if rep == nil {
		if supported {
			out.Grade = shared.HealthGradeUnscanned
		} else {
			out.Grade = shared.HealthGradeUnsupported
		}
		return out, nil
	}

	snap := a.loadVersionDataSnapshot()
	t := rep.ScannedAt
	out.ScannedAt = &t
	out.AgentVersion = rep.AgentVersion
	out.OSFamily = rep.Facts.OSFamily
	out.OSPretty = rep.Facts.OSPretty
	out.Errors = rep.Errors
	out.ReportVersion = computeHealthReportVersion(rep, checks)
	out.SoftwareVersions = buildServerSoftwareVersions(server, &rep.Facts, a.releaseVersion, snap, now)
	out.VersionDataStale, out.VersionDataUpdatedAt = snap.stalenessForProducts(consultedVersionProducts(server, &rep.Facts), now)
	if rep.Facts.Docker != nil && rep.Facts.Docker.DockerPresent && len(rep.Facts.Docker.Containers) > 0 {
		healthCfg, cfgErr := a.Store.loadHealthSettings()
		if cfgErr != nil {
			healthCfg = defaultHealthSettings()
		}
		if !a.trivyConfigured() {
			out.ImageScanDisabledReason = imageScanNotDeployedSummary
		} else if !healthCfg.ImageScanEnabled {
			out.ImageScanDisabledReason = imageScanDisabledSummary
		} else {
			imageScans, scanErr := a.Store.LoadImageScansByKeys(collectImageScanKeysForFacts(rep.Facts))
			if scanErr == nil {
				evalItems, pendingCount := resolveServerImageContainerScans(rep.Facts, healthEvalContext{
					Server:           server,
					Now:              now,
					TrivyConfigured:  true,
					ImageScanEnabled: true,
					ImageScans:       imageScans,
				})
				views := make([]shared.HealthImageContainerScan, 0, len(evalItems))
				var latestDB time.Time
				for _, it := range evalItems {
					views = append(views, it.View)
					if it.View.DBUpdatedAt != nil && it.View.DBUpdatedAt.After(latestDB) {
						latestDB = *it.View.DBUpdatedAt
					}
				}
				if latestDB.IsZero() {
					latestDB = readTrivyDBUpdatedAt(a.effectiveTrivyCacheDir())
				}
				out.ImageScans = views
				if !isHealthReportStaleAfterReenroll(server, rep.EnrollGeneration) {
					out.ImageScanPendingCount = pendingCount
				}
				if !latestDB.IsZero() {
					dt := latestDB.UTC()
					out.ImageScanDBUpdatedAt = &dt
					if now.UTC().Sub(dt) > imageScanDBStaleAge {
						out.ImageScanDBStale = true
					}
				}
			}
		}
	}
	if isHealthReportStaleAfterReenroll(server, rep.EnrollGeneration) {
		out.StaleAfterReenroll = true
		if supported {
			out.Grade = shared.HealthGradeUnscanned
		} else {
			out.Grade = shared.HealthGradeUnsupported
		}
		out.IncompleteReason = "服务器已重新接入，下方为重接入前的历史体检记录；请先执行一次新的体检，并复核已忽略的检查项"
		return out, nil
	}
	grade, counts, incompleteReason := computeHealthGrade(checks)
	out.Grade = grade
	out.Counts = counts
	out.IncompleteReason = incompleteReason
	return out, nil
}

// serverHealthDetail handles GET /api/servers/{id}/health.
func (a *App) serverHealthDetail(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	server, err := a.Store.Server(id)
	if err != nil {
		errorJSON(w, 404, "服务器不存在")
		return
	}
	report, err := a.buildServerHealthReport(server)
	if err != nil {
		errorJSON(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, report)
}

type healthEvalSaveOpts struct {
	Server               shared.Server
	ScannedAt            time.Time
	AgentVersion         string
	Facts                shared.HealthFacts
	Now                  time.Time
	AllowInitBaselines   bool
	AllowPruneBaseline   bool
	MissingScanIsPending bool
}

// evaluateAndSaveHealth runs panel health rules against facts, preserves
// first_failed_at, optionally initializes or prunes baselines (only on real
// agent uploads), saves report + results atomically, and writes audit entries.
// Caller must hold a.lockServer(opts.Server.ID).
func (a *App) evaluateAndSaveHealth(opts healthEvalSaveOpts) ([]shared.HealthCheckResult, error) {
	server := opts.Server
	serverID := server.ID
	now := opts.Now.UTC()
	if now.IsZero() {
		now = a.healthClockNow()
	}
	scannedAt := opts.ScannedAt.UTC()
	if scannedAt.IsZero() {
		scannedAt = now
	}

	// Reuse existing IDS 24h SSH fail stats and configured brute-force threshold.
	_, sshFails24h, sshUniqueIPs24h, err := a.Store.ServerIDSTopFailIPs24h(serverID, now, 1)
	if err != nil {
		log.Printf("health load ids 24h fails %s: %v", serverID, err)
	}
	tgStored, err := a.Store.loadStoredTelegramSettings()
	if err != nil {
		log.Printf("health load telegram settings: %v", err)
		tgStored = defaultStoredTelegramSettings()
	}
	bruteThreshold := idsBruteForceThreshold(tgStored.Events.HostSecurity)

	healthCfg, err := a.Store.loadHealthSettings()
	if err != nil {
		log.Printf("health load health settings: %v", err)
		healthCfg = defaultHealthSettings()
	}

	prevReport, err := a.Store.LoadHealthReport(serverID)
	if err != nil {
		return nil, err
	}
	prevResults, err := a.Store.LoadHealthResults(serverID)
	if err != nil {
		return nil, err
	}
	loginBaseline, err := a.Store.LoadHealthBaselines(serverID, shared.HealthBaselineLoginUser)
	if err != nil {
		return nil, err
	}
	loginBaselineInitialized, err := a.Store.LoadHealthBaselineState(serverID, shared.HealthBaselineLoginUser)
	if err != nil {
		return nil, err
	}
	sshKeyBaseline, err := a.Store.LoadHealthBaselines(serverID, shared.HealthBaselineSSHKey)
	if err != nil {
		return nil, err
	}
	sshKeyBaselineInitialized, err := a.Store.LoadHealthBaselineState(serverID, shared.HealthBaselineSSHKey)
	if err != nil {
		return nil, err
	}

	// Read cached/built-in version data and image scans strictly offline (never initiate network I/O here).
	versionSnap := a.loadVersionDataSnapshot()
	var imageScans map[imageScanKey]storedImageScan
	if a.trivyConfigured() && healthCfg.ImageScanEnabled {
		if loadedScans, scanErr := a.Store.LoadImageScansByKeys(collectImageScanKeysForFacts(opts.Facts)); scanErr != nil {
			log.Printf("health load image scans %s: %v", serverID, scanErr)
		} else {
			imageScans = loadedScans
		}
	}

	evalCtx := healthEvalContext{
		Server:                    server,
		AgentVersion:              opts.AgentVersion,
		PanelReleaseVersion:       a.releaseVersion,
		Now:                       now,
		SSHFails24h:               sshFails24h,
		SSHUniqueIPs24h:           sshUniqueIPs24h,
		SSHBruteThreshold:         bruteThreshold,
		LoginUserBaseline:         loginBaseline,
		BaselineInitialized:       loginBaselineInitialized,
		SSHKeyBaseline:            sshKeyBaseline,
		SSHKeyBaselineInitialized: sshKeyBaselineInitialized,
		RiskyServicePorts:         buildRiskyServicePortMap(healthCfg.RiskyPorts),
		VersionData:               versionSnap,
		TrivyConfigured:           a.trivyConfigured(),
		ImageScanEnabled:          healthCfg.ImageScanEnabled,
		ImageScans:                imageScans,
		ImageScanPendingOnExpired: opts.AllowInitBaselines,
		MissingScanIsPending:      opts.MissingScanIsPending,
		IsPanelHost:               a.isPanelHostServer(server, &opts.Facts),
	}
	results, currentLoginUsers, currentSSHKeys := evaluateHealthChecks(opts.Facts, evalCtx)

	// Preserve first_failed_at for checks that were already failing.
	prevByID := make(map[string]shared.HealthCheckResult, len(prevResults))
	for _, r := range prevResults {
		prevByID[r.ID] = r
	}
	for i := range results {
		if results[i].Status == shared.HealthStatusFail {
			if prev, ok := prevByID[results[i].ID]; ok && prev.Status == shared.HealthStatusFail && prev.FirstFailedAt != nil && !prev.FirstFailedAt.IsZero() {
				t := *prev.FirstFailedAt
				results[i].FirstFailedAt = &t
			} else {
				t := scannedAt
				results[i].FirstFailedAt = &t
			}
		} else {
			results[i].FirstFailedAt = nil
		}
	}

	loginAuditComplete := opts.Facts.Accounts != nil && opts.Facts.Accounts.PasswdRead && opts.Facts.Errors["passwd"] == "" && !opts.Facts.Accounts.PasswdTruncated
	sshKeyAuditComplete := sshKeyAuditIsComplete(opts.Facts)

	var initBaselines []healthBaselineInit
	if opts.AllowInitBaselines {
		if !loginBaselineInitialized && loginAuditComplete {
			initBaselines = append(initBaselines, healthBaselineInit{
				Kind:   shared.HealthBaselineLoginUser,
				Values: currentLoginUsers,
			})
		}
		if !sshKeyBaselineInitialized && sshKeyAuditComplete {
			initBaselines = append(initBaselines, healthBaselineInit{
				Kind:   shared.HealthBaselineSSHKey,
				Values: currentSSHKeys,
			})
		}
	}

	var pruneBaselines []healthBaselinePrune
	if opts.AllowPruneBaseline {
		if loginBaselineInitialized && loginAuditComplete {
			if pruned := computePrunedBaselineValues(loginBaseline, currentLoginUsers); len(pruned) > 0 {
				pruneBaselines = append(pruneBaselines, healthBaselinePrune{
					Kind:   shared.HealthBaselineLoginUser,
					Values: pruned,
				})
			}
		}
		if sshKeyBaselineInitialized && sshKeyAuditComplete {
			if pruned := computePrunedBaselineValues(sshKeyBaseline, currentSSHKeys); len(pruned) > 0 {
				pruneBaselines = append(pruneBaselines, healthBaselinePrune{
					Kind:   shared.HealthBaselineSSHKey,
					Values: pruned,
				})
			}
		}
	}

	if err := a.Store.SaveHealthEvaluation(serverID, scannedAt, opts.AgentVersion, opts.Facts, results, initBaselines, pruneBaselines, server.EnrollGeneration); err != nil {
		return nil, err
	}

	for _, p := range pruneBaselines {
		a.Store.Audit("health.baseline.prune", serverID, fmt.Sprintf(
			"%s 清理已消失的 %s 基线（%s）",
			server.Name, p.Kind, formatBaselineValuesPreview(p.Values),
		))
	}

	// Write an audit record whenever evaluation results change (including first scan).
	if auditDetail, changed := diffHealthAudit(server.Name, prevReport != nil, prevResults, results); changed {
		a.Store.Audit("health.evaluate", serverID, auditDetail)
	}
	return results, nil
}

// agentHealth handles POST /agent/health (signed, capped at 256 KiB).
func (a *App) agentHealth(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Agent-Signature") == "" {
		errorJSON(w, 401, "agent signature required")
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, shared.MaxHealthReportBytes+1))
	if err != nil {
		errorJSON(w, 400, "cannot read request body")
		return
	}
	if len(raw) > shared.MaxHealthReportBytes {
		errorJSON(w, http.StatusRequestEntityTooLarge, "health report exceeds 256 KB limit")
		return
	}
	var in shared.HealthScanUpload
	if err := json.NewDecoder(bytes.NewReader(raw)).Decode(&in); err != nil {
		errorJSON(w, 400, "invalid JSON: "+err.Error())
		return
	}
	if strings.TrimSpace(in.JobID) == "" {
		errorJSON(w, 400, "jobId is required")
		return
	}

	if in.Facts.Patches != nil && in.Facts.Patches.Readiness != nil {
		a.refreshPanelHostIPsCache()
	}

	serverID := r.Header.Get("X-Server-ID")
	unlock := a.lockServer(serverID)
	refillQueue := false
	var enqueueContainers []shared.HealthDockerContainer
	var enqueueAt time.Time
	defer func() {
		unlock()
		if len(enqueueContainers) > 0 {
			a.enqueueServerContainerImageScans(enqueueContainers, enqueueAt)
		}
		if refillQueue {
			a.ProcessHealthScanQueue()
		}
	}()

	server, err := a.Store.Server(serverID)
	if err != nil {
		errorJSON(w, 404, "服务器不存在")
		return
	}
	if server.Status == "revoked" {
		errorJSON(w, http.StatusGone, "agent credential revoked; stop contacting this panel")
		return
	}
	if shared.NoAgentManaged(server) {
		errorJSON(w, 403, "该服务器不接收在线上报")
		return
	}
	// Re-verify the active agent credential under the per-server lock so an
	// upload already in flight during re-enrollment cannot land under the new generation.
	var currentHash string
	if err := a.Store.DB.QueryRow(`SELECT agent_hash FROM mui_servers WHERE id=$1`, serverID).Scan(&currentHash); err != nil || !hmac.Equal([]byte(currentHash), []byte(Hash(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")))) {
		errorJSON(w, 401, "agent authentication failed")
		return
	}

	op, err := a.Store.Operation(in.JobID)
	if err != nil || op.ServerID != serverID || op.Kind != "health.scan" {
		errorJSON(w, 404, "health scan job not found")
		return
	}
	if op.EnrollGeneration != server.EnrollGeneration {
		errorJSON(w, http.StatusConflict, "health scan job belongs to a previous enrollment")
		return
	}
	if op.FencingToken != "" && in.FencingToken != op.FencingToken {
		errorJSON(w, 409, "fencing token mismatch")
		return
	}
	if op.Status == "success" {
		writeJSON(w, 200, map[string]bool{"ok": true})
		return
	}
	if op.Status == "failed" || op.Status == "superseded" {
		errorJSON(w, http.StatusConflict, "health scan job already finished")
		return
	}
	if op.Status != "running" {
		errorJSON(w, http.StatusConflict, "health scan job is not running")
		return
	}

	sanitizeIncomingHealthFacts(&in.Facts)

	now := a.healthClockNow()
	scannedAt := in.ScannedAt.UTC()
	if scannedAt.IsZero() || scannedAt.After(now.Add(10*time.Minute)) || scannedAt.Before(now.Add(-24*time.Hour)) {
		scannedAt = now
	}
	agentVer := shared.SanitizeHealthField(in.AgentVersion, 32)
	if agentVer == "" {
		agentVer = server.AgentVersion
	}

	if _, err := a.evaluateAndSaveHealth(healthEvalSaveOpts{
		Server:               server,
		ScannedAt:            scannedAt,
		AgentVersion:         agentVer,
		Facts:                in.Facts,
		Now:                  now,
		AllowInitBaselines:   true,
		AllowPruneBaseline:   true,
		MissingScanIsPending: true,
	}); err != nil {
		errorJSON(w, 500, err.Error())
		return
	}
	if err := a.Store.FinishJob(in.JobID, "success", ""); err != nil {
		errorJSON(w, 500, err.Error())
		return
	}
	if in.Facts.Docker != nil && in.Facts.Docker.DockerPresent && len(in.Facts.Docker.Containers) > 0 {
		enqueueContainers = in.Facts.Docker.Containers
		enqueueAt = now
	}
	refillQueue = true
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func sanitizeIncomingHealthFacts(f *shared.HealthFacts) {
	f.OSFamily = shared.SanitizeHealthField(f.OSFamily, 32)
	f.OSID = shared.SanitizeHealthField(f.OSID, 32)
	f.OSVersion = shared.SanitizeHealthField(f.OSVersion, 32)
	f.OSPretty = shared.SanitizeHealthField(f.OSPretty, 96)
	f.InitSystem = shared.SanitizeHealthField(f.InitSystem, 32)
	if f.SSH != nil && f.SSH.Keys != nil {
		kf := f.SSH.Keys
		if len(kf.AuthorizedKeysFiles) > 16 {
			kf.AuthorizedKeysFiles = kf.AuthorizedKeysFiles[:16]
		}
		for i := range kf.AuthorizedKeysFiles {
			kf.AuthorizedKeysFiles[i] = shared.SanitizeHealthField(kf.AuthorizedKeysFiles[i], 256)
		}
		if len(kf.Keys) > 500 {
			if kf.TotalKeys < len(kf.Keys) {
				kf.TotalKeys = len(kf.Keys)
			}
			kf.Keys = kf.Keys[:500]
			kf.Truncated = true
		}
		if kf.TotalKeys < len(kf.Keys) {
			kf.TotalKeys = len(kf.Keys)
		}
		for i := range kf.Keys {
			k := &kf.Keys[i]
			k.User = shared.SanitizeHealthField(k.User, 64)
			k.Type = shared.SanitizeHealthField(k.Type, 64)
			k.Fingerprint = shared.SanitizeHealthField(k.Fingerprint, 128)
			k.Comment = shared.SanitizeHealthField(k.Comment, 64)
			if len(k.Options) > 16 {
				k.Options = k.Options[:16]
			}
			for j := range k.Options {
				k.Options[j] = shared.SanitizeHealthField(k.Options[j], 32)
			}
		}
		if len(kf.IncompleteFiles) > 50 {
			kf.IncompleteFiles = kf.IncompleteFiles[:50]
			kf.IncompleteFilesTruncated = true
		}
		for i := range kf.IncompleteFiles {
			item := &kf.IncompleteFiles[i]
			item.User = shared.SanitizeHealthField(item.User, 64)
			item.Path = shared.SanitizeHealthField(item.Path, 256)
			switch item.Reason {
			case shared.SSHKeyFileIssueOversized:
				if item.Size < 0 {
					item.Size = 0
				}
				item.Error = ""
			case shared.SSHKeyFileIssueNotRegular:
				item.Size = 0
				item.Error = ""
			default:
				item.Reason = shared.SSHKeyFileIssueReadError
				item.Size = 0
				item.Error = shared.SanitizeHealthField(item.Error, 64)
			}
		}
	}
	if f.Patches != nil {
		pf := f.Patches
		pf.PackageManager = shared.SanitizeHealthField(pf.PackageManager, 16)
		pf.LockDetail = shared.SanitizeHealthField(pf.LockDetail, 128)
		pf.IndexRefreshError = shared.SanitizeHealthField(pf.IndexRefreshError, 240)
		if len(pf.Updates) > 500 {
			pf.Updates = pf.Updates[:500]
			pf.UpdatesTruncated = true
		}
		for i := range pf.Updates {
			u := &pf.Updates[i]
			u.Name = shared.SanitizeHealthField(u.Name, 128)
			u.Current = shared.SanitizeHealthField(u.Current, 96)
			u.Candidate = shared.SanitizeHealthField(u.Candidate, 96)
			u.Critical = false // Authoritative critical-package judgment happens on the panel.
		}
		if len(pf.RebootRequiredPkgs) > 50 {
			pf.RebootRequiredPkgs = pf.RebootRequiredPkgs[:50]
		}
		for i := range pf.RebootRequiredPkgs {
			pf.RebootRequiredPkgs[i] = shared.SanitizeHealthField(pf.RebootRequiredPkgs[i], 128)
		}
		pf.RunningKernel = shared.SanitizeHealthField(pf.RunningKernel, 96)
		pf.LatestInstalledKernel = shared.SanitizeHealthField(pf.LatestInstalledKernel, 96)
		pf.APTPeriodicUnattendedUpgrade = shared.SanitizeHealthField(pf.APTPeriodicUnattendedUpgrade, 32)
		pf.APTDailyUpgradeTimerState = shared.SanitizeHealthField(pf.APTDailyUpgradeTimerState, 32)
		sanitizeRebootReadinessFacts(pf.Readiness)
	}
	if f.Accounts != nil {
		if len(f.Accounts.Users) > 500 {
			f.Accounts.Users = f.Accounts.Users[:500]
			f.Accounts.PasswdTruncated = true
		}
		for i := range f.Accounts.Users {
			u := &f.Accounts.Users[i]
			u.Name = shared.SanitizeHealthField(u.Name, 64)
			u.Shell = shared.SanitizeHealthField(u.Shell, 128)
			if u.Name != "root" {
				u.IsRoot = false
			}
		}
		if len(f.Accounts.EmptyPasswordUsers) > 200 {
			f.Accounts.EmptyPasswordUsers = f.Accounts.EmptyPasswordUsers[:200]
		}
		for i := range f.Accounts.EmptyPasswordUsers {
			f.Accounts.EmptyPasswordUsers[i] = shared.SanitizeHealthField(f.Accounts.EmptyPasswordUsers[i], 64)
		}
		if len(f.Accounts.SudoNoPasswd) > 100 {
			f.Accounts.SudoNoPasswd = f.Accounts.SudoNoPasswd[:100]
			f.Accounts.SudoNoPasswdTruncated = true
		}
		for i := range f.Accounts.SudoNoPasswd {
			f.Accounts.SudoNoPasswd[i].File = shared.SanitizeHealthField(f.Accounts.SudoNoPasswd[i].File, 128)
			f.Accounts.SudoNoPasswd[i].Line = shared.SanitizeHealthField(f.Accounts.SudoNoPasswd[i].Line, 200)
		}
	}
	if f.Exposure != nil {
		f.Exposure.UFWStatus = shared.SanitizeHealthField(f.Exposure.UFWStatus, 32)
		f.Exposure.UFWDefaultIncoming = shared.SanitizeHealthField(f.Exposure.UFWDefaultIncoming, 32)
		f.Exposure.UFWDefaultOutgoing = shared.SanitizeHealthField(f.Exposure.UFWDefaultOutgoing, 32)
		f.Exposure.UFWDefaultRouted = shared.SanitizeHealthField(f.Exposure.UFWDefaultRouted, 32)
		if len(f.Exposure.UFWRules) > 300 {
			f.Exposure.UFWRules = f.Exposure.UFWRules[:300]
			f.Exposure.UFWRulesTruncated = true
		}
		for i := range f.Exposure.UFWRules {
			f.Exposure.UFWRules[i].To = shared.SanitizeHealthField(f.Exposure.UFWRules[i].To, 96)
			f.Exposure.UFWRules[i].ToAddr = shared.SanitizeHealthField(f.Exposure.UFWRules[i].ToAddr, 64)
			f.Exposure.UFWRules[i].InInterface = shared.SanitizeHealthField(f.Exposure.UFWRules[i].InInterface, 32)
			f.Exposure.UFWRules[i].From = shared.SanitizeHealthField(f.Exposure.UFWRules[i].From, 96)
			f.Exposure.UFWRules[i].App = shared.SanitizeHealthField(f.Exposure.UFWRules[i].App, 64)
			if f.Exposure.UFWRules[i].RuleNumber < 0 {
				f.Exposure.UFWRules[i].RuleNumber = 0
			}
		}
		if f.Exposure.UFWUnparsedRules < 0 {
			f.Exposure.UFWUnparsedRules = 0
		}
		if len(f.Exposure.Listeners) > 256 {
			f.Exposure.Listeners = f.Exposure.Listeners[:256]
			f.Exposure.ListenersTruncated = true
		}
		for i := range f.Exposure.Listeners {
			f.Exposure.Listeners[i].Address = shared.SanitizeHealthField(f.Exposure.Listeners[i].Address, 64)
			f.Exposure.Listeners[i].Process = shared.SanitizeHealthField(f.Exposure.Listeners[i].Process, 64)
		}
	}
	if f.System != nil {
		f.System.TimeSyncMethod = shared.SanitizeHealthField(f.System.TimeSyncMethod, 32)
		f.System.NTPService = shared.SanitizeHealthField(f.System.NTPService, 64)
		f.System.TimeDetail = shared.SanitizeHealthField(f.System.TimeDetail, 200)
	}
	if f.Apps != nil {
		f.Apps.ForwardVersion = shared.SanitizeHealthField(f.Apps.ForwardVersion, 32)
		if len(f.Apps.Packages) > 64 {
			f.Apps.Packages = f.Apps.Packages[:64]
		}
		for i := range f.Apps.Packages {
			p := &f.Apps.Packages[i]
			p.Name = shared.SanitizeHealthField(p.Name, 128)
			p.Version = shared.SanitizeHealthField(p.Version, 96)
			p.Candidate = shared.SanitizeHealthField(p.Candidate, 96)
			switch p.Origin {
			case shared.PackageOriginDistro, shared.PackageOriginThirdParty:
			default:
				p.Origin = ""
			}
			if p.Origin == shared.PackageOriginThirdParty {
				p.CandidateSecurity = false
			}
		}
		if len(f.Apps.Listeners) > 50 {
			f.Apps.Listeners = f.Apps.Listeners[:50]
			f.Apps.ListenersTruncated = true
		}
		for i := range f.Apps.Listeners {
			l := &f.Apps.Listeners[i]
			l.Path = shared.SanitizeHealthField(l.Path, 256)
			l.Process = shared.SanitizeHealthField(l.Process, 64)
			l.Package = shared.SanitizeHealthField(l.Package, 128)
			switch l.Owner {
			case shared.ListenerOwnerPackage, shared.ListenerOwnerContainer, shared.ListenerOwnerPanel, shared.ListenerOwnerNone, shared.ListenerOwnerUnknown:
			default:
				l.Owner = shared.ListenerOwnerUnknown
			}
			if l.Owner != shared.ListenerOwnerPackage {
				l.Package = ""
			}
			if len(l.Ports) > 32 {
				l.Ports = l.Ports[:32]
			}
		}
		if len(f.Apps.RedisProbes) > 10 {
			f.Apps.RedisProbes = f.Apps.RedisProbes[:10]
		}
		sanitizeRedisResult := func(v string) string {
			switch v {
			case shared.RedisAuthNone, shared.RedisAuthProtected, shared.RedisAuthRequired, shared.RedisAuthUnknown:
				return v
			default:
				return shared.RedisAuthUnknown
			}
		}
		for i := range f.Apps.RedisProbes {
			rp := &f.Apps.RedisProbes[i]
			rp.ConnectAddr = shared.SanitizeHealthField(rp.ConnectAddr, 64)
			rp.ListenAddr = shared.SanitizeHealthField(rp.ListenAddr, 64)
			rp.ExternalAddr = shared.SanitizeHealthField(rp.ExternalAddr, 64)
			rp.ContainerName = shared.SanitizeHealthField(rp.ContainerName, 128)
			if rp.LoopbackResult != "" || rp.ExternalResult != "" {
				if rp.LoopbackResult != "" {
					rp.LoopbackResult = sanitizeRedisResult(rp.LoopbackResult)
				}
				if rp.ExternalResult != "" {
					rp.ExternalResult = sanitizeRedisResult(rp.ExternalResult)
				}
				if rp.Result != "" {
					rp.Result = sanitizeRedisResult(rp.Result)
				}
			} else {
				rp.Result = sanitizeRedisResult(rp.Result)
			}
		}
	}
	if f.Docker != nil {
		f.Docker.Version = shared.SanitizeHealthField(f.Docker.Version, 64)
		if len(f.Docker.Containers) > 100 {
			if f.Docker.TotalContainers < len(f.Docker.Containers) {
				f.Docker.TotalContainers = len(f.Docker.Containers)
			}
			f.Docker.Containers = f.Docker.Containers[:100]
			f.Docker.ContainersTruncated = true
		}
		if f.Docker.TotalContainers < len(f.Docker.Containers) {
			f.Docker.TotalContainers = len(f.Docker.Containers)
		}
		for i := range f.Docker.Containers {
			c := &f.Docker.Containers[i]
			c.ID = shared.SanitizeHealthField(c.ID, 64)
			c.Name = shared.SanitizeHealthField(c.Name, 128)
			c.Image = shared.SanitizeHealthField(c.Image, 256)
			c.ImageID = shared.SanitizeHealthField(c.ImageID, 128)
			c.ImageOS = shared.SanitizeHealthField(c.ImageOS, 32)
			c.ImageArch = shared.SanitizeHealthField(c.ImageArch, 32)
			c.ImageVariant = shared.SanitizeHealthField(c.ImageVariant, 32)
			switch strings.ToLower(strings.TrimSpace(c.ImageStore)) {
			case "containerd":
				c.ImageStore = "containerd"
			case "classic":
				c.ImageStore = "classic"
			default:
				c.ImageStore = ""
			}
			if c.ImageStore == "containerd" {
				switch strings.ToLower(strings.TrimSpace(c.ImageSource)) {
				case "pull":
					c.ImageSource = "pull"
				case "build":
					c.ImageSource = "build"
				case "unknown":
					c.ImageSource = "unknown"
				default:
					c.ImageSource = ""
				}
				if len(c.ImagePullRepos) > 5 {
					c.ImagePullRepos = c.ImagePullRepos[:5]
				}
				cleanPull := make([]string, 0, len(c.ImagePullRepos))
				for _, repo := range c.ImagePullRepos {
					if cr := shared.SanitizeHealthField(repo, 256); cr != "" {
						cleanPull = append(cleanPull, cr)
					}
				}
				if len(cleanPull) > 0 {
					c.ImagePullRepos = cleanPull
				} else {
					c.ImagePullRepos = nil
				}
			} else {
				c.ImageSource = ""
				c.ImagePullRepos = nil
			}
			c.NetworkMode = shared.SanitizeHealthField(c.NetworkMode, 64)
			c.RestartPolicy = strings.ToLower(shared.SanitizeHealthField(c.RestartPolicy, 32))
			c.InspectError = shared.SanitizeHealthField(c.InspectError, 240)
			if len(c.RepoTags) > 5 {
				c.RepoTags = c.RepoTags[:5]
			}
			for j := range c.RepoTags {
				c.RepoTags[j] = shared.SanitizeHealthField(c.RepoTags[j], 256)
			}
			if len(c.RepoDigests) > 5 {
				c.RepoDigests = c.RepoDigests[:5]
			}
			for j := range c.RepoDigests {
				c.RepoDigests[j] = shared.SanitizeHealthField(c.RepoDigests[j], 256)
			}
			if len(c.Ports) > 64 {
				c.Ports = c.Ports[:64]
				c.PortsTruncated = true
			}
			for j := range c.Ports {
				c.Ports[j].HostIP = shared.SanitizeHealthField(c.Ports[j].HostIP, 64)
				c.Ports[j].Proto = strings.ToLower(shared.SanitizeHealthField(c.Ports[j].Proto, 8))
			}
			if len(c.Mounts) > 50 {
				c.Mounts = c.Mounts[:50]
				c.MountsTruncated = true
			}
			for j := range c.Mounts {
				c.Mounts[j].Source = shared.SanitizeHealthField(c.Mounts[j].Source, 256)
				c.Mounts[j].Destination = shared.SanitizeHealthField(c.Mounts[j].Destination, 256)
				c.Mounts[j].Type = shared.SanitizeHealthField(c.Mounts[j].Type, 32)
			}
			// Strictly drop any non-allowlisted environment variables on the panel as well.
			if len(c.VersionEnv) > 0 {
				cleanEnv := map[string]string{}
				for k, v := range c.VersionEnv {
					if !shared.IsAllowedDockerVersionEnv(k) {
						continue
					}
					if cv := shared.SanitizeHealthField(v, 32); cv != "" {
						cleanEnv[k] = cv
					}
				}
				if len(cleanEnv) > 0 {
					c.VersionEnv = cleanEnv
				} else {
					c.VersionEnv = nil
				}
			}
		}
		if fw := f.Docker.Firewall; fw != nil {
			fw.FirewallBackend = strings.ToLower(shared.SanitizeHealthField(fw.FirewallBackend, 32))
			fw.CmdlineFirewallBackend = strings.ToLower(shared.SanitizeHealthField(fw.CmdlineFirewallBackend, 32))
			sanitizeVariant := func(v string) string {
				switch strings.ToLower(strings.TrimSpace(v)) {
				case "nf_tables":
					return "nf_tables"
				case "legacy":
					return "legacy"
				default:
					return ""
				}
			}
			fw.IPTablesVariant4 = sanitizeVariant(fw.IPTablesVariant4)
			fw.IPTablesVariant6 = sanitizeVariant(fw.IPTablesVariant6)
			if len(fw.DNAT) > 512 {
				fw.DNAT = fw.DNAT[:512]
				fw.DNATTruncated = true
			}
			for i := range fw.DNAT {
				d := &fw.DNAT[i]
				d.Proto = strings.ToLower(shared.SanitizeHealthField(d.Proto, 16))
				d.HostIP = shared.SanitizeHealthField(d.HostIP, 64)
				d.ToAddr = shared.SanitizeHealthField(d.ToAddr, 64)
				d.InIfaceNegated = shared.SanitizeHealthField(d.InIfaceNegated, 32)
				if d.HostPort < 0 || d.HostPort > 65535 {
					d.HostPort = 0
				}
				if d.ToPort < 0 || d.ToPort > 65535 {
					d.ToPort = 0
				}
			}
			if len(fw.DockerUserRules) > 128 {
				fw.DockerUserRules = fw.DockerUserRules[:128]
				fw.DockerUserTruncated = true
			}
			for i := range fw.DockerUserRules {
				r := &fw.DockerUserRules[i]
				r.Raw = shared.SanitizeHealthField(r.Raw, 300)
				r.Target = shared.SanitizeHealthField(r.Target, 64)
				r.InIface = shared.SanitizeHealthField(r.InIface, 32)
				r.Source = shared.SanitizeHealthField(r.Source, 64)
				r.Proto = strings.ToLower(shared.SanitizeHealthField(r.Proto, 16))
				r.DPort = shared.SanitizeHealthField(r.DPort, 64)
			}
			if len(fw.Errors) > 0 {
				cleanFW := make(map[string]string, min(len(fw.Errors), 16))
				for k, v := range fw.Errors {
					if len(cleanFW) >= 16 {
						break
					}
					ck := shared.SanitizeHealthField(k, 32)
					cv := shared.SanitizeHealthField(v, 240)
					if ck != "" && cv != "" {
						cleanFW[ck] = cv
					}
				}
				fw.Errors = cleanFW
			}
		}
	}
	if len(f.Errors) > 0 {
		clean := make(map[string]string, len(f.Errors))
		for k, v := range f.Errors {
			ck := shared.SanitizeHealthField(k, 32)
			cv := shared.SanitizeHealthField(v, 240)
			if ck != "" && cv != "" {
				clean[ck] = cv
			}
		}
		f.Errors = clean
	}
}

func healthGradeLabel(grade string) string {
	switch grade {
	case shared.HealthGradeCritical:
		return "危险"
	case shared.HealthGradeHigh:
		return "需处理"
	case shared.HealthGradeMedium:
		return "注意"
	case shared.HealthGradeGood:
		return "良好"
	case shared.HealthGradeIncomplete:
		return "检查不完整"
	default:
		return grade
	}
}

func diffHealthAudit(serverName string, hadPrev bool, prevResults, nextResults []shared.HealthCheckResult) (string, bool) {
	nextGrade, nextCounts, _ := computeHealthGrade(nextResults)
	if !hadPrev {
		return fmt.Sprintf("%s 首次体检：%s（严重 %d · 高 %d · 中 %d · 低 %d · 未知 %d）",
			serverName, healthGradeLabel(nextGrade),
			nextCounts.Critical, nextCounts.High, nextCounts.Medium, nextCounts.Low, nextCounts.Unknown), true
	}
	prevGrade, _, _ := computeHealthGrade(prevResults)
	prevMap := make(map[string]shared.HealthCheckResult, len(prevResults))
	for _, r := range prevResults {
		prevMap[r.ID] = r
	}
	var changes []string
	for _, r := range nextResults {
		p, ok := prevMap[r.ID]
		if !ok {
			changes = append(changes, fmt.Sprintf("%s:+%s(%s)", r.ID, r.Status, r.Severity))
			continue
		}
		if p.Status != r.Status {
			changes = append(changes, fmt.Sprintf("%s:%s→%s", r.ID, p.Status, r.Status))
		} else if r.Status == shared.HealthStatusFail && p.Severity != r.Severity {
			changes = append(changes, fmt.Sprintf("%s:%s(%s)→%s(%s)", r.ID, p.Status, p.Severity, r.Status, r.Severity))
		}
	}
	if prevGrade == nextGrade && len(changes) == 0 {
		return "", false
	}
	if len(changes) > 6 {
		changes = append(changes[:6], fmt.Sprintf("等共 %d 项变化", len(changes)))
	}
	if prevGrade != nextGrade {
		return fmt.Sprintf("%s 体检等级变化：%s → %s（%s）",
			serverName, healthGradeLabel(prevGrade), healthGradeLabel(nextGrade), strings.Join(changes, ", ")), true
	}
	return fmt.Sprintf("%s 体检项变化（%s）：%s",
		serverName, healthGradeLabel(nextGrade), strings.Join(changes, ", ")), true
}
