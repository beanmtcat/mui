package server

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"mui/internal/shared"
)

const (
	maxHealthIgnoreReasonRunes = 200
	defaultHealthIgnoreDays    = 90
)

var allowedHealthIgnoreDays = []int{7, 30, 90, 180, 365}

type storedHealthIgnore struct {
	ServerID         string
	CheckID          string
	Reason           string
	Severity         string
	Until            time.Time
	CreatedBy        string
	CreatedAt        time.Time
	EnrollGeneration int64
}

func computeHealthIgnoreVersion(ig *storedHealthIgnore) string {
	if ig == nil {
		return ""
	}
	h := sha256.New()
	_, _ = h.Write([]byte(ig.CheckID))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(ig.Reason))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(ig.Severity))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(strconv.FormatInt(ig.Until.UTC().UnixMilli(), 10)))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(ig.CreatedBy))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(strconv.FormatInt(ig.CreatedAt.UTC().UnixMilli(), 10)))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(strconv.FormatInt(ig.EnrollGeneration, 10)))
	return hex.EncodeToString(h.Sum(nil)[:16])
}

func isKnownHealthCheckID(checkID string) bool {
	return slices.Contains(healthCheckOrder, checkID)
}

func isBaselineOnlyHealthCheckID(checkID string) bool {
	return checkID == "ssh.keys" || checkID == "acct.new_login_user"
}

func healthSeverityRank(severity string) int {
	switch severity {
	case shared.HealthSeverityInfo:
		return 1
	case shared.HealthSeverityLow:
		return 2
	case shared.HealthSeverityMedium:
		return 3
	case shared.HealthSeverityHigh:
		return 4
	case shared.HealthSeverityCritical:
		return 5
	default:
		return 0
	}
}

func (s *Store) LoadHealthIgnores(serverID string) (map[string]storedHealthIgnore, error) {
	rows, err := s.DB.Query(
		`SELECT check_id,reason,severity,until,created_by,created_at,enroll_generation FROM mui_health_ignores WHERE server_id=$1`,
		serverID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]storedHealthIgnore{}
	for rows.Next() {
		var ig storedHealthIgnore
		var untilMs, createdMs int64
		if err := rows.Scan(&ig.CheckID, &ig.Reason, &ig.Severity, &untilMs, &ig.CreatedBy, &createdMs, &ig.EnrollGeneration); err != nil {
			return nil, err
		}
		ig.ServerID = serverID
		ig.Until = time.UnixMilli(untilMs).UTC()
		ig.CreatedAt = time.UnixMilli(createdMs).UTC()
		out[ig.CheckID] = ig
	}
	return out, rows.Err()
}

func (s *Store) LoadAllHealthIgnores() (map[string]map[string]storedHealthIgnore, error) {
	rows, err := s.DB.Query(
		`SELECT server_id,check_id,reason,severity,until,created_by,created_at,enroll_generation FROM mui_health_ignores`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]map[string]storedHealthIgnore{}
	for rows.Next() {
		var ig storedHealthIgnore
		var untilMs, createdMs int64
		if err := rows.Scan(&ig.ServerID, &ig.CheckID, &ig.Reason, &ig.Severity, &untilMs, &ig.CreatedBy, &createdMs, &ig.EnrollGeneration); err != nil {
			return nil, err
		}
		ig.Until = time.UnixMilli(untilMs).UTC()
		ig.CreatedAt = time.UnixMilli(createdMs).UTC()
		if out[ig.ServerID] == nil {
			out[ig.ServerID] = map[string]storedHealthIgnore{}
		}
		out[ig.ServerID][ig.CheckID] = ig
	}
	return out, rows.Err()
}

func (s *Store) GetHealthIgnore(serverID, checkID string) (*storedHealthIgnore, error) {
	var ig storedHealthIgnore
	var untilMs, createdMs int64
	err := s.DB.QueryRow(
		`SELECT reason,severity,until,created_by,created_at,enroll_generation FROM mui_health_ignores WHERE server_id=$1 AND check_id=$2`,
		serverID, checkID,
	).Scan(&ig.Reason, &ig.Severity, &untilMs, &ig.CreatedBy, &createdMs, &ig.EnrollGeneration)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	ig.ServerID = serverID
	ig.CheckID = checkID
	ig.Until = time.UnixMilli(untilMs).UTC()
	ig.CreatedAt = time.UnixMilli(createdMs).UTC()
	return &ig, nil
}

func (s *Store) PutHealthIgnore(ig storedHealthIgnore) error {
	_, err := s.DB.Exec(
		`INSERT INTO mui_health_ignores(server_id,check_id,reason,severity,until,created_by,created_at,enroll_generation)
		 VALUES($1,$2,$3,$4,$5,$6,$7,$8)
		 ON CONFLICT(server_id,check_id) DO UPDATE SET
		   reason=excluded.reason,
		   severity=excluded.severity,
		   until=excluded.until,
		   created_by=excluded.created_by,
		   created_at=excluded.created_at,
		   enroll_generation=excluded.enroll_generation`,
		ig.ServerID, ig.CheckID, ig.Reason, ig.Severity,
		ig.Until.UTC().UnixMilli(), ig.CreatedBy, ig.CreatedAt.UTC().UnixMilli(), ig.EnrollGeneration,
	)
	return err
}

func (s *Store) DeleteHealthIgnore(serverID, checkID string) (bool, error) {
	res, err := s.DB.Exec(
		`DELETE FROM mui_health_ignores WHERE server_id=$1 AND check_id=$2`,
		serverID, checkID,
	)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// applyHealthIgnores applies active, non-expired ignores at read time.
// Ignores whose time window has elapsed automatically stop taking effect without
// requiring a background task or rescan. Ignores created before the server's
// latest re-enrollment (enroll_generation < serverEnrollGen) are paused by
// default (IgnorePausedByReenroll=true) until explicitly re-approved or deleted.
// Ignores whose check severity has since escalated are marked
// IgnoreExpiredBySeverity=true and counted normally again.
func applyHealthIgnores(checks []shared.HealthCheckResult, ignores map[string]storedHealthIgnore, now time.Time, serverEnrollGen int64) []shared.HealthCheckResult {
	if len(checks) == 0 {
		return checks
	}
	out := make([]shared.HealthCheckResult, len(checks))
	nowUTC := now.UTC()
	for i, c := range checks {
		c.Ignored = false
		c.Ignore = nil
		c.IgnoreExpiredBySeverity = false
		c.IgnorePausedByReenroll = false
		if !isBaselineOnlyHealthCheckID(c.ID) && c.Status == shared.HealthStatusFail && len(ignores) > 0 {
			if ig, ok := ignores[c.ID]; ok && nowUTC.Before(ig.Until) {
				info := &shared.HealthIgnoreInfo{
					Version:   computeHealthIgnoreVersion(&ig),
					Reason:    ig.Reason,
					Severity:  ig.Severity,
					Until:     ig.Until.UTC(),
					CreatedBy: ig.CreatedBy,
					CreatedAt: ig.CreatedAt.UTC(),
				}
				switch {
				case serverEnrollGen > 0 && ig.EnrollGeneration < serverEnrollGen:
					c.IgnorePausedByReenroll = true
					c.Ignore = info
				case healthSeverityRank(c.Severity) > healthSeverityRank(ig.Severity):
					c.IgnoreExpiredBySeverity = true
					c.Ignore = info
				default:
					c.Ignored = true
					c.Ignore = info
				}
			}
		}
		out[i] = c
	}
	return out
}

// serverHealthIgnoreAdd handles POST /api/servers/{id}/health/ignores.
func (a *App) serverHealthIgnoreAdd(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !validServerID(id) {
		errorJSON(w, 404, "服务器不存在")
		return
	}
	server, err := a.Store.Server(id)
	if err != nil {
		errorJSON(w, 404, "服务器不存在")
		return
	}
	var in struct {
		CheckID       string `json:"checkId"`
		Reason        string `json:"reason"`
		Days          *int   `json:"days"`
		ReportVersion string `json:"reportVersion"`
		IgnoreVersion string `json:"ignoreVersion"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	checkID := strings.TrimSpace(in.CheckID)
	if isBaselineOnlyHealthCheckID(checkID) {
		errorJSON(w, 400, "该检查项不支持忽略，请使用「加入基线」确认")
		return
	}
	if !isKnownHealthCheckID(checkID) {
		errorJSON(w, 400, "未知的检查项 ID")
		return
	}
	reason := shared.SanitizeHealthField(in.Reason, 0)
	reasonLen := utf8.RuneCountInString(reason)
	if reasonLen == 0 {
		errorJSON(w, 400, "请填写忽略原因")
		return
	}
	if reasonLen > maxHealthIgnoreReasonRunes {
		errorJSON(w, 400, fmt.Sprintf("忽略原因不能超过 %d 个字符", maxHealthIgnoreReasonRunes))
		return
	}
	days := defaultHealthIgnoreDays
	if in.Days != nil {
		days = *in.Days
	}
	if !slices.Contains(allowedHealthIgnoreDays, days) {
		errorJSON(w, 400, "忽略天数仅支持 7、30、90、180 或 365 天")
		return
	}
	reqVersion := strings.TrimSpace(in.ReportVersion)
	if reqVersion == "" {
		errorJSON(w, 400, "缺少体检报告版本标识，请刷新页面后重试")
		return
	}

	unlock := a.lockServer(id)
	server, err = a.Store.Server(id)
	if err != nil {
		unlock()
		errorJSON(w, 404, "服务器不存在")
		return
	}
	rep, err := a.Store.LoadHealthReport(id)
	if err != nil {
		unlock()
		errorJSON(w, 500, err.Error())
		return
	}
	if rep == nil {
		unlock()
		errorJSON(w, 400, "尚无体检报告，无法忽略检查项")
		return
	}
	if isHealthReportStaleAfterReenroll(server, rep.EnrollGeneration) {
		unlock()
		errorJSON(w, http.StatusConflict, "服务器已重新接入，当前为重接入前的历史体检报告，请重新体检后再操作")
		return
	}
	checks, err := a.Store.LoadHealthResults(id)
	if err != nil {
		unlock()
		errorJSON(w, 500, err.Error())
		return
	}
	if reqVersion != computeHealthReportVersion(rep, checks) {
		unlock()
		errorJSON(w, http.StatusConflict, "体检报告已更新，请刷新并重新核对告警内容后再决定是否忽略")
		return
	}
	var target *shared.HealthCheckResult
	for i := range checks {
		if checks[i].ID == checkID {
			target = &checks[i]
			break
		}
	}
	if target == nil || target.Status != shared.HealthStatusFail {
		unlock()
		errorJSON(w, 400, "只能忽略当前状态为「未通过」的检查项")
		return
	}
	now := a.healthClockNow()
	existing, err := a.Store.GetHealthIgnore(id, checkID)
	if err != nil {
		unlock()
		errorJSON(w, 500, err.Error())
		return
	}
	if existing != nil && !now.Before(existing.Until) {
		existing = nil
	}
	curIgnoreVer := computeHealthIgnoreVersion(existing)
	reqIgnoreVer := strings.TrimSpace(in.IgnoreVersion)
	wantDuration := time.Duration(days) * 24 * time.Hour
	if reqIgnoreVer != curIgnoreVer {
		// Treat an identical active submission as idempotent (keep original Until/CreatedAt).
		if existing != nil &&
			existing.EnrollGeneration == server.EnrollGeneration &&
			healthSeverityRank(target.Severity) <= healthSeverityRank(existing.Severity) &&
			existing.Reason == reason &&
			existing.Severity == target.Severity &&
			existing.CreatedBy == "admin" &&
			existing.Until.Sub(existing.CreatedAt) == wantDuration {
			unlock()
			report, err := a.buildServerHealthReport(server)
			if err != nil {
				errorJSON(w, 500, err.Error())
				return
			}
			writeJSON(w, 200, report)
			return
		}
		unlock()
		errorJSON(w, http.StatusConflict, "该检查项的忽略状态已被其他操作修改，请刷新页面后重新确认")
		return
	}
	until := now.Add(wantDuration)
	ig := storedHealthIgnore{
		ServerID:         id,
		CheckID:          checkID,
		Reason:           reason,
		Severity:         target.Severity,
		Until:            until,
		CreatedBy:        "admin",
		CreatedAt:        now,
		EnrollGeneration: server.EnrollGeneration,
	}
	if err := a.Store.PutHealthIgnore(ig); err != nil {
		unlock()
		errorJSON(w, 500, err.Error())
		return
	}
	unlock()

	a.auditRequest(r, "health.ignore.add", id, fmt.Sprintf(
		"%s 忽略 %s（等级 %s，到期 %s）：%s",
		server.Name, checkID, target.Severity, until.UTC().Format("2006-01-02 15:04 UTC"), reason,
	))
	report, err := a.buildServerHealthReport(server)
	if err != nil {
		errorJSON(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, report)
}

// serverHealthIgnoreRemove handles DELETE /api/servers/{id}/health/ignores/{checkId}.
func (a *App) serverHealthIgnoreRemove(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !validServerID(id) {
		errorJSON(w, 404, "服务器不存在")
		return
	}
	server, err := a.Store.Server(id)
	if err != nil {
		errorJSON(w, 404, "服务器不存在")
		return
	}
	checkID := strings.TrimSpace(r.PathValue("checkId"))
	if checkID == "" {
		errorJSON(w, 400, "缺少检查项 ID")
		return
	}
	reqVersion := strings.TrimSpace(r.URL.Query().Get("version"))
	if reqVersion == "" {
		errorJSON(w, 400, "缺少忽略记录版本标识，请刷新页面后重试")
		return
	}

	unlock := a.lockServer(id)
	existing, err := a.Store.GetHealthIgnore(id, checkID)
	if err != nil {
		unlock()
		errorJSON(w, 500, err.Error())
		return
	}
	if existing == nil {
		unlock()
		errorJSON(w, 404, "未找到对应的忽略记录")
		return
	}
	if reqVersion != computeHealthIgnoreVersion(existing) {
		unlock()
		errorJSON(w, http.StatusConflict, "该检查项的忽略状态已被其他操作修改，请刷新页面后重试")
		return
	}
	if _, err := a.Store.DeleteHealthIgnore(id, checkID); err != nil {
		unlock()
		errorJSON(w, 500, err.Error())
		return
	}
	unlock()

	a.auditRequest(r, "health.ignore.remove", id, fmt.Sprintf(
		"%s 取消忽略 %s（原原因：%s，原到期：%s）",
		server.Name, checkID, existing.Reason, existing.Until.UTC().Format("2006-01-02 15:04 UTC"),
	))
	report, err := a.buildServerHealthReport(server)
	if err != nil {
		errorJSON(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, report)
}
