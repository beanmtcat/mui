package server

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"mui/internal/shared"
)

const maxBaselineAuditPreview = 20

func (s *Store) AddHealthBaselines(serverID, kind string, values []string, acceptedAt time.Time) error {
	if len(values) == 0 {
		return nil
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	ms := acceptedAt.UTC().UnixMilli()
	for _, val := range values {
		if val == "" {
			continue
		}
		if _, err := tx.Exec(
			`INSERT INTO mui_health_baselines(server_id,kind,value,accepted_at) VALUES($1,$2,$3,$4)
			 ON CONFLICT(server_id,kind,value) DO NOTHING`,
			serverID, kind, val, ms,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func extractReportOutOfBaselineValues(facts shared.HealthFacts, kind string, existing map[string]bool) (map[string]bool, error) {
	out := map[string]bool{}
	switch kind {
	case shared.HealthBaselineSSHKey:
		if facts.SSH == nil || facts.SSH.Keys == nil || !facts.SSH.Keys.Checked || facts.Errors["ssh_keys"] != "" {
			return nil, errors.New("最近一份体检报告缺少有效的授权公钥数据")
		}
		for _, k := range facts.SSH.Keys.Keys {
			val := sshKeyBaselineValue(k.User, k.Fingerprint)
			if val != "" && !existing[val] {
				out[val] = true
			}
		}
		return out, nil
	case shared.HealthBaselineLoginUser:
		if facts.Accounts == nil || !facts.Accounts.PasswdRead || facts.Errors["passwd"] != "" {
			return nil, errors.New("最近一份体检报告缺少有效的账户数据")
		}
		for _, u := range extractLoginUserFindings(facts) {
			if u.Name != "" && !existing[u.Name] {
				out[u.Name] = true
			}
		}
		return out, nil
	default:
		return nil, errors.New("基线类型仅支持 ssh_key 或 login_user")
	}
}

func computePrunedBaselineValues(existing map[string]bool, current []string) []string {
	if len(existing) == 0 {
		return nil
	}
	curSet := make(map[string]bool, len(current))
	for _, v := range current {
		if v != "" {
			curSet[v] = true
		}
	}
	var pruned []string
	for val := range existing {
		if !curSet[val] {
			pruned = append(pruned, val)
		}
	}
	slices.Sort(pruned)
	return pruned
}

func formatBaselineValuesPreview(values []string) string {
	total := len(values)
	if total == 0 {
		return "共 0 项"
	}
	limit := total
	if limit > maxBaselineAuditPreview {
		limit = maxBaselineAuditPreview
	}
	preview := strings.Join(values[:limit], ", ")
	if total > limit {
		return fmt.Sprintf("共 %d 项：%s 等", total, preview)
	}
	return fmt.Sprintf("共 %d 项：%s", total, preview)
}

// serverHealthBaselineAdd handles POST /api/servers/{id}/health/baseline.
func (a *App) serverHealthBaselineAdd(w http.ResponseWriter, r *http.Request) {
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
		Kind          string   `json:"kind"`
		Values        []string `json:"values"`
		All           bool     `json:"all"`
		ReportVersion string   `json:"reportVersion"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	kind := strings.TrimSpace(in.Kind)
	if kind != shared.HealthBaselineSSHKey && kind != shared.HealthBaselineLoginUser {
		errorJSON(w, 400, "基线类型仅支持 ssh_key 或 login_user")
		return
	}

	unlock := a.lockServer(id)
	server, err = a.Store.Server(id)
	if err != nil {
		unlock()
		errorJSON(w, 404, "服务器不存在")
		return
	}
	initialized, err := a.Store.LoadHealthBaselineState(id, kind)
	if err != nil {
		unlock()
		errorJSON(w, 500, err.Error())
		return
	}
	if !initialized {
		unlock()
		errorJSON(w, 400, "基线尚未建立，需要一次完整的体检")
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
		errorJSON(w, 400, "尚无体检报告，无法加入基线")
		return
	}
	if isHealthReportStaleAfterReenroll(server, rep.EnrollGeneration) {
		unlock()
		errorJSON(w, http.StatusConflict, "服务器已重新接入，当前展示为重接入前的历史体检报告，请先执行一次新的体检")
		return
	}
	reqVersion := strings.TrimSpace(in.ReportVersion)
	if reqVersion == "" {
		unlock()
		errorJSON(w, 400, "缺少体检报告版本标识，请刷新页面后重试")
		return
	}
	checks, err := a.Store.LoadHealthResults(id)
	if err != nil {
		unlock()
		errorJSON(w, 500, err.Error())
		return
	}
	currentVersion := computeHealthReportVersion(rep, checks)
	if reqVersion != currentVersion {
		unlock()
		errorJSON(w, http.StatusConflict, "体检报告已更新，请刷新页面并重新核对后再加入基线")
		return
	}
	existing, err := a.Store.LoadHealthBaselines(id, kind)
	if err != nil {
		unlock()
		errorJSON(w, 500, err.Error())
		return
	}
	outOfBaseline, err := extractReportOutOfBaselineValues(rep.Facts, kind, existing)
	if err != nil {
		unlock()
		errorJSON(w, 400, err.Error())
		return
	}

	if len(in.Values) == 0 {
		unlock()
		if in.All {
			errorJSON(w, 400, "批量加入基线必须提供当前确认窗口中的项目列表，请刷新页面后重试")
		} else {
			errorJSON(w, 400, "请至少选择一个要加入基线的项目")
		}
		return
	}
	var toAdd []string
	seen := map[string]bool{}
	for _, raw := range in.Values {
		val := strings.TrimSpace(raw)
		if val == "" || !outOfBaseline[val] {
			unlock()
			errorJSON(w, 400, "只能加入最近一次体检报告中存在且当前在基线外的项目")
			return
		}
		if !seen[val] {
			seen[val] = true
			toAdd = append(toAdd, val)
		}
	}
	slices.Sort(toAdd)

	now := a.healthClockNow()
	if err := a.Store.AddHealthBaselines(id, kind, toAdd, now); err != nil {
		unlock()
		errorJSON(w, 500, err.Error())
		return
	}
	if _, err := a.evaluateAndSaveHealth(healthEvalSaveOpts{
		Server:             server,
		ScannedAt:          rep.ScannedAt,
		AgentVersion:       rep.AgentVersion,
		Facts:              rep.Facts,
		Now:                now,
		AllowInitBaselines: false,
		AllowPruneBaseline: false,
	}); err != nil {
		unlock()
		errorJSON(w, 500, err.Error())
		return
	}
	unlock()

	a.auditRequest(r, "health.baseline.add", id, fmt.Sprintf(
		"%s 加入 %s 基线（%s）",
		server.Name, kind, formatBaselineValuesPreview(toAdd),
	))
	report, err := a.buildServerHealthReport(server)
	if err != nil {
		errorJSON(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, report)
}
