package server

import (
	"net/http"
	"slices"

	"mui/internal/shared"
)

func (a *App) serverHasManagedConfig(id string, server shared.Server) (bool, error) {
	nodes, err := a.Store.Nodes(id)
	if err != nil {
		return false, err
	}
	if len(nodes) > 0 {
		return true, nil
	}
	forwards, err := a.Store.Forwards(id)
	if err != nil {
		return false, err
	}
	if len(forwards) > 0 {
		return true, nil
	}
	if !shared.ManualFirewall(server.FirewallMode) {
		rules, err := a.Store.Rules(id)
		if err != nil {
			return false, err
		}
		if len(rules) > 0 {
			return true, nil
		}
	}
	return false, nil
}

func serverApplyKind(server shared.Server, nodes []shared.Node, forwards []shared.ForwardRule, rules []shared.FirewallRule) string {
	if len(nodes) > 0 {
		return "nodes.apply"
	}
	if len(forwards) > 0 {
		return "forwards.apply"
	}
	if !shared.ManualFirewall(server.FirewallMode) && len(rules) > 0 {
		return "firewall.apply"
	}
	return "nodes.apply"
}

func serverFirewallReadyForApply(server shared.Server) bool {
	if shared.ManualFirewall(server.FirewallMode) {
		return true
	}
	return server.UFWStatus == "active" && server.FirewallConflict == ""
}

// markServerConfigPendingAfterEnroll resets stale host deployment state after
// a server re-enrolls (for example after an OS reinstall). Active nodes,
// forwards, and firewall rules return to "pending" until the freshly enrolled
// Agent confirms a full apply. Caller must hold a.lockServer(id).
func (a *App) markServerConfigPendingAfterEnroll(id string, server shared.Server) error {
	if err := a.Store.SupersedeQueuedApply(id); err != nil {
		return err
	}
	if _, err := a.Store.DB.Exec(`DELETE FROM mui_server_applied WHERE server_id=$1`, id); err != nil {
		return err
	}
	nodes, err := a.Store.Nodes(id)
	if err != nil {
		return err
	}
	for _, n := range nodes {
		if n.Deleting || !n.Enabled || n.Status == "pending" {
			continue
		}
		n.Status, n.Error = "pending", ""
		password, _ := a.Store.NodeSecret(n.ID)
		if err := a.Store.PutNode(n, password); err != nil {
			return err
		}
	}
	forwards, err := a.Store.Forwards(id)
	if err != nil {
		return err
	}
	for _, f := range forwards {
		if f.Deleting || !f.Enabled || f.Status == "pending" {
			continue
		}
		f.Status, f.Error = "pending", ""
		if err := a.Store.PutForward(f); err != nil {
			return err
		}
	}
	if !shared.ManualFirewall(server.FirewallMode) {
		rules, err := a.Store.Rules(id)
		if err != nil {
			return err
		}
		for _, rule := range rules {
			if rule.Deleting || rule.Status == "pending" {
				continue
			}
			rule.Status = "pending"
			if _, err := a.Store.DB.Exec(`UPDATE mui_firewall_rules SET data=$1 WHERE id=$2`, Marshal(rule), rule.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

// maybeAutoReapplyLocked queues one full recovery apply after a re-enrolled
// server reports that its host prerequisites (firewall, forward support, and
// sing-box when enabled nodes exist) are satisfied. Caller must hold a.lockServer(id).
func (a *App) maybeAutoReapplyLocked(id string, server *shared.Server, in shared.AgentReport) (bool, error) {
	if !server.ReapplyPending || server.AgentVersion == "" {
		return false, nil
	}
	if !serverFirewallReadyForApply(*server) {
		return false, nil
	}
	nodes, err := a.Store.Nodes(id)
	if err != nil {
		return false, err
	}
	forwards, err := a.Store.Forwards(id)
	if err != nil {
		return false, err
	}
	var rules []shared.FirewallRule
	if !shared.ManualFirewall(server.FirewallMode) {
		rules, err = a.Store.Rules(id)
		if err != nil {
			return false, err
		}
	}
	if len(nodes) == 0 && len(forwards) == 0 && len(rules) == 0 {
		server.ReapplyPending = false
		if err := a.Store.PutServer(*server); err != nil {
			return false, err
		}
		return false, nil
	}
	hasEnabledNodes := slices.ContainsFunc(nodes, func(n shared.Node) bool { return n.Enabled && !n.Deleting })
	if hasEnabledNodes && in.HostReported && server.CoreBuild == "" && in.CoreVersion == "unavailable" {
		return false, nil
	}
	if len(forwards) > 0 && !server.ForwardSupport {
		return false, nil
	}
	kind := serverApplyKind(*server, nodes, forwards, rules)
	if err := a.queueApplyLocked(id, kind); err != nil {
		return false, err
	}
	server.ReapplyPending = false
	return true, nil
}

func (a *App) reapplyServer(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !validServerID(id) || !a.serverExists(id) {
		errorJSON(w, 404, "服务器不存在")
		return
	}
	unlock := a.lockServer(id)
	defer unlock()
	server, err := a.Store.Server(id)
	if err != nil {
		errorJSON(w, 404, "服务器不存在")
		return
	}
	if shared.ExternalManaged(server) {
		errorJSON(w, 409, "外部节点服务器不执行配置任务")
		return
	}
	if shared.OfflineManaged(server) {
		errorJSON(w, 409, "离线管理服务器请导出离线配置并在目标机应用")
		return
	}
	if server.Status == "revoked" {
		errorJSON(w, 409, "Agent 凭据已吊销，请先重新接入")
		return
	}
	switch serverStatus(server) {
	case "pending":
		errorJSON(w, 409, "服务器尚未接入 Agent，请先安装并上线后再试")
		return
	case "online":
	default:
		errorJSON(w, 409, "服务器当前不在线，请等待上线后再试")
		return
	}
	if !shared.ManualFirewall(server.FirewallMode) {
		if server.FirewallConflict != "" {
			errorJSON(w, 409, "检测到其他防火墙工具冲突，请先处理冲突或切换为手动管理防火墙")
			return
		}
		if server.UFWStatus != "active" {
			errorJSON(w, 409, "该服务器的 UFW 未启用；请先初始化 UFW（完成后会自动下发配置），或切换为手动管理防火墙")
			return
		}
	}
	nodes, err := a.Store.Nodes(id)
	if err != nil {
		errorJSON(w, 500, err.Error())
		return
	}
	forwards, err := a.Store.Forwards(id)
	if err != nil {
		errorJSON(w, 500, err.Error())
		return
	}
	var rules []shared.FirewallRule
	if !shared.ManualFirewall(server.FirewallMode) {
		rules, err = a.Store.Rules(id)
		if err != nil {
			errorJSON(w, 500, err.Error())
			return
		}
	}
	if len(nodes) == 0 && len(forwards) > 0 && !server.ForwardSupport {
		errorJSON(w, 409, "当前 Agent 版本不支持端口转发，请先升级 Agent")
		return
	}
	for _, n := range nodes {
		if !n.Deleting && n.Enabled && n.Status == "error" {
			n.Status, n.Error = "pending", ""
			password, _ := a.Store.NodeSecret(n.ID)
			if err := a.Store.PutNode(n, password); err != nil {
				errorJSON(w, 500, err.Error())
				return
			}
		}
	}
	for _, f := range forwards {
		if !f.Deleting && f.Enabled && f.Status == "error" {
			f.Status, f.Error = "pending", ""
			if err := a.Store.PutForward(f); err != nil {
				errorJSON(w, 500, err.Error())
				return
			}
		}
	}
	for _, rule := range rules {
		if !rule.Deleting && rule.Status == "error" {
			rule.Status = "pending"
			if _, err := a.Store.DB.Exec(`UPDATE mui_firewall_rules SET data=$1 WHERE id=$2`, Marshal(rule), rule.ID); err != nil {
				errorJSON(w, 500, err.Error())
				return
			}
		}
	}
	kind := serverApplyKind(server, nodes, forwards, rules)
	if err := a.queueApplyLocked(id, kind); err != nil {
		errorJSON(w, 500, err.Error())
		return
	}
	a.auditRequest(r, "server.reapply", id, server.Name+" ("+kind+")")
	writeJSON(w, 202, map[string]any{"queued": true, "kind": kind})
}
