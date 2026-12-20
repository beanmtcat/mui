package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"mui/internal/shared"
)

type nodeMigrateRequest struct {
	TargetServerID    string  `json:"targetServerId"`
	Port              *int    `json:"port,omitempty"`
	SnellPort         *int    `json:"snellPort,omitempty"`
	Listen            *string `json:"listen,omitempty"`
	PublishAddress    *string `json:"publishAddress,omitempty"`
	OutboundMode      *string `json:"outboundMode,omitempty"`
	OutboundIP        *string `json:"outboundIp,omitempty"`
	OutboundInterface *string `json:"outboundInterface,omitempty"`
	CertificateID     *string `json:"certificateId,omitempty"`
	TLSName           *string `json:"tlsName,omitempty"`
	Force             bool    `json:"force,omitempty"`
}

type nodeMigrateSuggestedFields struct {
	Port              int    `json:"port"`
	PortReusable      bool   `json:"portReusable"`
	SnellPort         int    `json:"snellPort,omitempty"`
	SnellPortReusable bool   `json:"snellPortReusable,omitempty"`
	Listen            string `json:"listen"`
	PublishAddress    string `json:"publishAddress"`
	OutboundMode      string `json:"outboundMode"`
	OutboundIP        string `json:"outboundIp,omitempty"`
	OutboundInterface string `json:"outboundInterface"`
	CertificateID     string `json:"certificateId,omitempty"`
	TLSName           string `json:"tlsName,omitempty"`
}

type nodeMigrateImpact struct {
	Routes        []string `json:"routes"`
	Subscriptions []string `json:"subscriptions"`
	AgentProxies  []string `json:"agentProxies"`
	UpstreamUsers []string `json:"upstreamUsers"`
}

type nodeMigratePreview struct {
	NodeID           string                     `json:"nodeId"`
	NodeName         string                     `json:"nodeName"`
	Protocol         string                     `json:"protocol"`
	SourceServerID   string                     `json:"sourceServerId"`
	SourceServerName string                     `json:"sourceServerName"`
	TargetServerID   string                     `json:"targetServerId"`
	TargetServerName string                     `json:"targetServerName"`
	CanMigrate       bool                       `json:"canMigrate"`
	Blockers         []string                   `json:"blockers"`
	Warnings         []string                   `json:"warnings"`
	Suggested        nodeMigrateSuggestedFields `json:"suggested"`
	Impact           nodeMigrateImpact          `json:"impact"`
}

type serverBatchMigrateRequest struct {
	TargetServerID string                        `json:"targetServerId"`
	Overrides      map[string]nodeMigrateRequest `json:"overrides,omitempty"`
}

type serverBatchMigratePreview struct {
	SourceServerID   string               `json:"sourceServerId"`
	SourceServerName string               `json:"sourceServerName"`
	TargetServerID   string               `json:"targetServerId"`
	TargetServerName string               `json:"targetServerName"`
	CanMigrate       bool                 `json:"canMigrate"`
	Blockers         []string             `json:"blockers"`
	Warnings         []string             `json:"warnings"`
	Nodes            []nodeMigratePreview `json:"nodes"`
}

type migrationContext struct {
	servers  map[string]shared.Server
	nodes    []shared.Node
	forwards []shared.ForwardRule
	routes   []shared.Route
	subs     []shared.Subscription
	certs    map[string]shared.Certificate
	certList []shared.Certificate
	now      time.Time
}

type nodeMigrationPlan struct {
	preview                nodeMigratePreview
	updatedNode            shared.Node
	routesToClearInternal  []shared.Route
	proxiesToClearInternal []shared.Server
	proxyUserServerIDs     []string
}

func (a *App) loadMigrationContext() (*migrationContext, error) {
	servers, err := a.Store.Servers()
	if err != nil {
		return nil, err
	}
	nodes, err := a.Store.Nodes("")
	if err != nil {
		return nil, err
	}
	forwards, err := a.Store.Forwards("")
	if err != nil {
		return nil, err
	}
	routes, err := a.Store.Routes()
	if err != nil {
		return nil, err
	}
	subs, err := a.Store.Subscriptions()
	if err != nil {
		return nil, err
	}
	certs, err := a.Store.Certificates()
	if err != nil {
		return nil, err
	}
	ctx := &migrationContext{
		servers:  make(map[string]shared.Server, len(servers)),
		nodes:    nodes,
		forwards: forwards,
		routes:   routes,
		subs:     subs,
		certs:    make(map[string]shared.Certificate, len(certs)),
		certList: certs,
		now:      time.Now(),
	}
	for _, s := range servers {
		ctx.servers[s.ID] = s
	}
	for _, c := range certs {
		ctx.certs[c.ID] = c
	}
	return ctx, nil
}

// restoreMigratingNodeForSource builds the copy of a migrating node that the
// old server should keep running until the target server applies cleanly.
func restoreMigratingNodeForSource(n shared.Node, sourceServerID string) shared.Node {
	copyNode := n
	copyNode.ServerID = sourceServerID
	if n.MigrationSnapshot != nil {
		snap := n.MigrationSnapshot
		copyNode.Port = snap.Port
		copyNode.SnellPort = snap.SnellPort
		copyNode.Listen = snap.Listen
		copyNode.PublishAddress = snap.PublishAddress
		copyNode.OutboundMode = snap.OutboundMode
		copyNode.OutboundInterface = snap.OutboundInterface
		copyNode.OutboundIP = snap.OutboundIP
		copyNode.CertificateID = snap.CertificateID
		copyNode.TLSName = snap.TLSName
	}
	return copyNode
}

// serverPortConflictNodes returns every node currently occupying ports on
// serverID, including nodes still dual-serving on serverID during migration.
func (a *App) serverPortConflictNodes(serverID string) ([]shared.Node, error) {
	owned, err := a.Store.Nodes(serverID)
	if err != nil {
		return nil, err
	}
	migratingOut, err := a.Store.MigratingFromNodes(serverID)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool, len(owned))
	for _, n := range owned {
		seen[n.ID] = true
	}
	for _, n := range migratingOut {
		if n.Deleting || seen[n.ID] {
			continue
		}
		owned = append(owned, restoreMigratingNodeForSource(n, serverID))
	}
	return owned, nil
}

func (ctx *migrationContext) occupiedNodesForServer(serverID string, extra []shared.Node) []shared.Node {
	out := make([]shared.Node, 0, len(extra)+4)
	seen := map[string]bool{}
	for _, n := range ctx.nodes {
		if n.ServerID == serverID {
			out = append(out, n)
			seen[n.ID] = true
		} else if n.MigratingFromServerID == serverID && !n.Deleting {
			out = append(out, restoreMigratingNodeForSource(n, serverID))
			seen[n.ID] = true
		}
	}
	for _, n := range extra {
		if n.ServerID == serverID && !seen[n.ID] {
			out = append(out, n)
			seen[n.ID] = true
		}
	}
	return out
}

func (ctx *migrationContext) forwardsForServer(serverID string) []shared.ForwardRule {
	var out []shared.ForwardRule
	for _, f := range ctx.forwards {
		if f.ServerID == serverID && f.Enabled && !f.Deleting {
			out = append(out, f)
		}
	}
	return out
}

func certCoversHost(cert shared.Certificate, host string) bool {
	host = strings.TrimSpace(host)
	if host == "" {
		return false
	}
	if cert.PEM != "" {
		return shared.CertificateCovers(cert.PEM, host)
	}
	return strings.EqualFold(cert.Domain, host)
}

func sameInternalNetwork(a, b shared.Server) bool {
	rawA := strings.TrimSpace(a.InternalAddress)
	rawB := strings.TrimSpace(b.InternalAddress)
	if rawA == "" || rawB == "" {
		return false
	}
	if a.Provider != "" && b.Provider != "" && !strings.EqualFold(strings.TrimSpace(a.Provider), strings.TrimSpace(b.Provider)) {
		return false
	}
	if a.Region != "" && b.Region != "" && !strings.EqualFold(strings.TrimSpace(a.Region), strings.TrimSpace(b.Region)) {
		return false
	}
	ipA, errA := netip.ParseAddr(rawA)
	ipB, errB := netip.ParseAddr(rawB)
	if errA != nil || errB != nil {
		return strings.EqualFold(rawA, rawB)
	}
	ipA = ipA.Unmap()
	ipB = ipB.Unmap()
	if ipA.Is4() != ipB.Is4() {
		return false
	}
	if ipA.Is4() {
		return netip.PrefixFrom(ipA, 16).Masked() == netip.PrefixFrom(ipB, 16).Masked()
	}
	return netip.PrefixFrom(ipA, 48).Masked() == netip.PrefixFrom(ipB, 48).Masked()
}

func routeLastHopIDs(rt shared.Route) []string {
	if len(rt.Hops) > 0 {
		return rt.Hops[len(rt.Hops)-1].ServerIDs
	}
	return []string{rt.EntryServerID}
}

func routeLastHopsShareInternal(rt shared.Route, target shared.Server, servers map[string]shared.Server) bool {
	if strings.TrimSpace(target.InternalAddress) == "" {
		return false
	}
	for _, id := range routeLastHopIDs(rt) {
		hop, ok := servers[id]
		if !ok || !sameInternalNetwork(hop, target) {
			return false
		}
	}
	return true
}

func checkPortAvailabilityOnTarget(
	probe shared.Node,
	target shared.Server,
	occupiedNodes []shared.Node,
	targetForwards []shared.ForwardRule,
	checkOuter bool,
	checkSnell bool,
) error {
	if checkOuter {
		if probe.Port < 1 || probe.Port > 65535 {
			return errors.New("端口必须在 1-65535 之间")
		}
		if probe.Port == shared.StatsAPIPort || probe.Port == shared.ConnectionsAPIPort {
			return fmt.Errorf("端口 %d 保留给本机统计接口", probe.Port)
		}
		if err := sshPortError(target, probe.Port, probe.Port); err != nil {
			return err
		}
		if checkSnell && probe.Protocol == "snell" && probe.ShadowTLSHost != "" && shared.SnellListenPort(probe) == probe.Port {
			return errors.New("公网端口不能与 Snell 内层端口相同")
		}
	}
	if checkSnell && probe.Protocol == "snell" && probe.ShadowTLSHost != "" {
		sp := shared.SnellListenPort(probe)
		if sp < 1 || sp > 65535 || sp == shared.StatsAPIPort || sp == shared.ConnectionsAPIPort {
			return fmt.Errorf("Snell 内层端口 %d 无效", sp)
		}
		if err := sshPortError(target, sp, sp); err != nil {
			return fmt.Errorf("Snell 内层%w", err)
		}
	}

	listeners := shared.NodeListeners(probe)
	filtered := make([]shared.NodeListener, 0, len(listeners))
	for _, l := range listeners {
		isSnellInner := probe.Protocol == "snell" && probe.ShadowTLSHost != "" && l.Listen == "127.0.0.1" && l.Port == shared.SnellListenPort(probe)
		if isSnellInner && !checkSnell {
			continue
		}
		if !isSnellInner && !checkOuter {
			continue
		}
		filtered = append(filtered, l)
	}

	for _, other := range occupiedNodes {
		if other.ID == probe.ID || other.ServerID != target.ID {
			continue
		}
		for _, al := range filtered {
			for _, bl := range shared.NodeListeners(other) {
				if al.Port == bl.Port && al.Network == bl.Network && shared.ListenerOverlap(al.Listen, bl.Listen) {
					return fmt.Errorf("端口 %d 已被目标服务器上的节点“%s”占用", al.Port, other.Name)
				}
			}
		}
	}

	for _, f := range targetForwards {
		for _, al := range filtered {
			if al.Port == f.Port && shared.ForwardNetworkIncludes(f.Network, al.Network) && listenOverlap(f.Listen, al.Listen) {
				return fmt.Errorf("端口 %d 已被目标服务器上的转发规则“%s”占用", al.Port, f.Name)
			}
		}
	}
	return nil
}

func suggestFreeOuterPort(
	base shared.Node,
	target shared.Server,
	occupiedNodes []shared.Node,
	targetForwards []shared.ForwardRule,
) int {
	probe := base
	probe.ServerID = target.ID
	for _, r := range [][2]int{{50000, 60000}, {10000, 49999}, {60001, 65000}} {
		for p := r[0]; p <= r[1]; p++ {
			probe.Port = p
			if probe.Protocol == "snell" && probe.ShadowTLSHost != "" && shared.SnellListenPort(probe) == p {
				continue
			}
			if checkPortAvailabilityOnTarget(probe, target, occupiedNodes, targetForwards, true, false) == nil {
				return p
			}
		}
	}
	return base.Port
}

func suggestFreeSnellPort(
	base shared.Node,
	target shared.Server,
	occupiedNodes []shared.Node,
	targetForwards []shared.ForwardRule,
	outerPort int,
) int {
	probe := base
	probe.ServerID = target.ID
	probe.Port = outerPort
	for _, r := range [][2]int{{20000, 30000}, {30001, 49999}, {50000, 60000}} {
		for p := r[0]; p <= r[1]; p++ {
			if p == outerPort {
				continue
			}
			probe.SnellPort = p
			if checkPortAvailabilityOnTarget(probe, target, occupiedNodes, targetForwards, false, true) == nil {
				return p
			}
		}
	}
	return shared.SnellListenPort(base)
}

func (a *App) planNodeMigration(
	ctx *migrationContext,
	node shared.Node,
	req nodeMigrateRequest,
	extraOccupied []shared.Node,
) nodeMigrationPlan {
	source, hasSource := ctx.servers[node.ServerID]
	target, hasTarget := ctx.servers[req.TargetServerID]

	plan := nodeMigrationPlan{
		preview: nodeMigratePreview{
			NodeID:           node.ID,
			NodeName:         node.Name,
			Protocol:         node.Protocol,
			SourceServerID:   node.ServerID,
			SourceServerName: source.Name,
			TargetServerID:   req.TargetServerID,
			TargetServerName: target.Name,
			Blockers:         []string{},
			Warnings:         []string{},
			Impact: nodeMigrateImpact{
				Routes:        []string{},
				Subscriptions: []string{},
				AgentProxies:  []string{},
				UpstreamUsers: []string{},
			},
		},
	}

	addBlocker := func(msg string) {
		if msg != "" && !slices.Contains(plan.preview.Blockers, msg) {
			plan.preview.Blockers = append(plan.preview.Blockers, msg)
		}
	}
	addWarning := func(msg string) {
		if msg != "" && !slices.Contains(plan.preview.Warnings, msg) {
			plan.preview.Warnings = append(plan.preview.Warnings, msg)
		}
	}

	// Collect impact upfront so preview always shows affected resources.
	var affectedRoutes []shared.Route
	for _, rt := range ctx.routes {
		if rt.NodeID == node.ID {
			affectedRoutes = append(affectedRoutes, rt)
			plan.preview.Impact.Routes = append(plan.preview.Impact.Routes, rt.Name)
		}
	}
	for _, sub := range ctx.subs {
		if slices.Contains(sub.NodeIDs, node.ID) {
			plan.preview.Impact.Subscriptions = append(plan.preview.Impact.Subscriptions, sub.Name)
		}
	}
	var proxyUsers []shared.Server
	for _, s := range ctx.servers {
		if s.AgentProxyNodeID == node.ID || s.AgentProxyPreviousNodeID == node.ID {
			proxyUsers = append(proxyUsers, s)
			plan.preview.Impact.AgentProxies = append(plan.preview.Impact.AgentProxies, s.Name)
			plan.proxyUserServerIDs = append(plan.proxyUserServerIDs, s.ID)
		}
	}
	slices.Sort(plan.preview.Impact.AgentProxies)
	slices.Sort(plan.proxyUserServerIDs)
	for _, other := range ctx.nodes {
		if !other.Deleting && other.OutboundMode == "socks5" && other.OutboundNodeID == node.ID {
			plan.preview.Impact.UpstreamUsers = append(plan.preview.Impact.UpstreamUsers, other.Name)
		}
	}

	if len(plan.preview.Impact.Subscriptions) > 0 {
		addWarning(fmt.Sprintf("%d 个订阅直连使用此节点（%s），迁移后客户端需刷新订阅获取新地址", len(plan.preview.Impact.Subscriptions), strings.Join(plan.preview.Impact.Subscriptions, "、")))
	}

	// State and server eligibility checks.
	if node.Deleting {
		addBlocker("节点正在删除，无法迁移")
	}
	if node.MigratingFromServerID != "" {
		addBlocker("节点正在迁移中，请等待完成或先撤销迁移")
	}
	if !hasSource {
		addBlocker("原服务器不存在")
	} else if shared.ExternalManaged(source) {
		addBlocker("暂不支持迁移外部管理服务器上的节点")
	} else if shared.OfflineManaged(source) {
		addBlocker("暂不支持迁移离线管理服务器上的节点")
	}

	if req.TargetServerID == "" {
		addBlocker("请选择目标服务器")
		return plan
	}
	if !hasTarget {
		addBlocker("目标服务器不存在")
		return plan
	}
	if target.ID == node.ServerID {
		addBlocker("目标服务器不能是当前服务器")
	}
	if target.Status == "revoked" {
		addBlocker("目标服务器凭据已吊销，无法迁移")
	}
	if shared.ExternalManaged(target) {
		addBlocker("暂不支持迁移到外部管理服务器")
	} else {
		if !shared.CanHostNodes(target) {
			addBlocker("目标服务器不支持承载节点（仅限在线管理的中转或落地服务器）")
		}
		if !agentOnlineAt(target, ctx.now) {
			addBlocker("目标服务器 Agent 离线，无法迁移")
		}
		if target.CoreBuild == "" {
			addBlocker("目标服务器未安装 sing-box，请先安装 sing-box")
		}
	}

	// Build candidate node with normalized defaults + overrides.
	candidate := node
	candidate.ServerID = target.ID
	candidate.Status = "pending"
	candidate.Error = ""
	candidate.Deleting = false

	// Listen: default reset to 0.0.0.0 unless explicitly overridden.
	if req.Listen != nil {
		v := strings.TrimSpace(*req.Listen)
		if v == "" {
			v = "0.0.0.0"
		}
		candidate.Listen = v
	} else {
		if node.Listen != "" && node.Listen != "0.0.0.0" {
			addWarning(fmt.Sprintf("监听地址已从 %s 重置为 0.0.0.0", node.Listen))
		}
		candidate.Listen = "0.0.0.0"
	}

	// PublishAddress: default clear unless explicitly overridden.
	if req.PublishAddress != nil {
		candidate.PublishAddress = strings.TrimSpace(*req.PublishAddress)
	} else {
		if node.PublishAddress != "" {
			addWarning(fmt.Sprintf("自定义发布地址 %s 已清空，将使用目标服务器地址", node.PublishAddress))
		}
		candidate.PublishAddress = ""
	}

	// Source addresses and devices belong to the original host.
	if req.OutboundMode != nil || req.OutboundInterface != nil || req.OutboundIP != nil {
		if req.OutboundMode != nil {
			candidate.OutboundMode = strings.TrimSpace(*req.OutboundMode)
		}
		if candidate.OutboundMode != "interface" {
			candidate.OutboundInterface = ""
		}
		if candidate.OutboundMode != "ip" {
			candidate.OutboundIP = ""
		}
		if req.OutboundIP != nil {
			candidate.OutboundIP = strings.TrimSpace(*req.OutboundIP)
		}
		if req.OutboundInterface != nil {
			candidate.OutboundInterface = strings.TrimSpace(*req.OutboundInterface)
		}
		if candidate.OutboundMode != "socks5" {
			candidate.OutboundNodeID = ""
		}
	} else if node.OutboundMode == "ip" || node.OutboundMode == "interface" || strings.TrimSpace(node.OutboundInterface) != "" {
		oldBinding := strings.TrimSpace(node.OutboundInterface)
		if node.OutboundMode == "ip" {
			oldBinding = node.OutboundIP
		}
		if oldBinding == "" {
			oldBinding = "指定出口网卡"
		}
		addWarning(fmt.Sprintf("出口绑定（%s）已重置为继承目标服务器默认出口", oldBinding))
		candidate.OutboundMode = "inherit"
		candidate.OutboundIP = ""
		candidate.OutboundInterface = ""
	}

	// Manual firewall adaptation when moving to a manual-firewall target.
	if shared.ManualFirewall(target.FirewallMode) && candidate.Protocol != "socks5" {
		if candidate.FirewallPolicy != "manual" {
			candidate.FirewallPolicy = "manual"
			candidate.FirewallSources = ""
			addWarning("目标服务器为手动管理防火墙，节点防火墙策略将调整为手动模式")
		}
	}

	// Certificate / TLSName handling for AnyTLS.
	suggestedTLSName := candidate.TLSName
	suggestedCertID := candidate.CertificateID
	if candidate.Protocol == "anytls" {
		if req.TLSName != nil {
			candidate.TLSName = strings.TrimSpace(*req.TLSName)
			suggestedTLSName = candidate.TLSName
		} else if target.Domain != "" && source.Domain != "" && strings.EqualFold(node.TLSName, source.Domain) && !strings.EqualFold(source.Domain, target.Domain) {
			suggestedTLSName = target.Domain
			// Auto-adopt target domain when the existing certificate already covers it (e.g. wildcard cert).
			if oldCert, ok := ctx.certs[node.CertificateID]; ok && certCoversHost(oldCert, target.Domain) {
				candidate.TLSName = target.Domain
				addWarning(fmt.Sprintf("TLS 域名已随目标服务器更新为 %s", target.Domain))
			}
		}
		if req.CertificateID != nil {
			candidate.CertificateID = strings.TrimSpace(*req.CertificateID)
			suggestedCertID = candidate.CertificateID
		}

		// Determine required certificate host coverage on target server.
		requiredTargetHost := target.Domain
		if candidate.PublishAddress != "" && net.ParseIP(candidate.PublishAddress) == nil {
			requiredTargetHost = candidate.PublishAddress
		}
		certOK := false
		var selectedCert *shared.Certificate
		if candidate.CertificateID != "" {
			if c, ok := ctx.certs[candidate.CertificateID]; ok {
				selectedCert = &c
				expired := candidate.Enabled && ctx.now.After(c.ExpiresAt)
				coversTLS := candidate.TLSName != "" && certCoversHost(c, candidate.TLSName)
				coversTarget := requiredTargetHost == "" || certCoversHost(c, requiredTargetHost)
				if !expired && coversTLS && coversTarget {
					certOK = true
				} else if expired {
					addBlocker("所选证书已过期，请重新选择有效证书")
				} else if !coversTLS {
					addBlocker(fmt.Sprintf("所选证书域名不覆盖 TLS 域名 %s，请重新选择证书", candidate.TLSName))
				} else if !coversTarget {
					addBlocker(fmt.Sprintf("所选证书域名不覆盖目标服务器域名 %s，请重新选择证书", requiredTargetHost))
				}
			} else {
				addBlocker("所选证书不存在，请重新选择有效证书")
			}
		} else {
			addBlocker("AnyTLS 节点需要为目标服务器选择有效证书")
		}

		if !certOK {
			// Suggest a matching valid certificate for the target if available.
			lookupHost := requiredTargetHost
			if lookupHost == "" {
				lookupHost = suggestedTLSName
			}
			suggestedCertID = ""
			for _, c := range ctx.certList {
				if candidate.Enabled && ctx.now.After(c.ExpiresAt) {
					continue
				}
				if lookupHost != "" && certCoversHost(c, lookupHost) {
					suggestedCertID = c.ID
					if suggestedTLSName == "" || (requiredTargetHost != "" && !certCoversHost(c, suggestedTLSName)) {
						suggestedTLSName = lookupHost
					}
					break
				}
			}
			_ = selectedCert
		}
	}

	// Port & SnellPort checks + free-port suggestions on target server.
	occupiedNodes := ctx.occupiedNodesForServer(target.ID, extraOccupied)
	targetForwards := ctx.forwardsForServer(target.ID)

	oldOuterErr := checkPortAvailabilityOnTarget(candidate, target, occupiedNodes, targetForwards, true, false)
	portReusable := oldOuterErr == nil
	suggestedPort := node.Port
	if !portReusable {
		suggestedPort = suggestFreeOuterPort(candidate, target, occupiedNodes, targetForwards)
	}
	if req.Port != nil && *req.Port > 0 {
		candidate.Port = *req.Port
		if err := checkPortAvailabilityOnTarget(candidate, target, occupiedNodes, targetForwards, true, false); err != nil {
			addBlocker(err.Error())
		}
	} else {
		candidate.Port = node.Port
		if !portReusable {
			addBlocker(fmt.Sprintf("原端口 %d 在目标服务器不可用（%s），请修改端口（建议 %d）", node.Port, oldOuterErr.Error(), suggestedPort))
		}
	}

	suggestedSnellPort := 0
	snellPortReusable := true
	if candidate.Protocol == "snell" && candidate.ShadowTLSHost != "" {
		oldSnellPort := shared.SnellListenPort(node)
		snellProbe := candidate
		snellProbe.SnellPort = oldSnellPort
		oldSnellErr := checkPortAvailabilityOnTarget(snellProbe, target, occupiedNodes, targetForwards, false, true)
		if oldSnellErr == nil && oldSnellPort == candidate.Port {
			oldSnellErr = errors.New("Snell 内层端口与公网端口冲突")
		}
		snellPortReusable = oldSnellErr == nil
		suggestedSnellPort = oldSnellPort
		if !snellPortReusable {
			outerForSuggest := candidate.Port
			if !portReusable && (req.Port == nil || *req.Port <= 0) {
				outerForSuggest = suggestedPort
			}
			suggestedSnellPort = suggestFreeSnellPort(candidate, target, occupiedNodes, targetForwards, outerForSuggest)
		}
		if req.SnellPort != nil && *req.SnellPort > 0 {
			candidate.SnellPort = *req.SnellPort
			if candidate.SnellPort == candidate.Port {
				addBlocker("Snell 内层端口不能与公网端口相同")
			} else if err := checkPortAvailabilityOnTarget(candidate, target, occupiedNodes, targetForwards, false, true); err != nil {
				addBlocker(err.Error())
			}
		} else {
			candidate.SnellPort = oldSnellPort
			if !snellPortReusable {
				addBlocker(fmt.Sprintf("原 Snell 内层端口 %d 在目标服务器不可用（%s），请修改内层端口（建议 %d）", oldSnellPort, oldSnellErr.Error(), suggestedSnellPort))
			}
		}
	}

	// Agent capability checks on target server (mirroring NodeDialog + nodes.go).
	if !shared.ExternalManaged(target) {
		if candidate.Protocol == "snell" && candidate.ShadowTLSHost != "" && !target.SnellFixedPort {
			addBlocker("目标服务器 Agent 版本不支持 Snell 固定内层端口（需 0.6.2 及以上）")
		}
		if candidate.Protocol == "snell" && shared.SnellVersion(candidate) == 6 && !target.SnellV6 {
			addBlocker("目标服务器 Agent 版本不支持 Snell v6（需 0.6.11 及以上）")
		}
		if candidate.FirewallPolicy != "" && candidate.FirewallPolicy != "all" && !shared.ManualFirewall(target.FirewallMode) && !target.NodeFirewallPolicies {
			addBlocker("目标服务器 Agent 版本不支持节点防火墙来源策略")
		}
		if len(candidate.BlockedDomains) > 0 && target.AgentVersion != "" && !target.NodeDomainBlock {
			addBlocker("目标服务器 Agent 版本不支持域名拦截（需 0.6.24 及以上）")
		}
		if candidate.OutboundMode == "ip" {
			if err := checkNodeOutboundIP(target, candidate); err != nil {
				addBlocker(err.Error())
			}
		}
		if candidate.OutboundMode == "socks5" {
			if candidate.Enabled && target.AgentVersion != "" && !target.NodeSOCKSOutbound {
				addBlocker("目标服务器 Agent 版本不支持 SOCKS5 出口（需 0.6.26 及以上）")
			}
			if _, err := a.nodeUpstream(candidate); err != nil {
				addBlocker(err.Error())
			}
		}
		if (candidate.OutboundMode == "interface" || candidate.OutboundInterface != "") && target.AgentVersion != "" && !target.OutboundBindingSupport {
			addBlocker("目标服务器 Agent 版本不支持指定出口网卡（需 0.6.12 及以上）")
		}
		if err := checkSOCKSFirewall(target, candidate); err != nil {
			addBlocker(err.Error())
		}
	}

	// Validate node struct itself (excluding duplicate cert error already reported).
	var certForValidate *shared.Certificate
	if candidate.CertificateID != "" {
		if c, ok := ctx.certs[candidate.CertificateID]; ok {
			certForValidate = &c
		}
	}
	if err := shared.ValidateNode(candidate, certForValidate, !candidate.Enabled); err != nil {
		if candidate.Protocol != "anytls" || len(plan.preview.Blockers) == 0 {
			addBlocker(err.Error())
		}
	}

	// Route compatibility & NodeInternal reset checks.
	var clearedRouteIDs []string
	var routeCheckWorldBefore, routeCheckWorldAfter routeWorld
	if len(affectedRoutes) > 0 {
		routeCheckWorldBefore = routeWorld{
			servers:  ctx.servers,
			nodes:    make(map[string]shared.Node, len(ctx.nodes)),
			forwards: ctx.forwards,
			routes:   ctx.routes,
		}
		routeCheckWorldAfter = routeWorld{
			servers:  ctx.servers,
			nodes:    make(map[string]shared.Node, len(ctx.nodes)),
			forwards: ctx.forwards,
			routes:   make([]shared.Route, len(ctx.routes)),
		}
		copy(routeCheckWorldAfter.routes, ctx.routes)
		for _, n := range ctx.nodes {
			routeCheckWorldBefore.nodes[n.ID] = n
			routeCheckWorldAfter.nodes[n.ID] = n
		}
		routeCheckWorldAfter.nodes[candidate.ID] = candidate
	}
	for _, rt := range affectedRoutes {
		if slices.Contains(routeServers(rt), target.ID) {
			addBlocker(fmt.Sprintf("目标服务器已在链路“%s”的入口或中转跳中，不能同时作为该链路的落地服务器", rt.Name))
			continue
		}
		updatedRt := rt
		effectiveInternal := rt.NodeInternal
		if rt.NodeInternal && !routeLastHopsShareInternal(rt, target, ctx.servers) {
			effectiveInternal = false
			updatedRt.NodeInternal = false
			if updatedRt.NodeSourceMode == "internal" {
				updatedRt.NodeSourceMode = ""
			}
			plan.routesToClearInternal = append(plan.routesToClearInternal, updatedRt)
			clearedRouteIDs = append(clearedRouteIDs, rt.ID)
			addWarning(fmt.Sprintf("链路“%s”原使用内网地址连接落地节点，目标服务器不在同一内网，新服务器部署成功后将改为公网地址连接", rt.Name))
		}
		if hopAddress(target, effectiveInternal) == "" {
			addBlocker(fmt.Sprintf("目标服务器缺少可供链路“%s”连接的地址", rt.Name))
			continue
		}
		if rt.Enabled {
			if err := routeCheckWorldAfter.checkRoutePort(updatedRt); err != nil && routeCheckWorldBefore.checkRoutePort(rt) == nil {
				addBlocker(fmt.Sprintf("链路“%s”：%s", rt.Name, err.Error()))
			}
		}
	}

	// Agent proxy compatibility checks (cycle detection, support, source rules, internal fallback).
	var clearedProxyIDs []string
	for _, u := range proxyUsers {
		if u.ID == target.ID {
			addBlocker(fmt.Sprintf("不能将节点迁移到正在使用它作为 Agent 代理的服务器“%s”", u.Name))
			continue
		}
		if u.AgentVersion != "" && !u.AgentProxySupport {
			addBlocker(fmt.Sprintf("使用此代理的服务器“%s”Agent 版本不支持 SOCKS5 代理", u.Name))
		}
		if err := a.checkProxyReachesPanel(candidate); err != nil {
			addBlocker(err.Error())
		}
		// Detect control-plane proxy cycle after moving node onto target.
		seen := map[string]bool{u.ID: true}
		next := target.ID
		for next != "" {
			if seen[next] {
				addBlocker(fmt.Sprintf("迁移后服务器“%s”的 Agent 代理会形成循环依赖", u.Name))
				break
			}
			seen[next] = true
			srv, ok := ctx.servers[next]
			if !ok || srv.AgentProxyNodeID == "" {
				break
			}
			var nextNode shared.Node
			found := false
			for _, n := range ctx.nodes {
				if n.ID == srv.AgentProxyNodeID {
					nextNode = n
					found = true
					break
				}
			}
			if !found {
				break
			}
			if nextNode.ID == node.ID {
				next = target.ID
			} else {
				next = nextNode.ServerID
			}
		}
		updatedSrv := u
		if u.AgentProxyInternal && !sameInternalNetwork(u, target) {
			updatedSrv.AgentProxyInternal = false
			if updatedSrv.AgentProxySourceMode == "internal" {
				updatedSrv.AgentProxySourceMode = ""
			}
			clearedProxyIDs = append(clearedProxyIDs, u.ID)
			addWarning(fmt.Sprintf("服务器“%s”的 Agent 代理原使用内网地址，目标服务器不在同一内网，迁移时将改为公网地址", u.Name))
		}
		if u.AgentProxyNodeID == node.ID {
			if len(agentProxySourceAddresses(updatedSrv, candidate, target, updatedSrv.AgentProxyInternal, updatedSrv.AgentProxySourceMode)) == 0 && (!(candidate.Direct && candidate.FirewallPolicy == "all") || updatedSrv.AgentProxySourceMode == "internal") {
				addBlocker(fmt.Sprintf("无法为使用此代理的服务器“%s”生成新目标服务器的 Agent 代理来源规则", u.Name))
			}
			updatedSrv.AgentProxySwitchPending = true
		}
		if updatedSrv.AgentProxyInternal != u.AgentProxyInternal || updatedSrv.AgentProxySourceMode != u.AgentProxySourceMode || updatedSrv.AgentProxySwitchPending != u.AgentProxySwitchPending {
			plan.proxiesToClearInternal = append(plan.proxiesToClearInternal, updatedSrv)
		}
	}

	// Populate suggested fields for UI display.
	plan.preview.Suggested = nodeMigrateSuggestedFields{
		Port:              suggestedPort,
		PortReusable:      portReusable,
		Listen:            candidate.Listen,
		PublishAddress:    candidate.PublishAddress,
		OutboundMode:      candidate.OutboundMode,
		OutboundInterface: candidate.OutboundInterface,
		OutboundIP:        candidate.OutboundIP,
		CertificateID:     suggestedCertID,
		TLSName:           suggestedTLSName,
	}
	if candidate.Protocol == "snell" && candidate.ShadowTLSHost != "" {
		plan.preview.Suggested.SnellPort = suggestedSnellPort
		plan.preview.Suggested.SnellPortReusable = snellPortReusable
	}
	if req.Port != nil && *req.Port > 0 {
		plan.preview.Suggested.Port = *req.Port
	}
	if req.SnellPort != nil && *req.SnellPort > 0 && candidate.Protocol == "snell" && candidate.ShadowTLSHost != "" {
		plan.preview.Suggested.SnellPort = *req.SnellPort
	}

	now := ctx.now
	candidate.MigratingFromServerID = node.ServerID
	candidate.PreviousServerID = node.ServerID
	candidate.MigratedAt = &now
	candidate.MigrationSnapshot = &shared.NodeMigrationSnapshot{
		Port:                        node.Port,
		SnellPort:                   node.SnellPort,
		Listen:                      node.Listen,
		PublishAddress:              node.PublishAddress,
		OutboundMode:                node.OutboundMode,
		OutboundInterface:           node.OutboundInterface,
		OutboundIP:                  node.OutboundIP,
		CertificateID:               node.CertificateID,
		TLSName:                     node.TLSName,
		ClearedNodeInternalRouteIDs: clearedRouteIDs,
		ClearedProxyInternalIDs:     clearedProxyIDs,
	}

	plan.updatedNode = candidate
	plan.preview.CanMigrate = len(plan.preview.Blockers) == 0
	return plan
}

func parseMigrateQuery(r *http.Request) nodeMigrateRequest {
	q := r.URL.Query()
	req := nodeMigrateRequest{TargetServerID: strings.TrimSpace(q.Get("targetServerId"))}
	if raw := strings.TrimSpace(q.Get("port")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil {
			req.Port = &v
		}
	}
	if raw := strings.TrimSpace(q.Get("snellPort")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil {
			req.SnellPort = &v
		}
	}
	if q.Has("listen") {
		v := q.Get("listen")
		req.Listen = &v
	}
	if q.Has("publishAddress") {
		v := q.Get("publishAddress")
		req.PublishAddress = &v
	}
	if q.Has("outboundMode") {
		v := q.Get("outboundMode")
		req.OutboundMode = &v
	}
	if q.Has("outboundIp") {
		v := q.Get("outboundIp")
		req.OutboundIP = &v
	}
	if q.Has("outboundInterface") {
		v := q.Get("outboundInterface")
		req.OutboundInterface = &v
	}
	if q.Has("certificateId") {
		v := q.Get("certificateId")
		req.CertificateID = &v
	}
	if q.Has("tlsName") {
		v := q.Get("tlsName")
		req.TLSName = &v
	}
	return req
}

func (a *App) nodeMigratePreview(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	node, err := a.Store.Node(id)
	if err != nil {
		errorJSON(w, 404, "节点不存在")
		return
	}
	ctx, err := a.loadMigrationContext()
	if err != nil {
		errorJSON(w, 500, err.Error())
		return
	}
	req := parseMigrateQuery(r)
	plan := a.planNodeMigration(ctx, node, req, nil)
	writeJSON(w, 200, plan.preview)
}

func (a *App) nodeMigrate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	node, err := a.Store.Node(id)
	if err != nil {
		errorJSON(w, 404, "节点不存在")
		return
	}
	var req nodeMigrateRequest
	if !readJSON(w, r, &req) {
		return
	}
	req.TargetServerID = strings.TrimSpace(req.TargetServerID)

	ctx, err := a.loadMigrationContext()
	if err != nil {
		errorJSON(w, 500, err.Error())
		return
	}
	plan := a.planNodeMigration(ctx, node, req, nil)
	if !plan.preview.CanMigrate {
		writeJSON(w, 409, map[string]any{
			"error":    strings.Join(plan.preview.Blockers, "；"),
			"blockers": plan.preview.Blockers,
			"preview":  plan.preview,
		})
		return
	}

	if err := a.commitNodeMigrations([]nodeMigrationPlan{plan}); err != nil {
		errorJSON(w, 500, err.Error())
		return
	}
	if err := a.applyAfterNodeMigrations([]nodeMigrationPlan{plan}, req.TargetServerID); err != nil {
		errorJSON(w, 500, err.Error())
		return
	}

	detail := fmt.Sprintf("%s: %s -> %s", node.Name, plan.preview.SourceServerName, plan.preview.TargetServerName)
	a.auditRequest(r, "node.migrate", node.ID, detail)

	// Re-read node so response reflects updated RouteSources / AgentProxySources from syncRoutes.
	if latest, err := a.Store.Node(node.ID); err == nil {
		writeJSON(w, 200, latest)
		return
	}
	writeJSON(w, 200, plan.updatedNode)
}

func (a *App) commitNodeMigrations(plans []nodeMigrationPlan) error {
	tx, err := a.Store.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	routesSaved := map[string]bool{}
	serversSaved := map[string]bool{}

	for _, plan := range plans {
		if err := a.Store.UpdateNodeDataTx(tx, plan.updatedNode); err != nil {
			return err
		}
		for _, rt := range plan.routesToClearInternal {
			if routesSaved[rt.ID] {
				continue
			}
			routesSaved[rt.ID] = true
			if err := a.Store.PutRouteTx(tx, rt); err != nil {
				return err
			}
		}
		for _, srv := range plan.proxiesToClearInternal {
			if serversSaved[srv.ID] {
				continue
			}
			serversSaved[srv.ID] = true
			if err := a.Store.PutServerTx(tx, srv); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

func (a *App) applyAfterNodeMigrations(plans []nodeMigrationPlan, targetServerID string) error {
	nodeIDs := make([]string, 0, len(plans))
	proxyUserServers := map[string]bool{}
	for _, p := range plans {
		nodeIDs = append(nodeIDs, p.updatedNode.ID)
		for _, sid := range p.proxyUserServerIDs {
			proxyUserServers[sid] = true
		}
	}

	// Sync routes first so RouteSources and AgentProxySources are up-to-date
	// before queuing the target server's apply job.
	queued, err := a.syncRoutesReturningQueued()
	if err != nil {
		return err
	}

	if queued[targetServerID] != "nodes.apply" {
		if err := a.queueApply(targetServerID, "nodes.apply"); err != nil {
			return err
		}
		queued[targetServerID] = "nodes.apply"
	}

	// Re-apply servers whose nodes use any migrated node as SOCKS5 egress.
	upstreamUsers, err := a.upstreamUsers(nodeIDs...)
	if err != nil {
		return err
	}
	for _, u := range upstreamUsers {
		if queued[u.ServerID] == "nodes.apply" {
			continue
		}
		if err := a.queueApply(u.ServerID, "nodes.apply"); err != nil {
			return err
		}
		queued[u.ServerID] = "nodes.apply"
	}

	// Re-apply servers using any migrated SOCKS5 node as their Agent proxy.
	for sid := range proxyUserServers {
		if queued[sid] == "nodes.apply" {
			continue
		}
		srv, err := a.Store.Server(sid)
		if err != nil || shared.ExternalManaged(srv) || shared.OfflineManaged(srv) {
			continue
		}
		if err := a.queueApply(sid, "nodes.apply"); err != nil {
			return err
		}
		queued[sid] = "nodes.apply"
	}
	return nil
}

func (a *App) nodeMigrateCancel(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	node, err := a.Store.Node(id)
	if err != nil {
		errorJSON(w, 404, "节点不存在")
		return
	}
	if node.MigratingFromServerID == "" {
		errorJSON(w, 409, "该节点当前没有进行中的迁移")
		return
	}
	oldServerID := node.MigratingFromServerID
	targetServerID := node.ServerID

	oldServer, err := a.Store.Server(oldServerID)
	if err != nil {
		errorJSON(w, 409, "原服务器已不存在，无法撤销迁移")
		return
	}
	targetServer, targetExistsErr := a.Store.Server(targetServerID)

	restored := restoreMigratingNodeForSource(node, oldServerID)
	snap := node.MigrationSnapshot
	restored.MigratingFromServerID = ""
	restored.PreviousServerID = ""
	restored.MigratedAt = nil
	restored.MigrationSnapshot = nil
	restored.Status = "pending"
	restored.Error = ""

	// Pre-load routes and proxy-user servers BEFORE opening the transaction:
	// SQLite uses a single pooled connection, so querying Store.DB inside tx
	// would deadlock.
	var routesToRestore []shared.Route
	if snap != nil && len(snap.ClearedNodeInternalRouteIDs) > 0 {
		routes, err := a.Store.Routes()
		if err != nil {
			errorJSON(w, 500, err.Error())
			return
		}
		for _, rt := range routes {
			if rt.NodeID == restored.ID && slices.Contains(snap.ClearedNodeInternalRouteIDs, rt.ID) {
				rt.NodeInternal = true
				routesToRestore = append(routesToRestore, rt)
			}
		}
	}
	var serversToRestore []shared.Server
	if snap != nil && len(snap.ClearedProxyInternalIDs) > 0 {
		for _, sid := range snap.ClearedProxyInternalIDs {
			srv, err := a.Store.Server(sid)
			if err == nil && srv.AgentProxyNodeID == restored.ID {
				srv.AgentProxyInternal = true
				serversToRestore = append(serversToRestore, srv)
			}
		}
	}

	tx, err := a.Store.DB.Begin()
	if err != nil {
		errorJSON(w, 500, err.Error())
		return
	}
	defer tx.Rollback()

	if err := a.Store.UpdateNodeDataTx(tx, restored); err != nil {
		errorJSON(w, 500, err.Error())
		return
	}
	for _, rt := range routesToRestore {
		if err := a.Store.PutRouteTx(tx, rt); err != nil {
			errorJSON(w, 500, err.Error())
			return
		}
	}
	for _, srv := range serversToRestore {
		if err := a.Store.PutServerTx(tx, srv); err != nil {
			errorJSON(w, 500, err.Error())
			return
		}
	}
	if err := tx.Commit(); err != nil {
		errorJSON(w, 500, err.Error())
		return
	}

	queued, err := a.syncRoutesReturningQueued()
	if err != nil {
		errorJSON(w, 500, err.Error())
		return
	}
	if targetExistsErr == nil && !shared.ExternalManaged(targetServer) && queued[targetServerID] != "nodes.apply" {
		if err := a.queueApply(targetServerID, "nodes.apply"); err != nil {
			errorJSON(w, 500, err.Error())
			return
		}
		queued[targetServerID] = "nodes.apply"
	}
	if !shared.ExternalManaged(oldServer) && queued[oldServerID] != "nodes.apply" {
		if err := a.queueApply(oldServerID, "nodes.apply"); err != nil {
			errorJSON(w, 500, err.Error())
			return
		}
		queued[oldServerID] = "nodes.apply"
	}
	if err := a.reapplyUpstreamUsers(restored.ID); err != nil {
		errorJSON(w, 500, err.Error())
		return
	}
	if proxyUsers, err := a.proxyUsers(restored.ID); err == nil {
		for _, u := range proxyUsers {
			if queued[u.ID] == "nodes.apply" || shared.ExternalManaged(u) || shared.OfflineManaged(u) {
				continue
			}
			if err := a.queueApply(u.ID, "nodes.apply"); err != nil {
				errorJSON(w, 500, err.Error())
				return
			}
			queued[u.ID] = "nodes.apply"
		}
	}

	a.auditRequest(r, "node.migrate.cancel", restored.ID, fmt.Sprintf("%s: %s -> %s", restored.Name, targetServer.Name, oldServer.Name))
	if latest, err := a.Store.Node(restored.ID); err == nil {
		writeJSON(w, 200, latest)
		return
	}
	writeJSON(w, 200, restored)
}

func (a *App) planServerBatchMigration(
	ctx *migrationContext,
	sourceServerID string,
	req serverBatchMigrateRequest,
) (serverBatchMigratePreview, []nodeMigrationPlan) {
	source, hasSource := ctx.servers[sourceServerID]
	target, hasTarget := ctx.servers[req.TargetServerID]

	out := serverBatchMigratePreview{
		SourceServerID:   sourceServerID,
		SourceServerName: source.Name,
		TargetServerID:   req.TargetServerID,
		TargetServerName: target.Name,
		Blockers:         []string{},
		Warnings:         []string{},
		Nodes:            []nodeMigratePreview{},
	}

	if !hasSource {
		out.Blockers = append(out.Blockers, "原服务器不存在")
		return out, nil
	}
	if shared.ExternalManaged(source) {
		out.Blockers = append(out.Blockers, "暂不支持迁移外部管理服务器上的节点")
	}

	// Collect server-level warnings about non-node resources that batch migration does not touch.
	var manualForwardNames []string
	for _, f := range ctx.forwards {
		if f.ServerID == sourceServerID && f.RouteID == "" && !f.Deleting {
			manualForwardNames = append(manualForwardNames, f.Name)
		}
	}
	if len(manualForwardNames) > 0 {
		out.Warnings = append(out.Warnings, fmt.Sprintf("原服务器上有 %d 条手动转发规则（%s），批量迁移只迁移节点，请另行调整", len(manualForwardNames), strings.Join(manualForwardNames, "、")))
	}
	var entryRouteNames, midRouteNames []string
	for _, rt := range ctx.routes {
		if rt.EntryServerID == sourceServerID {
			entryRouteNames = append(entryRouteNames, rt.Name)
		}
		for _, hop := range rt.Hops {
			if slices.Contains(hop.ServerIDs, sourceServerID) {
				midRouteNames = append(midRouteNames, rt.Name)
				break
			}
		}
	}
	if len(entryRouteNames) > 0 {
		out.Warnings = append(out.Warnings, fmt.Sprintf("原服务器是 %d 条链路的入口（%s），批量迁移不会修改链路入口，请另行调整", len(entryRouteNames), strings.Join(entryRouteNames, "、")))
	}
	if len(midRouteNames) > 0 {
		out.Warnings = append(out.Warnings, fmt.Sprintf("原服务器是 %d 条链路的中转跳（%s），批量迁移不会修改中转跳，请另行调整", len(midRouteNames), strings.Join(midRouteNames, "、")))
	}

	var serverNodes []shared.Node
	for _, n := range ctx.nodes {
		if n.ServerID == sourceServerID && !n.Deleting {
			serverNodes = append(serverNodes, n)
		}
	}
	if len(serverNodes) == 0 {
		out.Blockers = append(out.Blockers, "原服务器上没有可迁移的节点")
		return out, nil
	}
	if !hasTarget {
		out.Blockers = append(out.Blockers, "目标服务器不存在")
		return out, nil
	}

	plans := make([]nodeMigrationPlan, 0, len(serverNodes))
	reservedOnTarget := make([]shared.Node, 0, len(serverNodes))
	allNodesOK := true

	for _, n := range serverNodes {
		nodeReq := nodeMigrateRequest{TargetServerID: req.TargetServerID}
		if req.Overrides != nil {
			if ov, ok := req.Overrides[n.ID]; ok {
				nodeReq = ov
				nodeReq.TargetServerID = req.TargetServerID
			}
		}
		plan := a.planNodeMigration(ctx, n, nodeReq, reservedOnTarget)
		plans = append(plans, plan)
		out.Nodes = append(out.Nodes, plan.preview)
		if !plan.preview.CanMigrate {
			allNodesOK = false
		}
		// Reserve the node's chosen/suggested ports on target so subsequent nodes in
		// the batch don't get assigned colliding ports.
		reserved := plan.updatedNode
		if nodeReq.Port == nil || *nodeReq.Port <= 0 {
			reserved.Port = plan.preview.Suggested.Port
		}
		if reserved.Protocol == "snell" && reserved.ShadowTLSHost != "" && (nodeReq.SnellPort == nil || *nodeReq.SnellPort <= 0) {
			reserved.SnellPort = plan.preview.Suggested.SnellPort
		}
		reservedOnTarget = append(reservedOnTarget, reserved)
	}

	out.CanMigrate = len(out.Blockers) == 0 && allNodesOK
	return out, plans
}

func (a *App) serverNodesMigratePreview(w http.ResponseWriter, r *http.Request) {
	sourceID := r.PathValue("id")
	if _, err := a.Store.Server(sourceID); err != nil {
		errorJSON(w, 404, "服务器不存在")
		return
	}
	ctx, err := a.loadMigrationContext()
	if err != nil {
		errorJSON(w, 500, err.Error())
		return
	}
	req := serverBatchMigrateRequest{TargetServerID: strings.TrimSpace(r.URL.Query().Get("targetServerId"))}
	if rawOverrides := strings.TrimSpace(r.URL.Query().Get("overrides")); rawOverrides != "" {
		var overrides map[string]nodeMigrateRequest
		if err := json.Unmarshal([]byte(rawOverrides), &overrides); err != nil {
			errorJSON(w, 400, "overrides 参数格式无效")
			return
		}
		req.Overrides = overrides
	}
	preview, _ := a.planServerBatchMigration(ctx, sourceID, req)
	writeJSON(w, 200, preview)
}

func (a *App) serverNodesMigrate(w http.ResponseWriter, r *http.Request) {
	sourceID := r.PathValue("id")
	if _, err := a.Store.Server(sourceID); err != nil {
		errorJSON(w, 404, "服务器不存在")
		return
	}
	var req serverBatchMigrateRequest
	if !readJSON(w, r, &req) {
		return
	}
	req.TargetServerID = strings.TrimSpace(req.TargetServerID)

	ctx, err := a.loadMigrationContext()
	if err != nil {
		errorJSON(w, 500, err.Error())
		return
	}
	preview, plans := a.planServerBatchMigration(ctx, sourceID, req)
	if !preview.CanMigrate {
		msg := strings.Join(preview.Blockers, "；")
		if msg == "" {
			var parts []string
			for _, np := range preview.Nodes {
				if !np.CanMigrate {
					parts = append(parts, fmt.Sprintf("%s：%s", np.NodeName, strings.Join(np.Blockers, "；")))
				}
			}
			msg = strings.Join(parts, " | ")
		}
		writeJSON(w, 409, map[string]any{
			"error":   msg,
			"preview": preview,
		})
		return
	}

	if err := a.commitNodeMigrations(plans); err != nil {
		errorJSON(w, 500, err.Error())
		return
	}
	if err := a.applyAfterNodeMigrations(plans, req.TargetServerID); err != nil {
		errorJSON(w, 500, err.Error())
		return
	}

	migrated := make([]shared.Node, 0, len(plans))
	for _, p := range plans {
		a.auditRequest(r, "node.migrate", p.updatedNode.ID, fmt.Sprintf("%s: %s -> %s", p.updatedNode.Name, preview.SourceServerName, preview.TargetServerName))
		if latest, err := a.Store.Node(p.updatedNode.ID); err == nil {
			migrated = append(migrated, latest)
		} else {
			migrated = append(migrated, p.updatedNode)
		}
	}

	writeJSON(w, 200, map[string]any{
		"migrated": migrated,
		"warnings": preview.Warnings,
	})
}

// queueMigrationCleanup schedules nodes.apply on old servers whose migrating
// nodes have successfully activated on their target server. Must be called
// WITHOUT holding any server lock to avoid lock-ordering deadlocks.
func (a *App) queueMigrationCleanup(oldServerIDs []string) {
	seen := map[string]bool{}
	for _, oldID := range oldServerIDs {
		if oldID == "" || seen[oldID] {
			continue
		}
		seen[oldID] = true
		srv, err := a.Store.Server(oldID)
		if err != nil {
			if !errors.Is(err, sql.ErrNoRows) {
				log.Printf("migration cleanup load server %s: %v", oldID, err)
			}
			// Old server was deleted: skip teardown cleanly.
			continue
		}
		if shared.ExternalManaged(srv) {
			continue
		}
		if err := a.queueApply(oldID, "nodes.apply"); err != nil {
			log.Printf("migration cleanup queueApply %s: %v", oldID, err)
		}
	}
}
