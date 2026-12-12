package server

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"mui/internal/shared"
)

const dockerFirewallUpgradeHint = "升级 Agent 到 0.6.39 后可确认是否真的绕过 UFW"

type dockerPortReachKind int

const (
	dockerPortReachLegacyBypass dockerPortReachKind = iota
	dockerPortReachDNATBypass
	dockerPortReachDockerUserCustom
	dockerPortReachUncertain
	dockerPortReachBackendUncertain
	dockerPortReachUserlandDisabled
	dockerPortReachProxyUFWAllowed
	dockerPortReachProxyUFWUncertain
	dockerPortReachProxyUFWDenied
)

type dockerPortReach struct {
	Exposed   bool
	Uncertain bool
	Kind      dockerPortReachKind
	Reason    string
}

func (r dockerPortReach) bypassesUFW() bool {
	return r.Kind == dockerPortReachDNATBypass || r.Kind == dockerPortReachLegacyBypass
}

func (r dockerPortReach) severityRank() int {
	switch r.Kind {
	case dockerPortReachDNATBypass, dockerPortReachLegacyBypass:
		return 4
	case dockerPortReachProxyUFWAllowed:
		return 3
	case dockerPortReachDockerUserCustom, dockerPortReachUncertain, dockerPortReachBackendUncertain, dockerPortReachProxyUFWUncertain:
		return 2
	default:
		return 1
	}
}

func effectiveDockerFirewallBackend(fw *shared.HealthDockerFirewallFacts) string {
	if s := strings.ToLower(strings.TrimSpace(fw.CmdlineFirewallBackend)); s != "" {
		return s
	}
	return strings.ToLower(strings.TrimSpace(fw.FirewallBackend))
}

func effectiveDockerBool(cmdline, daemon *bool, def bool) bool {
	if cmdline != nil {
		return *cmdline
	}
	if daemon != nil {
		return *daemon
	}
	return def
}

func effectiveDockerIPTables(fw *shared.HealthDockerFirewallFacts, v6 bool) bool {
	v4Enabled := effectiveDockerBool(fw.CmdlineIPTables, fw.IPTables, true)
	if !v6 {
		return v4Enabled
	}
	return v4Enabled && effectiveDockerBool(fw.CmdlineIP6Tables, fw.IP6Tables, true)
}

func effectiveDockerUserlandProxy(fw *shared.HealthDockerFirewallFacts) bool {
	return effectiveDockerBool(fw.CmdlineUserlandProxy, fw.UserlandProxy, true)
}

func sameNormalizedIPAddr(a, b string) bool {
	ia, errA := netip.ParseAddr(strings.TrimSpace(a))
	ib, errB := netip.ParseAddr(strings.TrimSpace(b))
	if errA != nil || errB != nil {
		return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
	}
	return ia.Unmap() == ib.Unmap()
}

func dnatMatchesPublishedPort(d shared.HealthDockerDNAT, p shared.HealthDockerPort, v6 bool) bool {
	if d.V6 != v6 {
		return false
	}
	proto := strings.ToLower(strings.TrimSpace(p.Proto))
	if proto == "" {
		proto = "tcp"
	}
	if d.Proto != "" && !strings.EqualFold(d.Proto, proto) {
		return false
	}
	if d.HostPort != p.HostPort {
		return false
	}
	dIP := strings.TrimSpace(d.HostIP)
	if dIP == "" || isWildcardBindAddr(dIP) {
		return true
	}
	if isLoopbackListenAddr(dIP) {
		return false
	}
	pIP := strings.TrimSpace(p.HostIP)
	if pIP == "" || isWildcardBindAddr(pIP) {
		return true
	}
	return sameNormalizedIPAddr(dIP, pIP)
}

// isUnconditionalDockerUserReturn reports whether r is literally Docker's
// default unconditional `-A DOCKER-USER -j RETURN` rule (no interface, source,
// protocol, port, conntrack, or other match criteria).
func isUnconditionalDockerUserReturn(r shared.HealthDockerUserRule) bool {
	if !strings.EqualFold(strings.TrimSpace(r.Target), "RETURN") {
		return false
	}
	if strings.TrimSpace(r.InIface) != "" || strings.TrimSpace(r.Source) != "" ||
		strings.TrimSpace(r.Proto) != "" || strings.TrimSpace(r.DPort) != "" {
		return false
	}
	raw := strings.TrimSpace(r.Raw)
	if raw == "" {
		return true
	}
	fields := strings.Fields(raw)
	if len(fields) == 4 && fields[0] == "-A" && fields[1] == "DOCKER-USER" &&
		(fields[2] == "-j" || fields[2] == "--jump") && strings.EqualFold(fields[3], "RETURN") {
		return true
	}
	return false
}

func hostHasNonLoopbackListenerForDockerPort(p shared.HealthDockerPort, v6 bool, facts shared.HealthFacts) (hasListener bool, verifiable bool) {
	if facts.Errors["listeners"] != "" || facts.Exposure == nil || !facts.Exposure.ListenersChecked || facts.Exposure.ListenersTruncated {
		return false, false
	}
	proto := strings.ToLower(strings.TrimSpace(p.Proto))
	if proto == "" {
		proto = "tcp"
	}
	// facts.Exposure.Listeners only enumerates TCP listening sockets (ss -lntp).
	if proto != "tcp" {
		return false, true
	}
	pIP := strings.TrimSpace(p.HostIP)
	for _, el := range facts.Exposure.Listeners {
		if el.Port != p.HostPort || isLoopbackListenAddr(el.Address) {
			continue
		}
		elV4, elV6 := listenerFamilies(el)
		if (v6 && !elV6) || (!v6 && !elV4) {
			continue
		}
		if pIP == "" || isWildcardBindAddr(pIP) || isWildcardBindAddr(el.Address) || sameNormalizedIPAddr(pIP, el.Address) {
			return true, true
		}
	}
	return false, true
}

func dockerPortFamilies(p shared.HealthDockerPort) (v4, v6 bool) {
	addr := strings.TrimSpace(p.HostIP)
	if addr == "" {
		return true, false
	}
	return listenerAddressFamilies(addr)
}

func dockerPublishedPortFamilyPath(c shared.HealthDockerContainer, p shared.HealthDockerPort, v6 bool, facts shared.HealthFacts, server shared.Server) dockerPortReach {
	_ = c
	addr := strings.TrimSpace(p.HostIP)
	if addr == "" {
		if v6 {
			addr = "::"
		} else {
			addr = "0.0.0.0"
		}
	}

	// 1. Old Agent (no Firewall facts collected): keep legacy judgment + upgrade hint.
	if facts.Docker == nil || facts.Docker.Firewall == nil || !facts.Docker.Firewall.Checked {
		reason := "Docker 发布的非回环端口直接写 iptables 会绕过 UFW（可能对外开放）"
		if isWildcardBindAddr(addr) {
			reason = "Docker 绑定通配地址并直接写 iptables 绕过 UFW（可能对外开放）"
		}
		return dockerPortReach{
			Exposed: true,
			Kind:    dockerPortReachLegacyBypass,
			Reason:  reason,
		}
	}

	fw := facts.Docker.Firewall
	configIPTables := effectiveDockerIPTables(fw, v6)
	firewallBackend := effectiveDockerFirewallBackend(fw)

	natChecked := fw.NATChecked4
	filterChecked := fw.DockerUserChecked4
	natErrKey, filterErrKey := "nat4", "filter4"
	legacyPresent := fw.LegacyTablesPresent4
	variant := fw.IPTablesVariant4
	if v6 {
		natChecked = fw.NATChecked6
		filterChecked = fw.DockerUserChecked6
		natErrKey, filterErrKey = "nat6", "filter6"
		legacyPresent = fw.LegacyTablesPresent6
		variant = fw.IPTablesVariant6
	}

	// A. Effective firewall-backend is "nftables" while Docker iptables is enabled:
	//    panel does not parse nft rules yet, so fail closed as BackendUncertain.
	//    When effective iptables=false, backend is irrelevant and falls through to 4a/4b.
	if configIPTables && firewallBackend == "nftables" {
		return dockerPortReach{
			Exposed:   false,
			Uncertain: true,
			Kind:      dockerPortReachBackendUncertain,
			Reason:    "Docker 使用 nftables 防火墙后端，面板暂不解析 nft 规则，无法确认是否绕过 UFW",
		}
	}

	// B. iptables-save warned that legacy tables are also present on this family:
	//    Docker DNAT or DOCKER-USER rules may live in the other backend.
	if configIPTables && legacyPresent {
		return dockerPortReach{
			Exposed:   false,
			Uncertain: true,
			Kind:      dockerPortReachBackendUncertain,
			Reason:    "iptables-save 提示同时存在 legacy 表，Docker 规则可能在另一套后端中，无法确认是否绕过 UFW",
		}
	}

	// C. Check live nat table DNAT rules for this port & address family (3a / 3b / 3c).
	matchedDNAT := false
	for _, d := range fw.DNAT {
		if dnatMatchesPublishedPort(d, p, v6) {
			matchedDNAT = true
			break
		}
	}

	// 3. Matching DNAT found in nat DOCKER chain.
	if matchedDNAT {
		if !filterChecked || fw.DockerUserTruncated {
			cause := "DOCKER-USER 规则采集被截断"
			if !filterChecked {
				if msg := strings.TrimSpace(fw.Errors[filterErrKey]); msg != "" {
					cause = msg
				} else {
					cause = "未能读取 filter 表 DOCKER-USER 链"
				}
			}
			return dockerPortReach{
				Exposed:   false,
				Uncertain: true,
				Kind:      dockerPortReachUncertain,
				Reason:    fmt.Sprintf("Docker 存在 DNAT 规则，但未能完整读取 DOCKER-USER 链（%s），无法确认是否限制了公网来源", cause),
			}
		}

		var familyUserRules []shared.HealthDockerUserRule
		for _, r := range fw.DockerUserRules {
			if r.V6 == v6 {
				familyUserRules = append(familyUserRules, r)
			}
		}

		// 3a. Empty or single unconditional RETURN -> directly bypasses UFW.
		if len(familyUserRules) == 0 || (len(familyUserRules) == 1 && isUnconditionalDockerUserReturn(familyUserRules[0])) {
			reason := "Docker 发布的非回环端口直接写 iptables 绕过 UFW（可能对外开放）"
			if isWildcardBindAddr(addr) {
				reason = "Docker 绑定通配地址并直接写 iptables 绕过 UFW（可能对外开放）"
			}
			return dockerPortReach{
				Exposed: true,
				Kind:    dockerPortReachDNATBypass,
				Reason:  reason,
			}
		}

		// 3b. Custom rules in DOCKER-USER -> do not parse arbitrary semantics, mark uncertain.
		customCount := 0
		for _, r := range familyUserRules {
			if !isUnconditionalDockerUserReturn(r) {
				customCount++
			}
		}
		if customCount == 0 {
			customCount = len(familyUserRules)
		}
		return dockerPortReach{
			Exposed:   false,
			Uncertain: true,
			Kind:      dockerPortReachDockerUserCustom,
			Reason:    fmt.Sprintf("Docker 直接写 iptables，但 DOCKER-USER 链存在 %d 条自定义规则，无法自动确认是否限制了公网来源", customCount),
		}
	}

	// 3c. No matching DNAT seen, but nat collection failed or was truncated -> cannot confirm.
	if !natChecked || fw.DNATTruncated {
		cause := "nat 表 DNAT 规则采集被截断"
		if !natChecked {
			if msg := strings.TrimSpace(fw.Errors[natErrKey]); msg != "" {
				cause = msg
			} else {
				cause = "未能读取 nat 表 DOCKER 链"
			}
		}
		return dockerPortReach{
			Exposed:   false,
			Uncertain: true,
			Kind:      dockerPortReachUncertain,
			Reason:    fmt.Sprintf("未能完整读取 nat 表（%s），无法确认是否存在 DNAT 转发规则", cause),
		}
	}

	// D. No matching DNAT in iptables-save, yet effective Docker config enables
	//    iptables for this family -> never assume safe (backend mismatch or
	//    non-iptables backend would silently hide live DNAT); fail closed as BackendUncertain.
	if configIPTables {
		variantLabel := strings.TrimSpace(variant)
		if variantLabel == "" {
			variantLabel = "未知后端"
		}
		return dockerPortReach{
			Exposed:   false,
			Uncertain: true,
			Kind:      dockerPortReachBackendUncertain,
			Reason:    fmt.Sprintf("配置开启 Docker iptables，但 iptables-save（%s）中未见该端口的 DNAT；可能是 iptables legacy/nft 后端不一致或 Docker 使用其他防火墙后端，无法确认是否绕过 UFW", variantLabel),
		}
	}

	// 4. Effective iptables is explicitly disabled and live nat table has no matching DNAT.
	// 4a. userland-proxy disabled -> no host listener unless cross-check finds one.
	if !effectiveDockerUserlandProxy(fw) {
		hasHostListener, verifiable := hostHasNonLoopbackListenerForDockerPort(p, v6, facts)
		if verifiable && !hasHostListener {
			return dockerPortReach{
				Exposed:   false,
				Uncertain: false,
				Kind:      dockerPortReachUserlandDisabled,
				Reason:    "Docker 已关闭 iptables 与 userland-proxy，宿主机未监听该端口",
			}
		}
	}

	// 4b. Port goes through docker-proxy on host INPUT chain, subject to UFW.
	proto := strings.ToLower(strings.TrimSpace(p.Proto))
	if proto == "" {
		proto = "tcp"
	}
	lpProto := proto
	lpAddr := addr
	if v6 {
		if proto == "udp" {
			lpProto = "udp6"
		} else {
			lpProto = "tcp6"
		}
		if lpAddr == "" || lpAddr == "*" {
			lpAddr = "::"
		}
	} else {
		if lpAddr == "" || lpAddr == "*" {
			lpAddr = "0.0.0.0"
		}
	}

	lp := shared.IDSListenPort{
		Proto:   lpProto,
		Address: lpAddr,
		Port:    p.HostPort,
	}
	exposed, hostReason, uncertain := analyzeHostListenerPublicReach(lp, facts, server)
	if exposed {
		return dockerPortReach{
			Exposed:   true,
			Uncertain: false,
			Kind:      dockerPortReachProxyUFWAllowed,
			Reason:    "Docker 未直接写 iptables，端口经 docker-proxy 受 UFW 约束；" + hostReason,
		}
	}
	if len(uncertain) > 0 {
		return dockerPortReach{
			Exposed:   false,
			Uncertain: true,
			Kind:      dockerPortReachProxyUFWUncertain,
			Reason:    "Docker 未直接写 iptables，端口经 docker-proxy 受 UFW 约束，但无法确认 UFW 是否放行（" + strings.Join(uncertain, "；") + "）",
		}
	}
	return dockerPortReach{
		Exposed:   false,
		Uncertain: false,
		Kind:      dockerPortReachProxyUFWDenied,
		Reason:    "Docker 未直接写 iptables，UFW 已拒绝该端口的公网访问",
	}
}

// dockerPublishedPortPath is the single source of truth determining whether a
// non-loopback Docker published port bypasses UFW, is filtered by UFW via
// docker-proxy, is not listening, or cannot be verified.
func dockerPublishedPortPath(c shared.HealthDockerContainer, p shared.HealthDockerPort, facts shared.HealthFacts, server shared.Server) dockerPortReach {
	v4, v6 := dockerPortFamilies(p)
	if v4 && v6 {
		r4 := dockerPublishedPortFamilyPath(c, p, false, facts, server)
		r6 := dockerPublishedPortFamilyPath(c, p, true, facts, server)
		return mergeFamilyDockerPortReaches(r4, r6)
	}
	return dockerPublishedPortFamilyPath(c, p, v6 && !v4, facts, server)
}

func mergeFamilyDockerPortReaches(r4, r6 dockerPortReach) dockerPortReach {
	winner := r4
	if r6.severityRank() > r4.severityRank() {
		winner = r6
	}
	if r4.Kind == r6.Kind && r4.Reason == r6.Reason {
		return winner
	}
	winner.Reason = fmt.Sprintf("IPv4：%s；IPv6：%s", r4.Reason, r6.Reason)
	return winner
}

type mergedDockerPortEvaluation struct {
	HostPort      int
	ContainerPort int
	Proto         string
	Addresses     []string
	Endpoint      string
	HasV4         bool
	HasV6         bool
	Wildcard      bool
	HasLegacy     bool
	Reach         dockerPortReach
}

func formatAddrToken(addr string) string {
	a := strings.TrimSpace(addr)
	if a == "" {
		return "0.0.0.0"
	}
	if strings.Contains(a, ":") && !strings.HasPrefix(a, "[") {
		return "[" + a + "]"
	}
	return a
}

func formatMergedDockerEndpoint(addrs []string, hostPort, containerPort int, proto string) string {
	if proto == "" {
		proto = "tcp"
	}
	ordered := make([]string, 0, len(addrs))
	var v4Addrs, v6Addrs []string
	seen := make(map[string]bool, len(addrs))
	for _, raw := range addrs {
		a := strings.TrimSpace(raw)
		if a == "" {
			a = "0.0.0.0"
		}
		if seen[a] {
			continue
		}
		seen[a] = true
		if strings.Contains(a, ":") {
			v6Addrs = append(v6Addrs, formatAddrToken(a))
		} else {
			v4Addrs = append(v4Addrs, a)
		}
	}
	slices.Sort(v4Addrs)
	slices.Sort(v6Addrs)
	ordered = append(ordered, v4Addrs...)
	ordered = append(ordered, v6Addrs...)
	if len(ordered) == 0 {
		ordered = []string{"0.0.0.0"}
	}
	hostPart := strings.Join(ordered, " / ")
	if containerPort > 0 && containerPort != hostPort {
		return fmt.Sprintf("%s:%d->%d/%s", hostPart, hostPort, containerPort, proto)
	}
	return fmt.Sprintf("%s:%d/%s", hostPart, hostPort, proto)
}

// evaluateMergedContainerPorts evaluates every non-loopback published port on
// container c via dockerPublishedPortPath and merges IPv4/IPv6 bindings sharing
// the same (HostPort, ContainerPort, Proto) into one display item (e.g.
// "0.0.0.0 / [::]:3306/tcp"), choosing the more severe reach outcome when
// address families differ.
func evaluateMergedContainerPorts(c shared.HealthDockerContainer, facts shared.HealthFacts, server shared.Server) []mergedDockerPortEvaluation {
	type groupKey struct {
		hostPort      int
		containerPort int
		proto         string
	}
	type groupState struct {
		key      groupKey
		addrs    []string
		seenAddr map[string]bool
		hasV4    bool
		hasV6    bool
		wildcard bool
		v4Reach  *dockerPortReach
		v6Reach  *dockerPortReach
	}

	var order []groupKey
	groups := make(map[groupKey]*groupState)

	mergeSameFamily := func(cur *dockerPortReach, next dockerPortReach) *dockerPortReach {
		if cur == nil {
			cp := next
			return &cp
		}
		if next.severityRank() > cur.severityRank() {
			cp := next
			return &cp
		}
		cp := *cur
		return &cp
	}

	for _, p := range c.Ports {
		if p.HostPort <= 0 || isLoopbackListenAddr(p.HostIP) {
			continue
		}
		proto := strings.ToLower(strings.TrimSpace(p.Proto))
		if proto == "" {
			proto = "tcp"
		}
		addr := strings.TrimSpace(p.HostIP)
		if addr == "" {
			addr = "0.0.0.0"
		}
		gk := groupKey{
			hostPort:      p.HostPort,
			containerPort: p.ContainerPort,
			proto:         proto,
		}
		gs, exists := groups[gk]
		if !exists {
			gs = &groupState{
				key:      gk,
				seenAddr: map[string]bool{},
			}
			groups[gk] = gs
			order = append(order, gk)
		}
		if !gs.seenAddr[addr] {
			gs.seenAddr[addr] = true
			gs.addrs = append(gs.addrs, addr)
		}
		if isWildcardBindAddr(addr) {
			gs.wildcard = true
		}

		v4, v6 := dockerPortFamilies(p)
		if v4 {
			gs.hasV4 = true
			r := dockerPublishedPortFamilyPath(c, p, false, facts, server)
			gs.v4Reach = mergeSameFamily(gs.v4Reach, r)
		}
		if v6 {
			gs.hasV6 = true
			r := dockerPublishedPortFamilyPath(c, p, true, facts, server)
			gs.v6Reach = mergeSameFamily(gs.v6Reach, r)
		}
	}

	out := make([]mergedDockerPortEvaluation, 0, len(order))
	for _, gk := range order {
		gs := groups[gk]
		var reach dockerPortReach
		hasLegacy := false
		switch {
		case gs.v4Reach != nil && gs.v6Reach != nil:
			reach = mergeFamilyDockerPortReaches(*gs.v4Reach, *gs.v6Reach)
			hasLegacy = gs.v4Reach.Kind == dockerPortReachLegacyBypass || gs.v6Reach.Kind == dockerPortReachLegacyBypass
		case gs.v4Reach != nil:
			reach = *gs.v4Reach
			hasLegacy = gs.v4Reach.Kind == dockerPortReachLegacyBypass
		case gs.v6Reach != nil:
			reach = *gs.v6Reach
			hasLegacy = gs.v6Reach.Kind == dockerPortReachLegacyBypass
		}
		out = append(out, mergedDockerPortEvaluation{
			HostPort:      gk.hostPort,
			ContainerPort: gk.containerPort,
			Proto:         gk.proto,
			Addresses:     gs.addrs,
			Endpoint:      formatMergedDockerEndpoint(gs.addrs, gk.hostPort, gk.containerPort, gk.proto),
			HasV4:         gs.hasV4,
			HasV6:         gs.hasV6,
			Wildcard:      gs.wildcard,
			HasLegacy:     hasLegacy,
			Reach:         reach,
		})
	}
	return out
}
