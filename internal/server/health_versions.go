package server

import (
	"cmp"
	"fmt"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"mui/internal/shared"
)

const (
	eolExpiringSoonDays   = 90
	maxFleetSoftwareHosts = 1000
)

var leadingNumericVersionRe = regexp.MustCompile(`^[vV]?([0-9]+(?:\.[0-9]+)*)`)

// extractLeadingNumericVersion extracts the leading numeric dot-separated
// version prefix (e.g. "16.4-alpine" -> "16.4", "7.2.4-bookworm" -> "7.2.4",
// "v2.8.4" -> "2.8.4"). Returns "" when raw does not start with a version number.
func extractLeadingNumericVersion(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || strings.EqualFold(s, "latest") {
		return ""
	}
	m := leadingNumericVersionRe.FindStringSubmatch(s)
	if len(m) != 2 {
		return ""
	}
	return m[1]
}

func parseNumericVersionSegments(raw string) ([]int, bool) {
	num := extractLeadingNumericVersion(raw)
	if num == "" {
		return nil, false
	}
	parts := strings.Split(num, ".")
	segs := make([]int, 0, len(parts))
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil, false
		}
		segs = append(segs, n)
	}
	return segs, len(segs) > 0
}

// compareNumericVersion compares two version strings strictly by their leading
// numeric dot-separated segments, ignoring any trailing suffixes (e.g. -alpine,
// -bookworm, +maria). Missing trailing segments are treated as 0.
func compareNumericVersion(a, b string) (int, bool) {
	sa, okA := parseNumericVersionSegments(a)
	sb, okB := parseNumericVersionSegments(b)
	if !okA || !okB {
		return 0, false
	}
	n := len(sa)
	if len(sb) > n {
		n = len(sb)
	}
	for i := 0; i < n; i++ {
		var va, vb int
		if i < len(sa) {
			va = sa[i]
		}
		if i < len(sb) {
			vb = sb[i]
		}
		if va != vb {
			if va < vb {
				return -1, true
			}
			return 1, true
		}
	}
	return 0, true
}

// matchVersionCycle finds the longest matching cycle in cycles where version
// equals cycle or starts with cycle + ".". Never guesses when no cycle matches.
func matchVersionCycle(cycles []versionCycle, rawVersion string) (versionCycle, bool) {
	ver := extractLeadingNumericVersion(rawVersion)
	if ver == "" {
		return versionCycle{}, false
	}
	var best versionCycle
	bestLen := -1
	for _, c := range cycles {
		cyc := strings.TrimSpace(c.Cycle)
		if cyc == "" {
			continue
		}
		if ver == cyc || strings.HasPrefix(ver, cyc+".") {
			if len(cyc) > bestLen {
				best = c
				bestLen = len(cyc)
			}
		}
	}
	if bestLen < 0 {
		return versionCycle{}, false
	}
	return best, true
}

// evaluateCycleSupport evaluates a single release cycle's support status against
// today (UTC date). For app.eol: EOL date <= today (or EOL == true) is "eol";
// EOL date within 90 days is "expiring_soon"; otherwise "maintained".
func evaluateCycleSupport(c versionCycle, now time.Time) (status string, eolDate string, daysLeft int) {
	today := time.Date(now.UTC().Year(), now.UTC().Month(), now.UTC().Day(), 0, 0, 0, 0, time.UTC)
	if c.EOLDate != "" {
		if t, err := time.Parse("2006-01-02", c.EOLDate); err == nil {
			if !t.After(today) {
				return shared.SoftwareSupportEOL, c.EOLDate, 0
			}
			days := int(t.Sub(today) / (24 * time.Hour))
			if days < eolExpiringSoonDays {
				return shared.SoftwareSupportExpiringSoon, c.EOLDate, days
			}
			return shared.SoftwareSupportMaintained, c.EOLDate, days
		}
	}
	if c.EOL != nil {
		if *c.EOL {
			return shared.SoftwareSupportEOL, "", 0
		}
		return shared.SoftwareSupportMaintained, "", -1
	}
	return shared.SoftwareSupportUnknown, "", -1
}

// productOverallLatestVersion returns the latest upstream version across all
// cycles of a product (or Product.Latest for GitHub Releases like sing-box).
func productOverallLatestVersion(p productVersionData) string {
	if s := strings.TrimSpace(p.Latest); s != "" {
		return s
	}
	best := ""
	for _, c := range p.Cycles {
		cand := strings.TrimSpace(c.Latest)
		if cand == "" {
			continue
		}
		if best == "" {
			best = cand
			continue
		}
		if cmp, ok := compareNumericVersion(cand, best); ok && cmp > 0 {
			best = cand
		}
	}
	return best
}

type containerProductSpec struct {
	EnvVar      string
	Product     string
	DisplayName string
}

var containerProductEnvSpecs = []containerProductSpec{
	{EnvVar: "PG_VERSION", Product: "postgresql", DisplayName: "PostgreSQL"},
	{EnvVar: "MYSQL_VERSION", Product: "mysql", DisplayName: "MySQL"},
	{EnvVar: "MARIADB_VERSION", Product: "mariadb", DisplayName: "MariaDB"},
	{EnvVar: "REDIS_VERSION", Product: "redis", DisplayName: "Redis"},
	{EnvVar: "NGINX_VERSION", Product: "nginx", DisplayName: "nginx"},
	{EnvVar: "MONGO_VERSION", Product: "mongodb", DisplayName: "MongoDB"},
	{EnvVar: "HAPROXY_VERSION", Product: "haproxy", DisplayName: "HAProxy"},
	{EnvVar: "CADDY_VERSION", Product: "caddy", DisplayName: "Caddy"},
}

func productFromImageBase(repo string) (product, displayName string) {
	if repo == "" {
		return "", ""
	}
	switch strings.ToLower(path.Base(repo)) {
	case "postgres", "postgresql":
		return "postgresql", "PostgreSQL"
	case "mysql":
		return "mysql", "MySQL"
	case "mariadb":
		return "mariadb", "MariaDB"
	case "redis":
		return "redis", "Redis"
	case "nginx":
		return "nginx", "nginx"
	case "mongo", "mongodb":
		return "mongodb", "MongoDB"
	case "haproxy":
		return "haproxy", "HAProxy"
	case "caddy":
		return "caddy", "Caddy"
	default:
		return "", ""
	}
}

// isFloatingMajorImageTag reports whether a version string came from a Docker
// image tag (rather than a version environment variable) and specifies fewer
// numeric segments than the cycle's latest version (e.g. postgres:16 vs 16.16,
// nginx:1.26 vs 1.26.3). Such rolling major/minor tags track the latest patch
// on pull and must not be flagged as patch-behind.
func isFloatingMajorImageTag(version string, fromImageTag bool, cycleLatest string) bool {
	if !fromImageTag {
		return false
	}
	verSegs, okV := parseNumericVersionSegments(version)
	latSegs, okL := parseNumericVersionSegments(cycleLatest)
	if !okV || !okL {
		return false
	}
	return len(verSegs) < len(latSegs)
}

func identifyContainerVersionProduct(c shared.HealthDockerContainer) (product, displayName, version string, fromImageTag bool) {
	// 1. Prefer allowlisted version environment variable for both product and version.
	for _, spec := range containerProductEnvSpecs {
		if raw := strings.TrimSpace(c.VersionEnv[spec.EnvVar]); raw != "" {
			product = spec.Product
			displayName = spec.DisplayName
			if v := extractLeadingNumericVersion(raw); v != "" {
				return product, displayName, v, false
			}
			break
		}
	}
	// 2. Fallback to image repository basename for product identification.
	repo, tag := parseDockerImageRef(c.Image)
	if product == "" {
		product, displayName = productFromImageBase(repo)
	}
	if product == "" {
		return "", "", "", false
	}
	// 3. Fallback to leading numeric part of image tag (excluding latest / empty).
	if v := extractLeadingNumericVersion(tag); v != "" {
		return product, displayName, v, true
	}
	return product, displayName, "", false
}

type containerExposureKind int

const (
	containerExposureNone containerExposureKind = iota
	containerExposurePublishedPort          // 3a or legacy: bypasses UFW
	containerExposurePublishedPortProxy     // 4b: exposed via docker-proxy + UFW allowed
	containerExposurePublishedPortUncertain // 3b / 3c / 4b uncertain: conservatively exposed
	containerExposurePublishedPortSafe      // 4a / 4b denied: not exposed
	containerExposureHostNetworkListener
	containerExposureHostNetworkIncomplete
	containerExposureHostNetworkUFWDenied
)

type containerExposureInfo struct {
	Exposed bool
	Kind    containerExposureKind
	Note    string
}

// evaluateContainerExposure is the single source of truth used by image.vuln,
// app.patch_behind, and app.eol to determine whether a Docker container is
// publicly exposed and why:
//  1. Published non-loopback host ports: delegates to dockerPublishedPortPath
//     via evaluateMergedContainerPorts so DNAT bypass (3a), DOCKER-USER/nat
//     uncertainty (3b/3c), userland-proxy disabled (4a), and docker-proxy+UFW
//     (4b) follow the exact same rules as net.risky_service and net.docker_bypass.
//  2. network_mode == "host": inspects B2-1 non-loopback listener ownership
//     (facts.Exposure.Listeners matched against facts.Apps.Listeners with
//     Owner=="container") and evaluates each candidate listener against UFW via
//     analyzeHostListenerPublicReach (shared with evalNetRiskyService).
//     Because the current Agent only reports Owner=="container" without a per-
//     container ID, multiple host-network containers cannot be distinguished and
//     are conservatively grouped: if any container listener is allowed by UFW or
//     uncertain, all host-network containers are treated as exposed.
//  3. All other modes without non-loopback published ports: not exposed.
func evaluateContainerExposure(c shared.HealthDockerContainer, facts shared.HealthFacts, server shared.Server) containerExposureInfo {
	if merged := evaluateMergedContainerPorts(c, facts, server); len(merged) > 0 {
		best := merged[0]
		hasLegacy := best.HasLegacy
		for _, g := range merged[1:] {
			if g.HasLegacy {
				hasLegacy = true
			}
			if g.Reach.severityRank() > best.Reach.severityRank() {
				best = g
			}
		}
		switch best.Reach.Kind {
		case dockerPortReachLegacyBypass:
			return containerExposureInfo{
				Exposed: true,
				Kind:    containerExposurePublishedPort,
				Note:    dockerFirewallUpgradeHint,
			}
		case dockerPortReachDNATBypass:
			note := ""
			if hasLegacy {
				note = dockerFirewallUpgradeHint
			}
			return containerExposureInfo{
				Exposed: true,
				Kind:    containerExposurePublishedPort,
				Note:    note,
			}
		case dockerPortReachProxyUFWAllowed:
			return containerExposureInfo{
				Exposed: true,
				Kind:    containerExposurePublishedPortProxy,
				Note:    best.Reach.Reason,
			}
		case dockerPortReachUserlandDisabled, dockerPortReachProxyUFWDenied:
			// 4a (userland-proxy off, no host listener) or 4b (UFW denied).
			return containerExposureInfo{
				Exposed: false,
				Kind:    containerExposurePublishedPortSafe,
				Note:    best.Reach.Reason,
			}
		case dockerPortReachDockerUserCustom, dockerPortReachUncertain, dockerPortReachBackendUncertain, dockerPortReachProxyUFWUncertain:
			return containerExposureInfo{
				Exposed: true,
				Kind:    containerExposurePublishedPortUncertain,
				Note:    best.Reach.Reason + "，保守判定为对外开放",
			}
		default:
			// Exhaustive fail-closed fallback: any future/unknown reach kind is
			// conservatively treated as uncertain/exposed rather than safe.
			reason := best.Reach.Reason
			if reason == "" {
				reason = "无法确认 Docker 端口暴露状态"
			}
			return containerExposureInfo{
				Exposed: true,
				Kind:    containerExposurePublishedPortUncertain,
				Note:    reason + "，保守判定为对外开放",
			}
		}
	}
	if !strings.EqualFold(strings.TrimSpace(c.NetworkMode), "host") {
		return containerExposureInfo{}
	}

	if facts.Errors["listeners"] != "" ||
		facts.Exposure == nil || !facts.Exposure.ListenersChecked ||
		facts.Apps == nil || !facts.Apps.ListenersChecked {
		return containerExposureInfo{
			Exposed: true,
			Kind:    containerExposureHostNetworkIncomplete,
			Note:    "宿主机网络容器，监听端口采集失败，保守判定为对外开放",
		}
	}
	if facts.Exposure.ListenersTruncated || facts.Apps.ListenersTruncated {
		return containerExposureInfo{
			Exposed: true,
			Kind:    containerExposureHostNetworkIncomplete,
			Note:    "宿主机网络容器，监听端口列表被截断，保守判定为对外开放",
		}
	}

	// Collect ports reported by Agent as belonging to a container process.
	containerPorts := make(map[int]bool)
	hasPortlessContainerListener := false
	for _, lp := range facts.Apps.Listeners {
		if lp.Owner != shared.ListenerOwnerContainer {
			continue
		}
		if len(lp.Ports) == 0 {
			hasPortlessContainerListener = true
			continue
		}
		for _, port := range lp.Ports {
			if port > 0 {
				containerPorts[port] = true
			}
		}
	}

	// Select non-loopback Exposure.Listeners entries whose port belongs to a
	// container listener (preserving exact address family and bind address for
	// UFW matching).
	var candidates []shared.IDSListenPort
	anyPortInExposure := make(map[int]bool, len(facts.Exposure.Listeners))
	for _, el := range facts.Exposure.Listeners {
		if el.Port <= 0 {
			continue
		}
		anyPortInExposure[el.Port] = true
		if !containerPorts[el.Port] || isLoopbackListenAddr(el.Address) {
			continue
		}
		candidates = append(candidates, el)
	}
	// If a container-owned port in Apps.Listeners is absent from
	// Exposure.Listeners (e.g. snapshot drift), conservatively check wildcard
	// IPv4/IPv6 reachability rather than silently dropping it.
	var missingPorts []int
	for port := range containerPorts {
		if !anyPortInExposure[port] {
			missingPorts = append(missingPorts, port)
		}
	}
	slices.Sort(missingPorts)
	for _, port := range missingPorts {
		candidates = append(candidates, shared.IDSListenPort{
			Proto:   "tcp",
			Address: "*",
			Port:    port,
		})
	}
	if len(candidates) == 0 && !hasPortlessContainerListener {
		return containerExposureInfo{}
	}

	var exposedPorts []int
	seenExposedPort := make(map[int]bool)
	var firstExposedReason string
	var uncertainReasons []string
	seenUncertain := make(map[string]bool)
	for _, lp := range candidates {
		exposed, reason, uncertain := analyzeHostListenerPublicReach(lp, facts, server)
		if exposed {
			if firstExposedReason == "" {
				firstExposedReason = reason
			}
			if lp.Port > 0 && !seenExposedPort[lp.Port] {
				seenExposedPort[lp.Port] = true
				exposedPorts = append(exposedPorts, lp.Port)
			}
		}
		for _, u := range uncertain {
			if u != "" && !seenUncertain[u] {
				seenUncertain[u] = true
				uncertainReasons = append(uncertainReasons, u)
			}
		}
	}
	if hasPortlessContainerListener && len(exposedPorts) == 0 {
		u := "存在未上报端口号的容器监听"
		if !seenUncertain[u] {
			seenUncertain[u] = true
			uncertainReasons = append(uncertainReasons, u)
		}
	}

	if len(exposedPorts) > 0 {
		slices.Sort(exposedPorts)
		portStrs := make([]string, 0, len(exposedPorts))
		for _, p := range exposedPorts {
			portStrs = append(portStrs, strconv.Itoa(p))
		}
		portList := strings.Join(portStrs, "、")
		note := fmt.Sprintf("宿主机网络容器，UFW 允许任意来源访问端口 %s", portList)
		if strings.Contains(firstExposedReason, "UFW 未启用") {
			note = fmt.Sprintf("宿主机网络容器，UFW 未启用，本机策略允许任意来源访问端口 %s", portList)
		}
		return containerExposureInfo{
			Exposed: true,
			Kind:    containerExposureHostNetworkListener,
			Note:    note,
		}
	}
	if len(uncertainReasons) > 0 {
		return containerExposureInfo{
			Exposed: true,
			Kind:    containerExposureHostNetworkIncomplete,
			Note:    fmt.Sprintf("宿主机网络容器，无法确认 UFW 是否放行（%s），保守判定为对外开放", strings.Join(uncertainReasons, "；")),
		}
	}
	return containerExposureInfo{
		Exposed: false,
		Kind:    containerExposureHostNetworkUFWDenied,
		Note:    "宿主机网络容器的非回环监听均被 UFW 拒绝",
	}
}

func containerPubliclyExposed(c shared.HealthDockerContainer, facts shared.HealthFacts, server shared.Server) bool {
	return evaluateContainerExposure(c, facts, server).Exposed
}

func appendExposureNotes(actual string, hasPublishedPort bool, hostNotes []string) string {
	if hasPublishedPort {
		actual += "。注意：Docker 发布的非回环端口直接写入 iptables，会绕过 UFW 规则，视为对公网开放"
	}
	seen := make(map[string]bool, len(hostNotes))
	for _, note := range hostNotes {
		if note == "" || seen[note] {
			continue
		}
		seen[note] = true
		actual += "。" + note
	}
	return actual
}

func containerExposureInlineTag(exp containerExposureInfo) string {
	switch exp.Kind {
	case containerExposurePublishedPort, containerExposurePublishedPortProxy, containerExposurePublishedPortUncertain:
		return "，对外发布端口"
	case containerExposureHostNetworkListener, containerExposureHostNetworkIncomplete:
		return "，宿主机网络对外开放"
	default:
		return ""
	}
}

type appVersionTarget struct {
	Product       string
	DisplayName   string
	SourceLabel   string // "容器 <name>" or "Docker Engine"
	ContainerName string
	Version       string
	FromImageTag  bool
	Exposed       bool
	Exposure      containerExposureInfo
}

func collectAppVersionTargets(facts shared.HealthFacts, server shared.Server) []appVersionTarget {
	if facts.Docker == nil || !facts.Docker.DockerPresent {
		return nil
	}
	var targets []appVersionTarget
	if dv := extractLeadingNumericVersion(facts.Docker.Version); dv != "" {
		targets = append(targets, appVersionTarget{
			Product:     "docker-engine",
			DisplayName: "Docker Engine",
			SourceLabel: "Docker Engine",
			Version:     dv,
			Exposed:     false,
		})
	}
	for _, c := range facts.Docker.Containers {
		prod, disp, ver, fromTag := identifyContainerVersionProduct(c)
		if prod == "" || ver == "" {
			continue
		}
		name := c.Name
		if name == "" {
			name = c.ID
		}
		exp := evaluateContainerExposure(c, facts, server)
		targets = append(targets, appVersionTarget{
			Product:       prod,
			DisplayName:   disp,
			SourceLabel:   "容器 " + name,
			ContainerName: name,
			Version:       ver,
			FromImageTag:  fromTag,
			Exposed:       exp.Exposed,
			Exposure:      exp,
		})
	}
	return targets
}

func effectiveVersionSnapshot(ctx healthEvalContext) *versionDataSnapshot {
	if ctx.VersionData != nil {
		return ctx.VersionData
	}
	return buildVersionDataSnapshot(nil, loadBuiltinVersionData())
}

// evalAppEOL checks whether Docker Engine or running containers (PostgreSQL,
// MySQL, MariaDB, Redis, nginx, MongoDB, HAProxy, Caddy) are on an EOL major cycle.
func evalAppEOL(facts shared.HealthFacts, ctx healthEvalContext) shared.HealthCheckResult {
	res := shared.HealthCheckResult{
		ID:       "app.eol",
		Category: shared.HealthCategoryApp,
		Title:    "停止维护的软件版本",
		Severity: shared.HealthSeverityMedium,
	}
	if facts.Docker == nil && facts.Apps == nil {
		res.Status = shared.HealthStatusNA
		res.Summary = agentUpgradeRequiredSummary()
		return res
	}
	if !dockerBasePrecheck(facts, &res) {
		return res
	}

	targets := collectAppVersionTargets(facts, ctx.Server)
	if len(targets) == 0 {
		if incomplete := dockerIncompleteAuditReason(facts.Docker, false); incomplete != "" {
			res.Status = shared.HealthStatusUnknown
			res.Summary = "部分容器未能读取镜像或版本信息"
			res.Actual = incomplete
			return res
		}
		res.Status = shared.HealthStatusPass
		res.Summary = "未检测到可核对支持期的容器应用或 Docker Engine"
		return res
	}

	snap := effectiveVersionSnapshot(ctx)
	now := evalNow(ctx)

	type eolFinding struct {
		target  appVersionTarget
		cycle   versionCycle
		eolDate string
	}
	var eolFindings []eolFinding
	var unknownNotes []string
	var expiringNotes []string
	anyExposed := false

	for _, t := range targets {
		rp, ok := snap.getProduct(t.Product)
		if !ok || len(rp.Data.Cycles) == 0 {
			unknownNotes = append(unknownNotes, fmt.Sprintf("%s（%s，版本 %s：缺少版本数据）", t.DisplayName, t.SourceLabel, t.Version))
			continue
		}
		cyc, matched := matchVersionCycle(rp.Data.Cycles, t.Version)
		if !matched {
			unknownNotes = append(unknownNotes, fmt.Sprintf("%s（%s，版本 %s：未找到对应大版本）", t.DisplayName, t.SourceLabel, t.Version))
			continue
		}
		st, eolDate, daysLeft := evaluateCycleSupport(cyc, now)
		switch st {
		case shared.SoftwareSupportEOL:
			eolFindings = append(eolFindings, eolFinding{target: t, cycle: cyc, eolDate: eolDate})
			if t.Exposed {
				anyExposed = true
			}
		case shared.SoftwareSupportExpiringSoon:
			expiringNotes = append(expiringNotes, fmt.Sprintf("%s（%s，%s，将于 %d 天后停止维护 %s）", t.DisplayName, t.SourceLabel, t.Version, daysLeft, eolDate))
		case shared.SoftwareSupportUnknown:
			unknownNotes = append(unknownNotes, fmt.Sprintf("%s（%s，版本 %s：大版本 %s 缺少支持期信息）", t.DisplayName, t.SourceLabel, t.Version, cyc.Cycle))
		}
	}

	if len(eolFindings) > 0 {
		res.Status = shared.HealthStatusFail
		if anyExposed {
			res.Severity = shared.HealthSeverityHigh
			res.Summary = fmt.Sprintf("发现 %d 个已停止维护的软件版本（含对外暴露容器）", len(eolFindings))
		} else {
			res.Severity = shared.HealthSeverityMedium
			res.Summary = fmt.Sprintf("发现 %d 个已停止维护的软件版本", len(eolFindings))
		}
		details := make([]string, 0, len(eolFindings))
		anyPublishedPort := false
		var hostNotes []string
		for _, f := range eolFindings {
			eolDesc := "已停止维护"
			if f.eolDate != "" {
				eolDesc = "停止维护日期 " + f.eolDate
			}
			expTag := containerExposureInlineTag(f.target.Exposure)
			if f.target.Exposure.Kind == containerExposurePublishedPort {
				anyPublishedPort = true
			}
			if f.target.Exposure.Note != "" {
				hostNotes = append(hostNotes, f.target.Exposure.Note)
			}
			details = append(details, fmt.Sprintf("%s（%s，当前 %s，大版本 %s，%s%s）", f.target.DisplayName, f.target.SourceLabel, f.target.Version, f.cycle.Cycle, eolDesc, expTag))
		}
		res.Actual = appendExposureNotes(strings.Join(details, "；"), anyPublishedPort, hostNotes)
		today := time.Date(now.UTC().Year(), now.UTC().Month(), now.UTC().Day(), 0, 0, 0, 0, time.UTC)
		eolExposureCell := func(exp containerExposureInfo) (text, tone, title string, rank int) {
			title = strings.TrimPrefix(containerExposureInlineTag(exp), "，")
			if !exp.Exposed {
				return "否", shared.HealthTableToneMuted, title, 4
			}
			switch exp.Kind {
			case containerExposurePublishedPort:
				return "公网端口", shared.HealthTableToneDanger, title, 0
			case containerExposurePublishedPortProxy:
				return "反代", shared.HealthTableToneWarn, title, 1
			case containerExposurePublishedPortUncertain:
				return "无法确认", shared.HealthTableToneWarn, title, 2
			case containerExposureHostNetworkListener, containerExposureHostNetworkIncomplete:
				return "宿主机网络", shared.HealthTableToneWarn, title, 3
			default:
				return "否", shared.HealthTableToneMuted, title, 4
			}
		}
		eolSourceName := func(t appVersionTarget) string {
			if t.ContainerName != "" {
				return t.ContainerName
			}
			return "Docker Engine"
		}
		sortedEOL := slices.Clone(eolFindings)
		slices.SortFunc(sortedEOL, func(a, b eolFinding) int {
			_, _, _, ra := eolExposureCell(a.target.Exposure)
			_, _, _, rb := eolExposureCell(b.target.Exposure)
			if c := cmp.Compare(ra, rb); c != 0 {
				return c
			}
			if a.eolDate != b.eolDate {
				if a.eolDate == "" {
					return 1
				}
				if b.eolDate == "" {
					return -1
				}
				return strings.Compare(a.eolDate, b.eolDate)
			}
			if c := strings.Compare(eolSourceName(a.target), eolSourceName(b.target)); c != 0 {
				return c
			}
			return strings.Compare(a.target.DisplayName, b.target.DisplayName)
		})
		tbl := newHealthTable(
			shared.HealthTableColumn{Label: "软件", Kind: shared.HealthTableColText},
			shared.HealthTableColumn{Label: "来源", Kind: shared.HealthTableColText},
			shared.HealthTableColumn{Label: "当前版本", Kind: shared.HealthTableColMono},
			shared.HealthTableColumn{Label: "大版本", Kind: shared.HealthTableColMono},
			shared.HealthTableColumn{Label: "停止维护", Kind: shared.HealthTableColMono},
			shared.HealthTableColumn{Label: "暴露", Kind: shared.HealthTableColBadge},
		)
		type groupedNote struct {
			note    string
			sources []string
			seenSrc map[string]bool
		}
		noteOrder := make([]*groupedNote, 0)
		noteByText := make(map[string]*groupedNote)
		addGroupedNote := func(src, note string) {
			note = strings.TrimSpace(note)
			if note == "" {
				return
			}
			g, ok := noteByText[note]
			if !ok {
				g = &groupedNote{note: note, seenSrc: make(map[string]bool)}
				noteByText[note] = g
				noteOrder = append(noteOrder, g)
			}
			if src != "" && !g.seenSrc[src] {
				g.seenSrc[src] = true
				g.sources = append(g.sources, src)
			}
		}
		for _, f := range sortedEOL {
			src := eolSourceName(f.target)
			eolCellText := "已停止维护"
			if f.eolDate != "" {
				if eolT, err := time.Parse("2006-01-02", f.eolDate); err == nil {
					elapsed := int(today.Sub(eolT) / (24 * time.Hour))
					if elapsed < 0 {
						elapsed = 0
					}
					eolCellText = fmt.Sprintf("%s（已过 %d 天）", f.eolDate, elapsed)
				} else {
					eolCellText = f.eolDate
				}
			}
			expText, expTone, expTitle, _ := eolExposureCell(f.target.Exposure)
			tbl.Add(
				shared.HealthTableCell{Text: f.target.DisplayName},
				shared.HealthTableCell{Text: src},
				shared.HealthTableCell{Text: f.target.Version},
				shared.HealthTableCell{Text: f.cycle.Cycle},
				shared.HealthTableCell{Text: eolCellText, Tone: shared.HealthTableToneDanger},
				shared.HealthTableCell{Text: expText, Tone: expTone, Title: expTitle},
			)
			if f.target.Exposure.Kind == containerExposurePublishedPort {
				addGroupedNote(src, "Docker 发布的非回环端口直接写入 iptables，会绕过 UFW 规则，视为对公网开放")
			}
			if f.target.Exposure.Note != "" {
				addGroupedNote(src, f.target.Exposure.Note)
			}
		}
		for _, g := range noteOrder {
			if len(g.sources) > 0 {
				tbl.AddNote(fmt.Sprintf("%s：%s", strings.Join(g.sources, "、"), g.note))
			} else {
				tbl.AddNote("端口暴露说明：" + g.note)
			}
		}
		res.Table = tbl
		res.Risk = "已停止维护的大版本不再获得上游安全补丁，新披露的高危漏洞将长期存在风险；对外暴露的容器端口还会绕过 UFW 直接面向公网。"

		first := eolFindings[0]
		var cmd string
		if first.target.ContainerName != "" {
			cmd = fmt.Sprintf("docker inspect --format '{{.Config.Image}}' %s  # 规划升级镜像到大版本仍在维护期内的标签并重新创建容器", safeDockerNameArg(first.target.ContainerName))
		} else {
			cmd = "docker version  # 规划在维护窗口将 Docker Engine 升级到仍在官方支持期内的大版本"
		}
		res.Remediation = &shared.HealthRemediation{
			Debian: cmd,
			Alpine: cmd,
		}
		return res
	}

	if len(unknownNotes) > 0 {
		res.Status = shared.HealthStatusUnknown
		res.Summary = fmt.Sprintf("有 %d 个软件无法匹配大版本或缺少支持期数据", len(unknownNotes))
		res.Actual = strings.Join(unknownNotes, "；")
		return res
	}
	if incomplete := dockerIncompleteAuditReason(facts.Docker, false); incomplete != "" {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "部分容器未能完整读取镜像版本信息"
		res.Actual = incomplete
		return res
	}

	res.Status = shared.HealthStatusPass
	res.Summary = fmt.Sprintf("已检查 %d 个软件实例，均在官方维护期内", len(targets))
	if len(expiringNotes) > 0 {
		res.Actual = "即将停止维护（不足 90 天）：" + strings.Join(expiringNotes, "；")
	}
	return res
}

// evalAppPatchBehind checks whether non-EOL containers or Docker Engine are
// behind the latest patch release within the same major cycle.
func evalAppPatchBehind(facts shared.HealthFacts, ctx healthEvalContext) shared.HealthCheckResult {
	res := shared.HealthCheckResult{
		ID:       "app.patch_behind",
		Category: shared.HealthCategoryApp,
		Title:    "同一大版本内小版本落后",
		Severity: shared.HealthSeverityLow,
	}
	if facts.Docker == nil && facts.Apps == nil {
		res.Status = shared.HealthStatusNA
		res.Summary = agentUpgradeRequiredSummary()
		return res
	}
	if !dockerBasePrecheck(facts, &res) {
		return res
	}

	targets := collectAppVersionTargets(facts, ctx.Server)
	if len(targets) == 0 {
		if incomplete := dockerIncompleteAuditReason(facts.Docker, false); incomplete != "" {
			res.Status = shared.HealthStatusUnknown
			res.Summary = "部分容器未能读取镜像或版本信息"
			res.Actual = incomplete
			return res
		}
		res.Status = shared.HealthStatusPass
		res.Summary = "未检测到可比对小版本的容器应用或 Docker Engine"
		return res
	}

	snap := effectiveVersionSnapshot(ctx)
	now := evalNow(ctx)

	type behindFinding struct {
		target appVersionTarget
		cycle  versionCycle
	}
	var behind []behindFinding
	var unknownNotes []string
	anyExposed := false
	skippedFloating := 0

	for _, t := range targets {
		rp, ok := snap.getProduct(t.Product)
		if !ok || len(rp.Data.Cycles) == 0 {
			unknownNotes = append(unknownNotes, fmt.Sprintf("%s（%s，版本 %s：缺少版本数据）", t.DisplayName, t.SourceLabel, t.Version))
			continue
		}
		cyc, matched := matchVersionCycle(rp.Data.Cycles, t.Version)
		if !matched {
			unknownNotes = append(unknownNotes, fmt.Sprintf("%s（%s，版本 %s：未找到对应大版本）", t.DisplayName, t.SourceLabel, t.Version))
			continue
		}
		// Already-EOL versions are reported exclusively in app.eol.
		st, _, _ := evaluateCycleSupport(cyc, now)
		if st == shared.SoftwareSupportEOL {
			continue
		}
		if cyc.Latest == "" {
			unknownNotes = append(unknownNotes, fmt.Sprintf("%s（%s，大版本 %s 缺少最新小版本数据）", t.DisplayName, t.SourceLabel, cyc.Cycle))
			continue
		}
		if isFloatingMajorImageTag(t.Version, t.FromImageTag, cyc.Latest) {
			skippedFloating++
			continue
		}
		if cmp, ok := compareNumericVersion(t.Version, cyc.Latest); ok && cmp < 0 {
			behind = append(behind, behindFinding{target: t, cycle: cyc})
			if t.Exposed {
				anyExposed = true
			}
		}
	}

	if len(behind) > 0 {
		res.Status = shared.HealthStatusFail
		if anyExposed {
			res.Severity = shared.HealthSeverityMedium
			res.Summary = fmt.Sprintf("发现 %d 个软件版本落后于同大版本最新版本（含对外暴露容器）", len(behind))
		} else {
			res.Severity = shared.HealthSeverityLow
			res.Summary = fmt.Sprintf("发现 %d 个软件版本落后于同大版本最新版本", len(behind))
		}
		details := make([]string, 0, len(behind))
		anyPublishedPort := false
		var hostNotes []string
		for _, f := range behind {
			expTag := containerExposureInlineTag(f.target.Exposure)
			if f.target.Exposure.Kind == containerExposurePublishedPort {
				anyPublishedPort = true
			}
			if f.target.Exposure.Note != "" {
				hostNotes = append(hostNotes, f.target.Exposure.Note)
			}
			details = append(details, fmt.Sprintf("%s（%s%s）：%s → %s", f.target.DisplayName, f.target.SourceLabel, expTag, f.target.Version, f.cycle.Latest))
		}
		res.Actual = appendExposureNotes(strings.Join(details, "；"), anyPublishedPort, hostNotes)
		res.Risk = "同一大版本内的小版本更新通常包含安全修复与缺陷修补；容器和上游二进制不会获得发行版回移补丁，长期停留在旧小版本会暴露已知漏洞。"

		first := behind[0]
		var cmd string
		if first.target.ContainerName != "" {
			cmd = fmt.Sprintf("docker inspect --format '{{.Config.Image}}' %s  # 升级镜像标签到 %s 后重新创建容器", safeDockerNameArg(first.target.ContainerName), first.cycle.Latest)
		} else {
			cmd = fmt.Sprintf("docker version  # 建议在维护窗口将 Docker Engine 升级到 %s", first.cycle.Latest)
		}
		res.Remediation = &shared.HealthRemediation{
			Debian: cmd,
			Alpine: cmd,
		}
		return res
	}

	if len(unknownNotes) > 0 {
		res.Status = shared.HealthStatusUnknown
		res.Summary = fmt.Sprintf("有 %d 个软件无法匹配大版本或缺少最新小版本数据", len(unknownNotes))
		res.Actual = strings.Join(unknownNotes, "；")
		return res
	}
	if incomplete := dockerIncompleteAuditReason(facts.Docker, false); incomplete != "" {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "部分容器未能完整读取镜像版本信息"
		res.Actual = incomplete
		return res
	}

	res.Status = shared.HealthStatusPass
	if skippedFloating > 0 && skippedFloating == len(targets) {
		res.Summary = fmt.Sprintf("已检查 %d 个软件实例，镜像标签仅固定到大版本，未参与小版本落后比对", len(targets))
	} else if skippedFloating > 0 {
		res.Summary = fmt.Sprintf("已检查 %d 个软件实例，维护期内的软件均已处于同大版本最新小版本（另有 %d 个仅固定到大版本的镜像标签已跳过）", len(targets), skippedFloating)
	} else {
		res.Summary = fmt.Sprintf("已检查 %d 个软件实例，维护期内的软件均已处于同大版本最新小版本", len(targets))
	}
	return res
}

// osProductAndCycle maps HealthFacts OS identification to the endoflife.date
// product slug and major/minor cycle string.
func osProductAndCycle(facts shared.HealthFacts) (product, cycle, label string) {
	id := strings.ToLower(strings.TrimSpace(facts.OSID))
	if id == "" {
		id = strings.ToLower(strings.TrimSpace(facts.OSFamily))
	}
	ver := strings.TrimSpace(facts.OSVersion)
	if id == "" || ver == "" {
		return "", "", ""
	}
	switch id {
	case "ubuntu":
		parts := strings.Split(ver, ".")
		cyc := ver
		if len(parts) >= 2 {
			cyc = parts[0] + "." + parts[1]
		}
		return "ubuntu", cyc, "Ubuntu " + cyc
	case "debian":
		major, _, _ := strings.Cut(ver, ".")
		return "debian", major, "Debian " + major
	case "alpine":
		parts := strings.Split(ver, ".")
		cyc := ver
		if len(parts) >= 2 {
			cyc = parts[0] + "." + parts[1]
		}
		return "alpine-linux", cyc, "Alpine Linux " + cyc
	default:
		return "", "", ""
	}
}

type resolvedOSEOL struct {
	Label   string
	EOLDate time.Time
	HasDate bool
	IsEOL   bool
	Note    string
}

// lookupOSEOL resolves the host OS support end date from version data first,
// falling back to Phase B's builtInOSEOLTable when not present in version data.
func lookupOSEOL(facts shared.HealthFacts, snap *versionDataSnapshot) (resolvedOSEOL, bool) {
	key, _ := normalizeOSEOLKey(facts)
	prod, cyc, fallbackLabel := osProductAndCycle(facts)
	if prod != "" && cyc != "" && snap != nil {
		if rp, ok := snap.getProduct(prod); ok && len(rp.Data.Cycles) > 0 {
			if matched, ok := matchVersionCycle(rp.Data.Cycles, cyc); ok {
				label := fallbackLabel
				note := "来源：endoflife.date"
				if b, ok := builtInOSEOLTable[key]; ok {
					label = b.Label
					note = b.Note
				}
				if matched.EOLDate != "" {
					if t, err := time.Parse("2006-01-02", matched.EOLDate); err == nil {
						return resolvedOSEOL{
							Label:   label,
							EOLDate: t,
							HasDate: true,
							Note:    note,
						}, true
					}
				}
				if matched.EOL != nil {
					return resolvedOSEOL{
						Label:   label,
						HasDate: false,
						IsEOL:   *matched.EOL,
						Note:    note,
					}, true
				}
			}
		}
	}
	if entry, ok := builtInOSEOLTable[key]; ok {
		return resolvedOSEOL{
			Label:   entry.Label,
			EOLDate: entry.EOL,
			HasDate: true,
			Note:    entry.Note,
		}, true
	}
	return resolvedOSEOL{}, false
}

// osSupportStatus returns the host OS support status (used for system package
// rows in the Software Versions table).
func osSupportStatus(facts *shared.HealthFacts, snap *versionDataSnapshot, now time.Time) (status string, eolDate string) {
	if facts == nil {
		return shared.SoftwareSupportUnknown, ""
	}
	entry, ok := lookupOSEOL(*facts, snap)
	if !ok {
		return shared.SoftwareSupportUnknown, ""
	}
	if entry.HasDate {
		today := time.Date(now.UTC().Year(), now.UTC().Month(), now.UTC().Day(), 0, 0, 0, 0, time.UTC)
		dateStr := entry.EOLDate.Format("2006-01-02")
		if today.After(entry.EOLDate) {
			return shared.SoftwareSupportEOL, dateStr
		}
		daysLeft := int(entry.EOLDate.Sub(today) / (24 * time.Hour))
		if daysLeft < eolExpiringSoonDays {
			return shared.SoftwareSupportExpiringSoon, dateStr
		}
		return shared.SoftwareSupportMaintained, dateStr
	}
	if entry.IsEOL {
		return shared.SoftwareSupportEOL, ""
	}
	return shared.SoftwareSupportMaintained, ""
}

func watchedPackageProduct(pkgName string) string {
	n := strings.ToLower(strings.TrimSpace(pkgName))
	if base, _, ok := strings.Cut(n, ":"); ok {
		n = base
	}
	switch {
	case n == "docker-ce" || n == "docker.io" || n == "docker":
		return "docker-engine"
	case n == "nginx":
		return "nginx"
	case n == "caddy":
		return "caddy"
	case n == "haproxy":
		return "haproxy"
	case strings.HasPrefix(n, "postgresql"):
		return "postgresql"
	case n == "mysql-server" || n == "mysql":
		return "mysql"
	case n == "mariadb-server" || n == "mariadb":
		return "mariadb"
	case n == "redis-server" || n == "redis":
		return "redis"
	case n == "mongodb-org":
		return "mongodb"
	default:
		return ""
	}
}

// consultedVersionProducts returns the deduplicated list of tracked version-data
// products relevant to a server's health report (used to compute staleness).
func consultedVersionProducts(server shared.Server, facts *shared.HealthFacts) []string {
	var list []string
	if facts != nil {
		if prod, _, _ := osProductAndCycle(*facts); prod != "" {
			list = append(list, prod)
		}
		if facts.Docker != nil && facts.Docker.DockerPresent {
			if strings.TrimSpace(facts.Docker.Version) != "" {
				list = append(list, "docker-engine")
			}
			for _, c := range facts.Docker.Containers {
				if prod, _, ver, _ := identifyContainerVersionProduct(c); prod != "" && ver != "" {
					list = append(list, prod)
				}
			}
		}
	}
	if strings.TrimSpace(server.CoreVersion) != "" {
		list = append(list, "sing-box")
	}
	return sortedUniqueStrings(list)
}

// healthFleetSoftware handles GET /api/health/software.
// Aggregates software versions across all supported servers with a health report
// in a single backend pass (no per-server frontend fan-out).
func (a *App) healthFleetSoftware(w http.ResponseWriter, r *http.Request) {
	now := a.healthClockNow()
	servers, err := a.Store.Servers()
	if err != nil {
		errorJSON(w, 500, err.Error())
		return
	}
	reports, err := a.Store.LoadAllHealthReports()
	if err != nil {
		errorJSON(w, 500, err.Error())
		return
	}
	snap := a.loadVersionDataSnapshot()

	resp := buildFleetSoftwareSummary(servers, reports, a.releaseVersion, snap, now)
	writeJSON(w, 200, resp)
}

var fleetSoftwareDisplayOrder = map[string]int{
	"OpenSSH":       1,
	"OpenSSL":       2,
	"glibc":         3,
	"musl":          4,
	"sudo":          5,
	"systemd":       6,
	"sing-box":      7,
	"mui-agent":     8,
	"mui-forward":   9,
	"Docker Engine": 10,
	"containerd":    11,
	"nginx":         12,
	"Apache":        13,
	"Caddy":         14,
	"HAProxy":       15,
	"PostgreSQL":    16,
	"MySQL":         17,
	"MariaDB":       18,
	"Redis":         19,
	"MongoDB":       20,
}

func buildFleetSoftwareSummary(
	servers []shared.Server,
	reports map[string]storedHealthReport,
	panelReleaseVersion string,
	snap *versionDataSnapshot,
	now time.Time,
) shared.HealthFleetSoftwareResponse {
	type versionBucket struct {
		version           string
		serversByID       map[string]string // serverID -> serverName
		hasSecurityUpdate bool
		eol               bool
		patchBehind       bool
	}
	type softwareGroup struct {
		name        string
		allServerID map[string]bool
		buckets     map[string]*versionBucket
	}

	groups := map[string]*softwareGroup{}
	var consultedAll []string
	totalSupported := 0
	scannedServers := 0

	if len(servers) > maxFleetSoftwareHosts {
		servers = servers[:maxFleetSoftwareHosts]
	}

	for _, srv := range servers {
		supported, _ := healthSupportCheck(srv)
		if !supported {
			continue
		}
		totalSupported++
		rep, ok := reports[srv.ID]
		if !ok || isHealthReportStaleAfterReenroll(srv, rep.EnrollGeneration) {
			continue
		}
		scannedServers++
		consultedAll = append(consultedAll, consultedVersionProducts(srv, &rep.Facts)...)

		rows := buildServerSoftwareVersions(srv, &rep.Facts, panelReleaseVersion, snap, now)
		for _, sw := range rows {
			name := strings.TrimSpace(sw.Name)
			ver := strings.TrimSpace(sw.CurrentVersion)
			if name == "" || ver == "" {
				continue
			}
			g, ok := groups[name]
			if !ok {
				g = &softwareGroup{
					name:        name,
					allServerID: map[string]bool{},
					buckets:     map[string]*versionBucket{},
				}
				groups[name] = g
			}
			g.allServerID[srv.ID] = true
			b, ok := g.buckets[ver]
			if !ok {
				b = &versionBucket{
					version:     ver,
					serversByID: map[string]string{},
				}
				g.buckets[ver] = b
			}
			b.serversByID[srv.ID] = srv.Name
			if sw.CandidateSecurity {
				b.hasSecurityUpdate = true
			}
			if sw.SupportStatus == shared.SoftwareSupportEOL {
				b.eol = true
			}
			if sw.PatchBehind && sw.SupportStatus != shared.SoftwareSupportEOL {
				b.patchBehind = true
			}
		}
	}

	items := make([]shared.HealthFleetSoftwareItem, 0, len(groups))
	for _, g := range groups {
		versions := make([]shared.HealthFleetSoftwareVersion, 0, len(g.buckets))
		for _, b := range g.buckets {
			srvList := make([]shared.HealthFleetSoftwareServer, 0, len(b.serversByID))
			for id, name := range b.serversByID {
				srvList = append(srvList, shared.HealthFleetSoftwareServer{
					ServerID:   id,
					ServerName: name,
				})
			}
			slices.SortFunc(srvList, func(a, b shared.HealthFleetSoftwareServer) int {
				if c := strings.Compare(a.ServerName, b.ServerName); c != 0 {
					return c
				}
				return strings.Compare(a.ServerID, b.ServerID)
			})
			versions = append(versions, shared.HealthFleetSoftwareVersion{
				Version:           b.version,
				Count:             len(srvList),
				Servers:           srvList,
				HasSecurityUpdate: b.hasSecurityUpdate,
				EOL:               b.eol,
				PatchBehind:       b.patchBehind,
			})
		}
		slices.SortFunc(versions, func(a, b shared.HealthFleetSoftwareVersion) int {
			if a.Count != b.Count {
				return b.Count - a.Count // Most common version first.
			}
			if cmp, ok := compareNumericVersion(a.Version, b.Version); ok && cmp != 0 {
				return -cmp // Newer version first on tie.
			}
			return strings.Compare(a.Version, b.Version)
		})
		items = append(items, shared.HealthFleetSoftwareItem{
			Name:         g.name,
			TotalServers: len(g.allServerID),
			Versions:     versions,
		})
	}

	slices.SortFunc(items, func(a, b shared.HealthFleetSoftwareItem) int {
		oa, okA := fleetSoftwareDisplayOrder[a.Name]
		ob, okB := fleetSoftwareDisplayOrder[b.Name]
		if okA && okB && oa != ob {
			return oa - ob
		}
		if okA != okB {
			if okA {
				return -1
			}
			return 1
		}
		if a.TotalServers != b.TotalServers {
			return b.TotalServers - a.TotalServers
		}
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})

	stale, updatedAt := snap.stalenessForProducts(sortedUniqueStrings(consultedAll), now)
	return shared.HealthFleetSoftwareResponse{
		ScannedServers:       scannedServers,
		TotalSupported:       totalSupported,
		VersionDataStale:     stale,
		VersionDataUpdatedAt: updatedAt,
		Items:                items,
	}
}
