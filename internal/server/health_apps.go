package server

import (
	"cmp"
	"fmt"
	"net"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"mui/internal/shared"
)

func newHealthTable(cols ...shared.HealthTableColumn) *shared.HealthResultTable {
	return shared.NewHealthTable(cols...)
}

const dockerStaleImageAge = 180 * 24 * time.Hour

var (
	singBoxSemverRe      = regexp.MustCompile(`^v?(\d+)\.(\d+)\.(\d+)(?:[-+][0-9A-Za-z.-]+)?$`)
	safeDockerArgRe      = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]*$`)
	dockerSHA256DigestRe = regexp.MustCompile(`^[0-9a-fA-F]{12,64}$`)
)

func parseSimpleSemver(raw string) (major, minor, patch int, ok bool) {
	s := strings.TrimSpace(raw)
	// Accept strings like "sing-box version 1.14.4" or "v1.14.4" or "1.14.4".
	if idx := strings.LastIndex(s, " "); idx >= 0 {
		s = strings.TrimSpace(s[idx+1:])
	}
	m := singBoxSemverRe.FindStringSubmatch(s)
	if len(m) != 4 {
		return 0, 0, 0, false
	}
	maj, e1 := strconv.Atoi(m[1])
	min, e2 := strconv.Atoi(m[2])
	pat, e3 := strconv.Atoi(m[3])
	if e1 != nil || e2 != nil || e3 != nil {
		return 0, 0, 0, false
	}
	return maj, min, pat, true
}

func compareSemverTuple(aMaj, aMin, aPat, bMaj, bMin, bPat int) int {
	if aMaj != bMaj {
		if aMaj < bMaj {
			return -1
		}
		return 1
	}
	if aMin != bMin {
		if aMin < bMin {
			return -1
		}
		return 1
	}
	if aPat != bPat {
		if aPat < bPat {
			return -1
		}
		return 1
	}
	return 0
}

func evalAppSingBox(facts shared.HealthFacts, ctx healthEvalContext) shared.HealthCheckResult {
	res := shared.HealthCheckResult{
		ID:       "app.singbox",
		Category: shared.HealthCategoryApp,
		Title:    "sing-box 版本",
		Severity: shared.HealthSeverityLow,
	}
	if facts.Apps == nil {
		res.Status = shared.HealthStatusNA
		res.Summary = agentUpgradeRequiredSummary()
		return res
	}
	cur := strings.TrimSpace(ctx.Server.CoreVersion)
	if cur == "" {
		res.Status = shared.HealthStatusNA
		res.Summary = "未安装 sing-box"
		return res
	}
	cMaj, cMin, cPat, ok := parseSimpleSemver(cur)
	if !ok {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "无法解析 sing-box 版本格式"
		res.Actual = fmt.Sprintf("上报版本：%s", cur)
		return res
	}
	pMaj, pMin, pPat, pok := parseSimpleSemver(shared.PinnedSingBoxVersion)
	if !pok {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "面板固定版本配置无效"
		return res
	}
	res.Actual = fmt.Sprintf("当前版本：%d.%d.%d；面板固定版本：%s", cMaj, cMin, cPat, shared.PinnedSingBoxVersion)
	if compareSemverTuple(cMaj, cMin, cPat, pMaj, pMin, pPat) < 0 {
		res.Status = shared.HealthStatusFail
		res.Severity = shared.HealthSeverityLow
		res.Summary = fmt.Sprintf("sing-box 版本低于面板固定版本（当前 %d.%d.%d，固定 %s）", cMaj, cMin, cPat, shared.PinnedSingBoxVersion)
		res.Risk = "旧版本 sing-box 可能缺少已知漏洞修复、协议兼容性改进或运行时稳定性修补。"
		res.Remediation = &shared.HealthRemediation{
			Debian: "sing-box version  # 查看当前版本；请在面板「服务器」列表使用「升级 sing-box」更新至面板固定版本",
			Alpine: "sing-box version  # 查看当前版本；请在面板「服务器」列表使用「升级 sing-box」更新至面板固定版本",
		}
		return res
	}
	res.Status = shared.HealthStatusPass
	res.Summary = fmt.Sprintf("sing-box 已符合面板固定版本（当前 %d.%d.%d）", cMaj, cMin, cPat)
	return res
}

func isLoopbackListenAddr(addr string) bool {
	s := strings.TrimSpace(strings.Trim(addr, "[]"))
	if s == "" || s == "*" || s == "0.0.0.0" || s == "::" {
		return false
	}
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return false
	}
	return ip.Unmap().IsLoopback()
}

func safeDockerNameArg(name string) string {
	s := strings.TrimSpace(name)
	if safeDockerArgRe.MatchString(s) {
		return s
	}
	return "<容器名>"
}

func evalAppRedisNoAuth(facts shared.HealthFacts) shared.HealthCheckResult {
	res := shared.HealthCheckResult{
		ID:       "app.redis_noauth",
		Category: shared.HealthCategoryApp,
		Title:    "Redis 无密码访问",
		Severity: shared.HealthSeverityMedium,
	}
	if facts.Apps == nil {
		res.Status = shared.HealthStatusNA
		res.Summary = agentUpgradeRequiredSummary()
		return res
	}
	probes := facts.Apps.RedisProbes
	if len(probes) == 0 {
		res.Status = shared.HealthStatusPass
		res.Summary = "未检测到监听中的 Redis 端口"
		return res
	}

	type redisProbeIssue struct {
		probe  shared.HealthRedisProbe
		reason string
	}

	var extNoAuth []redisProbeIssue
	var localNoAuth []redisProbeIssue
	var unknownProbes []redisProbeIssue
	var passNotes []string
	var anyDockerExt bool
	var anyProtectedBlock bool
	var anyLocalUnknownExt bool
	var anyProtectedPass bool

	formatProbe := func(p shared.HealthRedisProbe) string {
		listen := p.ListenAddr
		if listen == "" {
			listen = "0.0.0.0"
		}
		endpoint := net.JoinHostPort(strings.Trim(listen, "[]"), strconv.Itoa(p.Port))
		if p.ContainerName != "" {
			return fmt.Sprintf("容器 %s (%s)", p.ContainerName, endpoint)
		}
		return endpoint
	}

	for _, p := range probes {
		isDual := p.LoopbackResult != "" || p.ExternalResult != ""
		if isDual {
			if p.ExternalResult == shared.RedisAuthNone {
				reason := "外部探测无需密码"
				if p.ExternalAddr != "" {
					reason = fmt.Sprintf("外部探测 %s 无需密码", p.ExternalAddr)
				}
				extNoAuth = append(extNoAuth, redisProbeIssue{probe: p, reason: reason})
				if p.ContainerName != "" {
					anyDockerExt = true
				}
				continue
			}
			if p.LoopbackResult == shared.RedisAuthNone {
				switch p.ExternalResult {
				case shared.RedisAuthProtected:
					anyProtectedBlock = true
					localNoAuth = append(localNoAuth, redisProbeIssue{probe: p, reason: "回环无需密码，外部连接已开启保护模式"})
				case shared.RedisAuthRequired:
					localNoAuth = append(localNoAuth, redisProbeIssue{probe: p, reason: "回环无需密码，外部需要认证"})
				case shared.RedisAuthUnknown:
					anyLocalUnknownExt = true
					localNoAuth = append(localNoAuth, redisProbeIssue{probe: p, reason: "回环无需密码，外部探测未知"})
				default:
					localNoAuth = append(localNoAuth, redisProbeIssue{probe: p, reason: "仅回环监听，无需密码"})
				}
				continue
			}
			var unknownParts []string
			if p.LoopbackResult == shared.RedisAuthUnknown {
				unknownParts = append(unknownParts, "回环探测未知")
			}
			if p.ExternalResult == shared.RedisAuthUnknown {
				unknownParts = append(unknownParts, "外部探测未知")
			}
			if len(unknownParts) > 0 {
				unknownProbes = append(unknownProbes, redisProbeIssue{probe: p, reason: strings.Join(unknownParts, "、")})
				continue
			}
			if p.ExternalResult == shared.RedisAuthProtected || p.LoopbackResult == shared.RedisAuthProtected {
				anyProtectedPass = true
				passNotes = append(passNotes, formatProbe(p)+"（已开启保护模式）")
			} else {
				passNotes = append(passNotes, formatProbe(p)+"（需要密码认证）")
			}
			continue
		}

		// Backward compatibility for legacy single-Result reports.
		switch p.Result {
		case shared.RedisAuthNone:
			if !isLoopbackListenAddr(p.ListenAddr) {
				extNoAuth = append(extNoAuth, redisProbeIssue{probe: p, reason: "对外监听，无需认证"})
				if p.ContainerName != "" {
					anyDockerExt = true
				}
			} else {
				localNoAuth = append(localNoAuth, redisProbeIssue{probe: p, reason: "仅回环监听，无需认证"})
			}
		case shared.RedisAuthProtected:
			anyProtectedPass = true
			passNotes = append(passNotes, formatProbe(p)+"（已开启保护模式）")
		case shared.RedisAuthUnknown:
			unknownProbes = append(unknownProbes, redisProbeIssue{probe: p, reason: "探测失败"})
		default:
			passNotes = append(passNotes, formatProbe(p)+"（需要密码认证）")
		}
	}

	if len(extNoAuth) > 0 || len(localNoAuth) > 0 {
		res.Status = shared.HealthStatusFail
		var details []string
		for _, item := range extNoAuth {
			details = append(details, fmt.Sprintf("%s（%s）", formatProbe(item.probe), item.reason))
		}
		for _, item := range localNoAuth {
			details = append(details, fmt.Sprintf("%s（%s）", formatProbe(item.probe), item.reason))
		}
		actual := strings.Join(details, "；")
		if anyProtectedBlock {
			actual += "。目前靠保护模式阻止外部访问，修改配置时容易失效，建议设置密码"
		}
		if anyLocalUnknownExt && len(extNoAuth) == 0 {
			actual += "。部分端口未能完成非回环源地址探测，无法确认外部是否可连，建议核查绑定地址并设置密码"
		}
		if anyDockerExt {
			actual += "。注意：Docker 发布的非回环端口直接写入 iptables，会绕过 UFW 规则，视为对公网开放"
		}
		if len(unknownProbes) > 0 {
			actual += fmt.Sprintf("；另有 %d 个端口未能完成探测", len(unknownProbes))
		}
		res.Actual = actual

		firstTarget := append(extNoAuth, localNoAuth...)[0].probe
		viewCmd := fmt.Sprintf("ss -ltnp | grep ':%d\\b'", firstTarget.Port)
		if firstTarget.ContainerName != "" {
			viewCmd = fmt.Sprintf("docker inspect %s && ss -ltnp | grep ':%d\\b'", safeDockerNameArg(firstTarget.ContainerName), firstTarget.Port)
		}
		res.Remediation = &shared.HealthRemediation{
			Debian: viewCmd + "  # 确认绑定地址并配置 requirepass / ACL，避免未认证访问",
			Alpine: viewCmd + "  # 确认绑定地址并配置 requirepass / ACL，避免未认证访问",
		}

		if len(extNoAuth) > 0 {
			res.Severity = shared.HealthSeverityCritical
			res.Summary = "Redis 对外开放且无需密码"
			res.Risk = "未设置密码且对外暴露的 Redis 可被远程读取/篡改数据，并常被直接利用写入 SSH 公钥或定时任务获取主机权限；Docker 发布的非回环端口会绕过 UFW 直接暴露。"
		} else {
			res.Severity = shared.HealthSeverityMedium
			res.Summary = "Redis 未设密码，本机任何用户和进程都能访问"
			if anyProtectedBlock {
				res.Risk = "未设置密码的 Redis 可被本机任意低权限用户或进程直接访问；目前仅依赖保护模式拦截外部连接，一旦修改配置极易导致对外暴露。"
			} else {
				res.Risk = "即使仅监听本机回环地址，未启用认证的 Redis 仍可能被本机低权限进程或 SSRF 漏洞直接访问与利用。"
			}
		}
		return res
	}

	if len(unknownProbes) > 0 {
		res.Status = shared.HealthStatusUnknown
		res.Summary = fmt.Sprintf("无法完整检测 %d 个 Redis 端口的认证状态", len(unknownProbes))
		var parts []string
		for _, item := range unknownProbes {
			parts = append(parts, fmt.Sprintf("%s（%s）", formatProbe(item.probe), item.reason))
		}
		res.Actual = "探测失败：" + strings.Join(parts, "、")
		return res
	}

	res.Status = shared.HealthStatusPass
	if anyProtectedPass {
		res.Summary = fmt.Sprintf("已检测 %d 个 Redis 端口，均要求认证或已开启保护模式", len(probes))
		res.Actual = strings.Join(passNotes, "；")
	} else {
		res.Summary = fmt.Sprintf("已检测 %d 个 Redis 端口，均要求密码认证", len(probes))
	}
	return res
}

func cleanMountPath(p string) string {
	s := strings.TrimSpace(p)
	if s == "" {
		return ""
	}
	return path.Clean(s)
}

func isDockerSocketMount(m shared.HealthDockerMount) bool {
	for _, raw := range []string{m.Source, m.Destination} {
		c := cleanMountPath(raw)
		if c == "/var/run/docker.sock" || c == "/run/docker.sock" || strings.HasSuffix(c, "/docker.sock") {
			return true
		}
	}
	return false
}

func dockerBasePrecheck(facts shared.HealthFacts, res *shared.HealthCheckResult) bool {
	if facts.Docker == nil {
		res.Status = shared.HealthStatusNA
		res.Summary = agentUpgradeRequiredSummary()
		return false
	}
	if !facts.Docker.DockerPresent {
		res.Status = shared.HealthStatusNA
		res.Summary = "未检测到 Docker 运行环境"
		return false
	}
	if facts.Errors["docker"] != "" && len(facts.Docker.Containers) == 0 {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "无法从 Docker 接口读取运行中容器"
		res.Actual = facts.Errors["docker"]
		return false
	}
	return true
}

func dockerIncompleteAuditReason(df *shared.HealthDockerFacts, checkMounts bool) string {
	var reasons []string
	if df.ContainersTruncated {
		reasons = append(reasons, fmt.Sprintf("运行中容器超过上限（共 %d 个，仅采集前 %d 个）", df.TotalContainers, len(df.Containers)))
	}
	inspectFails := 0
	mountTrunc := 0
	for _, c := range df.Containers {
		if c.InspectError != "" {
			inspectFails++
		}
		if checkMounts && c.MountsTruncated {
			mountTrunc++
		}
	}
	if inspectFails > 0 {
		reasons = append(reasons, fmt.Sprintf("%d 个容器详情采集失败", inspectFails))
	}
	if mountTrunc > 0 {
		reasons = append(reasons, fmt.Sprintf("%d 个容器挂载列表被截断", mountTrunc))
	}
	return strings.Join(reasons, "；")
}

func dockerIncompletePortsAuditReason(df *shared.HealthDockerFacts) string {
	if df == nil {
		return ""
	}
	var reasons []string
	if base := dockerIncompleteAuditReason(df, false); base != "" {
		reasons = append(reasons, base)
	}
	portsTrunc := 0
	for _, c := range df.Containers {
		if c.PortsTruncated {
			portsTrunc++
		}
	}
	if portsTrunc > 0 {
		reasons = append(reasons, fmt.Sprintf("%d 个容器发布端口列表被截断", portsTrunc))
	}
	return strings.Join(reasons, "；")
}

func evalDockerPrivileged(facts shared.HealthFacts) shared.HealthCheckResult {
	res := shared.HealthCheckResult{
		ID:       "docker.privileged",
		Category: shared.HealthCategoryApp,
		Title:    "特权容器或挂载 docker.sock",
		Severity: shared.HealthSeverityMedium,
	}
	if !dockerBasePrecheck(facts, &res) {
		return res
	}

	var flagged []string
	var firstName string
	for _, c := range facts.Docker.Containers {
		var reasons []string
		if c.Privileged {
			reasons = append(reasons, "--privileged 特权模式")
		}
		for _, m := range c.Mounts {
			if isDockerSocketMount(m) {
				reasons = append(reasons, fmt.Sprintf("挂载 %s", cleanMountPath(m.Source)))
				break
			}
		}
		if len(reasons) > 0 {
			name := c.Name
			if name == "" {
				name = c.ID
			}
			if firstName == "" {
				firstName = name
			}
			flagged = append(flagged, fmt.Sprintf("%s（%s）", name, strings.Join(reasons, "、")))
		}
	}

	if len(flagged) > 0 {
		res.Status = shared.HealthStatusFail
		res.Summary = fmt.Sprintf("发现 %d 个特权容器或挂载 docker.sock 的容器", len(flagged))
		res.Actual = strings.Join(flagged, "；")
		res.Risk = "特权容器或挂载了宿主机 docker.sock 的容器一旦被攻破，攻击者可直接接管整台宿主机（等同 root 权限）。"
		cmd := fmt.Sprintf("docker inspect --format '{{.Name}} privileged={{.HostConfig.Privileged}} mounts={{json .Mounts}}' %s", safeDockerNameArg(firstName))
		res.Remediation = &shared.HealthRemediation{
			Debian: cmd + "  # 核查是否确需特权或 docker.sock，尽量改用最小权限与专用代理",
			Alpine: cmd + "  # 核查是否确需特权或 docker.sock，尽量改用最小权限与专用代理",
		}
		return res
	}

	if incomplete := dockerIncompleteAuditReason(facts.Docker, true); incomplete != "" {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "部分容器未能完整检查特权配置或挂载列表"
		res.Actual = incomplete
		return res
	}

	res.Status = shared.HealthStatusPass
	if len(facts.Docker.Containers) == 0 {
		res.Summary = "当前无运行中的 Docker 容器"
	} else {
		res.Summary = fmt.Sprintf("已检查 %d 个运行中容器，未发现特权模式或 docker.sock 挂载", len(facts.Docker.Containers))
	}
	return res
}

func evalDockerHostRoot(facts shared.HealthFacts) shared.HealthCheckResult {
	res := shared.HealthCheckResult{
		ID:       "docker.host_root",
		Category: shared.HealthCategoryApp,
		Title:    "容器可写挂载宿主机敏感目录",
		Severity: shared.HealthSeverityMedium,
	}
	if !dockerBasePrecheck(facts, &res) {
		return res
	}

	var flagged []string
	var firstName string
	for _, c := range facts.Docker.Containers {
		var badPaths []string
		for _, m := range c.Mounts {
			if !m.RW {
				continue
			}
			src := cleanMountPath(m.Source)
			if src == "/" || src == "/etc" || src == "/root" {
				if !slices.Contains(badPaths, src) {
					badPaths = append(badPaths, src)
				}
			}
		}
		if len(badPaths) > 0 {
			name := c.Name
			if name == "" {
				name = c.ID
			}
			if firstName == "" {
				firstName = name
			}
			flagged = append(flagged, fmt.Sprintf("%s（可写挂载 %s）", name, strings.Join(badPaths, "、")))
		}
	}

	if len(flagged) > 0 {
		res.Status = shared.HealthStatusFail
		res.Summary = fmt.Sprintf("发现 %d 个容器可写挂载了宿主机 /、/etc 或 /root", len(flagged))
		res.Actual = strings.Join(flagged, "；")
		res.Risk = "容器可写挂载宿主机根目录、/etc 或 /root 时，容器内进程可直接篡改宿主机账户、SSH 配置、密钥或系统服务实现逃逸。"
		cmd := fmt.Sprintf("docker inspect --format '{{json .Mounts}}' %s", safeDockerNameArg(firstName))
		res.Remediation = &shared.HealthRemediation{
			Debian: cmd + "  # 核查挂载范围，改为只读 (:ro) 或仅挂载最小必需子目录",
			Alpine: cmd + "  # 核查挂载范围，改为只读 (:ro) 或仅挂载最小必需子目录",
		}
		return res
	}

	if incomplete := dockerIncompleteAuditReason(facts.Docker, true); incomplete != "" {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "部分容器未能完整检查宿主机目录挂载"
		res.Actual = incomplete
		return res
	}

	res.Status = shared.HealthStatusPass
	if len(facts.Docker.Containers) == 0 {
		res.Summary = "当前无运行中的 Docker 容器"
	} else {
		res.Summary = fmt.Sprintf("已检查 %d 个运行中容器，未发现可写挂载 /、/etc 或 /root", len(facts.Docker.Containers))
	}
	return res
}

func evalDockerStaleImage(facts shared.HealthFacts, ctx healthEvalContext) shared.HealthCheckResult {
	res := shared.HealthCheckResult{
		ID:       "docker.stale_image",
		Category: shared.HealthCategoryApp,
		Title:    "容器镜像长期未更新",
		Severity: shared.HealthSeverityLow,
	}
	if !dockerBasePrecheck(facts, &res) {
		return res
	}

	now := evalNow(ctx)
	type staleItem struct {
		name      string
		image     string
		createdAt time.Time
		days      int
	}
	var flagged []string
	var staleItems []staleItem
	var firstName string
	for _, c := range facts.Docker.Containers {
		if c.ImageCreatedAt == nil || c.ImageCreatedAt.IsZero() {
			continue
		}
		age := now.Sub(*c.ImageCreatedAt)
		if age > dockerStaleImageAge {
			days := int(age / (24 * time.Hour))
			name := c.Name
			if name == "" {
				name = c.ID
			}
			if firstName == "" {
				firstName = name
			}
			flagged = append(flagged, fmt.Sprintf("%s（%s，%d 天前构建）", name, c.Image, days))
			staleItems = append(staleItems, staleItem{
				name:      name,
				image:     c.Image,
				createdAt: c.ImageCreatedAt.UTC(),
				days:      days,
			})
		}
	}

	if len(flagged) > 0 {
		res.Status = shared.HealthStatusFail
		res.Summary = fmt.Sprintf("发现 %d 个容器使用的镜像构建时间超过 180 天", len(flagged))
		res.Actual = strings.Join(flagged, "；")
		slices.SortFunc(staleItems, func(a, b staleItem) int {
			if c := cmp.Compare(b.days, a.days); c != 0 {
				return c
			}
			if c := strings.Compare(a.name, b.name); c != 0 {
				return c
			}
			return strings.Compare(a.image, b.image)
		})
		tbl := newHealthTable(
			shared.HealthTableColumn{Label: "容器", Kind: shared.HealthTableColText},
			shared.HealthTableColumn{Label: "镜像", Kind: shared.HealthTableColMono},
			shared.HealthTableColumn{Label: "构建日期", Kind: shared.HealthTableColMono},
			shared.HealthTableColumn{Label: "距今", Kind: shared.HealthTableColNum},
		)
		for _, it := range staleItems {
			tone := shared.HealthTableToneWarn
			if it.days > 365 {
				tone = shared.HealthTableToneDanger
			}
			tbl.Add(
				shared.HealthTableCell{Text: it.name},
				shared.HealthTableCell{Text: it.image, Title: it.image},
				shared.HealthTableCell{Text: it.createdAt.Format("2006-01-02")},
				shared.HealthTableCell{Text: fmt.Sprintf("%d 天", it.days), Tone: tone},
			)
		}
		res.Table = tbl
		res.Risk = "超过 180 天未更新的基础镜像通常包含未修补的系统库（如 OpenSSL、glibc）与运行时安全漏洞。"
		cmd := fmt.Sprintf("docker inspect --format '{{.Config.Image}} {{.Created}}' %s", safeDockerNameArg(firstName))
		res.Remediation = &shared.HealthRemediation{
			Debian: cmd + "  # 确认镜像版本并安排拉取新镜像后重建容器",
			Alpine: cmd + "  # 确认镜像版本并安排拉取新镜像后重建容器",
		}
		return res
	}

	if incomplete := dockerIncompleteAuditReason(facts.Docker, false); incomplete != "" {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "部分容器未能读取镜像构建时间"
		res.Actual = incomplete
		return res
	}

	res.Status = shared.HealthStatusPass
	if len(facts.Docker.Containers) == 0 {
		res.Summary = "当前无运行中的 Docker 容器"
	} else {
		res.Summary = fmt.Sprintf("已检查 %d 个运行中容器，镜像构建时间均在 180 天内", len(facts.Docker.Containers))
	}
	return res
}

// isDigestPinnedDockerImage reports whether ref is pinned by an immutable
// @sha256:<hex> digest or is itself a bare image ID (sha256:<hex>).
func isDigestPinnedDockerImage(ref string) bool {
	s := strings.TrimSpace(ref)
	if s == "" {
		return false
	}
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "sha256:") {
		return dockerSHA256DigestRe.MatchString(s[len("sha256:"):])
	}
	if idx := strings.Index(lower, "@sha256:"); idx > 0 {
		return dockerSHA256DigestRe.MatchString(s[idx+len("@sha256:"):])
	}
	return false
}

// parseDockerImageRef splits an image reference such as
// "registry:5000/org/nginx:1.27.3@sha256:..." into (repo, tag).
// Bare image IDs ("sha256:...") return (ref, "") so the digest is never misread as a tag.
func parseDockerImageRef(ref string) (repo, tag string) {
	s := strings.TrimSpace(ref)
	if s == "" {
		return "", ""
	}
	if strings.HasPrefix(strings.ToLower(s), "sha256:") {
		return s, ""
	}
	// Strip digest suffix if present.
	if at := strings.IndexByte(s, '@'); at >= 0 {
		s = s[:at]
	}
	// Only treat ':' AFTER the last '/' as a tag delimiter (earlier ':' is registry port).
	lastSlash := strings.LastIndexByte(s, '/')
	lastColon := strings.LastIndexByte(s, ':')
	if lastColon > lastSlash {
		return s[:lastColon], s[lastColon+1:]
	}
	return s, ""
}

func evalDockerLatestTag(facts shared.HealthFacts) shared.HealthCheckResult {
	res := shared.HealthCheckResult{
		ID:       "docker.latest_tag",
		Category: shared.HealthCategoryApp,
		Title:    "容器使用 latest 或未固定标签",
		Severity: shared.HealthSeverityInfo,
	}
	if !dockerBasePrecheck(facts, &res) {
		return res
	}

	type latestTagItem struct {
		name        string
		image       string
		tagMissing  bool
		imageSource string
	}
	var flagged []string
	var tagItems []latestTagItem
	var firstName string
	for _, c := range facts.Docker.Containers {
		if c.InspectError != "" && c.Image == "" {
			continue
		}
		if isDigestPinnedDockerImage(c.Image) {
			continue
		}
		_, tag := parseDockerImageRef(c.Image)
		if (tag == "" || strings.EqualFold(tag, "latest")) && len(c.VersionEnv) == 0 {
			name := c.Name
			if name == "" {
				name = c.ID
			}
			if firstName == "" {
				firstName = name
			}
			flagged = append(flagged, fmt.Sprintf("%s（%s）", name, c.Image))
			tagItems = append(tagItems, latestTagItem{
				name:        name,
				image:       c.Image,
				tagMissing:  tag == "",
				imageSource: c.ImageSource,
			})
		}
	}

	if len(flagged) > 0 {
		res.Status = shared.HealthStatusFail
		res.Summary = fmt.Sprintf("发现 %d 个容器使用 latest 或未指定标签且无版本变量", len(flagged))
		res.Actual = strings.Join(flagged, "；")
		slices.SortFunc(tagItems, func(a, b latestTagItem) int {
			ra := 1
			if a.imageSource == "pull" {
				ra = 0
			}
			rb := 1
			if b.imageSource == "pull" {
				rb = 0
			}
			if c := cmp.Compare(ra, rb); c != 0 {
				return c
			}
			if c := strings.Compare(a.name, b.name); c != 0 {
				return c
			}
			return strings.Compare(a.image, b.image)
		})
		tbl := newHealthTable(
			shared.HealthTableColumn{Label: "容器", Kind: shared.HealthTableColText},
			shared.HealthTableColumn{Label: "镜像", Kind: shared.HealthTableColMono},
			shared.HealthTableColumn{Label: "标签问题", Kind: shared.HealthTableColBadge},
			shared.HealthTableColumn{Label: "镜像来源", Kind: shared.HealthTableColBadge},
		)
		for _, it := range tagItems {
			tagIssue := "latest"
			if it.tagMissing {
				tagIssue = "未指定标签"
			}
			srcLabel := "—"
			switch it.imageSource {
			case "pull":
				srcLabel = "仓库拉取"
			case "build":
				srcLabel = "本地构建"
			case "unknown":
				srcLabel = "来源未知"
			}
			tbl.Add(
				shared.HealthTableCell{Text: it.name},
				shared.HealthTableCell{Text: it.image, Title: it.image},
				shared.HealthTableCell{Text: tagIssue, Tone: shared.HealthTableToneWarn},
				shared.HealthTableCell{Text: srcLabel, Tone: shared.HealthTableToneMuted},
			)
		}
		res.Table = tbl
		res.Risk = "使用 latest 或省略标签会导致无法明确追踪当前运行的软件版本，且重拉镜像时可能引入非预期的破坏性升级。"
		cmd := fmt.Sprintf("docker inspect --format '{{.Config.Image}}' %s", safeDockerNameArg(firstName))
		res.Remediation = &shared.HealthRemediation{
			Debian: cmd + "  # 建议在编排配置中固定明确的版本标签（如 nginx:1.27）",
			Alpine: cmd + "  # 建议在编排配置中固定明确的版本标签（如 nginx:1.27）",
		}
		return res
	}

	if incomplete := dockerIncompleteAuditReason(facts.Docker, false); incomplete != "" {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "部分容器未能读取镜像标签信息"
		res.Actual = incomplete
		return res
	}

	res.Status = shared.HealthStatusPass
	if len(facts.Docker.Containers) == 0 {
		res.Summary = "当前无运行中的 Docker 容器"
	} else {
		res.Summary = fmt.Sprintf("已检查 %d 个运行中容器，均已固定版本标签、镜像摘要或提供版本变量", len(facts.Docker.Containers))
	}
	return res
}

func formatPortList(ports []int) string {
	if len(ports) == 0 {
		return ""
	}
	s := make([]string, 0, len(ports))
	for _, p := range ports {
		s = append(s, strconv.Itoa(p))
	}
	return strings.Join(s, ",")
}

func evalAppUnmanaged(facts shared.HealthFacts) shared.HealthCheckResult {
	res := shared.HealthCheckResult{
		ID:       "app.unmanaged",
		Category: shared.HealthCategoryApp,
		Title:    "来历不明的非回环监听程序",
		Severity: shared.HealthSeverityInfo,
	}
	if facts.Apps == nil {
		res.Status = shared.HealthStatusNA
		res.Summary = agentUpgradeRequiredSummary()
		return res
	}
	if !facts.Apps.ListenersChecked {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "未能采集非回环监听程序的归属信息"
		if errMsg := facts.Errors["listeners"]; errMsg != "" {
			res.Actual = errMsg
		}
		return res
	}

	var unmanaged []shared.HealthListenerProcess
	unknownCount := 0
	deletedCount := 0
	for _, l := range facts.Apps.Listeners {
		switch l.Owner {
		case shared.ListenerOwnerNone:
			unmanaged = append(unmanaged, l)
			if l.Deleted {
				deletedCount++
			}
		case shared.ListenerOwnerUnknown:
			unknownCount++
		}
	}

	if len(unmanaged) > 0 {
		res.Status = shared.HealthStatusFail
		var details []string
		for _, l := range unmanaged {
			label := l.Path
			if label == "" {
				label = "(未知路径)"
			}
			entry := fmt.Sprintf("%s（进程 %s，端口 %s）", label, l.Process, formatPortList(l.Ports))
			if l.Deleted {
				entry += " [可执行文件已被删除，可能是被替换的程序]"
			}
			details = append(details, entry)
		}
		if deletedCount > 0 {
			res.Summary = fmt.Sprintf("发现 %d 个不属于系统包、容器或面板组件的监听程序（其中 %d 个可执行文件已被删除，可能是被替换的程序）", len(unmanaged), deletedCount)
		} else {
			res.Summary = fmt.Sprintf("发现 %d 个不属于系统包、容器或面板组件的监听程序", len(unmanaged))
		}
		res.Actual = strings.Join(details, "；")
		sortedUnmanaged := slices.Clone(unmanaged)
		slices.SortFunc(sortedUnmanaged, func(a, b shared.HealthListenerProcess) int {
			if a.Deleted != b.Deleted {
				if a.Deleted {
					return -1
				}
				return 1
			}
			pa, pb := a.Path, b.Path
			if pa == "" {
				pa = "(未知路径)"
			}
			if pb == "" {
				pb = "(未知路径)"
			}
			if c := strings.Compare(pa, pb); c != 0 {
				return c
			}
			return strings.Compare(a.Process, b.Process)
		})
		tbl := newHealthTable(
			shared.HealthTableColumn{Label: "程序路径", Kind: shared.HealthTableColMono},
			shared.HealthTableColumn{Label: "进程", Kind: shared.HealthTableColMono},
			shared.HealthTableColumn{Label: "端口", Kind: shared.HealthTableColMono},
			shared.HealthTableColumn{Label: "状态", Kind: shared.HealthTableColBadge},
		)
		for _, l := range sortedUnmanaged {
			p := l.Path
			if p == "" {
				p = "(未知路径)"
			}
			proc := l.Process
			if proc == "" {
				proc = "—"
			}
			ports := formatPortList(l.Ports)
			if ports == "" {
				ports = "—"
			}
			statusCell := shared.HealthTableCell{Text: "—", Tone: shared.HealthTableToneMuted}
			if l.Deleted {
				statusCell = shared.HealthTableCell{Text: "可执行文件已删除", Tone: shared.HealthTableToneDanger}
			}
			tbl.Add(
				shared.HealthTableCell{Text: p, Title: l.Path},
				shared.HealthTableCell{Text: proc},
				shared.HealthTableCell{Text: ports},
				statusCell,
			)
		}
		res.Table = tbl
		res.Risk = "手动安装或未纳入包管理器的对外监听服务不会收到发行版安全更新；若非预期部署，也可能是入侵者留下的后门监听程序。"

		firstPath := unmanaged[0].Path
		if !safeShellPathRe.MatchString(firstPath) {
			firstPath = "<程序路径>"
		}
		res.Remediation = &shared.HealthRemediation{
			Debian: fmt.Sprintf("ss -ltnp && dpkg -S %s  # 核对该监听程序来源与监听范围", firstPath),
			Alpine: fmt.Sprintf("ss -ltnp || netstat -lntp; apk info --who-owns %s  # 核对该监听程序来源与监听范围", firstPath),
		}
		return res
	}

	if unknownCount > 0 || facts.Apps.ListenersTruncated {
		res.Status = shared.HealthStatusUnknown
		var parts []string
		if unknownCount > 0 {
			parts = append(parts, fmt.Sprintf("%d 个监听程序无法判定包归属", unknownCount))
		}
		if facts.Apps.ListenersTruncated {
			parts = append(parts, "监听进程数量超过 50 个上限发生截断")
		}
		if errMsg := facts.Errors["listener_owner"]; errMsg != "" {
			parts = append(parts, errMsg)
		}
		res.Summary = "部分非回环监听程序的归属判定未完成"
		res.Actual = strings.Join(parts, "；")
		return res
	}

	res.Status = shared.HealthStatusPass
	res.Summary = "所有非回环监听程序均归属于系统包、容器或面板组件"
	return res
}

func evalPkgUpdateAvailable(facts shared.HealthFacts) shared.HealthCheckResult {
	res := shared.HealthCheckResult{
		ID:       "pkg.update_available",
		Category: shared.HealthCategoryPatch,
		Title:    "关注系统包有非安全更新",
		Severity: shared.HealthSeverityInfo,
	}
	if facts.Apps == nil {
		res.Status = shared.HealthStatusNA
		res.Summary = agentUpgradeRequiredSummary()
		return res
	}
	if !facts.Apps.PackagesChecked {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "未能采集关注系统包版本清单"
		if errMsg := facts.Errors["apps_pkgs"]; errMsg != "" {
			res.Actual = errMsg
		}
		return res
	}

	simTruncated := facts.Patches != nil && facts.Patches.SimulateOutputTruncated

	var nonSec []shared.HealthPackageVersion
	for _, p := range facts.Apps.Packages {
		if p.Candidate != "" && !p.CandidateSecurity {
			nonSec = append(nonSec, p)
		}
	}

	if len(nonSec) > 0 {
		res.Status = shared.HealthStatusFail
		names := make([]string, 0, len(nonSec))
		details := make([]string, 0, len(nonSec))
		for _, p := range nonSec {
			names = append(names, p.Name)
			originNote := ""
			if p.Origin == shared.PackageOriginThirdParty {
				originNote = "（第三方软件源）"
			}
			details = append(details, fmt.Sprintf("%s: %s → %s%s", p.Name, p.Version, p.Candidate, originNote))
		}
		if simTruncated {
			res.Summary = fmt.Sprintf("关注清单中至少有 %d 个系统包存在非安全更新（模拟输出超过上限）：%s", len(nonSec), strings.Join(names, "、"))
			res.Actual = strings.Join(details, "；") + "（模拟输出超过 512 KB 上限，实际存在非安全更新的关注包可能更多）"
		} else {
			res.Summary = fmt.Sprintf("关注清单中有 %d 个系统包存在非安全更新：%s", len(nonSec), strings.Join(names, "、"))
			res.Actual = strings.Join(details, "；")
		}
		res.Risk = "这些更新来自常规更新通道或第三方软件源，包含功能改进或非安全缺陷修复；第三方源不区分安全通道，建议按维护窗口核对变更日志后升级。"
		firstPkg := nonSec[0].Name
		if !safePkgNameRe.MatchString(firstPkg) {
			firstPkg = "<包名>"
		}
		res.Remediation = &shared.HealthRemediation{
			Debian: fmt.Sprintf("apt-cache policy %s && apt-get -s upgrade  # 查看候选版本与来源", firstPkg),
			Alpine: fmt.Sprintf("apk policy %s && apk upgrade --simulate  # 查看候选版本与来源", firstPkg),
		}
		return res
	}

	if simTruncated {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "软件包升级模拟输出超过 512 KB 上限，无法确认关注系统包是否存在非安全更新"
		res.Actual = "模拟升级输出已超过单次命令 512 KB 读取上限，截断位置之后的系统包候选版本未能解析"
		return res
	}

	res.Status = shared.HealthStatusPass
	res.Summary = "关注清单中的系统包暂无非安全更新"
	return res
}

func watchedPackageDisplayName(pkgName string) string {
	n := strings.ToLower(strings.TrimSpace(pkgName))
	if base, _, ok := strings.Cut(n, ":"); ok {
		n = base
	}
	switch {
	case n == "openssh-server":
		return "OpenSSH"
	case n == "openssl" || n == "libssl3" || n == "libssl3t64":
		return "OpenSSL"
	case n == "libc6":
		return "glibc"
	case n == "musl":
		return "musl"
	case n == "sudo":
		return "sudo"
	case n == "systemd":
		return "systemd"
	case n == "docker-ce" || n == "docker.io" || n == "docker":
		return "Docker Engine"
	case n == "containerd" || n == "containerd.io":
		return "containerd"
	case n == "nginx":
		return "nginx"
	case n == "apache2":
		return "Apache"
	case n == "caddy":
		return "Caddy"
	case n == "haproxy":
		return "HAProxy"
	case strings.HasPrefix(n, "postgresql"):
		return "PostgreSQL"
	case n == "mysql-server" || n == "mysql":
		return "MySQL"
	case n == "mariadb-server" || n == "mariadb":
		return "MariaDB"
	case n == "redis-server" || n == "redis":
		return "Redis"
	case n == "mongodb-org":
		return "MongoDB"
	default:
		return pkgName
	}
}

func dockerContainerSoftwareName(imageRef string) string {
	repo, _ := parseDockerImageRef(imageRef)
	if repo == "" {
		return imageRef
	}
	base := path.Base(repo)
	switch strings.ToLower(base) {
	case "postgres", "postgresql":
		return "PostgreSQL"
	case "mysql":
		return "MySQL"
	case "mariadb":
		return "MariaDB"
	case "redis":
		return "Redis"
	case "mongo", "mongodb":
		return "MongoDB"
	case "nginx":
		return "nginx"
	case "httpd", "apache", "apache2":
		return "Apache"
	case "caddy":
		return "Caddy"
	case "haproxy":
		return "HAProxy"
	default:
		return repo
	}
}

func dockerContainerResolvedVersion(c shared.HealthDockerContainer) string {
	for _, key := range shared.DockerAllowedVersionEnvVars {
		if v := strings.TrimSpace(c.VersionEnv[key]); v != "" {
			return v
		}
	}
	_, tag := parseDockerImageRef(c.Image)
	if tag != "" && !strings.EqualFold(tag, "latest") {
		return tag
	}
	return "未知"
}

// buildServerSoftwareVersions constructs the per-server Software Versions table
// rows (software, source, current version, candidate version, upstream latest,
// and support status).
func buildServerSoftwareVersions(
	server shared.Server,
	facts *shared.HealthFacts,
	panelReleaseVersion string,
	snap *versionDataSnapshot,
	now time.Time,
) []shared.HealthSoftwareVersion {
	if snap == nil {
		snap = buildVersionDataSnapshot(nil, loadBuiltinVersionData())
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	var rows []shared.HealthSoftwareVersion

	// 1. Panel-managed components (sing-box, mui-agent, optional mui-forward).
	// Panel components always display "—" (SoftwareSupportNone) for SupportStatus.
	if curCore := strings.TrimSpace(server.CoreVersion); curCore != "" {
		row := shared.HealthSoftwareVersion{
			Name:           "sing-box",
			Source:         "面板组件",
			SourceKind:     "panel",
			CurrentVersion: curCore,
			SupportStatus:  shared.SoftwareSupportNone,
		}
		if cMaj, cMin, cPat, ok := parseSimpleSemver(curCore); ok {
			if pMaj, pMin, pPat, pok := parseSimpleSemver(shared.PinnedSingBoxVersion); pok && compareSemverTuple(cMaj, cMin, cPat, pMaj, pMin, pPat) < 0 {
				row.CandidateVersion = shared.PinnedSingBoxVersion
				row.CandidatePinned = true
			}
		}
		if sb, ok := snap.getProduct("sing-box"); ok {
			row.UpstreamLatest = productOverallLatestVersion(sb.Data)
		}
		rows = append(rows, row)
	}
	if curAgent := strings.TrimSpace(server.AgentVersion); curAgent != "" {
		row := shared.HealthSoftwareVersion{
			Name:           "mui-agent",
			Source:         "面板组件",
			SourceKind:     "panel",
			CurrentVersion: curAgent,
			SupportStatus:  shared.SoftwareSupportNone,
		}
		rel := strings.TrimSpace(panelReleaseVersion)
		if rel != "" && !shared.VersionAtLeast(curAgent, rel) {
			row.CandidateVersion = rel
		}
		rows = append(rows, row)
	}
	if facts != nil && facts.Apps != nil && strings.TrimSpace(facts.Apps.ForwardVersion) != "" {
		rows = append(rows, shared.HealthSoftwareVersion{
			Name:           "mui-forward",
			Source:         "面板组件",
			SourceKind:     "panel",
			CurrentVersion: strings.TrimSpace(facts.Apps.ForwardVersion),
			SupportStatus:  shared.SoftwareSupportNone,
		})
	}

	if facts == nil {
		return rows
	}

	osSupport, osEOLDate := osSupportStatus(facts, snap, now)
	hasDockerPkgRow := false

	// 2. Watched OS packages (system repo or third-party repo).
	// System packages follow the host OS support status; upstream latest is reference-only.
	if facts.Apps != nil {
		for _, p := range facts.Apps.Packages {
			src := "系统包"
			srcKind := "package"
			if p.Origin == shared.PackageOriginThirdParty {
				src = "第三方软件源"
				srcKind = "third_party"
			}
			dispName := watchedPackageDisplayName(p.Name)
			if dispName == "Docker Engine" {
				hasDockerPkgRow = true
			}
			row := shared.HealthSoftwareVersion{
				Name:              dispName,
				Package:           p.Name,
				Source:            src,
				SourceKind:        srcKind,
				CurrentVersion:    p.Version,
				CandidateVersion:  p.Candidate,
				CandidateSecurity: p.CandidateSecurity,
				UpstreamRefOnly:   true,
				SupportStatus:     osSupport,
				SupportEOLDate:    osEOLDate,
			}
			if prod := watchedPackageProduct(p.Name); prod != "" {
				if rp, ok := snap.getProduct(prod); ok {
					row.UpstreamLatest = productOverallLatestVersion(rp.Data)
				}
			}
			rows = append(rows, row)
		}
	}

	// 2b. Docker Engine runtime version (when Docker is running and not already listed as an OS package).
	if facts.Docker != nil && facts.Docker.DockerPresent && strings.TrimSpace(facts.Docker.Version) != "" && !hasDockerPkgRow {
		ver := strings.TrimSpace(facts.Docker.Version)
		row := shared.HealthSoftwareVersion{
			Name:           "Docker Engine",
			Source:         "Docker Engine",
			SourceKind:     "container",
			CurrentVersion: ver,
			SupportStatus:  shared.SoftwareSupportUnknown,
		}
		if rp, ok := snap.getProduct("docker-engine"); ok {
			row.UpstreamLatest = productOverallLatestVersion(rp.Data)
			if cyc, matched := matchVersionCycle(rp.Data.Cycles, ver); matched {
				st, eolDate, _ := evaluateCycleSupport(cyc, now)
				row.SupportStatus = st
				row.SupportEOLDate = eolDate
				if st != shared.SoftwareSupportEOL && cyc.Latest != "" {
					if cmp, ok := compareNumericVersion(ver, cyc.Latest); ok && cmp < 0 {
						row.CandidateVersion = cyc.Latest
						row.PatchBehind = true
					}
				}
			}
		}
		rows = append(rows, row)
	}

	// 3. Running Docker containers (version env -> image tag -> "未知").
	if facts.Docker != nil && facts.Docker.DockerPresent {
		for _, c := range facts.Docker.Containers {
			containerName := c.Name
			if containerName == "" {
				containerName = c.ID
			}
			row := shared.HealthSoftwareVersion{
				Name:           dockerContainerSoftwareName(c.Image),
				Source:         "容器 " + containerName,
				SourceKind:     "container",
				CurrentVersion: dockerContainerResolvedVersion(c),
				SupportStatus:  shared.SoftwareSupportUnknown,
				Note:           c.Image,
			}
			if prod, disp, ver, fromTag := identifyContainerVersionProduct(c); prod != "" {
				if disp != "" {
					row.Name = disp
				}
				if rp, ok := snap.getProduct(prod); ok {
					row.UpstreamLatest = productOverallLatestVersion(rp.Data)
					if ver != "" {
						if cyc, matched := matchVersionCycle(rp.Data.Cycles, ver); matched {
							st, eolDate, _ := evaluateCycleSupport(cyc, now)
							row.SupportStatus = st
							row.SupportEOLDate = eolDate
							if cyc.Latest != "" && isFloatingMajorImageTag(ver, fromTag, cyc.Latest) {
								row.CandidateNote = "标签只固定到大版本"
							} else if st != shared.SoftwareSupportEOL && cyc.Latest != "" {
								if cmp, ok := compareNumericVersion(ver, cyc.Latest); ok && cmp < 0 {
									row.CandidateVersion = cyc.Latest
									row.PatchBehind = true
								}
							}
						}
					}
				}
			}
			rows = append(rows, row)
		}
	}

	// 4. Unmanaged non-loopback listeners (owner == "none", version "未知").
	if facts.Apps != nil {
		for _, l := range facts.Apps.Listeners {
			if l.Owner != shared.ListenerOwnerNone {
				continue
			}
			name := l.Process
			if name == "" && l.Path != "" {
				name = path.Base(l.Path)
			}
			if name == "" {
				name = "未知程序"
			}
			note := l.Path
			if len(l.Ports) > 0 {
				if note != "" {
					note += " · "
				}
				note += "端口 " + formatPortList(l.Ports)
			}
			if l.Deleted {
				note += "（可执行文件已删除）"
			}
			rows = append(rows, shared.HealthSoftwareVersion{
				Name:           name,
				Source:         "手动安装",
				SourceKind:     "unmanaged",
				CurrentVersion: "未知",
				SupportStatus:  shared.SoftwareSupportUnknown,
				Note:           note,
			})
		}
	}

	return rows
}
