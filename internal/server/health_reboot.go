package server

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"mui/internal/shared"
)

var (
	selfMountinfoContainerIDRe = regexp.MustCompile(`/(?:docker/)?containers/([0-9a-fA-F]{64})/`)
	shortHexContainerIDRe      = regexp.MustCompile(`^[0-9a-fA-F]{12}$`)
)

// detectSelfContainerID reads the panel's own Docker container ID once at startup
// (best-effort, strictly read-only, never errors). It prefers a 64-hex container
// ID from /proc/self/mountinfo and falls back to os.Hostname() when it is an
// exact 12-hex short container ID.
func detectSelfContainerID(readMountinfo func() (string, error), getHostname func() (string, error)) string {
	if readMountinfo == nil {
		readMountinfo = func() (string, error) {
			raw, err := os.ReadFile("/proc/self/mountinfo")
			if err != nil {
				return "", err
			}
			return string(raw), nil
		}
	}
	if getHostname == nil {
		getHostname = os.Hostname
	}
	if raw, err := readMountinfo(); err == nil && raw != "" {
		if id := parseContainerIDFromMountinfo(raw); id != "" {
			return id
		}
	}
	if host, err := getHostname(); err == nil {
		h := strings.TrimSpace(host)
		if shortHexContainerIDRe.MatchString(h) {
			return strings.ToLower(h)
		}
	}
	return ""
}

func parseContainerIDFromMountinfo(content string) string {
	for _, line := range strings.Split(content, "\n") {
		if m := selfMountinfoContainerIDRe.FindStringSubmatch(line); m != nil {
			return strings.ToLower(m[1])
		}
	}
	return ""
}

const (
	rebootBootFailFreeBytes = 30 << 20  // 30 MiB
	rebootBootWarnFreeBytes = 100 << 20 // 100 MiB
	rebootRootWarnFreeBytes = 1 << 30   // 1 GiB

	panelHostIPCacheTTL     = 10 * time.Minute
	panelHostIPFailCacheTTL = 1 * time.Minute
	panelHostLookupTimeout  = 2 * time.Second
)

func (a *App) panelPublicHostnames() []string {
	seen := map[string]bool{}
	var hosts []string
	addURL := func(u *url.URL) {
		if u == nil {
			return
		}
		h := strings.ToLower(strings.TrimSpace(u.Hostname()))
		if h == "" || seen[h] {
			return
		}
		seen[h] = true
		hosts = append(hosts, h)
	}
	for _, u := range a.publicURLs {
		addURL(u)
	}
	if a.PublicURL != "" {
		if parsed, err := url.Parse(a.PublicURL); err == nil {
			addURL(parsed)
		}
	}
	return hosts
}

func isReservedTestHostname(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	return h == "test" || h == "example" || h == "invalid" ||
		strings.HasSuffix(h, ".test") ||
		strings.HasSuffix(h, ".example") ||
		strings.HasSuffix(h, ".invalid")
}

// refreshPanelHostIPsCache refreshes the cached DNS IPs for PANEL_PUBLIC_URL
// hostnames. Must be called outside per-server locks so DNS never blocks locks.
func (a *App) refreshPanelHostIPsCache() {
	if a == nil {
		return
	}
	now := a.healthClockNow()
	a.panelHostIPMu.Lock()
	if !a.panelHostIPExpires.IsZero() && now.Before(a.panelHostIPExpires) {
		a.panelHostIPMu.Unlock()
		return
	}
	lookup := a.panelHostLookup
	a.panelHostIPMu.Unlock()

	hosts := a.panelPublicHostnames()
	var resolved []netip.Addr
	seen := map[netip.Addr]bool{}
	addAddr := func(addr netip.Addr) {
		if !addr.IsValid() {
			return
		}
		addr = addr.Unmap()
		if !seen[addr] {
			seen[addr] = true
			resolved = append(resolved, addr)
		}
	}

	anyError := false
	for _, h := range hosts {
		if addr, err := netip.ParseAddr(h); err == nil {
			addAddr(addr)
			continue
		}
		if lookup == nil && isReservedTestHostname(h) {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), panelHostLookupTimeout)
		var addrs []netip.Addr
		var err error
		if lookup != nil {
			addrs, err = lookup(ctx, h)
		} else {
			var ipAddrs []net.IPAddr
			ipAddrs, err = net.DefaultResolver.LookupIPAddr(ctx, h)
			if err == nil {
				for _, ip := range ipAddrs {
					if a, ok := netip.AddrFromSlice(ip.IP); ok {
						addrs = append(addrs, a.Unmap())
					}
				}
			}
		}
		cancel()
		if err != nil {
			anyError = true
			continue
		}
		for _, addr := range addrs {
			addAddr(addr)
		}
	}

	ttl := panelHostIPCacheTTL
	if anyError && len(resolved) == 0 {
		ttl = panelHostIPFailCacheTTL
	}
	a.panelHostIPMu.Lock()
	a.panelHostIPs = resolved
	a.panelHostIPExpires = now.Add(ttl)
	a.panelHostIPMu.Unlock()
}

// isPanelHostServer reports whether server is the host running the panel itself.
// Precedence:
//  1. Explicit PANEL_HOST_SERVER_ID override when configured.
//  2. Panel's own Docker container ID (full 64-hex or 12-hex prefix) appearing
//     in the server's reported facts.Docker.Containers.
//  3. Server's public IPv4/IPv6 matching cached DNS IPs for PANEL_PUBLIC_URL.
//
// Never performs network I/O.
func (a *App) isPanelHostServer(server shared.Server, facts *shared.HealthFacts) bool {
	if a == nil {
		return false
	}
	if override := strings.TrimSpace(a.panelHostServerID); override != "" {
		return strings.TrimSpace(server.ID) == override
	}
	if selfID := strings.ToLower(strings.TrimSpace(a.panelContainerID)); selfID != "" && facts != nil && facts.Docker != nil {
		for _, c := range facts.Docker.Containers {
			cid := strings.ToLower(strings.TrimSpace(c.ID))
			if cid == "" {
				continue
			}
			if cid == selfID ||
				(len(selfID) >= 12 && strings.HasPrefix(cid, selfID)) ||
				(len(cid) >= 12 && strings.HasPrefix(selfID, cid)) {
				return true
			}
		}
	}
	a.panelHostIPMu.Lock()
	ips := append([]netip.Addr(nil), a.panelHostIPs...)
	a.panelHostIPMu.Unlock()
	if len(ips) == 0 {
		return false
	}
	for _, raw := range []string{server.IPv4, server.IPv6} {
		addr, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		for _, pIP := range ips {
			if pIP == addr {
				return true
			}
		}
	}
	return false
}

func sanitizeRebootReadinessFacts(r *shared.HealthRebootReadinessFacts) {
	if r == nil {
		return
	}
	r.TargetKernel = shared.SanitizeHealthField(r.TargetKernel, 96)
	r.TargetKernelFlavor = shared.SanitizeHealthField(r.TargetKernelFlavor, 32)
	r.FallbackKernels = sanitizeHealthStringSlice(r.FallbackKernels, 20, 96)

	switch strings.ToLower(strings.TrimSpace(r.GrubCfgStatus)) {
	case "ok", "missing", "unreadable":
		r.GrubCfgStatus = strings.ToLower(strings.TrimSpace(r.GrubCfgStatus))
	default:
		r.GrubCfgStatus = ""
	}
	r.GrubDefault = shared.SanitizeHealthField(r.GrubDefault, 64)
	r.GrubTimeout = shared.SanitizeHealthField(r.GrubTimeout, 32)
	r.GrubTimeoutStyle = strings.ToLower(shared.SanitizeHealthField(r.GrubTimeoutStyle, 32))

	r.DpkgAuditIssues = sanitizeHealthStringSlice(r.DpkgAuditIssues, 3, 200)

	if r.FstabErrorCount < 0 {
		r.FstabErrorCount = 0
	}
	if r.FstabWarningCount < 0 {
		r.FstabWarningCount = 0
	}
	r.FstabErrors = sanitizeHealthStringSlice(r.FstabErrors, 5, 200)
	r.FstabWarnings = sanitizeHealthStringSlice(r.FstabWarnings, 5, 200)
	r.FstabNetNoFail = sanitizeHealthStringSlice(r.FstabNetNoFail, 20, 160)

	r.SSHUnits = sanitizeUnitStates(r.SSHUnits, 8)
	r.SSHDTestErrors = sanitizeHealthStringSlice(r.SSHDTestErrors, 3, 200)
	r.SSHPorts = sanitizePortSlice(r.SSHPorts, 16)
	r.SSHDPorts = sanitizePortSlice(r.SSHDPorts, 16)
	r.SSHSocketPorts = sanitizePortSlice(r.SSHSocketPorts, 16)

	r.UFWCurrentStatus = shared.SanitizeHealthField(r.UFWCurrentStatus, 32)
	r.UFWDefaultIncoming = shared.SanitizeHealthField(r.UFWDefaultIncoming, 32)
	r.UFWAllowedSSHPorts = sanitizePortSlice(r.UFWAllowedSSHPorts, 16)
	r.UFWMissingSSHPorts = sanitizePortSlice(r.UFWMissingSSHPorts, 16)
	r.UFWRulesReadError = shared.SanitizeHealthField(r.UFWRulesReadError, 200)

	r.NetDefaultIface = shared.SanitizeHealthField(r.NetDefaultIface, 32)
	r.NetPrimaryIPv4 = shared.SanitizeHealthField(r.NetPrimaryIPv4, 64)
	r.NetPrimaryIPv6 = shared.SanitizeHealthField(r.NetPrimaryIPv6, 64)
	r.NetPersistSource = shared.SanitizeHealthField(r.NetPersistSource, 160)

	r.ServiceUnits = sanitizeUnitStates(r.ServiceUnits, 16)
	if r.DockerRunningTotal < 0 {
		r.DockerRunningTotal = 0
	}
	if r.DockerNoRestartTotal < 0 {
		r.DockerNoRestartTotal = 0
	}
	if r.DockerOnFailureTotal < 0 {
		r.DockerOnFailureTotal = 0
	}
	r.DockerNoRestart = sanitizeHealthStringSlice(r.DockerNoRestart, 20, 128)
	r.DockerOnFailure = sanitizeHealthStringSlice(r.DockerOnFailure, 20, 128)

	if r.FailedUnitsTotal < 0 {
		r.FailedUnitsTotal = 0
	}
	r.FailedUnits = sanitizeHealthStringSlice(r.FailedUnits, 10, 96)

	if r.UptimeSeconds != nil && *r.UptimeSeconds < 0 {
		z := int64(0)
		r.UptimeSeconds = &z
	}

	if len(r.Errors) > 0 {
		clean := make(map[string]string, min(len(r.Errors), 16))
		for k, v := range r.Errors {
			if len(clean) >= 16 {
				break
			}
			ck := shared.SanitizeHealthField(k, 32)
			cv := shared.SanitizeHealthField(v, 240)
			if ck != "" && cv != "" {
				clean[ck] = cv
			}
		}
		if len(clean) > 0 {
			r.Errors = clean
		} else {
			r.Errors = nil
		}
	}
}

func sanitizeHealthStringSlice(in []string, maxItems, maxRunes int) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, min(len(in), maxItems))
	for _, s := range in {
		clean := shared.SanitizeHealthField(s, maxRunes)
		if clean == "" {
			continue
		}
		out = append(out, clean)
		if len(out) >= maxItems {
			break
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func sanitizeUnitStates(in []shared.HealthUnitState, maxItems int) []shared.HealthUnitState {
	if len(in) == 0 {
		return nil
	}
	out := make([]shared.HealthUnitState, 0, min(len(in), maxItems))
	for _, u := range in {
		name := shared.SanitizeHealthField(u.Name, 64)
		state := strings.ToLower(shared.SanitizeHealthField(u.State, 32))
		if name == "" {
			continue
		}
		if state == "" {
			state = "unknown"
		}
		out = append(out, shared.HealthUnitState{Name: name, State: state})
		if len(out) >= maxItems {
			break
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func sanitizePortSlice(in []int, maxItems int) []int {
	if len(in) == 0 {
		return nil
	}
	seen := map[int]bool{}
	out := make([]int, 0, min(len(in), maxItems))
	for _, p := range in {
		if p < 1 || p > 65535 || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
		if len(out) >= maxItems {
			break
		}
	}
	slices.Sort(out)
	if len(out) == 0 {
		return nil
	}
	return out
}

func hasAnyReadinessSignal(r *shared.HealthRebootReadinessFacts) bool {
	if r == nil {
		return false
	}
	return r.TargetKernelChecked ||
		r.BootFreeBytes != nil ||
		r.RootFreeBytes != nil ||
		r.GrubCfgStatus != "" ||
		r.DpkgAuditChecked ||
		r.FstabChecked ||
		r.FstabVerifyChecked ||
		r.SSHAutoStartChecked ||
		r.SSHDTestChecked ||
		r.UFWBootChecked ||
		r.NetChecked ||
		r.ServiceUnitsChecked ||
		r.DockerChecked ||
		r.FailedUnitsChecked ||
		r.UptimeSeconds != nil
}

func evalRebootReadiness(facts shared.HealthFacts, ctx healthEvalContext) *shared.HealthRebootReadiness {
	if facts.Patches == nil || !hasAnyReadinessSignal(facts.Patches.Readiness) {
		return &shared.HealthRebootReadiness{
			Verdict: shared.RebootVerdictUnknown,
			Summary: fmt.Sprintf("升级 Agent 到 %s 后重新体检，可查看能否安全重启", shared.RebootReadinessMinAgentVersion),
		}
	}
	pf := facts.Patches
	r := pf.Readiness
	isAlpine := facts.OSFamily == "alpine" || pf.PackageManager == "apk"

	var items []shared.HealthRebootReadinessItem
	add := func(id, group, status, title, detail string) {
		items = append(items, shared.HealthRebootReadinessItem{
			ID:     id,
			Group:  group,
			Status: status,
			Title:  title,
			Detail: detail,
		})
	}

	// ---- Group A: Boot ----
	// 1. Target kernel completeness
	if !r.TargetKernelChecked {
		add("boot.target_kernel", shared.RebootGroupBoot, shared.RebootItemUnknown, "目标内核文件", "未能确认重启后的目标内核版本")
	} else if isAlpine {
		fl := fallbackStr(r.TargetKernelFlavor, "lts")
		if r.TargetVmlinuzOK && r.TargetInitrdOK {
			add("boot.target_kernel", shared.RebootGroupBoot, shared.RebootItemPass, "目标内核文件",
				fmt.Sprintf("/boot/vmlinuz-%s 与 /boot/initramfs-%s 存在且非空", fl, fl))
		} else {
			var missing []string
			if !r.TargetVmlinuzOK {
				missing = append(missing, "/boot/vmlinuz-"+fl)
			}
			if !r.TargetInitrdOK {
				missing = append(missing, "/boot/initramfs-"+fl)
			}
			add("boot.target_kernel", shared.RebootGroupBoot, shared.RebootItemFail, "目标内核文件",
				"目标内核文件缺失或为空："+strings.Join(missing, "、"))
		}
	} else {
		if r.TargetVmlinuzOK && r.TargetInitrdOK && r.TargetModulesDepOK {
			add("boot.target_kernel", shared.RebootGroupBoot, shared.RebootItemPass, "目标内核文件",
				fmt.Sprintf("/boot/vmlinuz-%s、initrd.img 与 modules.dep 完整", r.TargetKernel))
		} else {
			var missing []string
			if !r.TargetVmlinuzOK {
				missing = append(missing, "/boot/vmlinuz-"+r.TargetKernel+" 缺失或为空")
			}
			if !r.TargetInitrdOK {
				missing = append(missing, "/boot/initrd.img-"+r.TargetKernel+" 缺失或为空")
			}
			if !r.TargetModulesDepOK {
				missing = append(missing, "/lib/modules/"+r.TargetKernel+"/modules.dep 缺失")
			}
			add("boot.target_kernel", shared.RebootGroupBoot, shared.RebootItemFail, "目标内核文件",
				"目标内核文件不完整："+strings.Join(missing, "；"))
		}
	}

	// 2. Fallback kernels
	if len(r.FallbackKernels) > 0 {
		preview := r.FallbackKernels
		extra := ""
		if len(preview) > 3 {
			preview = preview[:3]
			extra = fmt.Sprintf(" 等 %d 个", len(r.FallbackKernels))
		}
		add("boot.fallback_kernel", shared.RebootGroupBoot, shared.RebootItemPass, "可回退内核",
			fmt.Sprintf("另有完整可回退内核：%s%s", strings.Join(preview, "、"), extra))
	} else if isAlpine {
		add("boot.fallback_kernel", shared.RebootGroupBoot, shared.RebootItemWarn, "可回退内核",
			"Alpine 单内核分支覆盖升级，/boot 中无其他可回退内核分支")
	} else {
		add("boot.fallback_kernel", shared.RebootGroupBoot, shared.RebootItemFail, "可回退内核",
			"除目标内核外未找到其他完整内核（vmlinuz + initrd + modules.dep），新内核无法启动时将无法回退")
	}

	// 3. /boot & / disk space
	if r.BootFreeBytes == nil && r.RootFreeBytes == nil {
		add("boot.disk_space", shared.RebootGroupBoot, shared.RebootItemUnknown, "磁盘剩余空间", "未能获取 /boot 与 / 剩余空间")
	} else {
		var spaceDetail string
		switch {
		case r.BootSameAsRoot && r.RootFreeBytes != nil:
			spaceDetail = fmt.Sprintf("/boot 与 / 同分区，剩余 %s", formatReadinessBytes(*r.RootFreeBytes))
		case r.BootFreeBytes != nil && r.RootFreeBytes != nil:
			spaceDetail = fmt.Sprintf("/boot 剩余 %s；/ 剩余 %s", formatReadinessBytes(*r.BootFreeBytes), formatReadinessBytes(*r.RootFreeBytes))
		case r.BootFreeBytes != nil:
			spaceDetail = fmt.Sprintf("/boot 剩余 %s", formatReadinessBytes(*r.BootFreeBytes))
		default:
			spaceDetail = fmt.Sprintf("/ 剩余 %s", formatReadinessBytes(*r.RootFreeBytes))
		}
		switch {
		case r.BootFreeBytes != nil && *r.BootFreeBytes < rebootBootFailFreeBytes:
			add("boot.disk_space", shared.RebootGroupBoot, shared.RebootItemFail, "磁盘剩余空间",
				spaceDetail+"（/boot 低于 30 MB，更新引导或 initramfs 可能失败）")
		case (r.BootFreeBytes != nil && *r.BootFreeBytes < rebootBootWarnFreeBytes) ||
			(r.RootFreeBytes != nil && *r.RootFreeBytes < rebootRootWarnFreeBytes):
			add("boot.disk_space", shared.RebootGroupBoot, shared.RebootItemWarn, "磁盘剩余空间",
				spaceDetail+"（空间偏紧，建议清理旧内核或日志）")
		default:
			add("boot.disk_space", shared.RebootGroupBoot, shared.RebootItemPass, "磁盘剩余空间", spaceDetail)
		}
	}

	// 4. GRUB config & hidden menu
	switch r.GrubCfgStatus {
	case "ok":
		targetTok := "vmlinuz-" + r.TargetKernel
		if isAlpine && r.TargetKernelFlavor != "" {
			targetTok = "vmlinuz-" + r.TargetKernelFlavor
		}
		if r.GrubCfgHasTarget != nil && *r.GrubCfgHasTarget {
			add("boot.grub_cfg", shared.RebootGroupBoot, shared.RebootItemPass, "引导配置",
				fmt.Sprintf("grub.cfg 已包含目标内核 %s", targetTok))
		} else {
			add("boot.grub_cfg", shared.RebootGroupBoot, shared.RebootItemFail, "引导配置",
				fmt.Sprintf("grub.cfg 存在但未包含 %s，请先执行 update-grub", targetTok))
		}
	case "missing":
		add("boot.grub_cfg", shared.RebootGroupBoot, shared.RebootItemUnknown, "引导配置",
			"未找到 /boot/grub/grub.cfg（可能为 EFI 直启、Alpine extlinux 或云厂商直接引导），无法确认引导项")
	case "unreadable":
		errNote := r.Errors["grub_cfg"]
		detail := "无法读取 /boot/grub/grub.cfg，建议重启前人工确认引导配置"
		if errNote != "" {
			detail += "（" + errNote + "）"
		}
		add("boot.grub_cfg", shared.RebootGroupBoot, shared.RebootItemWarn, "引导配置", detail)
	}
	if r.GrubTimeout != "" || r.GrubTimeoutStyle != "" {
		if r.GrubTimeout == "0" && strings.EqualFold(r.GrubTimeoutStyle, "hidden") {
			add("boot.grub_menu", shared.RebootGroupBoot, shared.RebootItemWarn, "GRUB 菜单隐藏",
				fmt.Sprintf("GRUB_TIMEOUT=%s 且 GRUB_TIMEOUT_STYLE=%s，新内核起不来时看不到回退菜单，只能靠带外控制台", r.GrubTimeout, r.GrubTimeoutStyle))
		} else {
			add("boot.grub_menu", shared.RebootGroupBoot, shared.RebootItemPass, "GRUB 菜单配置",
				fmt.Sprintf("GRUB_DEFAULT=%s, GRUB_TIMEOUT=%s, GRUB_TIMEOUT_STYLE=%s",
					fallbackStr(r.GrubDefault, "默认"), fallbackStr(r.GrubTimeout, "默认"), fallbackStr(r.GrubTimeoutStyle, "默认")))
		}
	}

	// 5. Package manager state
	switch {
	case pf.Locked:
		add("boot.pkg_state", shared.RebootGroupBoot, shared.RebootItemFail, "包管理状态",
			fmt.Sprintf("包管理器正被占用（%s），请等待安装/升级任务结束后再重启", fallbackStr(pf.LockDetail, "锁文件被占用")))
	case r.DpkgAuditChecked && !r.DpkgAuditClean:
		detail := "dpkg --audit 发现异常或未完成配置的软件包"
		if len(r.DpkgAuditIssues) > 0 {
			detail += "：" + strings.Join(r.DpkgAuditIssues, "；")
		}
		add("boot.pkg_state", shared.RebootGroupBoot, shared.RebootItemFail, "包管理状态", detail)
	case r.DpkgAuditChecked:
		add("boot.pkg_state", shared.RebootGroupBoot, shared.RebootItemPass, "包管理状态", "dpkg --audit 无异常，包管理器空闲")
	case isAlpine:
		add("boot.pkg_state", shared.RebootGroupBoot, shared.RebootItemPass, "包管理状态", "apk 包管理器空闲")
	}

	// 6. fstab
	switch {
	case r.FstabVerifyChecked && r.FstabErrorCount > 0:
		detail := fmt.Sprintf("findmnt --verify 报告 %d 个错误", r.FstabErrorCount)
		if len(r.FstabErrors) > 0 {
			detail += "：" + strings.Join(r.FstabErrors, "；")
		}
		add("boot.fstab", shared.RebootGroupBoot, shared.RebootItemFail, "/etc/fstab 检查", detail)
	case len(r.FstabNetNoFail) > 0:
		add("boot.fstab", shared.RebootGroupBoot, shared.RebootItemWarn, "/etc/fstab 网络挂载",
			"以下网络挂载项缺少 nofail 与 _netdev（远端不可达时可能卡住启动）："+strings.Join(r.FstabNetNoFail, "、"))
	case r.FstabVerifyChecked || r.FstabChecked:
		detail := "/etc/fstab 校验无错误，未发现高风险网络挂载"
		if r.FstabVerifyChecked && r.FstabWarningCount > 0 {
			detail = fmt.Sprintf("findmnt --verify 无错误（有 %d 条警告：%s）", r.FstabWarningCount, strings.Join(r.FstabWarnings, "；"))
		}
		add("boot.fstab", shared.RebootGroupBoot, shared.RebootItemPass, "/etc/fstab 检查", detail)
	}

	// ---- Group B: Remote Access ----
	// 7. SSH boot auto-start
	if !r.SSHAutoStartChecked {
		add("access.ssh_autostart", shared.RebootGroupAccess, shared.RebootItemUnknown, "SSH 开机自启", "未能获取 SSH 开机自启状态")
	} else {
		var enabledUnits []string
		for _, u := range r.SSHUnits {
			if u.State == "enabled" {
				enabledUnits = append(enabledUnits, u.Name)
			}
		}
		unitSummary := formatUnitStateSummary(r.SSHUnits)
		if len(enabledUnits) > 0 {
			extra := ""
			if r.SSHSocketActivated {
				extra = "（socket 激活）"
			}
			add("access.ssh_autostart", shared.RebootGroupAccess, shared.RebootItemPass, "SSH 开机自启",
				fmt.Sprintf("已启用 %s%s（%s）", strings.Join(enabledUnits, "、"), extra, unitSummary))
		} else {
			add("access.ssh_autostart", shared.RebootGroupAccess, shared.RebootItemFail, "SSH 开机自启",
				fmt.Sprintf("未检测到已启用的 SSH 开机自启单元（%s），重启后可能无法 SSH 登录", fallbackStr(unitSummary, "无可用单元")))
		}
	}

	// 8. sshd -t syntax & boot ports
	if !r.SSHDTestChecked {
		add("access.sshd_syntax", shared.RebootGroupAccess, shared.RebootItemUnknown, "sshd 配置语法", "未能执行 sshd -t 检查配置语法")
	} else if r.SSHDTestOK {
		detail := "sshd -t 校验通过"
		if len(r.SSHPorts) > 0 {
			src := "sshd -T"
			if r.SSHSocketActivated && !r.SSHSocketGenerated && len(r.SSHSocketPorts) > 0 {
				src = "ssh.socket"
			} else if r.SSHSocketActivated && r.SSHSocketGenerated {
				src = "sshd -T / ssh.socket"
			}
			detail += fmt.Sprintf("；开机后监听端口：%s（来源：%s）", formatIntPorts(r.SSHPorts), src)
		}
		add("access.sshd_syntax", shared.RebootGroupAccess, shared.RebootItemPass, "sshd 配置语法", detail)
	} else {
		detail := "sshd -t 校验失败，重启后 sshd 可能无法启动"
		if len(r.SSHDTestErrors) > 0 {
			detail += "：" + strings.Join(r.SSHDTestErrors, "；")
		}
		add("access.sshd_syntax", shared.RebootGroupAccess, shared.RebootItemFail, "sshd 配置语法", detail)
	}

	// 9b. sshd_config vs active ssh.socket port mismatch (when managed by sshd-socket-generator)
	portMismatch := r.SSHPortMismatch ||
		(r.SSHSocketGenerated && len(r.SSHDPorts) > 0 && len(r.SSHSocketPorts) > 0 && !slices.Equal(r.SSHDPorts, r.SSHSocketPorts))
	if portMismatch {
		bootPorts := r.SSHPorts
		if len(bootPorts) == 0 {
			bootPorts = r.SSHDPorts
		}
		add("access.ssh_port_mismatch", shared.RebootGroupAccess, shared.RebootItemWarn, "SSH 端口待生效变更",
			fmt.Sprintf("sshd_config 端口（%s）与当前 ssh.socket 监听端口（%s）不一致，重启后将改为监听 %s",
				formatIntPorts(bootPorts), formatIntPorts(r.SSHSocketPorts), formatIntPorts(bootPorts)))
	}

	// 9 & 10. Boot UFW rules for SSH ports
	if !r.UFWBootChecked {
		add("access.ufw_boot", shared.RebootGroupAccess, shared.RebootItemUnknown, "开机防火墙（UFW）", "未能读取 /etc/ufw/ufw.conf")
	} else if !r.UFWBootEnabled {
		detail := "UFW 未配置开机自启"
		if len(r.SSHPorts) > 0 {
			detail += fmt.Sprintf("（SSH 端口：%s）", formatIntPorts(r.SSHPorts))
		}
		add("access.ufw_boot", shared.RebootGroupAccess, shared.RebootItemPass, "开机防火墙（UFW）", detail)
	} else {
		defIn := fallbackStr(r.UFWDefaultIncoming, "deny")
		switch {
		case r.UFWRulesReadError != "" && len(r.UFWAllowedSSHPorts) == 0 && len(r.UFWMissingSSHPorts) == 0:
			add("access.ufw_boot", shared.RebootGroupAccess, shared.RebootItemWarn, "开机防火墙（UFW）",
				fmt.Sprintf("UFW 开机启用（默认入站 %s），但读取 user.rules 失败：%s", defIn, r.UFWRulesReadError))
		case len(r.SSHPorts) == 0:
			add("access.ufw_boot", shared.RebootGroupAccess, shared.RebootItemWarn, "开机防火墙（UFW）",
				fmt.Sprintf("UFW 开机启用（默认入站 %s），但未能识别 SSH 监听端口，请人工确认放行规则", defIn))
		case len(r.UFWMissingSSHPorts) > 0:
			if r.UFWInactiveNow {
				add("access.ufw_boot", shared.RebootGroupAccess, shared.RebootItemFail, "开机防火墙（UFW）",
					fmt.Sprintf("UFW 当前为 inactive 但已配置开机自启（默认入站 %s），且 user.rules 未放行 SSH 端口 %s，重启后将被拦截失联", defIn, formatIntPorts(r.UFWMissingSSHPorts)))
			} else {
				add("access.ufw_boot", shared.RebootGroupAccess, shared.RebootItemFail, "开机防火墙（UFW）",
					fmt.Sprintf("UFW 开机启用（默认入站 %s），但 user.rules/user6.rules 未放行 SSH 端口 %s", defIn, formatIntPorts(r.UFWMissingSSHPorts)))
			}
		case r.UFWInactiveNow:
			add("access.ufw_boot", shared.RebootGroupAccess, shared.RebootItemWarn, "开机防火墙（UFW）",
				fmt.Sprintf("UFW 当前为 inactive 但已配置开机自启（默认入站 %s）；user.rules 已放行 SSH 端口 %s，重启后防火墙会自动生效，请确认其他业务端口规则", defIn, formatIntPorts(r.UFWAllowedSSHPorts)))
		default:
			add("access.ufw_boot", shared.RebootGroupAccess, shared.RebootItemPass, "开机防火墙（UFW）",
				fmt.Sprintf("UFW 开机启用（默认入站 %s），user.rules 已放行 SSH 端口 %s", defIn, formatIntPorts(r.UFWAllowedSSHPorts)))
		}
	}

	// 11. Network persistence
	if r.NetChecked && r.NetPersisted {
		ipText := formatNetIPSummary(r.NetPrimaryIPv4, r.NetPrimaryIPv6)
		detail := fmt.Sprintf("默认网卡 %s", r.NetDefaultIface)
		if ipText != "" {
			detail += "（" + ipText + "）"
		}
		detail += " 已在 " + r.NetPersistSource + " 持久化"
		add("access.network_persist", shared.RebootGroupAccess, shared.RebootItemPass, "网络配置持久化", detail)
	} else {
		detail := "无法确认默认路由网卡的网络配置已持久化（若 IP 为手动 ip addr 配置，重启后会丢失）"
		if r.NetDefaultIface != "" {
			ipText := formatNetIPSummary(r.NetPrimaryIPv4, r.NetPrimaryIPv6)
			if ipText != "" {
				detail = fmt.Sprintf("无法确认默认网卡 %s（%s）的网络配置已持久化（未在 netplan/interfaces/systemd-networkd/cloud-init 找到匹配项）", r.NetDefaultIface, ipText)
			} else {
				detail = fmt.Sprintf("无法确认默认网卡 %s 的网络配置已持久化（未在 netplan/interfaces/systemd-networkd/cloud-init 找到匹配项）", r.NetDefaultIface)
			}
		}
		add("access.network_persist", shared.RebootGroupAccess, shared.RebootItemWarn, "网络配置持久化", detail)
	}

	// ---- Group C: Service Recovery ----
	// 12a. MUI Agent & Helper auto-start (fail if not enabled)
	if !r.ServiceUnitsChecked {
		add("service.mui_agent", shared.RebootGroupService, shared.RebootItemUnknown, "Agent 开机自启", "未能检查 mui-agent 开机自启状态")
	} else {
		var badCore []string
		var okCore []string
		var badOpt []string
		var okOpt []string
		for _, u := range r.ServiceUnits {
			base := strings.TrimSuffix(u.Name, ".service")
			switch base {
			case "mui-agent", "mui-agent-helper":
				if u.State == "enabled" {
					okCore = append(okCore, u.Name)
				} else {
					badCore = append(badCore, u.Name+"="+u.State)
				}
			case "mui-sing-box", "mui-core", "mui-forward", "docker":
				if u.State == "enabled" {
					okOpt = append(okOpt, u.Name)
				} else {
					badOpt = append(badOpt, u.Name+"="+u.State)
				}
			}
		}
		if len(badCore) > 0 || len(okCore) < 2 {
			detail := "核心服务未开启开机自启：" + strings.Join(badCore, "、")
			if len(badCore) == 0 {
				detail = "未检测到 mui-agent 与 mui-agent-helper 开机自启配置"
			}
			add("service.mui_agent", shared.RebootGroupService, shared.RebootItemFail, "Agent 开机自启", detail)
		} else {
			add("service.mui_agent", shared.RebootGroupService, shared.RebootItemPass, "Agent 开机自启",
				strings.Join(okCore, "、")+" 均已启用")
		}
		// 12b. Optional workload services (mui-sing-box / mui-core / mui-forward / docker)
		if len(badOpt) > 0 {
			add("service.workload_units", shared.RebootGroupService, shared.RebootItemWarn, "业务服务开机自启",
				"以下已安装服务未开启开机自启："+strings.Join(badOpt, "、"))
		} else if len(okOpt) > 0 {
			add("service.workload_units", shared.RebootGroupService, shared.RebootItemPass, "业务服务开机自启",
				strings.Join(okOpt, "、")+" 均已启用")
		}
	}

	// 13. Docker container restart policies
	dockerPresent := r.DockerChecked || (facts.Docker != nil && facts.Docker.DockerPresent)
	if dockerPresent {
		noRestart, noRestartTotal, onFailure, onFailureTotal, runningTotal := extractDockerRestartPolicyLists(facts, r)
		if noRestartTotal > 0 || onFailureTotal > 0 {
			var parts []string
			if noRestartTotal > 0 {
				parts = append(parts, formatContainerPolicyPart("策略为 no（重启后不自启）", noRestart, noRestartTotal))
			}
			if onFailureTotal > 0 {
				parts = append(parts, formatContainerPolicyPart("策略为 on-failure（整机重启后不保证自启）", onFailure, onFailureTotal))
			}
			add("service.docker_restart", shared.RebootGroupService, shared.RebootItemWarn, "Docker 容器重启策略", strings.Join(parts, "；"))
		} else if runningTotal > 0 {
			add("service.docker_restart", shared.RebootGroupService, shared.RebootItemPass, "Docker 容器重启策略",
				fmt.Sprintf("%d 个运行中容器均配置了自动重启策略（always / unless-stopped）", runningTotal))
		} else {
			add("service.docker_restart", shared.RebootGroupService, shared.RebootItemPass, "Docker 容器重启策略", "当前无运行中容器")
		}
	}

	// Extra: panel host server warning
	if ctx.IsPanelHost {
		add("service.panel_host", shared.RebootGroupService, shared.RebootItemWarn, "面板所在主机",
			"这台是面板所在主机，重启期间面板不可用，重启完成后 Agent 会自动重连")
	}

	// 14. Currently failed units (informational only, never affects verdict)
	if r.FailedUnitsChecked {
		if r.FailedUnitsTotal == 0 {
			add("service.failed_units", shared.RebootGroupService, shared.RebootItemPass, "当前已失败单元", "当前无失败的 systemd 单元")
		} else {
			extra := ""
			if r.FailedUnitsTotal > len(r.FailedUnits) {
				extra = fmt.Sprintf(" 等共 %d 个", r.FailedUnitsTotal)
			}
			add("service.failed_units", shared.RebootGroupService, shared.RebootItemPass, "当前已失败单元",
				fmt.Sprintf("参考：%d 个已失败单元（%s%s），不影响重启结论", r.FailedUnitsTotal, strings.Join(r.FailedUnits, "、"), extra))
		}
	}

	// 15. Uptime & booted at (informational only)
	if r.UptimeSeconds != nil {
		detail := "已运行 " + formatUptimeHuman(*r.UptimeSeconds)
		if r.BootedAt != nil && !r.BootedAt.IsZero() {
			detail += fmt.Sprintf("（开机于 %s）", r.BootedAt.UTC().Format("2006-01-02 15:04 UTC"))
		}
		add("service.uptime", shared.RebootGroupService, shared.RebootItemPass, "系统运行时长", detail)
	}

	failCount, warnCount := 0, 0
	for _, it := range items {
		switch it.Status {
		case shared.RebootItemFail:
			failCount++
		case shared.RebootItemWarn:
			warnCount++
		}
	}

	out := &shared.HealthRebootReadiness{Items: items}
	switch {
	case failCount > 0:
		out.Verdict = shared.RebootVerdictBlocked
		out.Summary = fmt.Sprintf("重启前需处理 %d 项", failCount)
	case warnCount > 0:
		out.Verdict = shared.RebootVerdictCaution
		out.Summary = fmt.Sprintf("可以重启，留意 %d 项", warnCount)
	default:
		out.Verdict = shared.RebootVerdictSafe
		out.Summary = "可以安全重启"
	}
	return out
}

func extractDockerRestartPolicyLists(facts shared.HealthFacts, r *shared.HealthRebootReadinessFacts) (noRestart []string, noRestartTotal int, onFailure []string, onFailureTotal int, runningTotal int) {
	if r != nil && r.DockerChecked {
		noTotal := r.DockerNoRestartTotal
		if noTotal < len(r.DockerNoRestart) {
			noTotal = len(r.DockerNoRestart)
		}
		ofTotal := r.DockerOnFailureTotal
		if ofTotal < len(r.DockerOnFailure) {
			ofTotal = len(r.DockerOnFailure)
		}
		return r.DockerNoRestart, noTotal, r.DockerOnFailure, ofTotal, r.DockerRunningTotal
	}
	if facts.Docker == nil || !facts.Docker.DockerPresent {
		return nil, 0, nil, 0, 0
	}
	runningTotal = len(facts.Docker.Containers)
	for _, c := range facts.Docker.Containers {
		if c.InspectError != "" {
			continue
		}
		name := shared.SanitizeHealthField(c.Name, 128)
		if name == "" {
			name = shared.SanitizeHealthField(c.ID, 12)
		}
		switch strings.ToLower(strings.TrimSpace(c.RestartPolicy)) {
		case "", "no":
			noRestart = append(noRestart, name)
		case "on-failure":
			onFailure = append(onFailure, name)
		}
	}
	slices.Sort(noRestart)
	slices.Sort(onFailure)
	noRestartTotal = len(noRestart)
	onFailureTotal = len(onFailure)
	if len(noRestart) > 20 {
		noRestart = noRestart[:20]
	}
	if len(onFailure) > 20 {
		onFailure = onFailure[:20]
	}
	return noRestart, noRestartTotal, onFailure, onFailureTotal, runningTotal
}

func formatContainerPolicyPart(label string, names []string, total int) string {
	extra := ""
	if total > len(names) {
		extra = fmt.Sprintf(" 等共 %d 个", total)
	}
	return fmt.Sprintf("%s：%s%s", label, strings.Join(names, "、"), extra)
}

func formatReadinessBytes(b uint64) string {
	const (
		kib = 1024
		mib = 1024 * kib
		gib = 1024 * mib
	)
	switch {
	case b >= gib:
		return fmt.Sprintf("%.1f GB", float64(b)/float64(gib))
	case b >= mib:
		return fmt.Sprintf("%.0f MB", float64(b)/float64(mib))
	case b >= kib:
		return fmt.Sprintf("%.0f KB", float64(b)/float64(kib))
	default:
		return fmt.Sprintf("%d B", b)
	}
}

func formatIntPorts(ports []int) string {
	parts := make([]string, 0, len(ports))
	for _, p := range ports {
		parts = append(parts, strconv.Itoa(p))
	}
	return strings.Join(parts, ", ")
}

func formatUnitStateSummary(units []shared.HealthUnitState) string {
	var present, all []string
	for _, u := range units {
		entry := u.Name + "=" + u.State
		all = append(all, entry)
		if u.State != "not-found" {
			present = append(present, entry)
		}
	}
	if len(present) > 0 {
		return strings.Join(present, ", ")
	}
	return strings.Join(all, ", ")
}

func formatNetIPSummary(v4, v6 string) string {
	switch {
	case v4 != "" && v6 != "":
		return v4 + " / " + v6
	case v4 != "":
		return v4
	default:
		return v6
	}
}

func formatUptimeHuman(seconds int64) string {
	if seconds < 60 {
		return fmt.Sprintf("%d 秒", seconds)
	}
	days := seconds / 86400
	hours := (seconds % 86400) / 3600
	mins := (seconds % 3600) / 60
	switch {
	case days > 0:
		return fmt.Sprintf("%d 天 %d 小时", days, hours)
	case hours > 0:
		return fmt.Sprintf("%d 小时 %d 分钟", hours, mins)
	default:
		return fmt.Sprintf("%d 分钟", mins)
	}
}

func buildPatchRebootRemediationForReadiness(readiness *shared.HealthRebootReadiness, facts shared.HealthFacts) *shared.HealthRemediation {
	const vncNote = "# 请在业务维护窗口执行；重启前确认服务商有 VNC/IPMI 控制台或快照"
	if readiness == nil || readiness.Verdict == shared.RebootVerdictUnknown {
		return &shared.HealthRemediation{
			Debian: fmt.Sprintf("sudo reboot   # 请在业务维护窗口执行；重启前确认服务商有 VNC/IPMI 控制台或快照，若刚更新内核请先检查 /boot 空间与引导配置，并可升级 Agent 到 %s 重新体检评估重启风险", shared.RebootReadinessMinAgentVersion),
			Alpine: fmt.Sprintf("reboot   # 请在业务维护窗口执行；重启前确认服务商有 VNC/IPMI 控制台或快照，并可升级 Agent 到 %s 重新体检评估重启风险", shared.RebootReadinessMinAgentVersion),
		}
	}

	var r *shared.HealthRebootReadinessFacts
	if facts.Patches != nil {
		r = facts.Patches.Readiness
	}

	sshPortPattern := buildSSHPortGrepPattern(r)
	if readiness.Verdict == shared.RebootVerdictBlocked {
		var debLines, alpLines []string
		debLines = append(debLines, "# 重启前请先逐项处理以下阻塞项：")
		alpLines = append(alpLines, "# 重启前请先逐项处理以下阻塞项：")

		for _, it := range readiness.Items {
			if it.Status != shared.RebootItemFail {
				continue
			}
			switch it.ID {
			case "boot.target_kernel":
				if r != nil && safePkgNameRe.MatchString(r.TargetKernel) {
					debLines = append(debLines, fmt.Sprintf("sudo update-initramfs -u -k %s   # 或重装 linux-image-%s", r.TargetKernel, r.TargetKernel))
				} else {
					debLines = append(debLines, "sudo update-initramfs -u -k all   # 补齐目标内核 initrd 镜像")
				}
				if r != nil && safePkgNameRe.MatchString(r.TargetKernelFlavor) {
					alpLines = append(alpLines, fmt.Sprintf("apk fix linux-%s", r.TargetKernelFlavor))
				} else {
					alpLines = append(alpLines, "apk fix linux-lts")
				}
			case "boot.fallback_kernel":
				debLines = append(debLines, "# 确认 /boot 中保留至少一个完整可回退内核后再重启")
				alpLines = append(alpLines, "# 确认 /boot 中的内核与 initramfs 完整后再重启")
			case "boot.disk_space":
				debLines = append(debLines, "sudo apt-get autoremove --purge   # 清理不再需要的旧内核以释放 /boot 空间")
				alpLines = append(alpLines, "df -h /boot /   # 清理无用文件以释放 /boot 空间")
			case "boot.grub_cfg":
				debLines = append(debLines, "sudo update-grub")
				alpLines = append(alpLines, "extlinux --update /boot")
			case "boot.pkg_state":
				if facts.Patches != nil && facts.Patches.Locked {
					debLines = append(debLines, "# 包管理器正在运行，请等待当前 apt/dpkg 任务结束")
					alpLines = append(alpLines, "# apk 正在运行，请等待当前包管理任务结束")
				} else {
					debLines = append(debLines, "sudo dpkg --configure -a && sudo apt-get -f install")
				}
			case "boot.fstab":
				debLines = append(debLines, "sudo findmnt --verify --tab-file /etc/fstab   # 修复 /etc/fstab 中的挂载错误")
				alpLines = append(alpLines, "findmnt --verify --tab-file /etc/fstab   # 修复 /etc/fstab 中的挂载错误")
			case "access.ssh_autostart":
				sshUnit := "ssh.service"
				if r != nil {
					for _, u := range r.SSHUnits {
						if u.Name == "ssh.socket" && u.State != "not-found" {
							sshUnit = "ssh.socket"
							break
						}
					}
				}
				debLines = append(debLines, "sudo systemctl enable "+sshUnit)
				alpLines = append(alpLines, "rc-update add sshd default")
			case "access.sshd_syntax":
				debLines = append(debLines, "sudo sshd -t   # 修复 /etc/ssh/sshd_config 语法错误直到无报错")
				alpLines = append(alpLines, "sshd -t   # 修复 /etc/ssh/sshd_config 语法错误直到无报错")
			case "access.ufw_boot":
				if r != nil && len(r.UFWMissingSSHPorts) > 0 {
					for _, p := range r.UFWMissingSSHPorts {
						debLines = append(debLines, fmt.Sprintf("sudo ufw allow %d/tcp", p))
						alpLines = append(alpLines, fmt.Sprintf("ufw allow %d/tcp", p))
					}
				} else {
					debLines = append(debLines, "sudo ufw allow 22/tcp")
					alpLines = append(alpLines, "ufw allow 22/tcp")
				}
			case "service.mui_agent":
				debLines = append(debLines, "sudo systemctl enable mui-agent.service mui-agent-helper.service")
				alpLines = append(alpLines, "rc-update add mui-agent default && rc-update add mui-agent-helper default")
			}
		}

		debLines = append(debLines, "", vncNote+"；以上问题处理完毕并重新体检确认后再重启：", "sudo reboot")
		alpLines = append(alpLines, "", vncNote+"；以上问题处理完毕并重新体检确认后再重启：", "reboot")
		return &shared.HealthRemediation{
			Debian: strings.Join(debLines, "\n"),
			Alpine: strings.Join(alpLines, "\n"),
		}
	}

	// safe / caution
	debVerify := fmt.Sprintf("uname -r; systemctl --failed; ss -ltnp | grep -E '%s'; docker ps -a --filter status=exited", sshPortPattern)
	alpVerify := fmt.Sprintf("uname -r; rc-status; netstat -lntp | grep -E '%s'", sshPortPattern)
	if facts.Docker != nil && facts.Docker.DockerPresent {
		alpVerify += "; docker ps -a --filter status=exited"
	}
	return &shared.HealthRemediation{
		Debian: strings.Join([]string{
			vncNote,
			"# 重启后核对命令（重启完成后执行）：",
			"# " + debVerify,
			"sudo reboot",
		}, "\n"),
		Alpine: strings.Join([]string{
			vncNote,
			"# 重启后核对命令（重启完成后执行）：",
			"# " + alpVerify,
			"reboot",
		}, "\n"),
	}
}

func buildSSHPortGrepPattern(r *shared.HealthRebootReadinessFacts) string {
	ports := []int{22}
	if r != nil && len(r.SSHPorts) > 0 {
		ports = r.SSHPorts
	}
	parts := []string{"sshd"}
	for _, p := range ports {
		if p >= 1 && p <= 65535 {
			parts = append(parts, fmt.Sprintf(":%d", p))
		}
	}
	return strings.Join(parts, "|")
}

// buildOverviewRebootSummary returns a concise server-list tooltip line when
// patch.reboot is currently failing (and not ignored), or "" otherwise.
func buildOverviewRebootSummary(checks []shared.HealthCheckResult) string {
	for _, c := range checks {
		if c.ID != "patch.reboot" {
			continue
		}
		if c.Status != shared.HealthStatusFail || c.Ignored {
			return ""
		}
		if c.RebootReadiness == nil {
			return "需重启 · 升级 Agent 后可查看能否安全重启"
		}
		switch c.RebootReadiness.Verdict {
		case shared.RebootVerdictSafe:
			return "需重启 · 可以安全重启"
		case shared.RebootVerdictCaution, shared.RebootVerdictBlocked:
			if c.RebootReadiness.Summary != "" {
				return "需重启 · " + c.RebootReadiness.Summary
			}
			return "需重启"
		default:
			return "需重启 · 无法判断能否安全重启"
		}
	}
	return ""
}
