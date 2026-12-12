package server

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"mui/internal/shared"
)

type osEOLEntry struct {
	Label string
	EOL   time.Time
	Note  string
}

// builtInOSEOLTable holds verified OS security support end dates used by
// patch.eol in Phase B (online endoflife.date fetching belongs to Phase B2).
//
// Official sources verified on 2026-12-06:
//   - Ubuntu Standard Security Maintenance (Ubuntu Pro/ESM not counted):
//     https://ubuntu.com/about/release-cycle
//     https://git.launchpad.net/ubuntu/+source/distro-info-data/plain/ubuntu.csv?h=ubuntu/devel
//   - Debian (including Debian LTS):
//     https://wiki.debian.org/LTS
//     https://wiki.debian.org/DebianReleases
//     https://salsa.debian.org/debian/distro-info-data/-/raw/main/debian.csv
//   - Alpine Linux (main repository support):
//     https://alpinelinux.org/releases/
var builtInOSEOLTable = map[string]osEOLEntry{
	"ubuntu:22.04": {Label: "Ubuntu 22.04 LTS", EOL: time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC), Note: "标准安全支持截止（不含 Ubuntu Pro / ESM）"},
	"ubuntu:24.04": {Label: "Ubuntu 24.04 LTS", EOL: time.Date(2029, 5, 31, 0, 0, 0, 0, time.UTC), Note: "标准安全支持截止（不含 Ubuntu Pro / ESM）"},
	"ubuntu:26.04": {Label: "Ubuntu 26.04 LTS", EOL: time.Date(2031, 5, 29, 0, 0, 0, 0, time.UTC), Note: "标准安全支持截止（不含 Ubuntu Pro / ESM）"},
	"debian:11":    {Label: "Debian 11 (Bullseye)", EOL: time.Date(2026, 8, 31, 0, 0, 0, 0, time.UTC), Note: "含 Debian LTS"},
	"debian:12":    {Label: "Debian 12 (Bookworm)", EOL: time.Date(2028, 6, 30, 0, 0, 0, 0, time.UTC), Note: "含 Debian LTS"},
	"debian:13":    {Label: "Debian 13 (Trixie)", EOL: time.Date(2030, 6, 30, 0, 0, 0, 0, time.UTC), Note: "含 Debian LTS"},
	"alpine:3.19":  {Label: "Alpine Linux 3.19", EOL: time.Date(2025, 11, 1, 0, 0, 0, 0, time.UTC), Note: "main 仓库支持"},
	"alpine:3.20":  {Label: "Alpine Linux 3.20", EOL: time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC), Note: "main 仓库支持"},
	"alpine:3.21":  {Label: "Alpine Linux 3.21", EOL: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC), Note: "main 仓库支持"},
	"alpine:3.22":  {Label: "Alpine Linux 3.22", EOL: time.Date(2027, 5, 1, 0, 0, 0, 0, time.UTC), Note: "main 仓库支持"},
	"alpine:3.23":  {Label: "Alpine Linux 3.23", EOL: time.Date(2027, 11, 1, 0, 0, 0, 0, time.UTC), Note: "main 仓库支持"},
}

var (
	safePkgNameRe   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.+:_-]*$`)
	safeShellPathRe = regexp.MustCompile(`^[a-zA-Z0-9/_.,:@+-]+$`)
)

func agentUpgradeRequiredSummary() string {
	return fmt.Sprintf("需要升级 Agent 到 %s 以上", shared.HealthMinAgentVersion)
}

func evalNow(ctx healthEvalContext) time.Time {
	if !ctx.Now.IsZero() {
		return ctx.Now.UTC()
	}
	return time.Now().UTC()
}

// isCriticalSecurityPackage classifies whether an upgradable OS package is
// critical per design doc Section 2.1. This list intentionally lives on the
// panel only so updates to policy do not require upgrading Agents.
func isCriticalSecurityPackage(osFamily, pkgManager, pkgName string) bool {
	n := strings.ToLower(strings.TrimSpace(pkgName))
	if n == "" {
		return false
	}
	if osFamily == "alpine" || pkgManager == "apk" {
		return strings.HasPrefix(n, "linux-") ||
			strings.HasPrefix(n, "openssh") ||
			n == "openssl" ||
			strings.HasPrefix(n, "libssl") ||
			n == "musl" ||
			n == "sudo"
	}
	return strings.HasPrefix(n, "linux-image-") ||
		n == "openssh-server" ||
		n == "openssl" ||
		strings.HasPrefix(n, "libssl") ||
		n == "libc6" ||
		n == "sudo" ||
		n == "systemd" ||
		strings.HasPrefix(n, "systemd-") ||
		n == "polkit" ||
		n == "polkitd" ||
		n == "policykit-1" ||
		strings.HasPrefix(n, "libpolkit-")
}

// patch.security
func evalPatchSecurity(facts shared.HealthFacts) shared.HealthCheckResult {
	res := shared.HealthCheckResult{
		ID:       "patch.security",
		Category: shared.HealthCategoryPatch,
		Title:    "待安装的安全更新",
		Severity: shared.HealthSeverityMedium,
	}
	if facts.Patches == nil {
		res.Status = shared.HealthStatusNA
		res.Summary = agentUpgradeRequiredSummary()
		return res
	}
	pf := facts.Patches
	if pf.Locked {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "系统正在安装更新"
		res.Actual = fallbackStr(pf.LockDetail, "包管理器锁被占用")
		return res
	}
	if errMsg := facts.Errors["patch_sim"]; errMsg != "" {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "无法检查待安装的安全更新"
		res.Actual = errMsg
		return res
	}
	if pf.PackageManager == "unknown" {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "未识别系统包管理器"
		return res
	}
	if !pf.Simulated {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "未完成软件包升级模拟"
		return res
	}

	isAlpine := facts.OSFamily == "alpine" || pf.PackageManager == "apk"
	var secPkgs []shared.HealthPackageUpdate
	var critNames []string
	for _, u := range pf.Updates {
		if !isAlpine && !u.Security {
			continue
		}
		item := u
		item.Security = true
		item.Critical = isCriticalSecurityPackage(facts.OSFamily, pf.PackageManager, item.Name)
		if item.Critical {
			critNames = append(critNames, item.Name)
		}
		secPkgs = append(secPkgs, item)
	}

	// Sort critical packages first, then alphabetically by package name.
	slices.SortFunc(secPkgs, func(a, b shared.HealthPackageUpdate) int {
		if a.Critical != b.Critical {
			if a.Critical {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Name, b.Name)
	})

	totalSec := len(secPkgs)
	if isAlpine {
		if pf.TotalUpdates > totalSec {
			totalSec = pf.TotalUpdates
		}
	} else if pf.SecurityUpdates > totalSec {
		totalSec = pf.SecurityUpdates
	}

	refreshFailed := !pf.IndexRefreshDisabled && pf.IndexRefreshError != ""
	if totalSec == 0 {
		if pf.SimulateOutputTruncated {
			res.Status = shared.HealthStatusUnknown
			res.Summary = "软件包升级模拟输出超过读取上限，无法确认是否存在待安装的安全更新"
			res.Actual = fmt.Sprintf("截断前的输出中检出安全更新 0 个（已解析可升级包至少 %d 个），因模拟输出超过 512 KB 上限无法判定通过", pf.TotalUpdates)
			if refreshFailed {
				res.Actual += "；同时本次软件源索引刷新失败：" + pf.IndexRefreshError
			}
			return res
		}
		if refreshFailed {
			res.Status = shared.HealthStatusUnknown
			res.Summary = "本次软件源索引刷新失败，无法确认是否存在新的安全更新"
			res.Actual = fmt.Sprintf("基于历史索引模拟得到安全更新 0 个；本次刷新失败：%s", pf.IndexRefreshError)
			return res
		}
		res.Status = shared.HealthStatusPass
		if isAlpine {
			res.Summary = "所有已安装软件包均为最新"
			res.Actual = "可升级包 0 个"
		} else {
			res.Summary = "无待安装的安全更新"
			res.Actual = fmt.Sprintf("安全更新 0 个（全部可升级包 %d 个）", pf.TotalUpdates)
		}
		return res
	}

	res.Status = shared.HealthStatusFail
	res.Packages = secPkgs
	res.PackagesTotal = totalSec
	if len(critNames) > 0 {
		res.Severity = shared.HealthSeverityHigh
		slices.Sort(critNames)
		critPreview := critNames
		if len(critPreview) > 3 {
			critPreview = append(critPreview[:3], fmt.Sprintf("等 %d 个关键包", len(critNames)))
		}
		if pf.SimulateOutputTruncated {
			res.Summary = fmt.Sprintf("至少有 %d 个待安装的安全更新（含关键包：%s；模拟输出超过上限）", totalSec, strings.Join(critPreview, "、"))
		} else {
			res.Summary = fmt.Sprintf("有 %d 个待安装的安全更新（含关键包：%s）", totalSec, strings.Join(critPreview, "、"))
		}
		res.Risk = "包含内核、OpenSSH、OpenSSL、基础 C 库、sudo、systemd 或 polkit 等关键系统组件的安全补丁尚未安装，已公开漏洞可能被远程或本地提权利用。"
	} else {
		res.Severity = shared.HealthSeverityMedium
		if pf.SimulateOutputTruncated {
			res.Summary = fmt.Sprintf("至少有 %d 个待安装的安全更新（模拟输出超过上限）", totalSec)
		} else {
			res.Summary = fmt.Sprintf("有 %d 个待安装的安全更新", totalSec)
		}
		res.Risk = "系统软件源已有已发布的安全补丁未安装，建议尽快升级以修复已知漏洞。"
	}

	if pf.SimulateOutputTruncated {
		res.Actual = fmt.Sprintf("已检出至少 %d 个安全更新（已解析可升级包至少 %d 个；模拟输出超过 512 KB 上限，实际数量可能更多）", totalSec, pf.TotalUpdates)
	} else if pf.UpdatesTruncated {
		res.Actual = fmt.Sprintf("共 %d 个安全更新（全部可升级包 %d 个，已按上限仅保留关键包明细）", totalSec, pf.TotalUpdates)
	} else if isAlpine {
		res.Actual = fmt.Sprintf("共 %d 个可升级包（Alpine 无独立安全通道，全部按安全更新计）", totalSec)
	} else {
		res.Actual = fmt.Sprintf("共 %d 个来自安全源的可升级包（全部可升级包 %d 个）", totalSec, pf.TotalUpdates)
	}
	if refreshFailed {
		res.Actual += "；注意：本次软件源索引刷新失败（" + pf.IndexRefreshError + "），当前仅基于历史索引，可能仍有未检出的最新安全更新"
	}
	res.Remediation, res.SSHWarning = buildPatchSecurityRemediation(secPkgs, totalSec, pf.Updates, pf.TotalUpdates, pf.UpdatesTruncated, pf.SimulateOutputTruncated)
	return res
}

func isSSHUpgradePackage(pkgName string) bool {
	n := strings.ToLower(strings.TrimSpace(pkgName))
	return n == "openssh-server" || n == "openssh" || strings.HasPrefix(n, "openssh-server-")
}

func hasSSHUpgradePackage(pkgs []shared.HealthPackageUpdate) bool {
	for _, p := range pkgs {
		if isSSHUpgradePackage(p.Name) {
			return true
		}
	}
	return false
}

// isHighRiskUpgradePackage identifies packages whose upgrade can break boot,
// networking, or remote SSH access on a VPS after reboot.
func isHighRiskUpgradePackage(pkgName string) bool {
	n := strings.ToLower(strings.TrimSpace(pkgName))
	if n == "" {
		return false
	}
	if isSSHUpgradePackage(n) {
		return true
	}
	for _, prefix := range []string{
		"linux-image-",
		"linux-headers-",
		"linux-generic",
		"linux-cloud",
		"linux-lts",
		"linux-virt",
		"linux-edge",
		"initramfs-tools",
		"dracut",
		"grub",
		"shim",
		"netplan",
		"ifupdown",
		"cloud-init",
		"network-manager",
		"isc-dhcp-",
		"dhcpcd",
	} {
		if strings.HasPrefix(n, prefix) {
			return true
		}
	}
	return n == "linux-base" || n == "linux-firmware" || n == "linux-image" || n == "systemd-networkd"
}

func hasHighRiskUpgradePackage(pkgs []shared.HealthPackageUpdate) bool {
	for _, p := range pkgs {
		if isHighRiskUpgradePackage(p.Name) {
			return true
		}
	}
	return false
}

func buildPatchSecurityRemediation(
	secPkgs []shared.HealthPackageUpdate,
	totalSec int,
	allUpdates []shared.HealthPackageUpdate,
	totalUpdates int,
	updatesTruncated bool,
	simOutputTruncated bool,
) (*shared.HealthRemediation, bool) {
	if totalSec < len(secPkgs) {
		totalSec = len(secPkgs)
	}
	var safeNames []string
	if !simOutputTruncated && totalSec <= 8 && len(secPkgs) == totalSec {
		for _, p := range secPkgs {
			if safePkgNameRe.MatchString(p.Name) {
				safeNames = append(safeNames, p.Name)
			}
		}
	}
	if len(safeNames) > 0 && len(safeNames) == totalSec {
		// Targeted single-command upgrade only touches the explicitly listed security packages.
		joined := strings.Join(safeNames, " ")
		highRisk := hasHighRiskUpgradePackage(secPkgs)
		sshWarn := hasSSHUpgradePackage(secPkgs)
		if highRisk {
			return &shared.HealthRemediation{
				Debian: "sudo apt-get update && sudo apt-get -s install --only-upgrade " + joined + "   # 含内核/引导/网络/SSH 等高风险包：先演练确认不会卸载关键包、且有服务商 VNC 或快照后，去掉 -s 执行升级",
				Alpine: "apk update && apk upgrade --simulate " + joined + "   # 含内核/引导/网络/SSH 等高风险包：先演练确认变更、且有服务商 VNC 或快照后，去掉 --simulate 执行升级",
			}, sshWarn
		}
		return &shared.HealthRemediation{
			Debian: "sudo apt-get update && sudo apt-get install --only-upgrade " + joined,
			Alpine: "apk update && apk upgrade " + joined,
		}, sshWarn
	}

	// Whole-system upgrade touches ALL upgradable packages (including non-security
	// candidates), so default to dry-run (-s / --simulate) and inspect the full
	// candidate set for high-risk and SSH warnings.
	sshWarn := hasSSHUpgradePackage(allUpdates) || hasSSHUpgradePackage(secPkgs)
	incompleteSet := simOutputTruncated || updatesTruncated || totalUpdates > len(allUpdates) || len(allUpdates) == 0 || totalSec > len(secPkgs)
	highRisk := hasHighRiskUpgradePackage(allUpdates) || hasHighRiskUpgradePackage(secPkgs) || incompleteSet
	if highRisk {
		return &shared.HealthRemediation{
			Debian: "sudo apt-get update && sudo apt-get -s upgrade   # 整机升级涉及内核/引导/网络/SSH 或候选用包明细不完整：先演练确认不会卸载关键包、且有服务商 VNC 或快照后，再执行 sudo apt-get upgrade（避免盲目执行 dist-upgrade）；若输出提示 kept back（暂缓升级）的包，需用 sudo apt-get install <包名> 单独升级（同样建议先加 -s 演练）",
			Alpine: "apk update && apk upgrade --simulate   # 整机升级涉及高风险包或候选用包明细不完整：先演练预览变更、且有服务商 VNC 或快照后，再执行 apk upgrade",
		}, sshWarn
	}
	return &shared.HealthRemediation{
		Debian: "sudo apt-get update && sudo apt-get -s upgrade   # 整机升级默认先演练确认全部待升级包（不会卸载关键包），核对无误后再执行 sudo apt-get upgrade（避免盲目执行 dist-upgrade）；仅升级单个包用 sudo apt-get install --only-upgrade <包名>；若输出提示 kept back（暂缓升级）的包，需用 sudo apt-get install <包名> 单独升级（同样建议先加 -s 演练）",
		Alpine: "apk update && apk upgrade --simulate   # 整机升级默认先演练预览变更，核对无误后再执行 apk upgrade；仅升级单个包用 apk upgrade <包名>",
	}, sshWarn
}

func buildPatchRebootRemediation() *shared.HealthRemediation {
	return &shared.HealthRemediation{
		Debian: "sudo reboot   # 请在业务维护窗口执行；重启前确认服务商有 VNC 控制台或快照，若刚更新内核请先检查 /boot 空间与引导配置",
		Alpine: "reboot   # 请在业务维护窗口执行；重启前确认服务商有 VNC 控制台或快照",
	}
}

// patch.reboot
func evalPatchReboot(facts shared.HealthFacts, ctx healthEvalContext) shared.HealthCheckResult {
	res := shared.HealthCheckResult{
		ID:       "patch.reboot",
		Category: shared.HealthCategoryPatch,
		Title:    "已装补丁但未重启",
		Severity: shared.HealthSeverityMedium,
	}
	if facts.Patches == nil {
		res.Status = shared.HealthStatusNA
		res.Summary = agentUpgradeRequiredSummary()
		return res
	}
	if errMsg := facts.Errors["patch_reboot"]; errMsg != "" {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "无法检测重启状态"
		res.Actual = errMsg
		return res
	}
	pf := facts.Patches
	if !pf.RebootChecked {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "缺少重启状态采集数据"
		return res
	}

	isAlpine := facts.OSFamily == "alpine" || pf.PackageManager == "apk"
	kernelOutdated := isInstalledKernelNewer(isAlpine, pf.RunningKernel, pf.LatestInstalledKernel)
	needsReboot := pf.RebootRequiredFile || kernelOutdated
	if !needsReboot {
		res.Status = shared.HealthStatusPass
		res.Summary = "当前不需要重启"
		if pf.RunningKernel != "" {
			if pf.LatestInstalledKernel != "" {
				res.Actual = fmt.Sprintf("运行中内核 %s · 已安装最新内核 %s", pf.RunningKernel, pf.LatestInstalledKernel)
			} else {
				res.Actual = "运行中内核 " + pf.RunningKernel
			}
		}
		return res
	}

	var since *time.Time
	if pf.RebootRequiredFile && pf.RebootRequiredAt != nil && !pf.RebootRequiredAt.IsZero() {
		t := pf.RebootRequiredAt.UTC()
		since = &t
	}
	if kernelOutdated && pf.LatestKernelInstalledAt != nil && !pf.LatestKernelInstalledAt.IsZero() {
		t := pf.LatestKernelInstalledAt.UTC()
		if since == nil || t.Before(*since) {
			since = &t
		}
	}

	now := evalNow(ctx)
	res.Status = shared.HealthStatusFail
	res.Severity = shared.HealthSeverityMedium
	daysText := ""
	if since != nil {
		days := int(now.Sub(*since) / (24 * time.Hour))
		if days < 0 {
			days = 0
		}
		res.RebootDays = &days
		if days > 14 {
			res.Severity = shared.HealthSeverityHigh
		}
		if days == 0 {
			daysText = "（等待不足 1 天）"
		} else {
			daysText = fmt.Sprintf("（已等待 %d 天）", days)
		}
	}

	var reasons []string
	if kernelOutdated {
		reasons = append(reasons, fmt.Sprintf("运行中内核 %s 旧于已安装内核 %s", pf.RunningKernel, pf.LatestInstalledKernel))
	}
	if pf.RebootRequiredFile {
		if len(pf.RebootRequiredPkgs) > 0 {
			reasons = append(reasons, "检测到 /var/run/reboot-required（相关包："+strings.Join(pf.RebootRequiredPkgs, ", ")+"）")
		} else {
			reasons = append(reasons, "检测到 /var/run/reboot-required")
		}
	}

	if kernelOutdated {
		res.Summary = "已安装新内核但尚未重启" + daysText
	} else {
		res.Summary = "已安装系统补丁但尚未重启" + daysText
	}
	res.Actual = strings.Join(reasons, "；")
	res.Risk = "新安装的内核或核心共享库补丁只有在重启后才会生效，未重启前系统仍在运行旧版本代码。"
	res.Remediation = buildPatchRebootRemediation()
	return res
}

func isInstalledKernelNewer(isAlpine bool, runningKernel, installedKernel string) bool {
	run := strings.TrimSpace(runningKernel)
	inst := strings.TrimSpace(installedKernel)
	if run == "" || inst == "" {
		return false
	}
	if isAlpine {
		normRun := normalizeAlpineRunningKernelVersion(run)
		if normRun == "" {
			return false
		}
		return compareHealthVersions(inst, normRun) > 0
	}
	return compareHealthVersions(inst, run) > 0
}

// normalizeAlpineRunningKernelVersion converts `uname -r` such as
// "6.6.58-0-virt" or "6.6.65-0-lts" into Alpine package version form "6.6.58-r0".
func normalizeAlpineRunningKernelVersion(running string) string {
	parts := strings.Split(strings.TrimSpace(running), "-")
	if len(parts) < 3 {
		return ""
	}
	// Last segment is flavor (virt/lts/edge/...), second-to-last is release integer.
	rel := parts[len(parts)-2]
	if _, err := strconv.Atoi(rel); err != nil {
		return ""
	}
	upstream := strings.Join(parts[:len(parts)-2], "-")
	if upstream == "" {
		return ""
	}
	return upstream + "-r" + rel
}

func compareHealthVersions(a, b string) int {
	toksA := splitHealthVersionTokens(a)
	toksB := splitHealthVersionTokens(b)
	n := len(toksA)
	if len(toksB) > n {
		n = len(toksB)
	}
	for i := 0; i < n; i++ {
		var sa, sb string
		if i < len(toksA) {
			sa = toksA[i]
		}
		if i < len(toksB) {
			sb = toksB[i]
		}
		if sa == sb {
			continue
		}
		na, errA := strconv.Atoi(sa)
		nb, errB := strconv.Atoi(sb)
		if errA == nil && errB == nil {
			if na != nb {
				if na < nb {
					return -1
				}
				return 1
			}
			continue
		}
		if sa < sb {
			return -1
		}
		return 1
	}
	return 0
}

func splitHealthVersionTokens(v string) []string {
	var out []string
	var cur strings.Builder
	curDigit := false
	flush := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c == '.' || c == '-' || c == '_' || c == '+' || c == '~' {
			flush()
			continue
		}
		isDigit := c >= '0' && c <= '9'
		if cur.Len() > 0 && isDigit != curDigit {
			flush()
		}
		curDigit = isDigit
		cur.WriteByte(c)
	}
	flush()
	return out
}

// patch.eol
func evalPatchEOL(facts shared.HealthFacts, ctx healthEvalContext) shared.HealthCheckResult {
	res := shared.HealthCheckResult{
		ID:       "patch.eol",
		Category: shared.HealthCategoryPatch,
		Title:    "系统安全支持期",
		Severity: shared.HealthSeverityHigh,
	}
	if facts.Patches == nil {
		res.Status = shared.HealthStatusNA
		res.Summary = agentUpgradeRequiredSummary()
		return res
	}

	_, displayOS := normalizeOSEOLKey(facts)
	entry, ok := lookupOSEOL(facts, effectiveVersionSnapshot(ctx))
	if !ok {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "未收录该系统版本"
		res.Actual = fallbackStr(displayOS, "未知发行版")
		return res
	}

	if !entry.HasDate {
		if entry.IsEOL {
			res.Status = shared.HealthStatusFail
			res.Severity = shared.HealthSeverityHigh
			res.Summary = fmt.Sprintf("%s 已结束安全支持", entry.Label)
			res.Actual = fmt.Sprintf("%s · 已停止安全支持（%s）", entry.Label, entry.Note)
			res.Risk = "已停止安全维护的发行版不再获得官方安全补丁，新披露的高危漏洞将长期处于可被利用状态。"
			res.Remediation = &shared.HealthRemediation{
				Debian: "请规划将操作系统升级或迁移到仍在官方安全支持期内的发行版版本（如 Debian 12/13 或 Ubuntu 24.04 LTS）。",
				Alpine: "请规划将 Alpine 升级或迁移到仍在官方安全支持期内的分支（如 Alpine 3.22 / 3.23）。",
			}
			return res
		}
		res.Status = shared.HealthStatusPass
		res.Summary = fmt.Sprintf("%s 仍在安全支持期内", entry.Label)
		res.Actual = fmt.Sprintf("%s · 维护中（%s）", entry.Label, entry.Note)
		return res
	}

	now := evalNow(ctx)
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	eolStr := entry.EOLDate.Format("2006-01-02")
	res.Actual = fmt.Sprintf("%s · 安全支持截止 %s（%s）", entry.Label, eolStr, entry.Note)

	if today.After(entry.EOLDate) {
		res.Status = shared.HealthStatusFail
		res.Severity = shared.HealthSeverityHigh
		res.Summary = fmt.Sprintf("%s 已于 %s 结束安全支持", entry.Label, eolStr)
		res.Risk = "已停止安全维护的发行版不再获得官方安全补丁，新披露的高危漏洞将长期处于可被利用状态。"
		res.Remediation = &shared.HealthRemediation{
			Debian: "请规划将操作系统升级或迁移到仍在官方安全支持期内的发行版版本（如 Debian 12/13 或 Ubuntu 24.04 LTS）。",
			Alpine: "请规划将 Alpine 升级或迁移到仍在官方安全支持期内的分支（如 Alpine 3.22 / 3.23）。",
		}
		return res
	}

	daysLeft := int(entry.EOLDate.Sub(today) / (24 * time.Hour))
	if daysLeft < 90 {
		res.Status = shared.HealthStatusFail
		res.Severity = shared.HealthSeverityLow
		res.Summary = fmt.Sprintf("%s 安全支持将于 %d 天后到期（%s）", entry.Label, daysLeft, eolStr)
		res.Risk = "系统即将停止官方安全维护，建议提前安排系统跨版本升级或迁移，避免到期后失去安全补丁。"
		res.Remediation = &shared.HealthRemediation{
			Debian: "请在支持期截止前规划升级至更新的 LTS / Stable 版本（如 Debian 12/13 或 Ubuntu 24.04 LTS）。",
			Alpine: "请在支持期截止前规划升级至更新的 Alpine 稳定分支（如 Alpine 3.22 / 3.23）。",
		}
		return res
	}

	res.Status = shared.HealthStatusPass
	res.Summary = fmt.Sprintf("%s 仍在安全支持期内（截止 %s）", entry.Label, eolStr)
	return res
}

func normalizeOSEOLKey(facts shared.HealthFacts) (key, display string) {
	id := strings.ToLower(strings.TrimSpace(facts.OSID))
	if id == "" {
		id = strings.ToLower(strings.TrimSpace(facts.OSFamily))
	}
	ver := strings.TrimSpace(facts.OSVersion)
	display = strings.TrimSpace(facts.OSPretty)
	if display == "" {
		display = strings.TrimSpace(id + " " + ver)
	}
	if id == "" || ver == "" {
		return "", display
	}
	switch id {
	case "debian":
		major, _, _ := strings.Cut(ver, ".")
		return "debian:" + major, display
	case "ubuntu", "alpine":
		parts := strings.Split(ver, ".")
		if len(parts) >= 2 {
			return id + ":" + parts[0] + "." + parts[1], display
		}
		return id + ":" + ver, display
	default:
		return id + ":" + ver, display
	}
}

// patch.auto
func evalPatchAuto(facts shared.HealthFacts) shared.HealthCheckResult {
	res := shared.HealthCheckResult{
		ID:       "patch.auto",
		Category: shared.HealthCategoryPatch,
		Title:    "自动安全更新",
		Severity: shared.HealthSeverityLow,
	}
	if facts.Patches == nil {
		res.Status = shared.HealthStatusNA
		res.Summary = agentUpgradeRequiredSummary()
		return res
	}
	pf := facts.Patches
	if facts.OSFamily == "alpine" || pf.PackageManager == "apk" {
		res.Status = shared.HealthStatusNA
		res.Summary = "Alpine 不适用 unattended-upgrades 自动更新检查"
		return res
	}
	if errMsg := facts.Errors["patch_auto"]; errMsg != "" {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "无法检测自动安全更新配置"
		res.Actual = errMsg
		return res
	}
	if !pf.AutoUpdateChecked {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "缺少自动安全更新采集数据"
		return res
	}

	periodicVal := strings.TrimSpace(pf.APTPeriodicUnattendedUpgrade)
	periodicOK := periodicVal != "" && periodicVal != "0"
	timerState := strings.ToLower(strings.TrimSpace(pf.APTDailyUpgradeTimerState))
	timerOK := timerState == "enabled"

	res.Actual = fmt.Sprintf(
		"unattended-upgrades=%t, APT::Periodic::Unattended-Upgrade=%q, apt-daily-upgrade.timer=%s",
		pf.UnattendedUpgradesInstalled,
		fallbackStr(periodicVal, "未设置"),
		fallbackStr(timerState, "unknown"),
	)

	if pf.UnattendedUpgradesInstalled && periodicOK && timerOK {
		res.Status = shared.HealthStatusPass
		res.Summary = "已启用 unattended-upgrades 自动安全更新"
		return res
	}

	var missing []string
	if !pf.UnattendedUpgradesInstalled {
		missing = append(missing, "未安装 unattended-upgrades")
	}
	if !periodicOK {
		missing = append(missing, "APT::Periodic::Unattended-Upgrade 未开启")
	}
	if !timerOK {
		missing = append(missing, fmt.Sprintf("apt-daily-upgrade.timer 状态为 %s", fallbackStr(timerState, "unknown")))
	}
	res.Status = shared.HealthStatusFail
	res.Summary = "未完整启用自动安全更新（" + strings.Join(missing, "；") + "）"
	res.Risk = "未启用 unattended-upgrades 时，系统安全补丁完全依赖人工登录执行，高危漏洞暴露窗口会被拉长。"
	res.Remediation = &shared.HealthRemediation{
		Debian: "sudo apt-get update && sudo apt-get install -y unattended-upgrades && printf 'APT::Periodic::Update-Package-Lists \"1\";\\nAPT::Periodic::Unattended-Upgrade \"1\";\\n' | sudo tee /etc/apt/apt.conf.d/20auto-upgrades >/dev/null && sudo systemctl enable --now apt-daily-upgrade.timer",
	}
	return res
}

// patch.index
func evalPatchIndex(facts shared.HealthFacts, ctx healthEvalContext) shared.HealthCheckResult {
	res := shared.HealthCheckResult{
		ID:       "patch.index",
		Category: shared.HealthCategoryPatch,
		Title:    "软件源索引新鲜度",
		Severity: shared.HealthSeverityInfo,
	}
	if facts.Patches == nil {
		res.Status = shared.HealthStatusNA
		res.Summary = agentUpgradeRequiredSummary()
		return res
	}
	pf := facts.Patches
	if pf.PackageManager == "unknown" {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "未识别系统包管理器"
		return res
	}

	const disabledRefreshNote = "已在设置中关闭刷新软件源，结果基于服务器现有索引"
	appendDisabledNote := func(actual string) string {
		if !pf.IndexRefreshDisabled {
			return actual
		}
		if actual == "" {
			return disabledRefreshNote
		}
		return actual + "；" + disabledRefreshNote
	}

	if pf.IndexRefreshedAt == nil || pf.IndexRefreshedAt.IsZero() {
		res.Status = shared.HealthStatusFail
		res.Summary = "软件源索引从未成功刷新"
		if pf.IndexRefreshError != "" {
			res.Actual = appendDisabledNote("最近刷新失败：" + pf.IndexRefreshError)
		} else {
			res.Actual = appendDisabledNote("私有索引目录尚未成功刷新过")
		}
		res.Risk = "缺少已刷新的软件包索引时，待安装安全更新（patch.security）的结果可能不准确或无法计算。"
		res.Remediation = &shared.HealthRemediation{
			Debian: "检查服务器到软件源的网络连通性与 /etc/apt/sources.list 配置，确认可执行 sudo apt-get update 后在面板重新点击「立即体检」。",
			Alpine: "检查服务器到软件源的网络连通性与 /etc/apk/repositories 配置，确认可执行 apk update 后在面板重新点击「立即体检」。",
		}
		return res
	}

	now := evalNow(ctx)
	refreshedAt := pf.IndexRefreshedAt.UTC()
	age := now.Sub(refreshedAt)
	if age < 0 {
		age = 0
	}
	actual := "上次成功刷新：" + refreshedAt.Format("2006-01-02 15:04 UTC")
	if pf.IndexRefreshError != "" {
		actual += "；本次刷新失败：" + pf.IndexRefreshError
	}
	res.Actual = appendDisabledNote(actual)

	if !pf.IndexRefreshDisabled && pf.IndexRefreshError != "" {
		res.Status = shared.HealthStatusFail
		if age > 7*24*time.Hour {
			days := int(age / (24 * time.Hour))
			res.Summary = fmt.Sprintf("本次软件源索引刷新失败，且缓存已超过 7 天（%d 天前）", days)
		} else {
			res.Summary = "本次软件源索引刷新失败（仅使用历史缓存）"
		}
		res.Risk = "本次刷新软件源索引失败，继续使用历史缓存模拟升级可能遗漏最新发布的系统安全补丁。"
		res.Remediation = &shared.HealthRemediation{
			Debian: "检查软件源配置与网络连接，确认 sudo apt-get update 可正常完成后在面板重新点击「立即体检」。",
			Alpine: "检查 /etc/apk/repositories 与网络连接，确认 apk update 可正常完成后在面板重新点击「立即体检」。",
		}
		return res
	}

	if age > 7*24*time.Hour {
		days := int(age / (24 * time.Hour))
		res.Status = shared.HealthStatusFail
		res.Summary = fmt.Sprintf("软件源索引已超过 7 天未成功刷新（%d 天前）", days)
		res.Risk = "索引过旧意味着最近发布的安全更新可能尚未被检测到，patch.security 结果可能不准确。"
		res.Remediation = &shared.HealthRemediation{
			Debian: "检查软件源配置与网络连接，确认 sudo apt-get update 可正常完成后在面板重新点击「立即体检」。",
			Alpine: "检查 /etc/apk/repositories 与网络连接，确认 apk update 可正常完成后在面板重新点击「立即体检」。",
		}
		return res
	}

	res.Status = shared.HealthStatusPass
	if age < time.Hour {
		res.Summary = "软件源索引新鲜（刚刚刷新）"
	} else if age < 24*time.Hour {
		res.Summary = fmt.Sprintf("软件源索引新鲜（%d 小时前刷新）", int(age/time.Hour))
	} else {
		res.Summary = fmt.Sprintf("软件源索引新鲜（%d 天前刷新）", int(age/(24*time.Hour)))
	}
	return res
}

func sshKeysAuditIncomplete(kf *shared.HealthSSHKeysFacts) bool {
	if kf == nil {
		return false
	}
	return kf.Truncated || kf.IncompleteFilesTruncated || len(kf.IncompleteFiles) > 0
}

// sshKeysConfigIncomplete reports whether effective sshd configuration (global
// or root Match context) could not be read reliably when auditing authorized_keys.
// Both evalSSHKeys and baseline initialization/pruning share this predicate.
func sshKeysConfigIncomplete(facts shared.HealthFacts) bool {
	if facts.Errors["ssh"] != "" || facts.Errors["ssh_root"] != "" {
		return true
	}
	return facts.SSH != nil && facts.SSH.Keys != nil && facts.SSH.Keys.RootPathsFallback
}

// sshKeyAuditIsComplete is the single source of truth shared between evalSSHKeys
// and evaluateAndSaveHealth for deciding whether SSH authorized_keys coverage is
// complete enough to initialize or prune the ssh_key baseline.
func sshKeyAuditIsComplete(facts shared.HealthFacts) bool {
	if facts.SSH == nil || facts.SSH.Keys == nil || !facts.SSH.Keys.Checked {
		return false
	}
	if facts.Errors["ssh_keys"] != "" {
		return false
	}
	if sshKeysAuditIncomplete(facts.SSH.Keys) || sshKeysConfigIncomplete(facts) {
		return false
	}
	if facts.Accounts != nil && facts.Accounts.PasswdTruncated {
		return false
	}
	return true
}

func sshKeyFileIssueOrder(reason string) int {
	switch reason {
	case shared.SSHKeyFileIssueOversized:
		return 0
	case shared.SSHKeyFileIssueNotRegular:
		return 1
	default:
		return 2
	}
}

func formatSSHKeyFileIssueLabel(issue shared.HealthSSHKeyFileIssue) string {
	switch issue.Reason {
	case shared.SSHKeyFileIssueOversized:
		if issue.Size > 0 {
			return fmt.Sprintf("超过 64 KB（%d 字节）", issue.Size)
		}
		return "超过 64 KB"
	case shared.SSHKeyFileIssueNotRegular:
		return "不是普通文件"
	default:
		if issue.Error != "" {
			return "读取出错（" + issue.Error + "）"
		}
		return "读取出错"
	}
}

// ssh.keys
func evalSSHKeys(facts shared.HealthFacts, ctx healthEvalContext) (shared.HealthCheckResult, []string) {
	res := shared.HealthCheckResult{
		ID:         "ssh.keys",
		Category:   shared.HealthCategorySSH,
		Title:      "授权公钥清单",
		Severity:   shared.HealthSeverityHigh,
		SSHWarning: true,
	}
	if errMsg := facts.Errors["ssh_keys"]; errMsg != "" {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "无法审计 SSH 授权公钥"
		res.Actual = errMsg
		res.SSHWarning = false
		return res, nil
	}
	if facts.SSH == nil || facts.SSH.Keys == nil {
		res.Status = shared.HealthStatusNA
		res.Summary = agentUpgradeRequiredSummary()
		res.SSHWarning = false
		return res, nil
	}
	kf := facts.SSH.Keys
	if !kf.Checked {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "缺少 SSH 授权公钥采集数据"
		res.SSHWarning = false
		return res, nil
	}

	baselineSet := map[string]bool{}
	var baselineValues []string
	for _, k := range kf.Keys {
		val := sshKeyBaselineValue(k.User, k.Fingerprint)
		if val != "" && !baselineSet[val] {
			baselineSet[val] = true
			baselineValues = append(baselineValues, val)
		}
	}
	slices.Sort(baselineValues)

	var findings []shared.HealthSSHKeyFinding
	var untrustedBriefs []string
	untrustedCount := 0
	weakCount := 0

	for _, k := range kf.Keys {
		val := sshKeyBaselineValue(k.User, k.Fingerprint)
		isUntrusted := ctx.SSHKeyBaselineInitialized && !ctx.SSHKeyBaseline[val]
		weakReason := weakSSHKeyReason(k)
		isWeak := weakReason != ""

		if !isUntrusted && !isWeak {
			continue
		}
		issue := "weak"
		reason := weakReason
		if isUntrusted && isWeak {
			issue = "untrusted_and_weak"
			reason = "不在公钥基线内；" + weakReason
		} else if isUntrusted {
			issue = "untrusted"
			reason = "不在公钥基线内"
		}
		if isUntrusted {
			untrustedCount++
			untrustedBriefs = append(untrustedBriefs, fmt.Sprintf("%s %s", k.User, k.Fingerprint))
		}
		if isWeak {
			weakCount++
		}
		findings = append(findings, shared.HealthSSHKeyFinding{
			User:        k.User,
			Type:        k.Type,
			Fingerprint: k.Fingerprint,
			RSABits:     k.RSABits,
			Comment:     k.Comment,
			Options:     k.Options,
			Issue:       issue,
			Reason:      reason,
		})
	}

	// Sort untrusted findings before weak-only findings.
	slices.SortFunc(findings, func(a, b shared.HealthSSHKeyFinding) int {
		pa := sshKeyFindingOrder(a.Issue)
		pb := sshKeyFindingOrder(b.Issue)
		if pa != pb {
			return pa - pb
		}
		if a.User != b.User {
			return strings.Compare(a.User, b.User)
		}
		return strings.Compare(a.Fingerprint, b.Fingerprint)
	})

	incompleteFiles := append([]shared.HealthSSHKeyFileIssue(nil), kf.IncompleteFiles...)
	slices.SortFunc(incompleteFiles, func(a, b shared.HealthSSHKeyFileIssue) int {
		pa := sshKeyFileIssueOrder(a.Reason)
		pb := sshKeyFileIssueOrder(b.Reason)
		if pa != pb {
			return pa - pb
		}
		if a.User != b.User {
			return strings.Compare(a.User, b.User)
		}
		return strings.Compare(a.Path, b.Path)
	})

	var oversizedPaths []string
	for _, f := range incompleteFiles {
		if f.Reason == shared.SSHKeyFileIssueOversized && f.Path != "" {
			oversizedPaths = append(oversizedPaths, f.Path)
		}
	}

	totalKeys := kf.TotalKeys
	if totalKeys < len(kf.Keys) {
		totalKeys = len(kf.Keys)
	}
	incomplete := sshKeysAuditIncomplete(kf)
	sshConfigUnknown := sshKeysConfigIncomplete(facts)
	rootOnlyUnknown := sshConfigUnknown && facts.Errors["ssh"] == "" && !kf.UsedDefaultPaths
	passwdTruncated := facts.Accounts != nil && facts.Accounts.PasswdTruncated

	cmdNote := ""
	if kf.HasAuthorizedKeysCommand {
		cmdNote = "（另有 AuthorizedKeysCommand，未纳入审计）"
	}

	buildActual := func() string {
		var parts []string
		if kf.Truncated {
			parts = append(parts, fmt.Sprintf("共 %d 把，只审计了 %d 把", totalKeys, len(kf.Keys)))
		} else {
			parts = append(parts, fmt.Sprintf("共审计 %d 把授权公钥", len(kf.Keys)))
		}
		if len(findings) > 0 {
			parts = append(parts, fmt.Sprintf("异常公钥 %d 把", len(findings)))
		}
		if len(incompleteFiles) > 0 {
			var fileParts []string
			limit := len(incompleteFiles)
			if limit > 5 {
				limit = 5
			}
			for _, f := range incompleteFiles[:limit] {
				fileParts = append(fileParts, fmt.Sprintf("%s:%s（%s）", f.User, f.Path, formatSSHKeyFileIssueLabel(f)))
			}
			desc := "未完整审计文件：" + strings.Join(fileParts, "、")
			if len(incompleteFiles) > limit || kf.IncompleteFilesTruncated {
				if kf.IncompleteFilesTruncated {
					desc += fmt.Sprintf(" 等（列表已截断，仅保留前 %d 项）", len(incompleteFiles))
				} else {
					desc += fmt.Sprintf(" 等共 %d 个", len(incompleteFiles))
				}
			}
			parts = append(parts, desc)
		}
		if kf.UsedDefaultPaths {
			parts = append(parts, "sshd -T 不可用，按默认路径 .ssh/authorized_keys 审计")
		} else if rootOnlyUnknown {
			parts = append(parts, "root 生效 SSH 配置读取失败，仅按全局 AuthorizedKeysFile 审计 root 公钥")
		}
		if kf.HasAuthorizedKeysCommand {
			parts = append(parts, "另有 AuthorizedKeysCommand，未纳入审计")
		}
		return strings.Join(parts, "；")
	}

	if len(findings) > 0 || incomplete {
		res.Status = shared.HealthStatusFail
		res.SSHKeys = findings
		res.SSHKeyIncompleteFiles = incompleteFiles
		res.SSHKeyIncompleteFilesTruncated = kf.IncompleteFilesTruncated
		res.SSHKeysTotal = totalKeys
		res.SSHKeysTruncated = kf.Truncated
		res.Actual = buildActual()

		incompleteClause := ""
		if incomplete {
			var detailParts []string
			if len(oversizedPaths) == 1 {
				detailParts = append(detailParts, fmt.Sprintf("%s 超过 64 KB，正常的 authorized_keys 不会这么大，可能被人为填充用来隐藏公钥", oversizedPaths[0]))
			} else if len(oversizedPaths) > 1 {
				detailParts = append(detailParts, fmt.Sprintf("%s 等 %d 个文件超过 64 KB，正常的 authorized_keys 不会这么大，可能被人为填充用来隐藏公钥", oversizedPaths[0], len(oversizedPaths)))
			}
			if kf.Truncated {
				detailParts = append(detailParts, fmt.Sprintf("共 %d 把，只审计了 %d 把", totalKeys, len(kf.Keys)))
			} else if len(oversizedPaths) == 0 && len(incompleteFiles) > 0 {
				detailParts = append(detailParts, fmt.Sprintf("%d 个文件未完整读取", len(incompleteFiles)))
			}
			if len(detailParts) > 0 {
				incompleteClause = "授权公钥未能完整审计：" + strings.Join(detailParts, "；")
			} else {
				incompleteClause = "授权公钥未能完整审计"
			}
		}

		switch {
		case untrustedCount > 0 && incomplete:
			res.Severity = shared.HealthSeverityHigh
			preview := untrustedBriefs
			if len(preview) > 2 {
				preview = append(preview[:2], fmt.Sprintf("等 %d 把", untrustedCount))
			}
			summary := fmt.Sprintf("发现 %d 把基线外授权公钥（%s），且%s", untrustedCount, strings.Join(preview, "、"), incompleteClause)
			if weakCount > 0 {
				summary += fmt.Sprintf("；另有 %d 把弱算法公钥", weakCount)
			}
			res.Summary = summary + cmdNote
			res.Risk = "同时检测到基线外未授权公钥与未完整审计文件或数量截断：攻击者可能已植入后门公钥，或通过填充超大文件/海量公钥隐藏更多后门。"
		case incomplete:
			res.Severity = shared.HealthSeverityMedium
			summary := incompleteClause
			if weakCount > 0 {
				summary += fmt.Sprintf("；另有 %d 把弱算法公钥", weakCount)
			}
			res.Summary = summary + cmdNote
			res.Risk = "未能完整审计 authorized_keys 时，超出 64 KB、读取失败或被截断的部分可能隐藏未授权后门公钥；完成完整审计前不会建立公钥基线。"
		case untrustedCount > 0 && weakCount > 0:
			res.Severity = shared.HealthSeverityHigh
			preview := untrustedBriefs
			if len(preview) > 2 {
				preview = append(preview[:2], fmt.Sprintf("等 %d 把", untrustedCount))
			}
			res.Summary = fmt.Sprintf("发现 %d 把基线外公钥（%s），且有 %d 把弱算法公钥%s", untrustedCount, strings.Join(preview, "、"), weakCount, cmdNote)
			res.Risk = "基线外新增的 SSH 公钥是常见的入侵持久化后门；同时存在 ssh-dss 或低于 2048 位的弱 RSA 公钥，存在密码学破解风险。"
		case untrustedCount > 0:
			res.Severity = shared.HealthSeverityHigh
			preview := untrustedBriefs
			if len(preview) > 3 {
				preview = append(preview[:3], fmt.Sprintf("等 %d 把", untrustedCount))
			}
			res.Summary = fmt.Sprintf("发现 %d 把基线外授权公钥：%s%s", untrustedCount, strings.Join(preview, "、"), cmdNote)
			res.Risk = "在 authorized_keys 中写入未授权公钥是攻击者维持持久访问权限的常见手法；若非管理员本人添加，应立即排查入侵痕迹并撤销该公钥。"
		default:
			res.Severity = shared.HealthSeverityLow
			res.Summary = fmt.Sprintf("发现 %d 把不安全的 SSH 公钥（ssh-dss 或少于 2048 位 RSA）%s", weakCount, cmdNote)
			res.Risk = "DSA（ssh-dss）和小于 2048 位的 RSA 密钥强度不足，建议替换为 Ed25519 或至少 3072 位 RSA 公钥。"
		}

		if incomplete {
			targetPath := "/root/.ssh/authorized_keys"
			for _, f := range incompleteFiles {
				if safeShellPathRe.MatchString(f.Path) {
					targetPath = f.Path
					break
				}
			}
			res.Remediation = &shared.HealthRemediation{
				Debian: fmt.Sprintf("sudo ls -l %s && sudo wc -c %s && sudo ssh-keygen -lf %s   # 人工检查后精简文件，清理多余注释、非法内容或未授权公钥行，切勿使用自动删除脚本", targetPath, targetPath, targetPath),
				Alpine: fmt.Sprintf("ls -l %s && wc -c %s && ssh-keygen -lf %s   # 人工检查后精简文件，清理多余注释、非法内容或未授权公钥行，切勿使用自动删除脚本", targetPath, targetPath, targetPath),
			}
		} else {
			res.Remediation = &shared.HealthRemediation{
				Debian: "sudo ssh-keygen -lf /root/.ssh/authorized_keys   # 其他用户请检查对应家目录的 .ssh/authorized_keys；核对指纹后用 sudo nano / vi 手动删除对应公钥行，切勿使用自动删除脚本",
				Alpine: "ssh-keygen -lf /root/.ssh/authorized_keys   # 其他用户请检查对应家目录的 .ssh/authorized_keys；核对指纹后用 vi 手动删除对应公钥行，切勿使用自动删除脚本",
			}
		}
		if incomplete || sshConfigUnknown || passwdTruncated {
			if rootOnlyUnknown {
				res.Actual += "；sshd -T -C user=root 读取失败，无法确认 root Match 块中的 AuthorizedKeysFile，暂不更新基线"
			} else if sshConfigUnknown {
				res.Actual += "；sshd -T 读取失败，无法确认自定义 AuthorizedKeysFile，暂不更新基线"
			}
			if passwdTruncated {
				res.Actual += "；/etc/passwd 超过读取上限，暂不更新基线"
			}
			return res, nil
		}
		return res, baselineValues
	}

	if sshConfigUnknown {
		res.Status = shared.HealthStatusUnknown
		res.SSHWarning = false
		switch {
		case rootOnlyUnknown && !ctx.SSHKeyBaselineInitialized:
			res.Summary = "无法读取 root 生效的 SSH 配置（Match 块），暂未建立授权公钥基线" + cmdNote
		case rootOnlyUnknown:
			res.Summary = "无法读取 root 生效的 SSH 配置（Match 块），无法确认 root 授权公钥路径完整" + cmdNote
		case !ctx.SSHKeyBaselineInitialized:
			res.Summary = "sshd -T 不可用，仅按默认路径审计，暂未建立授权公钥基线" + cmdNote
		default:
			res.Summary = "sshd -T 不可用，仅按默认路径审计，无法确认自定义 AuthorizedKeysFile 覆盖完整" + cmdNote
		}
		res.Actual = buildActual()
		return res, nil
	}
	if passwdTruncated {
		res.Status = shared.HealthStatusUnknown
		res.SSHWarning = false
		if !ctx.SSHKeyBaselineInitialized {
			res.Summary = "/etc/passwd 超过读取上限，未能完整审计授权公钥，暂未建立基线" + cmdNote
		} else {
			res.Summary = "/etc/passwd 超过读取上限，未能完整审计全部用户的授权公钥" + cmdNote
		}
		res.Actual = buildActual() + "；/etc/passwd 超过读取上限"
		return res, nil
	}

	res.Status = shared.HealthStatusPass
	res.SSHWarning = false
	if !ctx.SSHKeyBaselineInitialized {
		res.Summary = fmt.Sprintf("首次体检已建立授权公钥基线（共 %d 把）%s", len(kf.Keys), cmdNote)
	} else {
		res.Summary = fmt.Sprintf("授权公钥均在基线内且算法安全（共 %d 把）%s", len(kf.Keys), cmdNote)
	}
	res.Actual = buildActual()
	return res, baselineValues
}

func sshKeyBaselineValue(user, fingerprint string) string {
	u := strings.TrimSpace(user)
	fp := strings.TrimSpace(fingerprint)
	if u == "" || fp == "" {
		return ""
	}
	return u + ":" + fp
}

func weakSSHKeyReason(k shared.HealthAuthorizedKey) string {
	t := strings.ToLower(strings.TrimSpace(k.Type))
	if t == "ssh-dss" {
		return "不安全的 ssh-dss（DSA）密钥"
	}
	if t == "ssh-rsa" && k.RSABits > 0 && k.RSABits < 2048 {
		return fmt.Sprintf("RSA 密钥长度仅 %d 位（低于 2048 位）", k.RSABits)
	}
	return ""
}

func sshKeyFindingOrder(issue string) int {
	switch issue {
	case "untrusted_and_weak":
		return 0
	case "untrusted":
		return 1
	default:
		return 2
	}
}
