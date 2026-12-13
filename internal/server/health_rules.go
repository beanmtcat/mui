package server

import (
	"encoding/binary"
	"fmt"
	"math"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"mui/internal/shared"
)

const (
	sshHardeningDropInPath = "/etc/ssh/sshd_config.d/00-mui-hardening.conf"
	sshPrivsepDirErrSubstr = "missing privilege separation directory"
	sshNotStartedReason    = "SSH 服务尚未启动"
	sshNotStartedSummary   = "SSH 服务尚未启动，暂时无法读取生效配置"
	sshNotStartedHint      = "系统使用按需启动的 SSH（如 Ubuntu 24.04 的 ssh.socket），开机后尚未有 SSH 连接时 sshd 还没运行。建立一次 SSH 连接后再点「立即体检」即可。"
)

func isSSHPrivsepDirError(errMsg string) bool {
	return strings.Contains(strings.ToLower(errMsg), sshPrivsepDirErrSubstr)
}

// isSSHServiceNotStarted reports whether facts.Errors["ssh"] or
// facts.Errors["ssh_root"] indicates sshd -T failed because a socket-activated
// sshd (such as Ubuntu 24.04 ssh.socket) has not started yet.
func isSSHServiceNotStarted(facts shared.HealthFacts) bool {
	return isSSHPrivsepDirError(facts.Errors["ssh"]) || isSSHPrivsepDirError(facts.Errors["ssh_root"])
}

func isSSHNotStartedUnknownCheck(c shared.HealthCheckResult) bool {
	if c.Status != shared.HealthStatusUnknown || c.Category != shared.HealthCategorySSH {
		return false
	}
	return c.Summary == sshNotStartedSummary || isSSHPrivsepDirError(c.Actual)
}

// applySSHCollectError populates res and returns true when SSH config
// collection failed. When checkRoot is true, facts.Errors["ssh_root"] is
// checked before facts.Errors["ssh"].
func applySSHCollectError(res *shared.HealthCheckResult, facts shared.HealthFacts, checkRoot bool) bool {
	var errMsg, defaultSummary string
	if checkRoot && facts.Errors["ssh_root"] != "" {
		errMsg = facts.Errors["ssh_root"]
		defaultSummary = "无法读取 root 生效的 SSH 配置（Match 块）"
	} else if facts.Errors["ssh"] != "" {
		errMsg = facts.Errors["ssh"]
		defaultSummary = "无法读取 SSH 生效配置"
	} else {
		return false
	}

	res.Status = shared.HealthStatusUnknown
	res.Actual = errMsg
	if isSSHServiceNotStarted(facts) && isSSHPrivsepDirError(errMsg) {
		res.Summary = sshNotStartedSummary
		res.Risk = sshNotStartedHint
		res.Remediation = nil
		res.SSHWarning = false
	} else {
		res.Summary = defaultSummary
	}
	return true
}

func buildSSHRemediation(directiveLines, sshdTestArgs, verifyPattern string) *shared.HealthRemediation {
	testCmd := "sshd -T"
	if sshdTestArgs != "" {
		testCmd += " " + sshdTestArgs
	}
	return &shared.HealthRemediation{
		Debian: fmt.Sprintf(
			"sudo mkdir -p /etc/ssh/sshd_config.d && printf '%s\\n' | sudo tee -a %s >/dev/null && sudo sshd -t && sudo systemctl reload ssh && sudo %s | grep -iE '%s'",
			directiveLines, sshHardeningDropInPath, testCmd, verifyPattern,
		),
		Alpine: fmt.Sprintf(
			"mkdir -p /etc/ssh/sshd_config.d && printf '%s\\n' >> %s && sshd -t && rc-service sshd reload && %s | grep -iE '%s'",
			directiveLines, sshHardeningDropInPath, testCmd, verifyPattern,
		),
	}
}

type healthEvalContext struct {
	Server                    shared.Server
	AgentVersion              string
	PanelReleaseVersion       string
	Now                       time.Time
	SSHFails24h               int64
	SSHUniqueIPs24h           int
	SSHBruteThreshold         int64
	LoginUserBaseline         map[string]bool
	BaselineInitialized       bool
	SSHKeyBaseline            map[string]bool
	SSHKeyBaselineInitialized bool
	RiskyServicePorts         map[int]riskyServiceSpec
	VersionData               *versionDataSnapshot
	TrivyConfigured           bool
	ImageScanEnabled          bool
	ImageScans                map[imageScanKey]storedImageScan
	ImageScanPendingOnExpired bool
	MissingScanIsPending      bool
	IsPanelHost               bool
}

type riskyServiceSpec struct {
	Name     string
	Severity string
}

var riskyServicePorts = map[int]riskyServiceSpec{
	3306:  {Name: "MySQL", Severity: shared.HealthSeverityHigh},
	5432:  {Name: "PostgreSQL", Severity: shared.HealthSeverityHigh},
	6379:  {Name: "Redis", Severity: shared.HealthSeverityHigh},
	27017: {Name: "MongoDB", Severity: shared.HealthSeverityHigh},
	9200:  {Name: "Elasticsearch", Severity: shared.HealthSeverityHigh},
	11211: {Name: "Memcached", Severity: shared.HealthSeverityHigh},
	2375:  {Name: "Docker API（未加密）", Severity: shared.HealthSeverityCritical},
	2376:  {Name: "Docker API (TLS)", Severity: shared.HealthSeverityHigh},
	2379:  {Name: "etcd", Severity: shared.HealthSeverityHigh},
	10250: {Name: "Kubelet", Severity: shared.HealthSeverityHigh},
}

// healthCheckOrder defines the canonical display order for Phase A + Phase B + Phase B2-1 checks.
var healthCheckOrder = []string{
	"patch.security",
	"patch.reboot",
	"patch.eol",
	"patch.auto",
	"patch.index",
	"pkg.update_available",
	"ssh.empty_password",
	"ssh.root_password",
	"ssh.password_auth",
	"ssh.weak_crypto",
	"ssh.max_auth_tries",
	"ssh.keys",
	"acct.uid0",
	"acct.empty_password",
	"acct.new_login_user",
	"acct.sudo_nopasswd",
	"net.firewall",
	"net.risky_service",
	"net.docker_bypass",
	"app.singbox",
	"app.eol",
	"app.patch_behind",
	"app.redis_noauth",
	"docker.privileged",
	"docker.host_root",
	"docker.stale_image",
	"docker.latest_tag",
	"image.vuln",
	"image.scan_failed",
	"app.unmanaged",
	"sys.time_sync",
	"sys.agent_version",
}

// evaluateHealthChecks runs all Phase A + Phase B + Phase B2-1 check rules against collected
// facts and panel context. It returns evaluated check results in canonical order
// plus the current interactive login usernames and SSH authorized key baseline
// values (used to initialize baselines on first successful collection).
func evaluateHealthChecks(facts shared.HealthFacts, ctx healthEvalContext) ([]shared.HealthCheckResult, []string, []string) {
	sshKeysRes, sshKeyValues := evalSSHKeys(facts, ctx)
	acctNewRes, loginUsers := evalAcctNewLoginUser(facts, ctx)
	results := []shared.HealthCheckResult{
		evalPatchSecurity(facts),
		evalPatchReboot(facts, ctx),
		evalPatchEOL(facts, ctx),
		evalPatchAuto(facts),
		evalPatchIndex(facts, ctx),
		evalPkgUpdateAvailable(facts),
		evalSSHEmptyPassword(facts),
		evalSSHRootPassword(facts),
		evalSSHPasswordAuth(facts, ctx),
		evalSSHWeakCrypto(facts),
		evalSSHMaxAuthTries(facts),
		sshKeysRes,
		evalAcctUID0(facts),
		evalAcctEmptyPassword(facts),
		acctNewRes,
		evalAcctSudoNoPasswd(facts),
		evalNetFirewall(facts, ctx),
		evalNetRiskyService(facts, ctx),
		evalNetDockerBypass(facts, ctx),
		evalAppSingBox(facts, ctx),
		evalAppEOL(facts, ctx),
		evalAppPatchBehind(facts, ctx),
		evalAppRedisNoAuth(facts),
		evalDockerPrivileged(facts),
		evalDockerHostRoot(facts),
		evalDockerStaleImage(facts, ctx),
		evalDockerLatestTag(facts),
		evalImageVuln(facts, ctx),
		evalImageScanFailed(facts, ctx),
		evalAppUnmanaged(facts),
		evalSysTimeSync(facts),
		evalSysAgentVersion(ctx),
	}
	return results, loginUsers, sshKeyValues
}

// isCriticalHealthCheckID identifies core security checks whose inability to
// complete (status=unknown) must prevent an overall "good" rating even when
// fewer than 1/3 of all checks are unknown.
func isCriticalHealthCheckID(id string) bool {
	switch id {
	case "patch.security",
		"ssh.empty_password",
		"ssh.root_password",
		"ssh.keys",
		"acct.uid0",
		"acct.empty_password",
		"acct.new_login_user",
		"net.firewall",
		"net.risky_service":
		return true
	default:
		return false
	}
}

// computeHealthGrade derives overall server grade and severity/status counters
// per design doc Section 3:
//   - Highest failing severity (critical > high > medium) determines grade.
//   - Low and info failures do not degrade overall grade.
//   - When > 1/3 of applicable checks are unknown, or any critical security
//     check is unknown, and no critical/high/medium failure is present, the
//     server is marked "incomplete" instead of "good".
func computeHealthGrade(checks []shared.HealthCheckResult) (grade string, counts shared.HealthCounts, incompleteReason string) {
	counts.Total = len(checks)
	sshNotStartedUnknown := 0
	imageScanPendingUnknown := 0
	var unknownCriticalTitles []string
	allCriticalUnknownSSHNotStarted := true
	for _, c := range checks {
		if c.Ignored {
			counts.Ignored++
			continue
		}
		switch c.Status {
		case shared.HealthStatusPass:
			counts.Pass++
		case shared.HealthStatusUnknown:
			counts.Unknown++
			if c.ID == "image.vuln" && c.ImageScanPending {
				imageScanPendingUnknown++
				continue
			}
			sshNotStarted := isSSHNotStartedUnknownCheck(c)
			if sshNotStarted {
				sshNotStartedUnknown++
			}
			if isCriticalHealthCheckID(c.ID) {
				title := strings.TrimSpace(c.Title)
				if title == "" {
					title = c.ID
				}
				unknownCriticalTitles = append(unknownCriticalTitles, title)
				if !sshNotStarted {
					allCriticalUnknownSSHNotStarted = false
				}
			}
		case shared.HealthStatusNA:
			counts.NA++
		case shared.HealthStatusFail:
			switch c.Severity {
			case shared.HealthSeverityCritical:
				counts.Critical++
			case shared.HealthSeverityHigh:
				counts.High++
			case shared.HealthSeverityMedium:
				counts.Medium++
			case shared.HealthSeverityLow:
				counts.Low++
			case shared.HealthSeverityInfo:
				counts.Info++
			}
		}
	}

	switch {
	case counts.Critical > 0:
		grade = shared.HealthGradeCritical
	case counts.High > 0:
		grade = shared.HealthGradeHigh
	case counts.Medium > 0:
		grade = shared.HealthGradeMedium
	default:
		applicable := counts.Total - counts.NA - counts.Ignored - imageScanPendingUnknown
		effectiveUnknown := counts.Unknown - imageScanPendingUnknown
		tooManyUnknown := counts.Total == 0 || (applicable == 0 && counts.Ignored == 0 && imageScanPendingUnknown == 0) || (applicable > 0 && effectiveUnknown*3 > applicable)
		criticalUnknown := len(unknownCriticalTitles) > 0
		if tooManyUnknown || criticalUnknown {
			grade = shared.HealthGradeIncomplete
			if tooManyUnknown {
				if applicable > 0 && sshNotStartedUnknown > 0 && (effectiveUnknown-sshNotStartedUnknown)*3 <= applicable && (!criticalUnknown || allCriticalUnknownSSHNotStarted) {
					incompleteReason = sshNotStartedReason
				} else {
					incompleteReason = fmt.Sprintf("共有 %d / %d 项检查未能获取有效结果（超过三分之一），请检查宿主机日志或重试体检", effectiveUnknown, applicable)
				}
			} else if allCriticalUnknownSSHNotStarted && sshNotStartedUnknown > 0 {
				incompleteReason = sshNotStartedReason
			} else {
				preview := unknownCriticalTitles
				if len(preview) > 3 {
					preview = append(preview[:3], fmt.Sprintf("等 %d 项", len(unknownCriticalTitles)))
				}
				incompleteReason = fmt.Sprintf("关键安全检查未能获取有效结果（%s），请检查宿主机日志或重试体检", strings.Join(preview, "、"))
			}
		} else {
			grade = shared.HealthGradeGood
		}
	}
	return grade, counts, incompleteReason
}

func sshKeyValue(m map[string]string, key string) (string, bool) {
	if len(m) == 0 {
		return "", false
	}
	v, ok := m[key]
	return strings.ToLower(strings.TrimSpace(v)), ok
}

func sshKbdInteractiveEnabled(m map[string]string) (val string, known bool) {
	if v, ok := sshKeyValue(m, "kbdinteractiveauthentication"); ok && v != "" {
		return v, true
	}
	if v, ok := sshKeyValue(m, "challengeresponseauthentication"); ok && v != "" {
		return v, true
	}
	return "", false
}

// 1. ssh.empty_password
func evalSSHEmptyPassword(facts shared.HealthFacts) shared.HealthCheckResult {
	res := shared.HealthCheckResult{
		ID:         "ssh.empty_password",
		Category:   shared.HealthCategorySSH,
		Title:      "允许空密码登录",
		Severity:   shared.HealthSeverityCritical,
		SSHWarning: true,
	}
	if applySSHCollectError(&res, facts, false) {
		return res
	}
	if facts.SSH == nil {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "缺少 SSH 采集数据"
		return res
	}
	globalVal, hasGlobal := sshKeyValue(facts.SSH.Global, "permitemptypasswords")
	rootVal, hasRoot := sshKeyValue(facts.SSH.Root, "permitemptypasswords")
	if !hasGlobal && !hasRoot {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "sshd -T 未包含 permitemptypasswords 项"
		return res
	}
	if globalVal == "yes" || rootVal == "yes" {
		res.Status = shared.HealthStatusFail
		res.Summary = "SSH 允许空密码登录"
		if rootVal == "yes" && globalVal != "yes" {
			res.Actual = fmt.Sprintf("全局 PermitEmptyPasswords=%s，root Match 生效值=yes", globalVal)
		} else {
			res.Actual = "PermitEmptyPasswords yes"
		}
		res.Risk = "任何未设置密码的账户都可以无需认证直接通过 SSH 登录服务器，极易导致整机沦陷。"
		res.Remediation = buildSSHRemediation("PermitEmptyPasswords no", "", "^permitemptypasswords ")
		return res
	}
	res.Status = shared.HealthStatusPass
	res.Summary = "不允许空密码登录"
	res.Actual = "PermitEmptyPasswords no"
	return res
}

// 2. ssh.root_password
func evalSSHRootPassword(facts shared.HealthFacts) shared.HealthCheckResult {
	res := shared.HealthCheckResult{
		ID:         "ssh.root_password",
		Category:   shared.HealthCategorySSH,
		Title:      "root 可用密码登录",
		Severity:   shared.HealthSeverityHigh,
		SSHWarning: true,
	}
	if applySSHCollectError(&res, facts, true) {
		return res
	}
	if facts.SSH == nil || len(facts.SSH.Root) == 0 {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "缺少 root 生效的 SSH 配置数据"
		return res
	}
	permitRoot, hasRoot := sshKeyValue(facts.SSH.Root, "permitrootlogin")
	passAuth, hasPass := sshKeyValue(facts.SSH.Root, "passwordauthentication")
	kbdAuth, hasKbd := sshKbdInteractiveEnabled(facts.SSH.Root)
	if !hasRoot || (!hasPass && !hasKbd) {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "sshd -T -C user=root 未包含完整的 root 登录认证配置"
		return res
	}
	actual := fmt.Sprintf("root 生效值：PermitRootLogin=%s, PasswordAuthentication=%s, KbdInteractiveAuthentication=%s",
		permitRoot, fallbackStr(passAuth, "unknown"), fallbackStr(kbdAuth, "unknown"))
	res.Actual = actual

	if permitRoot == "yes" && (passAuth == "yes" || kbdAuth == "yes") {
		res.Status = shared.HealthStatusFail
		res.Summary = "root 允许使用密码或键盘交互登录 SSH"
		res.Risk = "root 是公网 SSH 暴力破解的首要目标，开启密码登录后一旦口令较弱或泄露即会直接获得最高权限。"
		res.Remediation = buildSSHRemediation(
			"PermitRootLogin prohibit-password",
			"-C user=root,host=,addr=",
			"^(permitrootlogin|passwordauthentication|kbdinteractiveauthentication) ",
		)
		return res
	}
	res.Status = shared.HealthStatusPass
	res.Summary = "root 不能通过密码登录 SSH"
	return res
}

// 3. ssh.password_auth
func evalSSHPasswordAuth(facts shared.HealthFacts, ctx healthEvalContext) shared.HealthCheckResult {
	res := shared.HealthCheckResult{
		ID:         "ssh.password_auth",
		Category:   shared.HealthCategorySSH,
		Title:      "允许密码登录",
		Severity:   shared.HealthSeverityMedium,
		SSHWarning: true,
	}
	if applySSHCollectError(&res, facts, false) {
		return res
	}
	if facts.SSH == nil || len(facts.SSH.Global) == 0 {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "缺少 SSH 生效配置数据"
		return res
	}
	passAuth, hasPass := sshKeyValue(facts.SSH.Global, "passwordauthentication")
	kbdAuth, hasKbd := sshKbdInteractiveEnabled(facts.SSH.Global)
	if !hasPass && !hasKbd {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "sshd -T 未包含密码认证配置项"
		return res
	}
	actual := fmt.Sprintf("PasswordAuthentication=%s, KbdInteractiveAuthentication=%s",
		fallbackStr(passAuth, "unknown"), fallbackStr(kbdAuth, "unknown"))
	res.Actual = actual

	if passAuth == "yes" || kbdAuth == "yes" {
		res.Status = shared.HealthStatusFail
		threshold := ctx.SSHBruteThreshold
		if threshold < 3 {
			threshold = 10
		}
		if ctx.SSHFails24h >= threshold {
			res.Severity = shared.HealthSeverityHigh
			res.Summary = fmt.Sprintf("SSH 允许密码登录，且近 24 小时已遭遇 %d 次登录失败（%d 个来源 IP）", ctx.SSHFails24h, ctx.SSHUniqueIPs24h)
			res.Actual = fmt.Sprintf("%s；近 24 小时 SSH 失败 %d 次 / %d IP（暴力破解阈值 %d）", actual, ctx.SSHFails24h, ctx.SSHUniqueIPs24h, threshold)
		} else {
			res.Summary = "SSH 允许密码或键盘交互登录"
		}
		res.Risk = "开启 SSH 密码登录会持续暴露于公网字典爆破与撞库攻击，改用公钥认证可大幅降低被入侵风险。"
		res.Remediation = buildSSHRemediation(
			"PasswordAuthentication no\\nKbdInteractiveAuthentication no",
			"",
			"^(passwordauthentication|kbdinteractiveauthentication) ",
		)
		return res
	}
	res.Status = shared.HealthStatusPass
	res.Summary = "已禁用 SSH 密码与键盘交互登录"
	return res
}

// 4. ssh.weak_crypto
func evalSSHWeakCrypto(facts shared.HealthFacts) shared.HealthCheckResult {
	res := shared.HealthCheckResult{
		ID:         "ssh.weak_crypto",
		Category:   shared.HealthCategorySSH,
		Title:      "弱加密算法",
		Severity:   shared.HealthSeverityLow,
		SSHWarning: true,
	}
	if applySSHCollectError(&res, facts, false) {
		return res
	}
	if facts.SSH == nil || len(facts.SSH.Global) == 0 {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "缺少 SSH 生效配置数据"
		return res
	}
	ciphers, _ := sshKeyValue(facts.SSH.Global, "ciphers")
	kex, _ := sshKeyValue(facts.SSH.Global, "kexalgorithms")
	macs, _ := sshKeyValue(facts.SSH.Global, "macs")
	if ciphers == "" && kex == "" && macs == "" {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "sshd -T 未包含加密算法列表"
		return res
	}
	var weak []string
	for _, tok := range splitCommaTokens(ciphers) {
		if strings.Contains(tok, "-cbc") || strings.HasSuffix(tok, "cbc") || strings.HasPrefix(tok, "arcfour") {
			weak = append(weak, "cipher:"+tok)
		}
	}
	for _, tok := range splitCommaTokens(kex) {
		if tok == "diffie-hellman-group1-sha1" || tok == "diffie-hellman-group14-sha1" {
			weak = append(weak, "kex:"+tok)
		}
	}
	for _, tok := range splitCommaTokens(macs) {
		if tok == "hmac-md5" || strings.HasPrefix(tok, "hmac-md5-") || tok == "hmac-sha1" || strings.HasPrefix(tok, "hmac-sha1-") {
			weak = append(weak, "mac:"+tok)
		}
	}
	if len(weak) > 0 {
		res.Status = shared.HealthStatusFail
		res.Summary = fmt.Sprintf("SSH 启用了 %d 个弱加密/摘要算法", len(weak))
		res.Actual = strings.Join(weak, ", ")
		res.Risk = "CBC、arcfour、SHA-1/MD5 类过时算法存在已知密码学弱点或降级风险，建议收敛为现代 AEAD / SHA-2 算法。"
		res.Remediation = buildSSHRemediation(
			"Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr\\nKexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256,diffie-hellman-group16-sha512\\nMACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com",
			"",
			"^(ciphers|kexalgorithms|macs) ",
		)
		return res
	}
	res.Status = shared.HealthStatusPass
	res.Summary = "未启用弱 SSH 加密算法"
	res.Actual = "ciphers / kexalgorithms / macs 均符合现代安全要求"
	return res
}

// 5. ssh.max_auth_tries
func evalSSHMaxAuthTries(facts shared.HealthFacts) shared.HealthCheckResult {
	res := shared.HealthCheckResult{
		ID:         "ssh.max_auth_tries",
		Category:   shared.HealthCategorySSH,
		Title:      "单次连接的尝试次数",
		Severity:   shared.HealthSeverityLow,
		SSHWarning: true,
	}
	if applySSHCollectError(&res, facts, false) {
		return res
	}
	if facts.SSH == nil {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "缺少 SSH 生效配置数据"
		return res
	}
	raw, ok := sshKeyValue(facts.SSH.Global, "maxauthtries")
	if !ok || raw == "" {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "sshd -T 未包含 maxauthtries 项"
		return res
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "无法解析 maxauthtries 数值"
		res.Actual = "MaxAuthTries " + raw
		return res
	}
	res.Actual = fmt.Sprintf("MaxAuthTries %d", n)
	if n > 6 {
		res.Status = shared.HealthStatusFail
		res.Summary = fmt.Sprintf("SSH 单次连接最大认证尝试次数过高（%d 次，建议不超过 6 次）", n)
		res.Risk = "单次 TCP 连接允许过多认证尝试会提升暴力破解和密钥枚举的效率。"
		res.Remediation = buildSSHRemediation("MaxAuthTries 4", "", "^maxauthtries ")
		return res
	}
	res.Status = shared.HealthStatusPass
	res.Summary = fmt.Sprintf("SSH 单次尝试次数合理（%d 次）", n)
	return res
}

// 6. acct.uid0
func evalAcctUID0(facts shared.HealthFacts) shared.HealthCheckResult {
	res := shared.HealthCheckResult{
		ID:       "acct.uid0",
		Category: shared.HealthCategoryAccount,
		Title:    "除 root 外的 UID 0 账户",
		Severity: shared.HealthSeverityCritical,
	}
	if errMsg := facts.Errors["passwd"]; errMsg != "" {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "无法读取 /etc/passwd"
		res.Actual = errMsg
		return res
	}
	if facts.Accounts == nil || !facts.Accounts.PasswdRead {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "缺少 /etc/passwd 采集数据"
		return res
	}
	var extra []string
	for _, u := range facts.Accounts.Users {
		if u.UID == 0 && !u.IsRoot {
			label := u.Name
			if label == "root" {
				label = "root（含异常控制/空白字符）"
			}
			extra = append(extra, label)
		}
	}
	if len(extra) > 0 {
		res.Status = shared.HealthStatusFail
		res.Summary = fmt.Sprintf("发现 %d 个除 root 外的 UID 0 超级权限账户：%s", len(extra), strings.Join(extra, "、"))
		res.Actual = strings.Join(extra, ", ")
		if facts.Accounts.PasswdTruncated {
			res.Actual += fmt.Sprintf("（注意：/etc/passwd 超过读取上限，仅检查了前 %d 条账户）", len(facts.Accounts.Users))
		}
		res.Risk = "UID 为 0 的账户拥有与 root 等同的完全系统权限，非 root 的 UID 0 账户通常是后门或严重配置错误。"
		res.Remediation = &shared.HealthRemediation{
			Debian: "sudo usermod -L <用户名> && sudo userdel <用户名>   # 核实确认非业务所需后移除",
			Alpine: "passwd -l <用户名> && deluser <用户名>   # 核实确认非业务所需后移除",
		}
		return res
	}
	if facts.Accounts.PasswdTruncated {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "/etc/passwd 账户数量超过上限，未能完整检查 UID 0 账户"
		res.Actual = fmt.Sprintf("已检查前 %d 条账户未发现异常，但 /etc/passwd 已被截断，无法确认剩余账户是否存在 UID 0 后门", len(facts.Accounts.Users))
		return res
	}
	res.Status = shared.HealthStatusPass
	res.Summary = "仅 root 拥有 UID 0 权限"
	res.Actual = "UID 0: root"
	return res
}

// 7. acct.empty_password
func evalAcctEmptyPassword(facts shared.HealthFacts) shared.HealthCheckResult {
	res := shared.HealthCheckResult{
		ID:       "acct.empty_password",
		Category: shared.HealthCategoryAccount,
		Title:    "空密码账户",
		Severity: shared.HealthSeverityCritical,
	}
	if errMsg := facts.Errors["shadow"]; errMsg != "" {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "无法读取 /etc/shadow"
		res.Actual = errMsg
		return res
	}
	if facts.Accounts == nil || !facts.Accounts.ShadowRead {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "缺少 /etc/shadow 采集数据"
		return res
	}
	if len(facts.Accounts.EmptyPasswordUsers) > 0 {
		users := facts.Accounts.EmptyPasswordUsers
		res.Status = shared.HealthStatusFail
		res.Summary = fmt.Sprintf("发现 %d 个空密码账户：%s", len(users), strings.Join(users, "、"))
		res.Actual = "空密码账户：" + strings.Join(users, ", ")
		res.Risk = "/etc/shadow 中密码字段为空意味着该账户无需密码即可认证，存在极高的未授权登录风险。"
		res.Remediation = &shared.HealthRemediation{
			Debian: "sudo passwd -l <用户名>   # 锁定账户密码；如需密码登录请改用 sudo passwd <用户名> 设置强密码",
			Alpine: "passwd -l <用户名>   # 锁定账户密码；如需密码登录请改用 passwd <用户名> 设置强密码",
		}
		return res
	}
	res.Status = shared.HealthStatusPass
	res.Summary = "未发现空密码账户"
	res.Actual = "/etc/shadow 中无空密码字段"
	return res
}

func extractLoginUserFindings(facts shared.HealthFacts) []shared.HealthLoginUserFinding {
	if facts.Accounts == nil || !facts.Accounts.PasswdRead {
		return nil
	}
	seen := map[string]bool{}
	var out []shared.HealthLoginUserFinding
	for _, u := range facts.Accounts.Users {
		if !isHealthLoginShell(u.Shell) {
			continue
		}
		if u.Name != "" && !seen[u.Name] {
			seen[u.Name] = true
			out = append(out, shared.HealthLoginUserFinding{
				Name:  u.Name,
				UID:   u.UID,
				Shell: u.Shell,
			})
		}
	}
	slices.SortFunc(out, func(a, b shared.HealthLoginUserFinding) int {
		return strings.Compare(a.Name, b.Name)
	})
	return out
}

// 8. acct.new_login_user
func evalAcctNewLoginUser(facts shared.HealthFacts, ctx healthEvalContext) (shared.HealthCheckResult, []string) {
	res := shared.HealthCheckResult{
		ID:       "acct.new_login_user",
		Category: shared.HealthCategoryAccount,
		Title:    "新增的可登录账户",
		Severity: shared.HealthSeverityMedium,
	}
	if errMsg := facts.Errors["passwd"]; errMsg != "" {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "无法读取 /etc/passwd"
		res.Actual = errMsg
		return res, nil
	}
	if facts.Accounts == nil || !facts.Accounts.PasswdRead {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "缺少 /etc/passwd 采集数据"
		return res, nil
	}
	findings := extractLoginUserFindings(facts)
	loginUsers := make([]string, 0, len(findings))
	loginDetails := make([]string, 0, len(findings))
	for _, u := range findings {
		loginUsers = append(loginUsers, u.Name)
		loginDetails = append(loginDetails, fmt.Sprintf("%s (%s)", u.Name, u.Shell))
	}

	if !ctx.BaselineInitialized {
		if facts.Accounts.PasswdTruncated {
			res.Status = shared.HealthStatusUnknown
			res.Summary = "/etc/passwd 账户数量超过上限，未完整采集，暂未建立可登录账户基线"
			res.Actual = fmt.Sprintf("已采集前 %d 条账户（其中可登录账户 %d 个），因清单被截断暂不初始化基线", len(facts.Accounts.Users), len(loginUsers))
			return res, nil
		}
		res.Status = shared.HealthStatusPass
		res.Summary = fmt.Sprintf("首次体检已建立可登录账户基线（共 %d 个）", len(loginUsers))
		if len(loginDetails) > 0 {
			res.Actual = strings.Join(loginDetails, ", ")
		} else {
			res.Actual = "无可登录账户"
		}
		return res, loginUsers
	}

	var added []string
	var addedDetail []string
	var addedFindings []shared.HealthLoginUserFinding
	for _, u := range findings {
		if !ctx.LoginUserBaseline[u.Name] {
			added = append(added, u.Name)
			addedDetail = append(addedDetail, fmt.Sprintf("%s (%s)", u.Name, u.Shell))
			addedFindings = append(addedFindings, u)
		}
	}
	if len(added) > 0 {
		res.Status = shared.HealthStatusFail
		res.Summary = fmt.Sprintf("发现 %d 个不在基线内的可登录账户：%s", len(added), strings.Join(added, "、"))
		res.Actual = "新增账户：" + strings.Join(addedDetail, ", ")
		if facts.Accounts.PasswdTruncated {
			res.Actual += fmt.Sprintf("（注意：/etc/passwd 已被截断，仅检查了前 %d 条账户，未清理基线）", len(facts.Accounts.Users))
		}
		res.NewLoginUsers = addedFindings
		res.Risk = "攻击者入侵后常创建新的可交互登录账户作为持久化后门；若并非管理员主动添加，应立即核查并禁用。"
		res.Remediation = &shared.HealthRemediation{
			Debian: "sudo usermod -s /usr/sbin/nologin <用户名> && sudo usermod -L <用户名>   # 确认非法后用 sudo userdel -r <用户名> 删除",
			Alpine: "chsh -s /sbin/nologin <用户名> && passwd -l <用户名>   # 确认非法后用 deluser <用户名> 删除",
		}
		if facts.Accounts.PasswdTruncated {
			return res, nil
		}
		return res, loginUsers
	}
	if facts.Accounts.PasswdTruncated {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "/etc/passwd 账户数量超过上限，未能完整审计可登录账户"
		res.Actual = fmt.Sprintf("已采集前 %d 条账户未发现基线外新增账户，但 /etc/passwd 已被截断，无法确认剩余账户（未清理基线）", len(facts.Accounts.Users))
		return res, nil
	}
	res.Status = shared.HealthStatusPass
	res.Summary = fmt.Sprintf("可登录账户均在基线内（共 %d 个）", len(loginUsers))
	res.Actual = strings.Join(loginUsers, ", ")
	return res, loginUsers
}

func isHealthLoginShell(shell string) bool {
	s := strings.TrimSpace(shell)
	if s == "" {
		return false
	}
	base := strings.ToLower(filepath.Base(s))
	switch base {
	case "nologin", "false", "sync", "halt", "shutdown":
		return false
	}
	return true
}

// 9. acct.sudo_nopasswd
func evalAcctSudoNoPasswd(facts shared.HealthFacts) shared.HealthCheckResult {
	res := shared.HealthCheckResult{
		ID:       "acct.sudo_nopasswd",
		Category: shared.HealthCategoryAccount,
		Title:    "免密 sudo",
		Severity: shared.HealthSeverityInfo,
	}
	if errMsg := facts.Errors["sudoers"]; errMsg != "" {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "无法读取 sudoers 配置"
		res.Actual = errMsg
		return res
	}
	if facts.Accounts == nil || !facts.Accounts.SudoersChecked {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "缺少 sudoers 采集数据"
		return res
	}
	if !facts.Accounts.SudoersInstalled {
		res.Status = shared.HealthStatusNA
		res.Summary = "未安装 sudoers 配置"
		return res
	}
	if len(facts.Accounts.SudoNoPasswd) > 0 {
		rules := facts.Accounts.SudoNoPasswd
		items := make([]string, 0, min(len(rules), 6))
		for i, r := range rules {
			if i >= 6 {
				items = append(items, fmt.Sprintf("… 另有 %d 条", len(rules)-6))
				break
			}
			items = append(items, fmt.Sprintf("%s: %s", r.File, r.Line))
		}
		res.Status = shared.HealthStatusFail
		res.Summary = fmt.Sprintf("发现 %d 条免密 sudo（NOPASSWD）规则（仅提示，不影响整机等级）", len(rules))
		res.Actual = strings.Join(items, "；")
		if facts.Accounts.SudoNoPasswdTruncated {
			res.Actual += "（列表已截断，可能还有更多规则）"
		}
		res.Risk = "免密 sudo 会降低普通用户提权至 root 的门槛；一旦对应账户被攻破即可直接执行特权命令，建议仅保留必要命令白名单。"
		res.Remediation = &shared.HealthRemediation{
			Debian: "sudo visudo   # 或检查 sudo ls -la /etc/sudoers.d/，核对并收敛不必要的 NOPASSWD 规则",
			Alpine: "visudo   # 或检查 ls -la /etc/sudoers.d/，核对并收敛不必要的 NOPASSWD 规则",
		}
		return res
	}
	if facts.Accounts.SudoNoPasswdTruncated {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "免密 sudo 规则列表已被截断，未能完整审计"
		res.Actual = "sudoers 规则采集超过上限"
		return res
	}
	res.Status = shared.HealthStatusPass
	res.Summary = "未发现 NOPASSWD sudo 规则"
	res.Actual = "/etc/sudoers 及 /etc/sudoers.d 无免密规则"
	return res
}

// 10. net.firewall
func evalNetFirewall(facts shared.HealthFacts, ctx healthEvalContext) shared.HealthCheckResult {
	res := shared.HealthCheckResult{
		ID:       "net.firewall",
		Category: shared.HealthCategoryExposure,
		Title:    "防火墙状态",
		Severity: shared.HealthSeverityHigh,
	}
	if shared.ManualFirewall(ctx.Server.FirewallMode) {
		res.Status = shared.HealthStatusNA
		res.Summary = "该服务器使用手动防火墙模式，不检查 UFW"
		res.Actual = "firewallMode=manual"
		return res
	}
	if errMsg := facts.Errors["ufw"]; errMsg != "" {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "无法读取 UFW 防火墙状态"
		res.Actual = errMsg
		return res
	}
	if facts.Exposure == nil {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "缺少 UFW 采集数据"
		return res
	}
	if !facts.Exposure.UFWInstalled || facts.Exposure.UFWStatus == "unavailable" {
		res.Status = shared.HealthStatusFail
		res.Summary = "UFW 未安装或不可用"
		res.Actual = "ufw unavailable"
		res.Risk = "面板管理防火墙的服务器未启用 UFW，宿主机全部监听端口可能直接暴露在公网。"
		res.Remediation = &shared.HealthRemediation{
			Debian: "sudo apt-get update && sudo apt-get install -y ufw && sudo ufw default deny incoming && sudo ufw default allow outgoing   # 确认已放行 SSH 端口后再在面板执行「初始化 UFW」",
			Alpine: "apk add ufw && ufw default deny incoming && ufw default allow outgoing   # 确认已放行 SSH 端口后再在面板执行「初始化 UFW」",
		}
		return res
	}
	switch facts.Exposure.UFWStatus {
	case "inactive":
		res.Status = shared.HealthStatusFail
		res.Summary = "UFW 防火墙未启用"
		res.Actual = "Status: inactive"
		res.Risk = "UFW 处于未启用状态，所有主机规则都不会生效，非必要端口可能直接暴露在公网。"
		res.Remediation = &shared.HealthRemediation{
			Debian: "在面板「防火墙」页执行「初始化 UFW」，或确认已放行 SSH 端口后运行：sudo ufw default deny incoming && sudo ufw --force enable",
			Alpine: "在面板「防火墙」页执行「初始化 UFW」，或确认已放行 SSH 端口后运行：ufw default deny incoming && ufw --force enable && rc-update add ufw default",
		}
		return res
	case "active":
		defIn := strings.ToLower(strings.TrimSpace(facts.Exposure.UFWDefaultIncoming))
		if defIn == "" {
			res.Status = shared.HealthStatusUnknown
			res.Summary = "UFW 已启用，但未能解析默认入站策略"
			res.Actual = "Status: active (Default incoming 未知)"
			return res
		}
		res.Actual = fmt.Sprintf("Status: active, Default incoming: %s", defIn)
		if defIn != "deny" {
			res.Status = shared.HealthStatusFail
			res.Summary = fmt.Sprintf("UFW 默认入站策略为 %s（应为 deny）", defIn)
			res.Risk = "默认入站策略不为 deny 时，未显式限制的监听端口可能默认允许任意外部流量进入。"
			res.Remediation = &shared.HealthRemediation{
				Debian: "sudo ufw default deny incoming && sudo ufw reload",
				Alpine: "ufw default deny incoming && ufw reload",
			}
			return res
		}
		res.Status = shared.HealthStatusPass
		res.Summary = "UFW 已启用且默认入站策略为 deny"
		return res
	default:
		res.Status = shared.HealthStatusUnknown
		res.Summary = "未能识别 UFW 状态"
		res.Actual = "Status: " + fallbackStr(facts.Exposure.UFWStatus, "empty")
		return res
	}
}

func effectiveRiskyServicePorts(ctx healthEvalContext) map[int]riskyServiceSpec {
	if ctx.RiskyServicePorts != nil {
		return ctx.RiskyServicePorts
	}
	return riskyServicePorts
}

type riskyExposureFinding struct {
	Port              int
	ContainerPort     int
	Address           string
	Endpoint          string
	Process           string
	ContainerName     string
	Spec              riskyServiceSpec
	ViaDocker         bool
	DockerBypassesUFW bool
	Reason            string
}

func isWildcardBindAddr(addr string) bool {
	s := strings.TrimSpace(strings.Trim(addr, "[]"))
	return s == "" || s == "*" || s == "0.0.0.0" || s == "::"
}

func formatDockerEndpoint(hostIP string, hostPort, containerPort int, proto string) string {
	ip := strings.TrimSpace(hostIP)
	if ip == "" {
		ip = "0.0.0.0"
	}
	if strings.Contains(ip, ":") && !strings.HasPrefix(ip, "[") {
		ip = "[" + ip + "]"
	}
	if proto == "" {
		proto = "tcp"
	}
	if containerPort > 0 && containerPort != hostPort {
		return fmt.Sprintf("%s:%d->%d/%s", ip, hostPort, containerPort, proto)
	}
	return fmt.Sprintf("%s:%d/%s", ip, hostPort, proto)
}

type dockerPortFamilyKey struct {
	port int
	v6   bool
}

type dockerRiskyEvalSummary struct {
	Exposed             []riskyExposureFinding
	Uncertain           []string
	CoveredHostPorts    map[dockerPortFamilyKey]bool
	SafeCount           int
	HasLegacy           bool
	HasBackendUncertain bool
}

func dockerBackendUncertainRemediation() *shared.HealthRemediation {
	const comment = "   # 确认 Docker 规则所在后端后，若确未暴露可用「忽略」并写明原因"
	return &shared.HealthRemediation{
		Debian: "sudo iptables-save --version; sudo iptables-legacy-save -t nat 2>/dev/null | grep DOCKER; sudo nft list ruleset | grep -i docker" + comment,
		Alpine: "iptables-save --version; iptables-legacy-save -t nat 2>/dev/null | grep DOCKER; nft list ruleset | grep -i docker" + comment,
	}
}

func collectDockerRiskyFindings(facts shared.HealthFacts, server shared.Server, portMap map[int]riskyServiceSpec) dockerRiskyEvalSummary {
	if facts.Docker == nil || !facts.Docker.DockerPresent {
		return dockerRiskyEvalSummary{}
	}
	res := dockerRiskyEvalSummary{
		CoveredHostPorts: map[dockerPortFamilyKey]bool{},
	}
	seenUncertain := map[string]bool{}

	for _, c := range facts.Docker.Containers {
		name := c.Name
		if name == "" {
			name = c.ID
		}
		mergedPorts := evaluateMergedContainerPorts(c, facts, server)
		for _, g := range mergedPorts {
			if g.Proto != "" && g.Proto != "tcp" {
				continue
			}
			specHost, okHost := portMap[g.HostPort]
			specCont, okCont := portMap[g.ContainerPort]
			if !okHost && !okCont {
				continue
			}
			spec := specHost
			matchedPort := g.HostPort
			if !okHost || (okCont && healthSeverityRank(specCont.Severity) > healthSeverityRank(specHost.Severity)) {
				spec = specCont
				matchedPort = g.ContainerPort
			}
			// Mark all evaluated Docker risky host-port families as covered so raw
			// docker-proxy listeners on the same port/family are not double-counted.
			if g.HasV4 {
				res.CoveredHostPorts[dockerPortFamilyKey{port: g.HostPort, v6: false}] = true
			}
			if g.HasV6 {
				res.CoveredHostPorts[dockerPortFamilyKey{port: g.HostPort, v6: true}] = true
			}
			if g.HasLegacy {
				res.HasLegacy = true
			}

			reason := g.Reach.Reason
			if matchedPort == g.ContainerPort && g.HostPort != g.ContainerPort {
				reason = fmt.Sprintf("宿主机端口 %d 映射到容器高危端口 %d，%s", g.HostPort, g.ContainerPort, reason)
			}

			switch {
			case g.Reach.Exposed:
				addr := ""
				if len(g.Addresses) > 0 {
					addr = g.Addresses[0]
				}
				res.Exposed = append(res.Exposed, riskyExposureFinding{
					Port:              g.HostPort,
					ContainerPort:     g.ContainerPort,
					Address:           addr,
					Endpoint:          g.Endpoint,
					ContainerName:     name,
					Spec:              spec,
					ViaDocker:         true,
					DockerBypassesUFW: g.Reach.bypassesUFW(),
					Reason:            reason,
				})
			case g.Reach.Uncertain:
				if g.Reach.Kind == dockerPortReachBackendUncertain {
					res.HasBackendUncertain = true
				}
				note := fmt.Sprintf("容器 %s %s %s：%s", name, spec.Name, g.Endpoint, reason)
				if !seenUncertain[note] {
					seenUncertain[note] = true
					res.Uncertain = append(res.Uncertain, note)
				}
			default:
				res.SafeCount++
			}
		}
	}
	return res
}

func dockerCoversListener(lp shared.IDSListenPort, covered map[dockerPortFamilyKey]bool) bool {
	if len(covered) == 0 {
		return false
	}
	v4, v6 := listenerFamilies(lp)
	if v4 && !covered[dockerPortFamilyKey{port: lp.Port, v6: false}] {
		return false
	}
	if v6 && !covered[dockerPortFamilyKey{port: lp.Port, v6: true}] {
		return false
	}
	return v4 || v6
}

// 11. net.risky_service
func evalNetRiskyService(facts shared.HealthFacts, ctx healthEvalContext) shared.HealthCheckResult {
	res := shared.HealthCheckResult{
		ID:       "net.risky_service",
		Category: shared.HealthCategoryExposure,
		Title:    "公网可访问的高危服务",
		Severity: shared.HealthSeverityHigh,
	}

	portMap := effectiveRiskyServicePorts(ctx)
	dockerSummary := collectDockerRiskyFindings(facts, ctx.Server, portMap)
	dockerExposed := dockerSummary.Exposed
	dockerHostPorts := dockerSummary.CoveredHostPorts

	var coverageLimits []string
	if facts.Docker != nil && facts.Docker.DockerPresent {
		if facts.Errors["docker"] != "" {
			coverageLimits = append(coverageLimits, "Docker 接口读取失败："+facts.Errors["docker"])
		}
		if dockerIncomplete := dockerIncompletePortsAuditReason(facts.Docker); dockerIncomplete != "" {
			coverageLimits = append(coverageLimits, "Docker 容器覆盖不完整："+dockerIncomplete)
		}
		coverageLimits = append(coverageLimits, dockerSummary.Uncertain...)
	}

	hostListenersAvail := facts.Errors["listeners"] == "" && facts.Exposure != nil && facts.Exposure.ListenersChecked
	var hostRisky []shared.IDSListenPort
	var hostExposed []riskyExposureFinding
	var hostUnknownSummary, hostUnknownActual string

	if !hostListenersAvail {
		if errMsg := facts.Errors["listeners"]; errMsg != "" {
			hostUnknownSummary = "无法获取监听端口列表"
			hostUnknownActual = errMsg
			coverageLimits = append(coverageLimits, "宿主机监听端口读取失败："+errMsg)
		} else {
			hostUnknownSummary = "缺少监听端口采集数据"
			coverageLimits = append(coverageLimits, "缺少宿主机监听端口采集数据")
		}
	} else {
		if facts.Exposure.ListenersTruncated {
			coverageLimits = append(coverageLimits, fmt.Sprintf("宿主机监听端口列表已截断（仅采集前 %d 个）", len(facts.Exposure.Listeners)))
		}
		for _, lp := range facts.Exposure.Listeners {
			if _, ok := portMap[lp.Port]; !ok {
				continue
			}
			// Avoid duplicating docker-proxy entries already represented with richer
			// container metadata (and UFW bypass semantics) from Docker inspect for
			// the exact same port and address family.
			if dockerCoversListener(lp, dockerHostPorts) && strings.EqualFold(strings.TrimSpace(lp.Process), "docker-proxy") {
				continue
			}
			hostRisky = append(hostRisky, lp)
		}
	}

	if len(hostRisky) > 0 {
		seenUncertain := map[string]bool{}
		for _, lp := range hostRisky {
			exposed, reason, uncertain := analyzeHostListenerPublicReach(lp, facts, ctx.Server)
			if exposed {
				hostExposed = append(hostExposed, riskyExposureFinding{
					Port:    lp.Port,
					Address: lp.Address,
					Process: lp.Process,
					Spec:    portMap[lp.Port],
					Reason:  reason,
				})
			}
			for _, u := range uncertain {
				if u != "" && !seenUncertain[u] {
					seenUncertain[u] = true
					coverageLimits = append(coverageLimits, u)
				}
			}
		}
		if len(hostExposed) == 0 {
			ufwActive := facts.Exposure.UFWInstalled && facts.Exposure.UFWStatus == "active"
			switch {
			case facts.Errors["ufw"] != "":
				hostUnknownSummary = fmt.Sprintf("检测到 %d 个高危服务监听非回环地址，但无法读取 UFW 确认是否放行公网", len(hostRisky))
				hostUnknownActual = formatRiskyListeners(hostRisky, portMap) + "；UFW 错误：" + facts.Errors["ufw"]
			case !ufwActive && shared.ManualFirewall(ctx.Server.FirewallMode):
				hostUnknownSummary = fmt.Sprintf("检测到 %d 个高危服务监听非回环地址，手动防火墙模式下无法确认是否对公网放行", len(hostRisky))
				hostUnknownActual = formatRiskyListeners(hostRisky, portMap)
			case ufwActive && strings.TrimSpace(facts.Exposure.UFWDefaultIncoming) == "":
				hostUnknownSummary = "检测到高危服务监听非回环地址，但未能解析 UFW 默认入站策略"
				hostUnknownActual = formatRiskyListeners(hostRisky, portMap)
			}
		}
	}

	allExposed := make([]riskyExposureFinding, 0, len(hostExposed)+len(dockerExposed))
	allExposed = append(allExposed, hostExposed...)
	allExposed = append(allExposed, dockerExposed...)

	if len(allExposed) > 0 {
		return buildRiskyServiceFail(allExposed, coverageLimits, dockerSummary.HasLegacy)
	}

	if hostUnknownSummary != "" {
		res.Status = shared.HealthStatusUnknown
		res.Summary = hostUnknownSummary
		res.Actual = hostUnknownActual
		return res
	}
	if len(coverageLimits) > 0 {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "监听端口或容器覆盖不完整，无法确认是否存在公网可访问的高危服务"
		res.Actual = strings.Join(coverageLimits, "；")
		if dockerSummary.HasBackendUncertain {
			res.Remediation = dockerBackendUncertainRemediation()
		}
		return res
	}

	if len(hostRisky) > 0 {
		res.Status = shared.HealthStatusPass
		res.Summary = "高危服务端口未对任意公网来源放行"
		res.Actual = formatRiskyListeners(hostRisky, portMap) + "（UFW 未对 Anywhere 放行）"
		if dockerSummary.SafeCount > 0 {
			res.Actual += fmt.Sprintf("；另有 %d 个 Docker 高危映射未绕过 UFW 且未对公网放行", dockerSummary.SafeCount)
		}
		return res
	}

	res.Status = shared.HealthStatusPass
	res.Summary = "未发现高危数据库/管理服务监听非回环地址"
	res.Actual = fmt.Sprintf("共检查 %d 个非回环 TCP 监听端口，无高危服务端口", len(facts.Exposure.Listeners))
	if facts.Docker != nil && facts.Docker.DockerPresent {
		if dockerSummary.SafeCount > 0 {
			res.Summary = "高危服务端口未对任意公网来源放行"
			res.Actual += fmt.Sprintf("；共检查 %d 个运行中 Docker 容器，其中 %d 个高危映射未绕过 UFW 且未对公网放行", len(facts.Docker.Containers), dockerSummary.SafeCount)
		} else {
			res.Actual += fmt.Sprintf("；共检查 %d 个运行中 Docker 容器，无非回环高危端口映射", len(facts.Docker.Containers))
		}
	}
	return res
}

func buildRiskyServiceFail(exposed []riskyExposureFinding, coverageLimits []string, dockerLegacy bool) shared.HealthCheckResult {
	severity := shared.HealthSeverityHigh
	hasDocker2375 := false
	hasHost := false
	hasDocker := false
	hasDockerBypass := false
	hasDockerProxy := false
	firstDockerName := ""
	names := make([]string, 0, len(exposed))
	details := make([]string, 0, len(exposed))
	for _, f := range exposed {
		if f.Spec.Severity == shared.HealthSeverityCritical {
			severity = shared.HealthSeverityCritical
		}
		if f.Port == 2375 || f.ContainerPort == 2375 {
			hasDocker2375 = true
		}
		if f.ViaDocker {
			hasDocker = true
			if f.DockerBypassesUFW {
				hasDockerBypass = true
			} else {
				hasDockerProxy = true
			}
			if firstDockerName == "" {
				firstDockerName = f.ContainerName
			}
			ep := f.Endpoint
			if ep == "" {
				ep = formatDockerEndpoint(f.Address, f.Port, f.ContainerPort, "tcp")
			}
			if f.ContainerPort > 0 && f.ContainerPort != f.Port {
				names = append(names, fmt.Sprintf("%s (%d->%d, 容器 %s)", f.Spec.Name, f.Port, f.ContainerPort, f.ContainerName))
			} else {
				names = append(names, fmt.Sprintf("%s (%d, 容器 %s)", f.Spec.Name, f.Port, f.ContainerName))
			}
			details = append(details, fmt.Sprintf("容器 %s %s %s（%s）", f.ContainerName, f.Spec.Name, ep, f.Reason))
		} else {
			hasHost = true
			names = append(names, fmt.Sprintf("%s (%d)", f.Spec.Name, f.Port))
			item := fmt.Sprintf("%s tcp/%d (%s", f.Spec.Name, f.Port, f.Address)
			if f.Process != "" {
				item += ", " + f.Process
			}
			item += "，" + f.Reason + ")"
			details = append(details, item)
		}
	}

	summaryPrefix := "发现"
	switch {
	case hasHost && hasDocker:
		summaryPrefix = "发现可能对外开放的宿主机及 Docker 高危服务共"
	case hasDocker:
		summaryPrefix = "发现可能对外开放的高危 Docker 映射共"
	default:
		summaryPrefix = "发现可能对外开放的高危服务共"
	}
	summary := fmt.Sprintf("%s %d 项：%s", summaryPrefix, len(exposed), strings.Join(names, "、"))
	actual := strings.Join(details, "；")
	if len(coverageLimits) > 0 {
		actual += "；覆盖限制：" + strings.Join(coverageLimits, "；")
	}
	if dockerLegacy {
		actual += "。" + dockerFirewallUpgradeHint
	}

	risk := "数据库、缓存或集群控制面端口直接暴露在公网极易遭到未授权访问、数据窃取或勒索。"
	if hasDockerBypass {
		risk += " Docker 发布的非回环端口会直接写入 iptables NAT/FORWARD 链并绕过 UFW 规则。"
	}
	if hasDocker2375 {
		risk = "未加密的 Docker API（2375）暴露在公网等同于向互联网开放免密 root 权限，极易在数分钟内被控并植入恶意容器。"
	}

	var debParts, alpParts []string
	if hasHost || hasDockerProxy {
		debParts = append(debParts, "sudo ufw status numbered && sudo ss -ltnp   # 按规则顺序核查靠前的 ALLOW 规则；由面板管理的规则请在面板「防火墙 / 节点 / 转发」调整来源限制，宿主机手工规则应删除或前置替换靠前的 ALLOW 规则（切勿只追加 ufw deny 到末尾），并将服务改为仅监听 127.0.0.1")
		alpParts = append(alpParts, "ufw status numbered && ss -ltnp   # 按规则顺序核查靠前的 ALLOW 规则；由面板管理的规则请在面板「防火墙 / 节点 / 转发」调整来源限制，宿主机手工规则应删除或前置替换靠前的 ALLOW 规则（切勿只追加 ufw deny 到末尾），并将服务改为仅监听 127.0.0.1")
	}
	if hasDocker {
		dCmd := fmt.Sprintf("docker ps --format 'table {{.Names}}\\t{{.Ports}}' && docker inspect --format '{{json .NetworkSettings.Ports}}' %s", safeDockerNameArg(firstDockerName))
		dNote := "   # 请修改容器端口映射仅绑定 127.0.0.1:<宿主机端口>:<容器端口>，或在 UFW / 云安全组中收紧访问来源"
		if hasDockerBypass {
			dNote = "   # Docker 发布端口会绕过 UFW；请修改容器端口映射仅绑定 127.0.0.1:<宿主机端口>:<容器端口>，或通过 DOCKER-USER 链 / 云安全组限制访问来源"
		}
		debParts = append(debParts, dCmd+dNote)
		alpParts = append(alpParts, dCmd+dNote)
	}

	return shared.HealthCheckResult{
		ID:       "net.risky_service",
		Category: shared.HealthCategoryExposure,
		Title:    "公网可访问的高危服务",
		Status:   shared.HealthStatusFail,
		Severity: severity,
		Summary:  summary,
		Actual:   actual,
		Risk:     risk,
		Remediation: &shared.HealthRemediation{
			Debian: strings.Join(debParts, "\n"),
			Alpine: strings.Join(alpParts, "\n"),
		},
	}
}

// 11b. net.docker_bypass
func evalNetDockerBypass(facts shared.HealthFacts, ctx healthEvalContext) shared.HealthCheckResult {
	res := shared.HealthCheckResult{
		ID:       "net.docker_bypass",
		Category: shared.HealthCategoryExposure,
		Title:    "Docker 绕过 UFW",
		Severity: shared.HealthSeverityMedium,
	}
	if !dockerBasePrecheck(facts, &res) {
		return res
	}

	type bypassEntry struct {
		container string
		endpoint  string
		wildcard  bool
		reason    string
		legacy    bool
	}
	var bypassEntries []bypassEntry
	var uncertainEntries []bypassEntry
	bypassContainers := map[string]bool{}
	uncertainContainers := map[string]bool{}
	var firstContainer string
	proxyManagedCount := 0
	userlandDisabledCount := 0
	hasLegacy := false
	hasBackendUncertain := false

	for _, c := range facts.Docker.Containers {
		name := c.Name
		if name == "" {
			name = c.ID
		}
		mergedPorts := evaluateMergedContainerPorts(c, facts, ctx.Server)
		for _, g := range mergedPorts {
			if g.HasLegacy {
				hasLegacy = true
			}
			switch g.Reach.Kind {
			case dockerPortReachDNATBypass, dockerPortReachLegacyBypass:
				bypassEntries = append(bypassEntries, bypassEntry{
					container: name,
					endpoint:  g.Endpoint,
					wildcard:  g.Wildcard,
					reason:    g.Reach.Reason,
					legacy:    g.HasLegacy,
				})
				bypassContainers[name] = true
				if firstContainer == "" {
					firstContainer = name
				}
			case dockerPortReachDockerUserCustom, dockerPortReachUncertain, dockerPortReachBackendUncertain:
				if g.Reach.Kind == dockerPortReachBackendUncertain {
					hasBackendUncertain = true
				}
				uncertainEntries = append(uncertainEntries, bypassEntry{
					container: name,
					endpoint:  g.Endpoint,
					wildcard:  g.Wildcard,
					reason:    g.Reach.Reason,
				})
				uncertainContainers[name] = true
				if firstContainer == "" {
					firstContainer = name
				}
			case dockerPortReachUserlandDisabled:
				userlandDisabledCount++
			case dockerPortReachProxyUFWAllowed, dockerPortReachProxyUFWUncertain, dockerPortReachProxyUFWDenied:
				// Case 4b: docker-proxy subject to UFW — does NOT bypass UFW.
				proxyManagedCount++
			default:
				// Fail closed: unknown reach kinds must never be misclassified as UFW-managed docker-proxy.
				uncertainEntries = append(uncertainEntries, bypassEntry{
					container: name,
					endpoint:  g.Endpoint,
					wildcard:  g.Wildcard,
					reason:    g.Reach.Reason,
				})
				uncertainContainers[name] = true
				if firstContainer == "" {
					firstContainer = name
				}
			}
		}
	}

	incompleteReason := dockerIncompletePortsAuditReason(facts.Docker)
	if facts.Errors["docker"] != "" {
		if incompleteReason != "" {
			incompleteReason = "Docker 接口错误：" + facts.Errors["docker"] + "；" + incompleteReason
		} else {
			incompleteReason = "Docker 接口错误：" + facts.Errors["docker"]
		}
	}

	appendCase4Notes := func(base string) string {
		var extras []string
		if proxyManagedCount > 0 {
			extras = append(extras, fmt.Sprintf("另有 %d 个已发布端口经 docker-proxy 受 UFW 约束，未计入", proxyManagedCount))
		}
		if userlandDisabledCount > 0 {
			extras = append(extras, fmt.Sprintf("另有 %d 个已发布端口因关闭 iptables 与 userland-proxy 未在宿主机监听，未计入", userlandDisabledCount))
		}
		if len(extras) == 0 {
			return base
		}
		if base == "" {
			return strings.Join(extras, "；")
		}
		return base + "。" + strings.Join(extras, "；")
	}

	formatEntries := func(list []bypassEntry, useReason bool) string {
		limit := len(list)
		if limit > 8 {
			limit = 8
		}
		parts := make([]string, 0, limit+1)
		for _, e := range list[:limit] {
			if useReason && e.reason != "" {
				parts = append(parts, fmt.Sprintf("%s (%s，%s)", e.container, e.endpoint, e.reason))
			} else {
				tag := "非回环绑定，可能对外开放"
				if e.wildcard {
					tag = "通配绑定，可能对外开放"
				}
				parts = append(parts, fmt.Sprintf("%s (%s，%s)", e.container, e.endpoint, tag))
			}
		}
		if len(list) > limit {
			parts = append(parts, fmt.Sprintf("等共 %d 条映射", len(list)))
		}
		return strings.Join(parts, "；")
	}

	if len(bypassEntries) > 0 {
		res.Status = shared.HealthStatusFail
		res.Severity = shared.HealthSeverityMedium
		if hasLegacy && len(bypassEntries) > 0 {
			res.Summary = fmt.Sprintf("发现 %d 个 Docker 容器将 %d 个端口发布在非回环地址，可能绕过 UFW", len(bypassContainers), len(bypassEntries))
		} else {
			res.Summary = fmt.Sprintf("发现 %d 个 Docker 容器有 %d 个非回环发布端口绕过 UFW", len(bypassContainers), len(bypassEntries))
		}
		actual := formatEntries(bypassEntries, !hasLegacy)
		if len(uncertainEntries) > 0 {
			actual += "；无法确认：" + formatEntries(uncertainEntries, true)
		}
		if incompleteReason != "" {
			actual += "；覆盖限制：" + incompleteReason
		}
		actual = appendCase4Notes(actual)
		if hasLegacy {
			actual += "。" + dockerFirewallUpgradeHint
		}
		res.Actual = actual
		res.Risk = "Docker 发布端口并在 nat 表写入 DNAT（且 DOCKER-USER 未限制来源）时，流量走 FORWARD 链并绕过 UFW 的默认拒绝与入站规则，容易导致内部服务意外暴露到公网。"
		cmd := fmt.Sprintf("docker ps --format 'table {{.Names}}\\t{{.Ports}}' && docker inspect --format '{{json .NetworkSettings.Ports}}' %s", safeDockerNameArg(firstContainer))
		res.Remediation = &shared.HealthRemediation{
			Debian: cmd + "   # 不需公网直连的容器端口应改为仅绑定 127.0.0.1:<宿主机端口>:<容器端口>，或使用 DOCKER-USER 链 / 云安全组限制来源",
			Alpine: cmd + "   # 不需公网直连的容器端口应改为仅绑定 127.0.0.1:<宿主机端口>:<容器端口>，或使用 DOCKER-USER 链 / 云安全组限制来源",
		}
		return res
	}

	if len(uncertainEntries) > 0 {
		res.Status = shared.HealthStatusFail
		res.Severity = shared.HealthSeverityInfo
		res.Summary = fmt.Sprintf("发现 %d 个 Docker 容器的 %d 个发布端口无法自动确认是否绕过 UFW", len(uncertainContainers), len(uncertainEntries))
		actual := "无法确认：" + formatEntries(uncertainEntries, true)
		if incompleteReason != "" {
			actual += "；覆盖限制：" + incompleteReason
		}
		res.Actual = appendCase4Notes(actual)
		if hasBackendUncertain {
			res.Risk = "Docker 可能使用了 nftables 或另一套 iptables（legacy / nf_tables）后端，面板当前读取到的规则集不完整，无法自动确认这些发布端口是否绕过 UFW。"
			res.Remediation = dockerBackendUncertainRemediation()
		} else {
			res.Risk = "检测到 Docker DNAT 规则或未能完整读取 iptables nat/filter 规则，面板无法自动解析自定义 DOCKER-USER 规则或截断后的规则语义，请人工确认公网来源限制是否生效。"
			cmd := "sudo iptables-save -t nat | grep -E 'DOCKER' && sudo iptables-save -t filter | grep -E 'DOCKER-USER'"
			res.Remediation = &shared.HealthRemediation{
				Debian: cmd + "   # 核查 nat 表 DOCKER 链与 filter 表 DOCKER-USER 链，确认公网来源已被限制；或改用 127.0.0.1 绑定",
				Alpine: cmd + "   # 核查 nat 表 DOCKER 链与 filter 表 DOCKER-USER 链，确认公网来源已被限制；或改用 127.0.0.1 绑定",
			}
		}
		return res
	}

	if incompleteReason != "" {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "Docker 容器或端口采集不完整，无法确认是否存在绕过 UFW 的发布端口"
		res.Actual = appendCase4Notes(incompleteReason)
		return res
	}

	res.Status = shared.HealthStatusPass
	if len(facts.Docker.Containers) == 0 {
		res.Summary = "当前无运行中的 Docker 容器"
	} else if proxyManagedCount > 0 || userlandDisabledCount > 0 {
		res.Summary = fmt.Sprintf("已检查 %d 个运行中 Docker 容器，未发现绕过 UFW 的发布端口", len(facts.Docker.Containers))
		res.Actual = appendCase4Notes("")
	} else {
		res.Summary = fmt.Sprintf("已检查 %d 个运行中 Docker 容器，未发现发布在非回环地址的端口", len(facts.Docker.Containers))
	}
	return res
}

func formatRiskyListeners(list []shared.IDSListenPort, portMap map[int]riskyServiceSpec) string {
	parts := make([]string, 0, len(list))
	for _, lp := range list {
		spec := portMap[lp.Port]
		s := fmt.Sprintf("%s tcp/%d (%s", spec.Name, lp.Port, lp.Address)
		if lp.Process != "" {
			s += ", " + lp.Process
		}
		s += ")"
		parts = append(parts, s)
	}
	return strings.Join(parts, "；")
}

// analyzeHostListenerPublicReach evaluates whether a host-network listening
// port (either a host process in evalNetRiskyService or a network_mode: host
// container listener in evaluateContainerExposure) is reachable from arbitrary
// internet sources under the server's UFW state.
func analyzeHostListenerPublicReach(lp shared.IDSListenPort, facts shared.HealthFacts, server shared.Server) (exposed bool, reason string, uncertain []string) {
	if errMsg := facts.Errors["ufw"]; errMsg != "" {
		return false, "", []string{"UFW 状态读取失败：" + errMsg}
	}
	manualFW := shared.ManualFirewall(server.FirewallMode)
	ufwActive := facts.Exposure != nil && facts.Exposure.UFWInstalled && facts.Exposure.UFWStatus == "active"
	if !ufwActive {
		if manualFW {
			return false, "", []string{"手动防火墙模式且 UFW 未启用"}
		}
		return true, "本机策略允许任意来源（可能对外开放：UFW 未启用）", nil
	}
	defIn := strings.ToLower(strings.TrimSpace(facts.Exposure.UFWDefaultIncoming))
	if defIn == "" {
		return false, "", []string{"未能解析 UFW 默认入站策略"}
	}
	allows, matchedRules, ruleUncertain := ufwAnalyzeAnySource(lp, defIn, facts.Exposure.UFWRules)
	if allows {
		reason = "本机 UFW 允许任意来源（可能对外开放：" + strings.Join(matchedRules, "、") + "）"
	}
	uncertain = append(uncertain, ruleUncertain...)
	if !allows && facts.Exposure.UFWRulesTruncated {
		uncertain = append(uncertain, fmt.Sprintf("UFW 规则超过采集上限（仅保留前 %d 条），未命中规则的端口无法确认完整规则顺序", len(facts.Exposure.UFWRules)))
	}
	if facts.Exposure.UFWUnparsedRules > 0 {
		uncertain = append(uncertain, fmt.Sprintf("UFW 包含 %d 条未能解析的入站规则，覆盖可能不完整", facts.Exposure.UFWUnparsedRules))
	}
	if !allows {
		if unknownApps := collectUnresolvedUFWAppRules([]shared.IDSListenPort{lp}, facts.Exposure.UFWRules); len(unknownApps) > 0 {
			uncertain = append(uncertain, "UFW 包含未知端口映射的应用规则（"+strings.Join(unknownApps, "、")+"），覆盖可能不完整")
		}
	}
	return allows, reason, uncertain
}

// ufwAllowsAnySource evaluates UFW rules top-to-bottom for an incoming TCP packet
// to listener lp from an arbitrary internet source ("Anywhere").
func ufwAllowsAnySource(lp shared.IDSListenPort, defaultIncoming string, rules []shared.HealthUFWRule) bool {
	allows, _, _ := ufwAnalyzeAnySource(lp, defaultIncoming, rules)
	return allows
}

func ufwAnalyzeAnySource(lp shared.IDSListenPort, defaultIncoming string, rules []shared.HealthUFWRule) (bool, []string, []string) {
	checkV4, checkV6 := listenerFamilies(lp)
	var matched []string
	var uncertain []string
	if checkV4 {
		ok, desc, unc := ufwFamilyAnalyzeAnyForListener(lp, false, defaultIncoming, rules)
		if ok {
			matched = append(matched, desc)
		} else if unc != "" {
			uncertain = append(uncertain, unc)
		}
	}
	if checkV6 {
		ok, desc, unc := ufwFamilyAnalyzeAnyForListener(lp, true, defaultIncoming, rules)
		if ok {
			matched = append(matched, desc)
		} else if unc != "" {
			uncertain = append(uncertain, unc)
		}
	}
	return len(matched) > 0, matched, uncertain
}

func listenerFamilies(lp shared.IDSListenPort) (v4, v6 bool) {
	p := strings.ToLower(strings.TrimSpace(lp.Proto))
	if p == "tcp6" || p == "udp6" {
		a := strings.TrimSpace(lp.Address)
		if a == "" || a == "*" {
			return false, true
		}
		if a == "0.0.0.0" {
			return false, true
		}
	}
	return listenerAddressFamilies(lp.Address)
}

func listenerAddressFamilies(addr string) (v4, v6 bool) {
	a := strings.TrimSpace(addr)
	switch a {
	case "", "*":
		return true, true
	case "0.0.0.0":
		return true, false
	case "::":
		return false, true
	}
	if ip, err := netip.ParseAddr(a); err == nil {
		ip = ip.Unmap()
		return ip.Is4(), ip.Is6()
	}
	return true, true
}

func ufwFamilyAllowsAny(port int, v6 bool, defaultIncoming string, rules []shared.HealthUFWRule) bool {
	addr := "0.0.0.0"
	if v6 {
		addr = "::"
	}
	ok, _, _ := ufwFamilyAnalyzeAnyForListener(shared.IDSListenPort{Port: port, Address: addr}, v6, defaultIncoming, rules)
	return ok
}

// ip128 represents an unsigned 128-bit IP address (IPv4 stored in low 32 bits).
type ip128 struct {
	hi, lo uint64
}

func (a ip128) cmp(b ip128) int {
	if a.hi < b.hi {
		return -1
	}
	if a.hi > b.hi {
		return 1
	}
	if a.lo < b.lo {
		return -1
	}
	if a.lo > b.lo {
		return 1
	}
	return 0
}

func (a ip128) addOne() (ip128, bool) {
	if a.lo < math.MaxUint64 {
		return ip128{a.hi, a.lo + 1}, true
	}
	if a.hi < math.MaxUint64 {
		return ip128{a.hi + 1, 0}, true
	}
	return ip128{}, false
}

func (a ip128) subOne() (ip128, bool) {
	if a.lo > 0 {
		return ip128{a.hi, a.lo - 1}, true
	}
	if a.hi > 0 {
		return ip128{a.hi - 1, math.MaxUint64}, true
	}
	return ip128{}, false
}

type ipInterval struct {
	start, end ip128
}

// ipRangeSet is a sorted slice of disjoint, non-adjacent inclusive IP intervals.
type ipRangeSet []ipInterval

// ip128FromAddr converts ip into a 128-bit integer WITHOUT unmapping IPv4-mapped
// IPv6 addresses so prefix widths (32 vs 128 bits) always match the address family.
func ip128FromAddr(ip netip.Addr) (ip128, bool) {
	if ip.Is4() {
		b := ip.As4()
		return ip128{0, uint64(binary.BigEndian.Uint32(b[:]))}, false
	}
	b := ip.As16()
	return ip128{binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:])}, true
}

func ipIntervalFromPrefix(pfx netip.Prefix) (ipInterval, bool) {
	pfx = pfx.Masked()
	start, isV6 := ip128FromAddr(pfx.Addr())
	bits := pfx.Bits()
	if !isV6 {
		hostBits := 32 - bits
		var mask uint64
		if hostBits == 32 {
			mask = 0xFFFFFFFF
		} else if hostBits > 0 {
			mask = (uint64(1) << hostBits) - 1
		}
		return ipInterval{start: start, end: ip128{0, start.lo | mask}}, false
	}
	hostBits := 128 - bits
	var hiMask, loMask uint64
	switch {
	case hostBits == 128:
		hiMask, loMask = math.MaxUint64, math.MaxUint64
	case hostBits >= 64:
		loMask = math.MaxUint64
		if hostBits > 64 {
			hiMask = (uint64(1) << (hostBits - 64)) - 1
		}
	case hostBits > 0:
		loMask = (uint64(1) << hostBits) - 1
	}
	return ipInterval{start: start, end: ip128{start.hi | hiMask, start.lo | loMask}}, true
}

func ipSetNormalize(in []ipInterval) ipRangeSet {
	if len(in) == 0 {
		return nil
	}
	sorted := make([]ipInterval, len(in))
	copy(sorted, in)
	slices.SortFunc(sorted, func(a, b ipInterval) int {
		if c := a.start.cmp(b.start); c != 0 {
			return c
		}
		return a.end.cmp(b.end)
	})
	out := make(ipRangeSet, 0, len(sorted))
	out = append(out, sorted[0])
	for _, cur := range sorted[1:] {
		last := &out[len(out)-1]
		adjacent := false
		if next, ok := last.end.addOne(); ok && next.cmp(cur.start) >= 0 {
			adjacent = true
		}
		if cur.start.cmp(last.end) <= 0 || adjacent {
			if cur.end.cmp(last.end) > 0 {
				last.end = cur.end
			}
			continue
		}
		out = append(out, cur)
	}
	return out
}

func ipSetUnion(a, b ipRangeSet) ipRangeSet {
	if len(a) == 0 {
		return b
	}
	if len(b) == 0 {
		return a
	}
	comb := make([]ipInterval, 0, len(a)+len(b))
	comb = append(comb, a...)
	comb = append(comb, b...)
	return ipSetNormalize(comb)
}

func ipSetIntersect(a, b ipRangeSet) ipRangeSet {
	if len(a) == 0 || len(b) == 0 {
		return nil
	}
	var out ipRangeSet
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		lo := a[i].start
		if b[j].start.cmp(lo) > 0 {
			lo = b[j].start
		}
		hi := a[i].end
		if b[j].end.cmp(hi) < 0 {
			hi = b[j].end
		}
		if lo.cmp(hi) <= 0 {
			out = append(out, ipInterval{start: lo, end: hi})
		}
		if a[i].end.cmp(b[j].end) < 0 {
			i++
		} else {
			j++
		}
	}
	return out
}

func ipSetSubtract(a, b ipRangeSet) ipRangeSet {
	if len(a) == 0 || len(b) == 0 {
		return a
	}
	var out ipRangeSet
	j := 0
	for _, cur := range a {
		for j < len(b) && b[j].end.cmp(cur.start) < 0 {
			j++
		}
		rem := cur
		exhausted := false
		for k := j; k < len(b); k++ {
			sub := b[k]
			if sub.start.cmp(rem.end) > 0 {
				break
			}
			if sub.start.cmp(rem.start) > 0 {
				if prev, ok := sub.start.subOne(); ok {
					out = append(out, ipInterval{start: rem.start, end: prev})
				}
			}
			if sub.end.cmp(rem.end) >= 0 {
				exhausted = true
				break
			}
			next, ok := sub.end.addOne()
			if !ok {
				exhausted = true
				break
			}
			rem.start = next
		}
		if !exhausted {
			out = append(out, rem)
		}
	}
	return out
}

func fullFamilyIPSet(v6 bool) ipRangeSet {
	if !v6 {
		return ipRangeSet{{start: ip128{0, 0}, end: ip128{0, 0xFFFFFFFF}}}
	}
	return ipRangeSet{{start: ip128{0, 0}, end: ip128{math.MaxUint64, math.MaxUint64}}}
}

func listenerIPDomain(lp shared.IDSListenPort, v6 bool) ipRangeSet {
	if isWildcardBindAddr(lp.Address) {
		all := fullFamilyIPSet(v6)
		if !v6 {
			lo, _ := ipIntervalFromPrefix(netip.MustParsePrefix("127.0.0.0/8"))
			return ipSetSubtract(all, ipRangeSet{lo})
		}
		lo1, _ := ipIntervalFromPrefix(netip.MustParsePrefix("::1/128"))
		loMapped, _ := ipIntervalFromPrefix(netip.MustParsePrefix("::ffff:127.0.0.0/104"))
		return ipSetSubtract(all, ipSetNormalize([]ipInterval{lo1, loMapped}))
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(strings.Trim(lp.Address, "[]")))
	if err != nil {
		return nil
	}
	if !v6 {
		if ip.Is4In6() {
			ip = ip.Unmap()
		}
		if !ip.Is4() || ip.IsLoopback() {
			return nil
		}
		v, _ := ip128FromAddr(ip)
		return ipRangeSet{{start: v, end: v}}
	}
	if !ip.Is6() || ip.IsLoopback() || (ip.Is4In6() && ip.Unmap().IsLoopback()) {
		return nil
	}
	v, _ := ip128FromAddr(ip)
	return ipRangeSet{{start: v, end: v}}
}

func mapIPv4ToMappedIPv6(ip netip.Addr) netip.Addr {
	a4 := ip.As4()
	return netip.AddrFrom16([16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a4[0], a4[1], a4[2], a4[3]})
}

func ufwRuleDestIPSet(r shared.HealthUFWRule, v6 bool) (ipRangeSet, bool) {
	toAddr := strings.TrimSpace(r.ToAddr)
	if toAddr == "" {
		return fullFamilyIPSet(v6), true
	}
	hasMappedHint := strings.Contains(strings.ToLower(r.To), "::ffff:")
	if ip, err := netip.ParseAddr(toAddr); err == nil {
		if !v6 {
			if ip.Is4In6() {
				ip = ip.Unmap()
			}
			if !ip.Is4() {
				return nil, false
			}
			v, _ := ip128FromAddr(ip)
			return ipRangeSet{{start: v, end: v}}, true
		}
		if ip.Is4() {
			if hasMappedHint {
				v, _ := ip128FromAddr(mapIPv4ToMappedIPv6(ip))
				return ipRangeSet{{start: v, end: v}}, true
			}
			return nil, false
		}
		if !ip.Is6() {
			return nil, false
		}
		v, _ := ip128FromAddr(ip)
		return ipRangeSet{{start: v, end: v}}, true
	}
	if pfx, err := netip.ParsePrefix(toAddr); err == nil {
		if !v6 {
			if pfx.Addr().Is4In6() {
				if pfx.Bits() < 96 {
					return nil, false
				}
				pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96)
			}
			if !pfx.Addr().Is4() {
				return nil, false
			}
			iv, _ := ipIntervalFromPrefix(pfx)
			return ipRangeSet{iv}, true
		}
		if pfx.Addr().Is4() {
			if hasMappedHint {
				mappedPfx := netip.PrefixFrom(mapIPv4ToMappedIPv6(pfx.Masked().Addr()), pfx.Bits()+96)
				iv, _ := ipIntervalFromPrefix(mappedPfx)
				return ipRangeSet{iv}, true
			}
			return nil, false
		}
		if !pfx.Addr().Is6() {
			return nil, false
		}
		iv, _ := ipIntervalFromPrefix(pfx)
		return ipRangeSet{iv}, true
	}
	return nil, false
}

func isLoopbackInterface(iface string) bool {
	return strings.EqualFold(strings.TrimSpace(iface), "lo")
}

// ufwRuleInInterface returns the inbound interface restriction of rule r.
// New Agents populate r.InInterface directly; for legacy reports (InInterface=="")
// we fall back to parsing exact "on <iface>" tokens from r.To and mark fromText=true
// (or ambiguous=true when truncation/malformed syntax prevents reliable extraction).
func ufwRuleInInterface(r shared.HealthUFWRule) (iface string, fromText bool, ambiguous bool) {
	if s := strings.TrimSpace(r.InInterface); s != "" {
		return s, false, false
	}
	to := strings.TrimSpace(r.To)
	fields := strings.Fields(to)
	onIdx := -1
	for i, f := range fields {
		if strings.EqualFold(f, "on") {
			if onIdx >= 0 {
				return "", true, true
			}
			onIdx = i
		}
	}
	if onIdx < 0 {
		if len(to) >= 96 {
			return "", true, true
		}
		return "", false, false
	}
	if onIdx+1 >= len(fields) || len(to) >= 96 {
		return "", true, true
	}
	cand := strings.TrimSpace(fields[onIdx+1])
	if cand == "" || strings.HasPrefix(cand, "(") {
		return "", true, true
	}
	return cand, true, false
}

func formatUFWRuleDesc(r shared.HealthUFWRule, port int) string {
	to := strings.TrimSpace(r.To)
	if to == "" {
		to = strconv.Itoa(port) + "/tcp"
		if r.InInterface != "" {
			to += " on " + r.InInterface
		}
	}
	from := strings.TrimSpace(r.From)
	if from == "" {
		from = "Anywhere"
	}
	if r.RuleNumber > 0 {
		return fmt.Sprintf("#%d %s %s IN %s", r.RuleNumber, to, r.Action, from)
	}
	return fmt.Sprintf("%s %s IN %s", to, r.Action, from)
}

func ufwFamilyAnalyzeAnyForListener(lp shared.IDSListenPort, v6 bool, defaultIncoming string, rules []shared.HealthUFWRule) (bool, string, string) {
	domain := listenerIPDomain(lp, v6)
	if len(domain) == 0 {
		return false, "", ""
	}
	port := lp.Port
	var deniedAll ipRangeSet
	deniedByIface := map[string]ipRangeSet{}
	textDeniedByIface := map[string]ipRangeSet{}
	uncertain := ""

	for _, r := range rules {
		if r.V6 != v6 {
			continue
		}
		if r.Direction != "" && r.Direction != "IN" {
			continue
		}
		if !ufwFromIsAnywhere(r.From) {
			continue
		}
		if !ufwRuleMatchesPort(r, port, listenerTransportProto(lp.Proto)) {
			continue
		}
		iface, fromText, ambiguous := ufwRuleInInterface(r)
		if ambiguous {
			if uncertain == "" {
				uncertain = fmt.Sprintf("UFW 规则包含无法可靠解析的网卡限定（%s），覆盖可能不完整", r.To)
			}
			continue
		}
		if isLoopbackInterface(iface) {
			continue
		}
		ruleIPs, ok := ufwRuleDestIPSet(r, v6)
		if !ok {
			if uncertain == "" {
				uncertain = fmt.Sprintf("UFW 规则包含无法解析的目标地址（%s），覆盖可能不完整", r.ToAddr)
			}
			continue
		}
		effIPs := ipSetIntersect(ruleIPs, domain)
		if len(effIPs) == 0 {
			continue
		}
		switch r.Action {
		case "DENY", "REJECT":
			if iface == "" {
				deniedAll = ipSetUnion(deniedAll, effIPs)
				if len(ipSetSubtract(domain, deniedAll)) == 0 {
					return false, "", uncertain
				}
			} else if fromText {
				textDeniedByIface[iface] = ipSetUnion(textDeniedByIface[iface], effIPs)
			} else {
				deniedByIface[iface] = ipSetUnion(deniedByIface[iface], effIPs)
			}
		case "ALLOW", "LIMIT":
			if iface == "" {
				rem := ipSetSubtract(effIPs, deniedAll)
				if len(rem) == 0 {
					continue
				}
				return true, formatUFWRuleDesc(r, port), ""
			}
			blocked := ipSetUnion(deniedAll, deniedByIface[iface])
			rem := ipSetSubtract(effIPs, blocked)
			if len(rem) == 0 {
				continue
			}
			if td := textDeniedByIface[iface]; len(td) > 0 {
				if len(ipSetSubtract(rem, td)) == 0 {
					if uncertain == "" {
						uncertain = "旧版 Agent 未上报结构化网卡字段，无法可靠判断按网卡限定的 UFW 拒绝规则是否覆盖后续放行"
					}
					continue
				}
			}
			return true, formatUFWRuleDesc(r, port), ""
		}
	}
	if defaultIncoming == "allow" {
		if len(ipSetSubtract(domain, deniedAll)) > 0 {
			if v6 {
				return true, "默认入站策略 allow (IPv6)", ""
			}
			return true, "默认入站策略 allow (IPv4)", ""
		}
	}
	return false, "", uncertain
}

func ufwFromIsAnywhere(from string) bool {
	f := strings.ToLower(strings.TrimSpace(from))
	f = strings.TrimSpace(strings.TrimSuffix(f, "(v6)"))
	return f == "" || f == "anywhere" || f == "0.0.0.0/0" || f == "::/0" || f == "any"
}

func ufwKnownAppTCPPorts(app string) ([]int, bool) {
	switch strings.ToLower(strings.TrimSpace(app)) {
	case "openssh", "ssh":
		return []int{22}, true
	case "nginx http", "apache", "www", "http":
		return []int{80}, true
	case "nginx https", "apache secure", "www secure", "https":
		return []int{443}, true
	case "nginx full", "apache full", "www full", "caddy":
		return []int{80, 443}, true
	default:
		return nil, false
	}
}

func collectUnresolvedUFWAppRules(listeners []shared.IDSListenPort, rules []shared.HealthUFWRule) []string {
	var apps []string
	seen := map[string]bool{}
	for _, r := range rules {
		if r.App == "" || r.AllPorts || r.PortFrom > 0 {
			continue
		}
		if r.Direction != "" && r.Direction != "IN" {
			continue
		}
		if r.Action != "ALLOW" && r.Action != "LIMIT" {
			continue
		}
		if !ufwFromIsAnywhere(r.From) {
			continue
		}
		iface, _, _ := ufwRuleInInterface(r)
		if isLoopbackInterface(iface) {
			continue
		}
		if _, known := ufwKnownAppTCPPorts(r.App); known {
			continue
		}
		ruleIPs, ok := ufwRuleDestIPSet(r, r.V6)
		for _, lp := range listeners {
			v4, v6 := listenerFamilies(lp)
			if (r.V6 && !v6) || (!r.V6 && !v4) {
				continue
			}
			if !ok || len(ipSetIntersect(ruleIPs, listenerIPDomain(lp, r.V6))) > 0 {
				if !seen[r.App] {
					seen[r.App] = true
					apps = append(apps, r.App)
				}
				break
			}
		}
	}
	return apps
}

func listenerTransportProto(raw string) string {
	p := strings.ToLower(strings.TrimSpace(raw))
	if strings.HasPrefix(p, "udp") {
		return "udp"
	}
	return "tcp"
}

func ufwRuleMatchesTCPPort(r shared.HealthUFWRule, port int) bool {
	return ufwRuleMatchesPort(r, port, "tcp")
}

func ufwRuleMatchesPort(r shared.HealthUFWRule, port int, proto string) bool {
	if proto == "" {
		proto = "tcp"
	}
	if r.AllPorts {
		return len(r.Protos) == 0 || slices.Contains(r.Protos, proto)
	}
	if r.App != "" {
		if proto != "tcp" {
			return false
		}
		if ports, ok := ufwKnownAppTCPPorts(r.App); ok {
			return slices.Contains(ports, port)
		}
		return false
	}
	if r.PortFrom <= 0 || r.PortTo < r.PortFrom {
		return false
	}
	if port < r.PortFrom || port > r.PortTo {
		return false
	}
	return len(r.Protos) == 0 || slices.Contains(r.Protos, proto)
}

// 12. sys.time_sync
func evalSysTimeSync(facts shared.HealthFacts) shared.HealthCheckResult {
	res := shared.HealthCheckResult{
		ID:       "sys.time_sync",
		Category: shared.HealthCategorySystem,
		Title:    "时间同步",
		Severity: shared.HealthSeverityLow,
	}
	if errMsg := facts.Errors["time_sync"]; errMsg != "" {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "无法检测系统时间同步状态"
		res.Actual = errMsg
		return res
	}
	if facts.System == nil || facts.System.TimeSynchronized == nil {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "缺少系统时间同步采集数据"
		return res
	}
	res.Actual = fallbackStr(facts.System.TimeDetail, facts.System.NTPService)
	if !*facts.System.TimeSynchronized {
		res.Status = shared.HealthStatusFail
		res.Summary = "系统时钟未开启或未完成 NTP 同步"
		res.Risk = "系统时间漂移会导致 TLS 证书校验失败、代理协议（如 VMess/VLESS/Hysteria）握手异常以及 TOTP / 请求签名校验失败。"
		res.Remediation = &shared.HealthRemediation{
			Debian: "sudo apt-get update && sudo apt-get install -y systemd-timesyncd && sudo timedatectl set-ntp true",
			Alpine: "apk add chrony && rc-update add chronyd default && rc-service chronyd start",
		}
		return res
	}
	res.Status = shared.HealthStatusPass
	res.Summary = "系统时间已同步"
	return res
}

// 13. sys.agent_version
func evalSysAgentVersion(ctx healthEvalContext) shared.HealthCheckResult {
	res := shared.HealthCheckResult{
		ID:       "sys.agent_version",
		Category: shared.HealthCategorySystem,
		Title:    "Agent 版本",
		Severity: shared.HealthSeverityLow,
	}
	rel := strings.TrimSpace(ctx.PanelReleaseVersion)
	cur := strings.TrimSpace(ctx.AgentVersion)
	if cur == "" {
		cur = strings.TrimSpace(ctx.Server.AgentVersion)
	}
	if rel == "" {
		res.Status = shared.HealthStatusNA
		res.Summary = "面板未配置固定 Agent 发布版本，跳过版本落后检查"
		if cur != "" {
			res.Actual = "当前 Agent 版本：" + cur
		}
		return res
	}
	curVer, okCur := parseSemverTriple(cur)
	relVer, okRel := parseSemverTriple(rel)
	if !okCur || !okRel {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "无法解析 Agent 或面板发布版本号"
		res.Actual = fmt.Sprintf("Agent=%s, 面板发布=%s", fallbackStr(cur, "未知"), rel)
		return res
	}
	res.Actual = fmt.Sprintf("当前 %s · 面板最新 %s", cur, rel)
	behind := false
	behindText := ""
	switch {
	case curVer[0] < relVer[0] || (curVer[0] == relVer[0] && curVer[1] < relVer[1]):
		behind = true
		behindText = fmt.Sprintf("Agent 版本（%s）落后于面板当前版本（%s）", cur, rel)
	case curVer[0] == relVer[0] && curVer[1] == relVer[1] && relVer[2]-curVer[2] >= 2:
		behind = true
		behindText = fmt.Sprintf("Agent 版本（%s）落后面板当前版本（%s）%d 个修订版", cur, rel, relVer[2]-curVer[2])
	}
	if behind {
		res.Status = shared.HealthStatusFail
		res.Summary = behindText
		res.Risk = "较旧版本的 Agent 可能缺少最新的安全修复、连接稳定性改进或体检能力。"
		res.CanUpgrade = true
		res.Remediation = &shared.HealthRemediation{
			Debian: "点击下方「升级 Agent」按钮，或在服务器列表操作菜单中执行在线升级。",
			Alpine: "点击下方「升级 Agent」按钮，或在服务器列表操作菜单中执行在线升级。",
		}
		return res
	}
	res.Status = shared.HealthStatusPass
	if curVer == relVer {
		res.Summary = fmt.Sprintf("Agent 已是当前发布版本（%s）", cur)
	} else if curVer[0] > relVer[0] || (curVer[0] == relVer[0] && curVer[1] > relVer[1]) || (curVer[0] == relVer[0] && curVer[1] == relVer[1] && curVer[2] > relVer[2]) {
		res.Summary = fmt.Sprintf("Agent 版本（%s）不低于面板发布版本（%s）", cur, rel)
	} else {
		res.Summary = fmt.Sprintf("Agent 版本（%s）仅落后 1 个修订版，处于允许范围内", cur)
	}
	return res
}

func parseSemverTriple(s string) ([3]int, bool) {
	s = strings.TrimSpace(strings.TrimPrefix(s, "v"))
	if idx := strings.IndexAny(s, "-+"); idx >= 0 {
		s = s[:idx]
	}
	parts := strings.Split(s, ".")
	if len(parts) < 3 {
		return [3]int{}, false
	}
	var out [3]int
	for i := 0; i < 3; i++ {
		n, err := strconv.Atoi(parts[i])
		if err != nil || n < 0 {
			return [3]int{}, false
		}
		out[i] = n
	}
	return out, true
}

func splitCommaTokens(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(s, ",") {
		tok := strings.ToLower(strings.TrimSpace(part))
		if tok != "" {
			out = append(out, tok)
		}
	}
	return out
}

func fallbackStr(v, fb string) string {
	if strings.TrimSpace(v) == "" {
		return fb
	}
	return v
}
