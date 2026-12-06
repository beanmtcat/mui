package server

import (
	"fmt"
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
	"app.singbox",
	"app.eol",
	"app.patch_behind",
	"app.redis_noauth",
	"docker.privileged",
	"docker.host_root",
	"docker.stale_image",
	"docker.latest_tag",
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
		evalAppSingBox(facts, ctx),
		evalAppEOL(facts, ctx),
		evalAppPatchBehind(facts, ctx),
		evalAppRedisNoAuth(facts),
		evalDockerPrivileged(facts),
		evalDockerHostRoot(facts),
		evalDockerStaleImage(facts, ctx),
		evalDockerLatestTag(facts),
		evalAppUnmanaged(facts),
		evalSysTimeSync(facts),
		evalSysAgentVersion(ctx),
	}
	return results, loginUsers, sshKeyValues
}

// computeHealthGrade derives overall server grade and severity/status counters
// per design doc Section 3:
//   - Highest failing severity (critical > high > medium) determines grade.
//   - Low and info failures do not degrade overall grade.
//   - When > 1/3 of applicable checks are unknown and no critical/high/medium
//     failure is present, the server is marked "incomplete" instead of "good".
func computeHealthGrade(checks []shared.HealthCheckResult) (grade string, counts shared.HealthCounts, incompleteReason string) {
	counts.Total = len(checks)
	sshNotStartedUnknown := 0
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
			if isSSHNotStartedUnknownCheck(c) {
				sshNotStartedUnknown++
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
		applicable := counts.Total - counts.NA - counts.Ignored
		if counts.Total == 0 || (applicable == 0 && counts.Ignored == 0) || (applicable > 0 && counts.Unknown*3 > applicable) {
			grade = shared.HealthGradeIncomplete
			if applicable > 0 && sshNotStartedUnknown > 0 && (counts.Unknown-sshNotStartedUnknown)*3 <= applicable {
				incompleteReason = sshNotStartedReason
			} else {
				incompleteReason = fmt.Sprintf("共有 %d / %d 项检查未能获取有效结果（超过三分之一），请检查宿主机日志或重试体检", counts.Unknown, applicable)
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
		res.Risk = "UID 为 0 的账户拥有与 root 等同的完全系统权限，非 root 的 UID 0 账户通常是后门或严重配置错误。"
		res.Remediation = &shared.HealthRemediation{
			Debian: "sudo usermod -L <用户名> && sudo userdel <用户名>   # 核实确认非业务所需后移除",
			Alpine: "passwd -l <用户名> && deluser <用户名>   # 核实确认非业务所需后移除",
		}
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
		res.NewLoginUsers = addedFindings
		res.Risk = "攻击者入侵后常创建新的可交互登录账户作为持久化后门；若并非管理员主动添加，应立即核查并禁用。"
		res.Remediation = &shared.HealthRemediation{
			Debian: "sudo usermod -s /usr/sbin/nologin <用户名> && sudo usermod -L <用户名>   # 确认非法后用 sudo userdel -r <用户名> 删除",
			Alpine: "chsh -s /sbin/nologin <用户名> && passwd -l <用户名>   # 确认非法后用 deluser <用户名> 删除",
		}
		return res, loginUsers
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
		res.Risk = "免密 sudo 会降低普通用户提权至 root 的门槛；一旦对应账户被攻破即可直接执行特权命令，建议仅保留必要命令白名单。"
		res.Remediation = &shared.HealthRemediation{
			Debian: "sudo visudo   # 或检查 sudo ls -la /etc/sudoers.d/，核对并收敛不必要的 NOPASSWD 规则",
			Alpine: "visudo   # 或检查 ls -la /etc/sudoers.d/，核对并收敛不必要的 NOPASSWD 规则",
		}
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

// 11. net.risky_service
func evalNetRiskyService(facts shared.HealthFacts, ctx healthEvalContext) shared.HealthCheckResult {
	res := shared.HealthCheckResult{
		ID:       "net.risky_service",
		Category: shared.HealthCategoryExposure,
		Title:    "公网可访问的高危服务",
		Severity: shared.HealthSeverityHigh,
	}
	if errMsg := facts.Errors["listeners"]; errMsg != "" {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "无法获取监听端口列表"
		res.Actual = errMsg
		return res
	}
	if facts.Exposure == nil || !facts.Exposure.ListenersChecked {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "缺少监听端口采集数据"
		return res
	}

	portMap := effectiveRiskyServicePorts(ctx)
	var riskyListeners []shared.IDSListenPort
	for _, lp := range facts.Exposure.Listeners {
		if _, ok := portMap[lp.Port]; ok {
			riskyListeners = append(riskyListeners, lp)
		}
	}
	if len(riskyListeners) == 0 {
		res.Status = shared.HealthStatusPass
		res.Summary = "未发现高危数据库/管理服务监听非回环地址"
		res.Actual = fmt.Sprintf("共检查 %d 个非回环 TCP 监听端口，无高危服务端口", len(facts.Exposure.Listeners))
		return res
	}

	// Risky ports are listening on non-loopback addresses; check firewall exposure.
	if errMsg := facts.Errors["ufw"]; errMsg != "" {
		res.Status = shared.HealthStatusUnknown
		res.Summary = fmt.Sprintf("检测到 %d 个高危服务监听非回环地址，但无法读取 UFW 确认是否放行公网", len(riskyListeners))
		res.Actual = formatRiskyListeners(riskyListeners, portMap) + "；UFW 错误：" + errMsg
		return res
	}

	manualFW := shared.ManualFirewall(ctx.Server.FirewallMode)
	ufwActive := facts.Exposure.UFWInstalled && facts.Exposure.UFWStatus == "active"

	if !ufwActive {
		if manualFW {
			res.Status = shared.HealthStatusUnknown
			res.Summary = fmt.Sprintf("检测到 %d 个高危服务监听非回环地址，手动防火墙模式下无法确认是否对公网放行", len(riskyListeners))
			res.Actual = formatRiskyListeners(riskyListeners, portMap)
			return res
		}
		// Panel-managed UFW is inactive/unavailable: every non-loopback risky port is open to any source.
		return buildRiskyServiceFail(riskyListeners, "UFW 未启用，任意来源均可访问", portMap)
	}

	defIn := strings.ToLower(strings.TrimSpace(facts.Exposure.UFWDefaultIncoming))
	if defIn == "" {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "检测到高危服务监听非回环地址，但未能解析 UFW 默认入站策略"
		res.Actual = formatRiskyListeners(riskyListeners, portMap)
		return res
	}

	var exposed []shared.IDSListenPort
	for _, lp := range riskyListeners {
		if ufwAllowsAnySource(lp, defIn, facts.Exposure.UFWRules) {
			exposed = append(exposed, lp)
		}
	}
	if len(exposed) > 0 {
		return buildRiskyServiceFail(exposed, "UFW 允许任意来源访问", portMap)
	}

	res.Status = shared.HealthStatusPass
	res.Summary = "高危服务端口未对任意公网来源放行"
	res.Actual = formatRiskyListeners(riskyListeners, portMap) + "（UFW 未对 Anywhere 放行）"
	return res
}

func buildRiskyServiceFail(exposed []shared.IDSListenPort, fwReason string, portMap map[int]riskyServiceSpec) shared.HealthCheckResult {
	severity := shared.HealthSeverityHigh
	hasDocker2375 := false
	names := make([]string, 0, len(exposed))
	for _, lp := range exposed {
		spec := portMap[lp.Port]
		if spec.Severity == shared.HealthSeverityCritical {
			severity = shared.HealthSeverityCritical
		}
		if lp.Port == 2375 {
			hasDocker2375 = true
		}
		names = append(names, fmt.Sprintf("%s (%d)", spec.Name, lp.Port))
	}
	summary := fmt.Sprintf("发现 %d 个公网可访问的高危服务：%s", len(exposed), strings.Join(names, "、"))
	risk := "数据库、缓存或集群控制面端口直接暴露在公网极易遭到未授权访问、数据窃取或勒索。"
	if hasDocker2375 {
		risk = "未加密的 Docker API（2375）暴露在公网等同于向互联网开放免密 root 权限，极易在数分钟内被控并植入恶意容器。"
	}
	firstPort := exposed[0].Port
	return shared.HealthCheckResult{
		ID:       "net.risky_service",
		Category: shared.HealthCategoryExposure,
		Title:    "公网可访问的高危服务",
		Status:   shared.HealthStatusFail,
		Severity: severity,
		Summary:  summary,
		Actual:   formatRiskyListeners(exposed, portMap) + "；" + fwReason,
		Risk:     risk,
		Remediation: &shared.HealthRemediation{
			Debian: fmt.Sprintf("sudo ufw deny %d/tcp   # 并修改服务配置仅监听 127.0.0.1（或仅对内网 CIDR 放行）", firstPort),
			Alpine: fmt.Sprintf("ufw deny %d/tcp   # 并修改服务配置仅监听 127.0.0.1（或仅对内网 CIDR 放行）", firstPort),
		},
	}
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

// ufwAllowsAnySource evaluates UFW rules top-to-bottom for an incoming TCP packet
// to listener lp from an arbitrary internet source ("Anywhere").
func ufwAllowsAnySource(lp shared.IDSListenPort, defaultIncoming string, rules []shared.HealthUFWRule) bool {
	checkV4, checkV6 := listenerAddressFamilies(lp.Address)
	if checkV4 && ufwFamilyAllowsAny(lp.Port, false, defaultIncoming, rules) {
		return true
	}
	if checkV6 && ufwFamilyAllowsAny(lp.Port, true, defaultIncoming, rules) {
		return true
	}
	return false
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
	for _, r := range rules {
		if r.V6 != v6 {
			continue
		}
		if r.Direction != "" && r.Direction != "IN" {
			continue
		}
		if strings.Contains(strings.ToLower(r.To), " on lo") {
			continue
		}
		if !ufwFromIsAnywhere(r.From) {
			continue
		}
		if !ufwRuleMatchesTCPPort(r, port) {
			continue
		}
		switch r.Action {
		case "ALLOW", "LIMIT":
			return true
		case "DENY", "REJECT":
			return false
		}
	}
	return defaultIncoming == "allow"
}

func ufwFromIsAnywhere(from string) bool {
	f := strings.ToLower(strings.TrimSpace(from))
	return f == "" || f == "anywhere" || f == "0.0.0.0/0" || f == "::/0" || f == "any"
}

func ufwRuleMatchesTCPPort(r shared.HealthUFWRule, port int) bool {
	if r.AllPorts {
		return true
	}
	if r.PortFrom <= 0 || r.PortTo < r.PortFrom {
		return false
	}
	if port < r.PortFrom || port > r.PortTo {
		return false
	}
	return len(r.Protos) == 0 || slices.Contains(r.Protos, "tcp")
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
