package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"mui/internal/shared"
)

const (
	healthScanTotalTimeout   = 3 * time.Minute
	healthScanCommandTimeout = 20 * time.Second
	healthMaxOutputBytes     = 512 * 1024
	healthMaxFileBytes       = 512 * 1024
	healthMaxNameRunes       = 64
	healthMaxShellRunes      = 128
	healthMaxSudoLineRunes   = 200
	healthMaxErrorRunes      = 240
	healthMaxPasswdUsers     = 500
	healthMaxEmptyShadow     = 200
	healthMaxSudoRules       = 100
	healthMaxUFWRules        = 300
	healthMaxListeners       = 256
)

var (
	// sshdRelevantKeys restricts what sshd -T keys leave the host.
	sshdRelevantKeys = map[string]bool{
		"permitemptypasswords":            true,
		"permitrootlogin":                 true,
		"passwordauthentication":          true,
		"kbdinteractiveauthentication":    true,
		"challengeresponseauthentication": true,
		"ciphers":                         true,
		"kexalgorithms":                   true,
		"macs":                            true,
		"maxauthtries":                    true,
	}

	// sudoNoPasswdRe matches NOPASSWD: as a sudoers tag token.
	sudoNoPasswdRe = regexp.MustCompile(`(^|[\s,:])NOPASSWD:`)
)

// healthEnv abstracts host OS commands and files for unit testing across
// Debian, Ubuntu, and Alpine samples without needing root or Linux.
type healthEnv interface {
	Run(ctx context.Context, name string, args ...string) (string, error)
	RunWithOptions(ctx context.Context, timeout time.Duration, extraEnv []string, name string, args ...string) (string, error)
	RunWithLimit(ctx context.Context, timeout time.Duration, maxBytes int, extraEnv []string, name string, args ...string) (string, bool, error)
	LookPath(name string) (string, error)
	ReadFile(path string) ([]byte, error)
	ReadRegularFileLimit(path string, maxBytes int64) ([]byte, error)
	ReadAuthorizedKeyFile(path string, maxBytes int64) healthKeyFileRead
	ReadDir(path string) ([]string, error)
	ListProcPIDs() ([]string, error)
	StatExists(path string) bool
	StatSize(path string) (int64, bool)
	StatModTime(path string) (time.Time, bool)
	StatFSFree(path string) (availBytes uint64, devID uint64, err error)
	MkdirAll(path string, perm os.FileMode) error
	WriteFile(path string, data []byte, perm os.FileMode) error
	Remove(path string) error
	ChownAPT(path string) error
	StateDir() string
	Now() time.Time
	KernelRelease() (string, error)
	CheckPOSIXLock(path string) (bool, error)
	CheckProcLock(path string) (bool, error)
	IsOpenRC() bool
	RunningProcesses() ([]string, error)
	ReadLink(path string) (string, error)
	SelfExePath() string
	FindDockerSocket() string
	NonLoopbackAddr(ipv6 bool) string
	ProbeRedis(ctx context.Context, localAddr, targetAddr string, port int) string
}

func collectHealthFacts(parent context.Context, env healthEnv) shared.HealthFacts {
	return collectHealthFactsWithOptions(parent, env, nil)
}

func collectHealthFactsWithOptions(parent context.Context, env healthEnv, opts *shared.HealthScanOptions) shared.HealthFacts {
	ctx, cancel := context.WithTimeout(parent, healthScanTotalTimeout)
	defer cancel()

	facts := shared.HealthFacts{
		Errors: map[string]string{},
	}
	recordErr := func(key string, err error) {
		if err == nil {
			return
		}
		msg := shared.SanitizeHealthField(err.Error(), healthMaxErrorRunes)
		if msg == "" {
			msg = "command failed"
		}
		facts.Errors[key] = msg
	}

	// 1. OS release & init system.
	if raw, err := env.ReadFile("/etc/os-release"); err == nil {
		facts.OSFamily, facts.OSID, facts.OSVersion, facts.OSPretty = parseOSRelease(string(raw))
	}
	switch {
	case env.StatExists("/run/systemd/system"):
		facts.InitSystem = "systemd"
	case env.IsOpenRC():
		facts.InitSystem = "openrc"
	default:
		facts.InitSystem = "other"
	}

	// 2. SSH effective configuration (global + root Match context).
	sshdGlobalOut, sshdRootOut := collectSSHFacts(ctx, env, &facts, recordErr)

	// 3. Accounts (/etc/passwd, /etc/shadow empty passwords only, sudoers).
	passwdRaw, passwdOK := collectAccountFacts(env, &facts, recordErr)

	// 3b. SSH authorized public keys audit (root + login accounts).
	collectSSHKeyFacts(env, &facts, sshdGlobalOut, sshdRootOut, passwdRaw, passwdOK, recordErr)

	// 4. Exposure (UFW verbose + TCP listeners; returns all TCP listeners for Redis probing).
	allTCPListeners := collectExposureFacts(ctx, env, &facts, recordErr)

	// 5. System basics (time synchronization).
	collectSystemFacts(ctx, env, &facts, recordErr)

	// 6. OS patch status, reboot state, auto-updates, and index freshness
	// (returns pre-truncation simulated updates for watched system packages).
	simUpdates := collectPatchFactsWithOptions(ctx, env, &facts, opts, recordErr)

	// 7. Docker read-only facts (via local Unix socket allowlist, no CLI).
	collectDockerFacts(ctx, env, &facts, recordErr)

	// 8. Watched system packages, panel components, non-loopback listener ownership, and Redis no-auth probe.
	collectAppsFacts(ctx, env, &facts, allTCPListeners, simUpdates, recordErr)

	// 9. Read-only reboot readiness facts (collected ONLY when a reboot is needed).
	if facts.Patches != nil && patchNeedsReboot(facts.OSFamily, facts.Patches) {
		collectRebootReadinessFacts(ctx, env, &facts, sshdGlobalOut)
	}

	if len(facts.Errors) == 0 {
		facts.Errors = nil
	}
	return facts
}

func collectSSHFacts(ctx context.Context, env healthEnv, facts *shared.HealthFacts, recordErr func(string, error)) (string, string) {
	sshFacts := &shared.HealthSSHFacts{}
	facts.SSH = sshFacts

	sshdBin, err := env.LookPath("sshd")
	if err != nil {
		recordErr("ssh", fmt.Errorf("未找到 sshd 命令: %w", err))
		return "", ""
	}
	sshFacts.Installed = true

	out, err := env.Run(ctx, sshdBin, "-T")
	if err != nil {
		recordErr("ssh", err)
		return "", ""
	}
	if len(out) > healthMaxOutputBytes {
		recordErr("ssh", errors.New("sshd -T 输出超过读取上限"))
		return "", ""
	}
	sshFacts.Global = parseSSHDTest(out)
	if len(sshFacts.Global) == 0 {
		recordErr("ssh", errors.New("sshd -T 未输出有效配置"))
		return out, ""
	}

	rootOut, err := env.Run(ctx, sshdBin, "-T", "-C", "user=root,host=,addr=")
	if err != nil {
		recordErr("ssh_root", err)
		return out, ""
	}
	if len(rootOut) > healthMaxOutputBytes {
		recordErr("ssh_root", errors.New("sshd -T -C user=root,host=,addr= 输出超过读取上限"))
		return out, ""
	}
	sshFacts.Root = parseSSHDTest(rootOut)
	if len(sshFacts.Root) == 0 {
		recordErr("ssh_root", errors.New("sshd -T -C user=root,host=,addr= 未输出有效配置"))
	}
	return out, rootOut
}

func collectAccountFacts(env healthEnv, facts *shared.HealthFacts, recordErr func(string, error)) (string, bool) {
	acct := &shared.HealthAccountFacts{}
	facts.Accounts = acct

	var passwdRaw string
	passwdOK := false
	if raw, err := env.ReadFile("/etc/passwd"); err != nil {
		recordErr("passwd", err)
	} else {
		fileTruncated := len(raw) > healthMaxFileBytes
		if fileTruncated {
			raw = raw[:healthMaxFileBytes]
		}
		passwdRaw = string(raw)
		passwdOK = true
		acct.PasswdRead = true
		var countTruncated bool
		acct.Users, countTruncated = parsePasswd(passwdRaw)
		acct.PasswdTruncated = fileTruncated || countTruncated
	}

	if raw, err := env.ReadFile("/etc/shadow"); err != nil {
		recordErr("shadow", err)
	} else if len(raw) > healthMaxFileBytes {
		recordErr("shadow", errors.New("/etc/shadow 超过读取上限，未能完整检查空密码账户"))
	} else {
		acct.ShadowRead = true
		acct.EmptyPasswordUsers = parseShadowEmptyPasswords(string(raw))
	}

	collectSudoersFacts(env, acct, recordErr)
	return passwdRaw, passwdOK
}

func collectSudoersFacts(env healthEnv, acct *shared.HealthAccountFacts, recordErr func(string, error)) {
	mainExists := env.StatExists("/etc/sudoers")
	dirExists := env.StatExists("/etc/sudoers.d")
	if !mainExists && !dirExists {
		acct.SudoersChecked = true
		acct.SudoersInstalled = false
		return
	}
	acct.SudoersInstalled = true

	var rules []shared.HealthSudoRule
	truncated := false
	if mainExists {
		raw, err := env.ReadFile("/etc/sudoers")
		if err != nil {
			recordErr("sudoers", err)
			return
		}
		if len(raw) > healthMaxFileBytes {
			raw = raw[:healthMaxFileBytes]
			truncated = true
		}
		parsed, fileRuleTrunc := parseSudoersContent("/etc/sudoers", string(raw))
		if fileRuleTrunc {
			truncated = true
		}
		rules = append(rules, parsed...)
	}
	if dirExists {
		names, err := env.ReadDir("/etc/sudoers.d")
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			recordErr("sudoers", err)
			return
		}
		slices.Sort(names)
		for _, name := range names {
			// Per sudoers(5), includedir ignores filenames containing '.' or ending in '~'.
			if name == "" || strings.Contains(name, ".") || strings.HasSuffix(name, "~") {
				continue
			}
			full := filepath.Join("/etc/sudoers.d", name)
			raw, err := env.ReadFile(full)
			if err != nil {
				if errors.Is(err, fs.ErrNotExist) {
					continue
				}
				recordErr("sudoers", err)
				return
			}
			if len(raw) > healthMaxFileBytes {
				raw = raw[:healthMaxFileBytes]
				truncated = true
			}
			parsed, fileRuleTrunc := parseSudoersContent(full, string(raw))
			if fileRuleTrunc {
				truncated = true
			}
			rules = append(rules, parsed...)
			if len(rules) > healthMaxSudoRules {
				rules = rules[:healthMaxSudoRules]
				truncated = true
				break
			}
		}
	}
	if len(rules) > healthMaxSudoRules {
		rules = rules[:healthMaxSudoRules]
		truncated = true
	}
	acct.SudoersChecked = true
	acct.SudoNoPasswd = rules
	acct.SudoNoPasswdTruncated = truncated
}

func collectExposureFacts(ctx context.Context, env healthEnv, facts *shared.HealthFacts, recordErr func(string, error)) []shared.IDSListenPort {
	exp := &shared.HealthExposureFacts{}
	facts.Exposure = exp

	if ufwBin, err := env.LookPath("ufw"); err != nil {
		exp.UFWInstalled = false
		exp.UFWStatus = "unavailable"
	} else {
		exp.UFWInstalled = true
		out, err := env.Run(ctx, ufwBin, "status", "verbose")
		if err != nil {
			exp.UFWStatus = "unknown"
			recordErr("ufw", err)
		} else {
			if len(out) > healthMaxOutputBytes {
				out = out[:healthMaxOutputBytes]
				exp.UFWRulesTruncated = true
			}
			status, defIn, defOut, defRouted, rules, unparsed := parseUFWStatusVerbose(out)
			exp.UFWStatus = status
			exp.UFWDefaultIncoming = defIn
			exp.UFWDefaultOutgoing = defOut
			exp.UFWDefaultRouted = defRouted
			exp.UFWUnparsedRules = unparsed
			if len(rules) > healthMaxUFWRules {
				rules = rules[:healthMaxUFWRules]
				exp.UFWRulesTruncated = true
			}
			exp.UFWRules = rules
		}
	}

	if ssBin, err := env.LookPath("ss"); err == nil {
		out, err := env.Run(ctx, ssBin, "-H", "-lntp")
		if err != nil {
			recordErr("listeners", err)
			return nil
		}
		if len(out) > healthMaxOutputBytes {
			out = out[:healthMaxOutputBytes]
			exp.ListenersTruncated = true
		}
		listeners := parseHealthNonLoopbackTCPListeners(out)
		if len(listeners) > healthMaxListeners {
			listeners = listeners[:healthMaxListeners]
			exp.ListenersTruncated = true
		}
		exp.ListenersChecked = true
		exp.Listeners = listeners
		return parseAllSSTCPListeners(out)
	}
	if netstatBin, err := env.LookPath("netstat"); err == nil {
		out, err := env.Run(ctx, netstatBin, "-lntp")
		if err != nil {
			recordErr("listeners", err)
			return nil
		}
		if len(out) > healthMaxOutputBytes {
			out = out[:healthMaxOutputBytes]
			exp.ListenersTruncated = true
		}
		listeners := parseNetstatTCPListeners(out)
		if len(listeners) > healthMaxListeners {
			listeners = listeners[:healthMaxListeners]
			exp.ListenersTruncated = true
		}
		exp.ListenersChecked = true
		exp.Listeners = listeners
		return parseAllNetstatTCPListeners(out)
	}
	recordErr("listeners", errors.New("未找到 ss 或 netstat 命令"))
	return nil
}

func collectSystemFacts(ctx context.Context, env healthEnv, facts *shared.HealthFacts, recordErr func(string, error)) {
	sys := &shared.HealthSystemFacts{}
	facts.System = sys

	if facts.InitSystem == "systemd" {
		tdBin, err := env.LookPath("timedatectl")
		if err != nil {
			recordErr("time_sync", fmt.Errorf("未找到 timedatectl 命令: %w", err))
			return
		}
		out, err := env.Run(ctx, tdBin, "status")
		if err != nil {
			recordErr("time_sync", err)
			return
		}
		synced, ntpSvc, detail := parseTimedatectl(out)
		sys.TimeSyncMethod = "timedatectl"
		sys.TimeSynchronized = synced
		sys.NTPService = ntpSvc
		sys.TimeDetail = detail
		if synced == nil {
			recordErr("time_sync", errors.New("无法从 timedatectl 输出中解析时间同步状态"))
		}
		return
	}

	// OpenRC / Alpine (or non-systemd): check chronyd and ntpd services + running processes.
	var activeSvc string
	var rcChecked bool
	var rcUnexpectedErr error
	if rcBin, err := env.LookPath("rc-service"); err == nil {
		for _, svc := range []string{"chronyd", "ntpd"} {
			out, runErr := env.Run(ctx, rcBin, svc, "status")
			running, known := parseOpenRCServiceStatus(out, runErr)
			if known {
				rcChecked = true
				if running {
					activeSvc = svc
					break
				}
			} else if runErr != nil && rcUnexpectedErr == nil {
				rcUnexpectedErr = runErr
			}
		}
	}

	if activeSvc != "" {
		ok := true
		sys.TimeSyncMethod = "openrc"
		sys.TimeSynchronized = &ok
		sys.NTPService = activeSvc
		sys.TimeDetail = fmt.Sprintf("OpenRC 服务 %s 运行中", activeSvc)
		return
	}

	procs, procErr := env.RunningProcesses()
	if procErr == nil {
		for _, proc := range procs {
			switch proc {
			case "chronyd", "ntpd", "openntpd", "systemd-timesyncd":
				ok := true
				sys.TimeSyncMethod = "process"
				sys.TimeSynchronized = &ok
				sys.NTPService = proc
				sys.TimeDetail = fmt.Sprintf("时间同步进程 %s 运行中", proc)
				return
			}
		}
		no := false
		if rcChecked {
			sys.TimeSyncMethod = "openrc"
			sys.TimeDetail = "未检测到运行中的 chronyd 或 ntpd 服务"
		} else {
			sys.TimeSyncMethod = "process"
			sys.TimeDetail = "未检测到运行中的 chronyd 或 ntpd 进程"
		}
		sys.TimeSynchronized = &no
		sys.NTPService = "inactive"
		return
	}

	if rcChecked {
		no := false
		sys.TimeSyncMethod = "openrc"
		sys.TimeSynchronized = &no
		sys.NTPService = "inactive"
		sys.TimeDetail = "chronyd 与 ntpd 均未运行"
		return
	}
	if rcUnexpectedErr != nil {
		recordErr("time_sync", rcUnexpectedErr)
		return
	}
	recordErr("time_sync", procErr)
}

// parseOSRelease extracts OS family/ID/version/pretty name from /etc/os-release.
func parseOSRelease(content string) (family, id, version, pretty string) {
	var idLike string
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		v = strings.Trim(v, `"'`)
		switch k {
		case "ID":
			id = strings.ToLower(shared.SanitizeHealthField(v, 32))
		case "ID_LIKE":
			idLike = strings.ToLower(shared.SanitizeHealthField(v, 64))
		case "VERSION_ID":
			version = shared.SanitizeHealthField(v, 32)
		case "PRETTY_NAME":
			pretty = shared.SanitizeHealthField(v, 96)
		}
	}
	switch {
	case id == "ubuntu" || id == "debian" || id == "alpine":
		family = id
	case strings.Contains(idLike, "debian") || strings.Contains(idLike, "ubuntu"):
		family = "debian"
	case strings.Contains(idLike, "alpine"):
		family = "alpine"
	default:
		family = id
	}
	return family, id, version, pretty
}

// parseSSHDTest extracts relevant lowercased key/value pairs from `sshd -T`.
// Because stderr is merged with stdout, warning lines (such as deprecated option
// notices) are ignored by requiring both an allowlisted key and an exact
// two-field "key value" line shape (none of the allowlisted directives carry
// spaces in their sshd -T value).
func parseSSHDTest(out string) map[string]string {
	res := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		key := strings.ToLower(fields[0])
		if !sshdRelevantKeys[key] {
			continue
		}
		val := shared.SanitizeHealthField(fields[1], 1024)
		if val == "" {
			continue
		}
		if _, exists := res[key]; !exists {
			res[key] = strings.ToLower(val)
		}
	}
	return res
}

// parsePasswd parses /etc/passwd into sanitized HealthPasswdUser entries.
// IsRoot is recorded against the exact raw username ("root") before control
// characters or whitespace are stripped, so forged UID 0 usernames such as
// "root " or "root\x07" are never mistaken for the real root account.
func parsePasswd(content string) ([]shared.HealthPasswdUser, bool) {
	var all []shared.HealthPasswdUser
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) < 7 {
			continue
		}
		rawName := fields[0]
		uid, err := strconv.Atoi(strings.TrimSpace(fields[2]))
		if err != nil || uid < 0 {
			continue
		}
		name := shared.SanitizeHealthField(rawName, healthMaxNameRunes)
		if name == "" {
			name = "(empty)"
		}
		shell := shared.SanitizeHealthField(fields[6], healthMaxShellRunes)
		all = append(all, shared.HealthPasswdUser{
			Name:   name,
			UID:    uid,
			Shell:  shell,
			IsRoot: rawName == "root",
		})
	}
	if len(all) <= healthMaxPasswdUsers {
		return all, false
	}
	// If /etc/passwd is unusually huge, prioritize UID 0 and login-shell users
	// so security-relevant accounts are never dropped by truncation.
	out := make([]shared.HealthPasswdUser, 0, healthMaxPasswdUsers)
	rest := make([]shared.HealthPasswdUser, 0, len(all))
	for _, u := range all {
		if u.UID == 0 || isInteractiveShell(u.Shell) {
			if len(out) < healthMaxPasswdUsers {
				out = append(out, u)
			}
		} else {
			rest = append(rest, u)
		}
	}
	for _, u := range rest {
		if len(out) >= healthMaxPasswdUsers {
			break
		}
		out = append(out, u)
	}
	return out, true
}

func isInteractiveShell(shell string) bool {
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

// parseShadowEmptyPasswords inspects /etc/shadow and returns ONLY the sanitized
// usernames whose password field (field 2) is literally empty. Password hashes
// are never retained or returned.
func parseShadowEmptyPasswords(content string) []string {
	seen := map[string]bool{}
	var out []string
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) < 2 {
			continue
		}
		if fields[1] != "" {
			continue
		}
		name := shared.SanitizeHealthField(fields[0], healthMaxNameRunes)
		if name == "" {
			name = "(empty)"
		}
		if seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, name)
		if len(out) >= healthMaxEmptyShadow {
			break
		}
	}
	slices.Sort(out)
	return out
}

// parseSudoersContent parses one sudoers file (supporting backslash line
// continuations) and returns up to healthMaxSudoRules sanitized lines containing
// NOPASSWD: plus a boolean reporting whether additional matching rules existed.
func parseSudoersContent(filePath, content string) ([]shared.HealthSudoRule, bool) {
	cleanPath := shared.SanitizeHealthField(filePath, 128)
	rawLines := strings.Split(content, "\n")
	var logical []string
	var buf strings.Builder
	for _, raw := range rawLines {
		line := strings.TrimRight(raw, "\r")
		trimmed := strings.TrimSpace(line)
		if buf.Len() == 0 {
			if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "@") {
				continue
			}
		}
		if strings.HasSuffix(trimmed, `\`) {
			buf.WriteString(strings.TrimSuffix(trimmed, `\`))
			buf.WriteByte(' ')
			continue
		}
		buf.WriteString(trimmed)
		logical = append(logical, buf.String())
		buf.Reset()
	}
	if buf.Len() > 0 {
		logical = append(logical, buf.String())
	}

	var out []shared.HealthSudoRule
	truncated := false
	for _, line := range logical {
		// Strip trailing inline comments starting with '#' after whitespace.
		effective := stripSudoersInlineComment(line)
		if effective == "" {
			continue
		}
		if !sudoNoPasswdRe.MatchString(effective) {
			continue
		}
		sanitized := shared.SanitizeHealthField(effective, healthMaxSudoLineRunes)
		if sanitized == "" {
			continue
		}
		if len(out) >= healthMaxSudoRules {
			truncated = true
			break
		}
		out = append(out, shared.HealthSudoRule{
			File: cleanPath,
			Line: sanitized,
		})
	}
	return out, truncated
}

func stripSudoersInlineComment(line string) string {
	escaped := false
	for i := 0; i < len(line); i++ {
		if escaped {
			escaped = false
			continue
		}
		if line[i] == '\\' {
			escaped = true
			continue
		}
		if line[i] == '#' {
			return strings.TrimSpace(line[:i])
		}
	}
	return strings.TrimSpace(line)
}

// parseUFWStatusVerbose parses `ufw status verbose` output across Debian,
// Ubuntu, and Alpine. Each UFW rule row increments the 1-based RuleNumber
// matching `ufw status numbered`; expanded multi-port entries share their
// source RuleNumber. If an unrecognized non-empty table row prevents reliable
// numbering, subsequent rules omit RuleNumber (0) and unparsedCount is returned.
func parseUFWStatusVerbose(out string) (status, defIn, defOut, defRouted string, rules []shared.HealthUFWRule, unparsedCount int) {
	status = "unknown"
	inTable := false
	ruleNum := 0
	numberingReliable := true
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "Status:") {
			v := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(line, "Status:")))
			switch {
			case strings.HasPrefix(v, "active"):
				status = "active"
			case strings.HasPrefix(v, "inactive"):
				status = "inactive"
			}
			continue
		}
		if strings.HasPrefix(line, "Default:") {
			rest := strings.TrimSpace(strings.TrimPrefix(line, "Default:"))
			for _, part := range strings.Split(rest, ",") {
				part = strings.ToLower(strings.TrimSpace(part))
				fields := strings.Fields(part)
				if len(fields) < 2 {
					continue
				}
				policy := fields[0]
				dir := strings.Trim(fields[1], "()")
				switch dir {
				case "incoming":
					defIn = policy
				case "outgoing":
					defOut = policy
				case "routed":
					defRouted = policy
				}
			}
			continue
		}
		if strings.HasPrefix(line, "--") {
			inTable = true
			continue
		}
		if !inTable {
			continue
		}
		parsed, hasAction, affectsInbound := parseUFWVerboseRuleLine(line)
		if hasAction {
			ruleNum++
		} else {
			// A table row without a recognized UFW action means we cannot be sure
			// whether UFW counts it in `ufw status numbered`.
			numberingReliable = false
			unparsedCount++
			continue
		}
		if affectsInbound {
			unparsedCount++
		}
		if len(parsed) == 0 {
			continue
		}
		if numberingReliable {
			for i := range parsed {
				parsed[i].RuleNumber = ruleNum
			}
		}
		rules = append(rules, parsed...)
	}
	return status, defIn, defOut, defRouted, rules, unparsedCount
}

func parseUFWTargetAddr(tok string) (norm string, isV6 bool, ok bool) {
	s := strings.TrimSpace(tok)
	if s == "" {
		return "", false, false
	}
	if ip, err := netip.ParseAddr(s); err == nil {
		// Preserve original address family (including IPv4-mapped IPv6 such as
		// ::ffff:192.0.2.200) so single-IP and /128 rules produce consistent ToAddr/V6.
		return ip.String(), ip.Is6(), true
	}
	if pfx, err := netip.ParsePrefix(s); err == nil {
		masked := pfx.Masked()
		return masked.String(), masked.Addr().Is6(), true
	}
	return "", false, false
}

// parseUFWVerboseRuleLine parses one rule row from `ufw status verbose`,
// supporting optional destination IP/CIDR prefixes (e.g. "192.0.2.1 5432/tcp")
// and expanding comma-separated multi-port specs (e.g. "80,443/tcp") into
// individual HealthUFWRule records.
//
// It returns (parsedRules, hasAction, affectsInbound):
//   - hasAction is true whenever the row carries a recognized UFW action token
//     (ALLOW/DENY/REJECT/LIMIT), so callers can keep 1-based UFW numbering aligned.
//   - affectsInbound is true when a row with no parsed rules may still affect
//     incoming TCP evaluation (e.g. an unrecognized inbound target syntax).
func parseUFWVerboseRuleLine(line string) ([]shared.HealthUFWRule, bool, bool) {
	body := line
	if i := strings.Index(body, "#"); i >= 0 {
		body = strings.TrimSpace(body[:i])
	}
	fields := strings.Fields(body)
	actionAt := -1
	action := ""
	for i, f := range fields {
		if f == "ALLOW" || f == "DENY" || f == "REJECT" || f == "LIMIT" {
			action = f
			actionAt = i
			break
		}
	}
	if actionAt < 1 {
		return nil, false, true
	}
	toTokens := fields[:actionAt]
	rest := fields[actionAt+1:]
	direction := "IN"
	if len(rest) > 0 && (rest[0] == "IN" || rest[0] == "OUT" || rest[0] == "FWD") {
		direction = rest[0]
		rest = rest[1:]
	}
	inbound := direction == "" || direction == "IN"
	v6 := slices.Contains(toTokens, "(v6)") || slices.Contains(rest, "(v6)")
	toText := strings.Join(toTokens, " ")
	fromTokens := make([]string, 0, len(rest))
	for _, tok := range rest {
		if tok == "(v6)" || tok == "(log)" || tok == "(log-all)" {
			continue
		}
		fromTokens = append(fromTokens, tok)
	}
	fromText := strings.TrimSpace(strings.Join(fromTokens, " "))
	if fromText == "" {
		fromText = "Anywhere"
	}

	// Clean "(v6)" and capture interface qualifiers ("on eth0", "on lo") into
	// structured InInterface while keeping `toText` intact for display.
	specTokens := make([]string, 0, len(toTokens))
	inInterface := ""
	for i := 0; i < len(toTokens); i++ {
		if toTokens[i] == "(v6)" {
			continue
		}
		if toTokens[i] == "on" {
			if i+1 >= len(toTokens) || inInterface != "" {
				return nil, true, inbound
			}
			iface := shared.SanitizeHealthField(toTokens[i+1], 32)
			if iface == "" || iface == "(v6)" {
				return nil, true, inbound
			}
			inInterface = iface
			i++
			continue
		}
		specTokens = append(specTokens, toTokens[i])
	}
	if len(specTokens) == 0 {
		return nil, true, inbound
	}

	toAddr := ""
	if addr, addrV6, isAddr := parseUFWTargetAddr(specTokens[0]); isAddr {
		toAddr = addr
		if addrV6 {
			v6 = true
		}
		specTokens = specTokens[1:]
	}

	base := shared.HealthUFWRule{
		To:          shared.SanitizeHealthField(toText, 96),
		ToAddr:      toAddr,
		InInterface: inInterface,
		Action:      action,
		Direction:   direction,
		From:        shared.SanitizeHealthField(fromText, 96),
		V6:          v6,
	}

	if len(specTokens) == 0 {
		// Destination IP/CIDR with no port qualifier applies to all ports on that destination.
		base.AllPorts = true
		return []shared.HealthUFWRule{base}, true, false
	}

	spec := specTokens[0]
	if spec == "Anywhere" {
		base.AllPorts = true
		return []shared.HealthUFWRule{base}, true, false
	}
	if spec[0] < '0' || spec[0] > '9' {
		base.App = shared.SanitizeHealthField(strings.Join(specTokens, " "), 64)
		return []shared.HealthUFWRule{base}, true, false
	}

	// Handle e.g. "22/tcp", "8000:8010/tcp", "80,443/tcp", "3306".
	protos := []string{"tcp", "udp"}
	portPart := spec
	if i := strings.LastIndex(portPart, "/"); i >= 0 {
		proto := strings.ToLower(portPart[i+1:])
		switch proto {
		case "tcp", "udp":
			protos = []string{proto}
			portPart = portPart[:i]
		case "esp", "ah", "gre", "igmp", "ipv6", "icmp", "vrrp":
			// Non-TCP L3/L4 protocols do not open TCP listeners.
			return nil, true, false
		default:
			return nil, true, inbound
		}
	}

	var out []shared.HealthUFWRule
	anyInvalidSeg := false
	for _, seg := range strings.Split(portPart, ",") {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		fromStr, toStr, found := strings.Cut(seg, ":")
		if !found {
			toStr = fromStr
		}
		pf, err1 := strconv.Atoi(fromStr)
		pt, err2 := strconv.Atoi(toStr)
		if err1 != nil || err2 != nil || pf < 1 || pt < pf || pt > 65535 {
			anyInvalidSeg = true
			continue
		}
		rule := base
		rule.PortFrom = pf
		rule.PortTo = pt
		rule.Protos = slices.Clone(protos)
		out = append(out, rule)
	}
	if len(out) == 0 || anyInvalidSeg {
		return out, true, inbound
	}
	return out, true, false
}

func normalizeHealthListenerFamily(rawProto, addr string) (family, proto, normAddr string) {
	p := strings.ToLower(strings.TrimSpace(rawProto))
	a := strings.TrimSpace(addr)
	if a == "*" {
		return "dual", "tcp", "*"
	}
	if a == "::" {
		return "v6", "tcp6", "::"
	}
	if a == "0.0.0.0" {
		if p == "tcp6" {
			return "v6", "tcp6", "::"
		}
		return "v4", "tcp", "0.0.0.0"
	}
	if ip, err := netip.ParseAddr(a); err == nil {
		ip = ip.Unmap()
		if ip.Is6() {
			return "v6", "tcp6", ip.String()
		}
		return "v4", "tcp", ip.String()
	}
	if p == "tcp6" {
		return "v6", "tcp6", a
	}
	return "v4", "tcp", a
}

func sortHealthListeners(res []shared.IDSListenPort) {
	slices.SortFunc(res, func(a, b shared.IDSListenPort) int {
		if a.Port != b.Port {
			return a.Port - b.Port
		}
		if a.Proto != b.Proto {
			return strings.Compare(a.Proto, b.Proto)
		}
		return strings.Compare(a.Address, b.Address)
	})
}

// parseHealthNonLoopbackTCPListeners parses `ss -H -lntp` output for health
// checks, preserving distinct (proto, address family, bind address, port) tuples
// so dual-stack IPv4 + IPv6 listeners are evaluated independently against UFW.
func parseHealthNonLoopbackTCPListeners(out string) []shared.IDSListenPort {
	byKey := map[string]shared.IDSListenPort{}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 || fields[0] != "LISTEN" {
			continue
		}
		addr, port, ok := parseNonLoopbackAddressPort(fields[3])
		if !ok {
			continue
		}
		var proc string
		var pid int
		if len(fields) > 5 {
			if m := ssUserProcessRe.FindStringSubmatch(strings.Join(fields[5:], " ")); len(m) == 3 {
				proc = shared.SanitizeIDSField(m[1], idsMaxProcessRunes)
				pid, _ = strconv.Atoi(m[2])
			}
		}
		family, proto, normAddr := normalizeHealthListenerFamily("tcp", addr)
		key := fmt.Sprintf("%s|%s|%s|%d", proto, family, normAddr, port)
		cur, exists := byKey[key]
		if !exists {
			byKey[key] = shared.IDSListenPort{
				Proto:   proto,
				Address: normAddr,
				Port:    port,
				Process: proc,
				PID:     pid,
			}
			continue
		}
		if cur.Process == "" && proc != "" {
			cur.Process, cur.PID = proc, pid
			byKey[key] = cur
		}
	}
	res := make([]shared.IDSListenPort, 0, len(byKey))
	for _, item := range byKey {
		res = append(res, item)
	}
	sortHealthListeners(res)
	return res
}

// parseNetstatTCPListeners parses BusyBox / net-tools `netstat -lntp` output as
// a fallback when `ss` is absent (for example on minimal Alpine installations),
// preserving distinct (proto, address family, bind address, port) tuples.
func parseNetstatTCPListeners(out string) []shared.IDSListenPort {
	byKey := map[string]shared.IDSListenPort{}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		rawProto := strings.ToLower(fields[0])
		if rawProto != "tcp" && rawProto != "tcp6" {
			continue
		}
		if fields[5] != "LISTEN" {
			continue
		}
		addr, port, ok := parseNonLoopbackAddressPort(fields[3])
		if !ok {
			continue
		}
		var proc string
		var pid int
		if len(fields) >= 7 && fields[6] != "-" {
			pidStr, nameStr, found := strings.Cut(fields[6], "/")
			if found {
				pid, _ = strconv.Atoi(pidStr)
				proc = shared.SanitizeHealthField(strings.TrimSuffix(nameStr, ":"), idsMaxProcessRunes)
			}
		}
		family, proto, normAddr := normalizeHealthListenerFamily(rawProto, addr)
		key := fmt.Sprintf("%s|%s|%s|%d", proto, family, normAddr, port)
		cur, exists := byKey[key]
		if !exists {
			byKey[key] = shared.IDSListenPort{
				Proto:   proto,
				Address: normAddr,
				Port:    port,
				Process: proc,
				PID:     pid,
			}
			continue
		}
		if cur.Process == "" && proc != "" {
			cur.Process, cur.PID = proc, pid
			byKey[key] = cur
		}
	}
	res := make([]shared.IDSListenPort, 0, len(byKey))
	for _, item := range byKey {
		res = append(res, item)
	}
	sortHealthListeners(res)
	return res
}

// parseTimedatectl parses `timedatectl status` or `timedatectl show` output.
func parseTimedatectl(out string) (synced *bool, ntpService, detail string) {
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		// `timedatectl show` key=value format.
		if k, v, ok := strings.Cut(line, "="); ok && !strings.Contains(k, " ") {
			vLower := strings.ToLower(strings.TrimSpace(v))
			switch k {
			case "NTPSynchronized":
				if b, ok := parseYesNo(vLower); ok {
					synced = &b
				}
			case "NTP":
				if vLower == "yes" {
					ntpService = "active"
				} else if vLower == "no" {
					ntpService = "inactive"
				}
			}
			continue
		}
		// `timedatectl status` human-readable format.
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		kLower := strings.ToLower(strings.TrimSpace(k))
		vLower := strings.ToLower(strings.TrimSpace(v))
		switch kLower {
		case "system clock synchronized", "ntp synchronized":
			if b, ok := parseYesNo(vLower); ok {
				synced = &b
			}
		case "ntp service", "systemd-timesyncd.service active":
			ntpService = shared.SanitizeHealthField(vLower, 32)
		}
	}
	if synced != nil {
		state := "no"
		if *synced {
			state = "yes"
		}
		if ntpService != "" {
			detail = fmt.Sprintf("System clock synchronized: %s (NTP service: %s)", state, ntpService)
		} else {
			detail = fmt.Sprintf("System clock synchronized: %s", state)
		}
	}
	return synced, ntpService, detail
}

func parseYesNo(v string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "yes", "true", "1":
		return true, true
	case "no", "false", "0":
		return false, true
	default:
		return false, false
	}
}

// parseOpenRCServiceStatus interprets `rc-service <svc> status` output + error.
func parseOpenRCServiceStatus(out string, err error) (running bool, known bool) {
	lower := strings.ToLower(out)
	if err == nil {
		if strings.Contains(lower, "started") || strings.TrimSpace(out) == "" {
			return true, true
		}
		if strings.Contains(lower, "stopped") {
			return false, true
		}
		return true, true
	}
	// OpenRC exits 3 for stopped/inactive services and 1 when service does not exist.
	if strings.Contains(lower, "stopped") || strings.Contains(lower, "inactive") || strings.Contains(lower, "does not exist") || strings.Contains(lower, "crashed") {
		return false, true
	}
	if strings.Contains(lower, "started") {
		return true, true
	}
	return false, false
}

// trimHealthUpload ensures the JSON representation stays within maxBytes (256 KiB).
func trimHealthUpload(upload *shared.HealthScanUpload, maxBytes int) {
	if maxBytes <= 0 {
		maxBytes = shared.MaxHealthReportBytes
	}
	encodedLen := func() int {
		b, err := json.Marshal(upload)
		if err != nil {
			return 0
		}
		return len(b)
	}
	if encodedLen() <= maxBytes {
		return
	}
	if upload.Facts.Accounts != nil && len(upload.Facts.Accounts.Users) > 100 {
		kept := make([]shared.HealthPasswdUser, 0, 100)
		for _, u := range upload.Facts.Accounts.Users {
			if u.UID == 0 || isInteractiveShell(u.Shell) {
				kept = append(kept, u)
			}
		}
		if len(kept) > 100 {
			kept = kept[:100]
		}
		upload.Facts.Accounts.Users = kept
		upload.Facts.Accounts.PasswdTruncated = true
	}
	if encodedLen() <= maxBytes {
		return
	}
	if upload.Facts.Exposure != nil && len(upload.Facts.Exposure.UFWRules) > 100 {
		upload.Facts.Exposure.UFWRules = upload.Facts.Exposure.UFWRules[:100]
		upload.Facts.Exposure.UFWRulesTruncated = true
	}
	if encodedLen() <= maxBytes {
		return
	}
	if upload.Facts.Accounts != nil && len(upload.Facts.Accounts.SudoNoPasswd) > 30 {
		upload.Facts.Accounts.SudoNoPasswd = upload.Facts.Accounts.SudoNoPasswd[:30]
		upload.Facts.Accounts.SudoNoPasswdTruncated = true
	}
	if encodedLen() <= maxBytes {
		return
	}
	if upload.Facts.Exposure != nil && len(upload.Facts.Exposure.Listeners) > 64 {
		upload.Facts.Exposure.Listeners = upload.Facts.Exposure.Listeners[:64]
		upload.Facts.Exposure.ListenersTruncated = true
	}
	if encodedLen() <= maxBytes {
		return
	}
	if upload.Facts.Patches != nil && len(upload.Facts.Patches.Updates) > 0 {
		// First drop non-security updates, then retain only critical-candidate
		// security updates so the 256 KiB payload cap is respected without losing
		// high-severity packages.
		sec := make([]shared.HealthPackageUpdate, 0, len(upload.Facts.Patches.Updates))
		for _, u := range upload.Facts.Patches.Updates {
			if u.Security {
				sec = append(sec, u)
			}
		}
		if len(sec) < len(upload.Facts.Patches.Updates) {
			upload.Facts.Patches.Updates = sec
			upload.Facts.Patches.UpdatesTruncated = true
		}
		if encodedLen() > maxBytes {
			crit := make([]shared.HealthPackageUpdate, 0, 64)
			for _, u := range upload.Facts.Patches.Updates {
				if isPayloadCapPriorityPkg(u.Name) {
					crit = append(crit, u)
				}
			}
			upload.Facts.Patches.Updates = crit
			upload.Facts.Patches.UpdatesTruncated = true
		}
	}
	if encodedLen() <= maxBytes {
		return
	}
	if upload.Facts.SSH != nil && upload.Facts.SSH.Keys != nil && len(upload.Facts.SSH.Keys.Keys) > 100 {
		if upload.Facts.SSH.Keys.TotalKeys < len(upload.Facts.SSH.Keys.Keys) {
			upload.Facts.SSH.Keys.TotalKeys = len(upload.Facts.SSH.Keys.Keys)
		}
		upload.Facts.SSH.Keys.Keys = upload.Facts.SSH.Keys.Keys[:100]
		upload.Facts.SSH.Keys.Truncated = true
	}
	if encodedLen() <= maxBytes {
		return
	}
	// Phase B2-1 payload trimming order:
	//   1. Trim container mounts (setting MountsTruncated per container);
	//   2. Trim container count (setting ContainersTruncated);
	//   3. Trim unmanaged/unknown listener processes (setting ListenersTruncated).
	if upload.Facts.Docker != nil && len(upload.Facts.Docker.Containers) > 0 {
		// Step 1a: cap mounts per container to 10 (keeping sensitive mounts first).
		for i := range upload.Facts.Docker.Containers {
			c := &upload.Facts.Docker.Containers[i]
			if len(c.Mounts) > 10 {
				c.Mounts = trimContainerMountsKeepingSensitive(c.Mounts, 10)
				c.MountsTruncated = true
			}
		}
		if encodedLen() <= maxBytes {
			return
		}
		// Step 1b: drop mounts completely if still over cap.
		for i := range upload.Facts.Docker.Containers {
			c := &upload.Facts.Docker.Containers[i]
			if len(c.Mounts) > 0 {
				c.Mounts = nil
				c.MountsTruncated = true
			}
		}
		if encodedLen() <= maxBytes {
			return
		}
		// Step 2: trim container count until within cap (preserving TotalContainers).
		if upload.Facts.Docker.TotalContainers < len(upload.Facts.Docker.Containers) {
			upload.Facts.Docker.TotalContainers = len(upload.Facts.Docker.Containers)
		}
		for len(upload.Facts.Docker.Containers) > 0 && encodedLen() > maxBytes {
			next := len(upload.Facts.Docker.Containers) / 2
			upload.Facts.Docker.Containers = upload.Facts.Docker.Containers[:next]
			upload.Facts.Docker.ContainersTruncated = true
		}
		if encodedLen() <= maxBytes {
			return
		}
	}
	// Step 3: trim listener processes until within cap.
	if upload.Facts.Apps != nil && len(upload.Facts.Apps.Listeners) > 0 {
		for len(upload.Facts.Apps.Listeners) > 0 && encodedLen() > maxBytes {
			next := len(upload.Facts.Apps.Listeners) / 2
			upload.Facts.Apps.Listeners = upload.Facts.Apps.Listeners[:next]
			upload.Facts.Apps.ListenersTruncated = true
		}
	}
	// Step 4: trim Docker firewall DNAT / DOCKER-USER rules if still over cap
	// (always setting truncation markers so the panel treats coverage as uncertain).
	if upload.Facts.Docker != nil && upload.Facts.Docker.Firewall != nil {
		fw := upload.Facts.Docker.Firewall
		for len(fw.DNAT) > 0 && encodedLen() > maxBytes {
			next := len(fw.DNAT) / 2
			fw.DNAT = fw.DNAT[:next]
			fw.DNATTruncated = true
		}
		for len(fw.DockerUserRules) > 0 && encodedLen() > maxBytes {
			next := len(fw.DockerUserRules) / 2
			fw.DockerUserRules = fw.DockerUserRules[:next]
			fw.DockerUserTruncated = true
		}
	}
}

func trimContainerMountsKeepingSensitive(mounts []shared.HealthDockerMount, limit int) []shared.HealthDockerMount {
	if len(mounts) <= limit {
		return mounts
	}
	isImportant := func(m shared.HealthDockerMount) bool {
		src := filepath.Clean(m.Source)
		dst := filepath.Clean(m.Destination)
		if strings.HasSuffix(src, "/docker.sock") || strings.HasSuffix(dst, "/docker.sock") {
			return true
		}
		if m.RW && (src == "/" || src == "/etc" || src == "/root") {
			return true
		}
		return false
	}
	out := make([]shared.HealthDockerMount, 0, limit)
	rest := make([]shared.HealthDockerMount, 0, len(mounts))
	for _, m := range mounts {
		if isImportant(m) {
			if len(out) < limit {
				out = append(out, m)
			}
		} else {
			rest = append(rest, m)
		}
	}
	for _, m := range rest {
		if len(out) >= limit {
			break
		}
		out = append(out, m)
	}
	return out
}

// Keep unused import check happy if netip isn't referenced directly.
var _ = netip.Addr{}
var _ = os.ErrNotExist

type healthUploadRejection int

const (
	healthUploadRetry healthUploadRejection = iota
	healthUploadDrop
	healthUploadReportFailed
)

// classifyHealthUploadError decides what the worker should do when POST
// /agent/health fails:
//   - 409 (fencing token mismatch) or 410 (credential revoked): drop local
//     pending job without reporting failure.
//   - Other non-retryable 4xx (excluding 401/408/429): convert the pending job
//     into a failed AgentReport for /agent/report so the panel marks the
//     health.scan task failed instead of reclaiming and rescanning every 5 min.
//   - 401/408/429, 5xx, or transport errors: keep pending and retry later.
func classifyHealthUploadError(upload shared.HealthScanUpload, err error) (healthUploadRejection, shared.AgentReport) {
	var refused *serverStatusError
	if !errors.As(err, &refused) {
		return healthUploadRetry, shared.AgentReport{}
	}
	if refused.Status < 400 || refused.Status >= 500 || refused.Status == 401 || refused.Status == 408 || refused.Status == 429 {
		return healthUploadRetry, shared.AgentReport{}
	}
	if refused.Status == 409 || refused.Status == 410 {
		return healthUploadDrop, shared.AgentReport{}
	}
	panelMsg := extractPanelErrorMessage(refused.Body)
	jobErr := fmt.Sprintf("体检结果上报被拒绝：HTTP %d", refused.Status)
	if panelMsg != "" {
		jobErr += " " + panelMsg
	}
	return healthUploadReportFailed, shared.AgentReport{
		JobID:        upload.JobID,
		JobKind:      "health.scan",
		JobStatus:    "failed",
		JobError:     jobErr,
		FencingToken: upload.FencingToken,
	}
}

func extractPanelErrorMessage(body string) string {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" {
		return ""
	}
	var payload struct {
		Error string `json:"error"`
	}
	if json.Unmarshal([]byte(trimmed), &payload) == nil && strings.TrimSpace(payload.Error) != "" {
		return shared.SanitizeHealthField(payload.Error, healthMaxErrorRunes)
	}
	return shared.SanitizeHealthField(trimmed, healthMaxErrorRunes)
}

// deliverHealthUpload posts a completed health.scan upload to POST /agent/health
// and updates pendingJobPath on success, drop (409/410), or rejection (other 4xx).
func deliverHealthUpload(
	upload shared.HealthScanUpload,
	post func(shared.HealthScanUpload) error,
	reportFailed func(shared.AgentReport) bool,
	clearPending func() error,
	persistFailed func(shared.AgentReport) error,
) bool {
	if err := post(upload); err != nil {
		action, failedReport := classifyHealthUploadError(upload, err)
		switch action {
		case healthUploadDrop:
			_ = clearPending()
			return true
		case healthUploadReportFailed:
			if perr := persistFailed(failedReport); perr != nil {
				return false
			}
			if reportFailed != nil {
				return reportFailed(failedReport)
			}
			return true
		default:
			return false
		}
	}
	if err := clearPending(); err != nil && !os.IsNotExist(err) {
		return false
	}
	return true
}
