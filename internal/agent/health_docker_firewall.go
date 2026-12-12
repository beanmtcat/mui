package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"mui/internal/shared"
)

const (
	dockerDaemonDefaultConfigPath = "/etc/docker/daemon.json"
	dockerDaemonJSONMaxBytes      = 256 << 10 // 256 KiB
	dockerIPTablesTimeout         = 10 * time.Second
	dockerIPTablesMaxOutputBytes  = 1 << 20 // 1 MiB
	dockerIPTablesVersionMaxBytes = 4096
	dockerFirewallBackendMaxRunes = 32
	dockerMaxDNATRules            = 512
	dockerMaxUserRules            = 128
	dockerUserRawMaxRunes         = 300
)

// collectDockerFirewallFacts collects read-only Docker daemon firewall settings
// (cmdline + daemon.json) and live iptables/ip6tables nat DOCKER + filter
// DOCKER-USER rules so the panel can verify whether published ports actually
// bypass UFW. Only *-save read-only commands are ever executed.
func collectDockerFirewallFacts(ctx context.Context, env healthEnv, df *shared.HealthDockerFacts) {
	fw := &shared.HealthDockerFirewallFacts{
		Checked: true,
	}
	df.Firewall = fw

	recordErr := func(key, msg string) {
		cleanKey := shared.SanitizeHealthField(key, 32)
		cleanMsg := shared.SanitizeHealthField(msg, healthMaxErrorRunes)
		if cleanKey == "" || cleanMsg == "" {
			return
		}
		if fw.Errors == nil {
			fw.Errors = map[string]string{}
		}
		fw.Errors[cleanKey] = cleanMsg
	}

	// 1. Inspect dockerd /proc/<pid>/cmdline first because --config-file overrides daemon.json.
	daemonConfigPath, configPathInvalid := collectDockerdCmdlineFlags(env, fw, recordErr)

	// 2. Read daemon.json (up to 256 KiB, parsing ONLY iptables/ip6tables/userland-proxy).
	if !configPathInvalid {
		collectDockerDaemonJSON(env, daemonConfigPath, fw, recordErr)
	}

	// 3. Read-only iptables-save / ip6tables-save inspection for nat and filter tables.
	collectIPTablesFamily(ctx, env, false, "iptables-save", fw, recordErr)
	collectIPTablesFamily(ctx, env, true, "ip6tables-save", fw, recordErr)
}

func collectDockerdCmdlineFlags(env healthEnv, fw *shared.HealthDockerFirewallFacts, recordErr func(string, string)) (configPath string, invalidPath bool) {
	configPath = dockerDaemonDefaultConfigPath
	pids, err := env.ListProcPIDs()
	if err != nil {
		return configPath, false
	}
	// Sort PIDs numerically so the lowest (parent) dockerd PID is picked deterministically.
	slices.SortFunc(pids, func(a, b string) int {
		na, ea := strconv.Atoi(a)
		nb, eb := strconv.Atoi(b)
		if ea == nil && eb == nil && na != nb {
			return na - nb
		}
		return strings.Compare(a, b)
	})

	for _, pid := range pids {
		commRaw, err := env.ReadFile(filepath.Join("/proc", pid, "comm"))
		if err != nil {
			continue
		}
		if strings.TrimSpace(string(commRaw)) != "dockerd" {
			continue
		}
		cmdRaw, err := env.ReadFile(filepath.Join("/proc", pid, "cmdline"))
		if err != nil {
			recordErr("cmdline", "读取 dockerd 启动参数失败")
			return configPath, false
		}
		args := splitProcCmdline(cmdRaw)
		cfgPath, cfgInvalid := parseDockerdCmdlineArgs(args, fw)
		if cfgInvalid {
			recordErr("daemon_json", "dockerd --config-file 路径无效，必须为绝对路径")
			return "", true
		}
		if cfgPath != "" {
			configPath = cfgPath
		}
		return configPath, false
	}
	return configPath, false
}

func splitProcCmdline(raw []byte) []string {
	if len(raw) == 0 {
		return nil
	}
	parts := strings.Split(string(raw), "\x00")
	// Trim trailing empty slots produced by NUL termination.
	for len(parts) > 0 && parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	return parts
}

func parseBoolFlagVal(s string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "true", "1":
		return true, true
	case "false", "0":
		return false, true
	default:
		return false, false
	}
}

// parseDockerdCmdlineArgs extracts ONLY --iptables, --ip6tables,
// --userland-proxy, --firewall-backend, and --config-file from dockerd argv.
// All other flags and values are strictly ignored and never retained.
func parseDockerdCmdlineArgs(args []string, fw *shared.HealthDockerFirewallFacts) (configPath string, invalidConfigPath bool) {
	if len(args) <= 1 {
		return "", false
	}
	setBoolFlag := func(flagName string, val bool) {
		v := val
		switch flagName {
		case "--iptables":
			fw.CmdlineIPTables = &v
		case "--ip6tables":
			fw.CmdlineIP6Tables = &v
		case "--userland-proxy":
			fw.CmdlineUserlandProxy = &v
		}
	}

	for i := 1; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		name, eqVal, hasEq := strings.Cut(arg, "=")
		switch name {
		case "--iptables", "--ip6tables", "--userland-proxy":
			if hasEq {
				if b, ok := parseBoolFlagVal(eqVal); ok {
					setBoolFlag(name, b)
				}
			} else if i+1 < len(args) {
				if b, ok := parseBoolFlagVal(args[i+1]); ok {
					setBoolFlag(name, b)
					i++
				} else {
					setBoolFlag(name, true)
				}
			} else {
				setBoolFlag(name, true)
			}
		case "--firewall-backend":
			rawVal := ""
			if hasEq {
				rawVal = eqVal
			} else if i+1 < len(args) {
				rawVal = args[i+1]
				i++
			}
			fw.CmdlineFirewallBackend = normalizeDockerFirewallBackend(rawVal)
		case "--config-file":
			rawPath := ""
			if hasEq {
				rawPath = eqVal
			} else if i+1 < len(args) {
				rawPath = args[i+1]
				i++
			}
			rawPath = strings.TrimSpace(rawPath)
			if rawPath == "" || !filepath.IsAbs(rawPath) || strings.ContainsAny(rawPath, "\r\n\x00") {
				invalidConfigPath = true
				configPath = ""
			} else {
				invalidConfigPath = false
				configPath = filepath.Clean(rawPath)
			}
		}
	}
	return configPath, invalidConfigPath
}

func normalizeDockerFirewallBackend(raw string) string {
	return strings.ToLower(shared.SanitizeHealthField(raw, dockerFirewallBackendMaxRunes))
}

func collectDockerDaemonJSON(env healthEnv, path string, fw *shared.HealthDockerFirewallFacts, recordErr func(string, string)) {
	raw, err := env.ReadRegularFileLimit(path, dockerDaemonJSONMaxBytes+1)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) || os.IsNotExist(err) {
			// Missing daemon.json means Docker uses default settings.
			fw.DaemonConfigRead = true
			return
		}
		if errors.Is(err, fs.ErrPermission) || os.IsPermission(err) {
			recordErr("daemon_json", "读取 daemon.json 权限不足")
			return
		}
		if errors.Is(err, os.ErrInvalid) {
			recordErr("daemon_json", "daemon.json 不是普通文件")
			return
		}
		recordErr("daemon_json", "读取 daemon.json 失败")
		return
	}
	if len(raw) > dockerDaemonJSONMaxBytes {
		recordErr("daemon_json", "daemon.json 超过 256 KiB 上限")
		return
	}

	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		// Never include err.Error() or file content in the reported error string.
		recordErr("daemon_json", "daemon.json JSON 格式无效")
		return
	}

	parseOptBool := func(key string) (*bool, bool) {
		valRaw, exists := obj[key]
		if !exists {
			return nil, true
		}
		trimmed := strings.TrimSpace(string(valRaw))
		if trimmed == "" || trimmed == "null" {
			return nil, true
		}
		var b bool
		if err := json.Unmarshal(valRaw, &b); err != nil {
			recordErr("daemon_json", "daemon.json 中 "+key+" 字段类型无效")
			return nil, false
		}
		return &b, true
	}

	ipt, ok1 := parseOptBool("iptables")
	ip6t, ok2 := parseOptBool("ip6tables")
	up, ok3 := parseOptBool("userland-proxy")
	if !ok1 || !ok2 || !ok3 {
		return
	}
	fw.IPTables = ipt
	fw.IP6Tables = ip6t
	fw.UserlandProxy = up
	if fbRaw, exists := obj["firewall-backend"]; exists {
		trimmed := strings.TrimSpace(string(fbRaw))
		if trimmed != "" && trimmed != "null" {
			var fb string
			if err := json.Unmarshal(fbRaw, &fb); err != nil {
				// Non-string firewall-backend: ignore value and record error without dropping valid boolean keys.
				recordErr("daemon_json", "daemon.json 中 firewall-backend 字段类型无效")
			} else {
				fw.FirewallBackend = normalizeDockerFirewallBackend(fb)
			}
		}
	}
	fw.DaemonConfigRead = true
}

func parseIPTablesVariant(out string) string {
	low := strings.ToLower(out)
	switch {
	case strings.Contains(low, "(nf_tables)"):
		return "nf_tables"
	case strings.Contains(low, "(legacy)"):
		return "legacy"
	default:
		return ""
	}
}

func hasIPTablesLegacyTablesWarning(out string) bool {
	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(rawLine)
		if !strings.HasPrefix(line, "#") {
			continue
		}
		if strings.Contains(strings.ToLower(line), "legacy tables present") {
			return true
		}
	}
	return false
}

func collectIPTablesFamily(
	ctx context.Context,
	env healthEnv,
	v6 bool,
	binName string,
	fw *shared.HealthDockerFirewallFacts,
	recordErr func(string, string),
) {
	natKey, filterKey := "nat4", "filter4"
	if v6 {
		natKey, filterKey = "nat6", "filter6"
	}
	binPath, err := env.LookPath(binName)
	if err != nil {
		msg := "未安装 " + binName + "，无法确认"
		recordErr(natKey, msg)
		recordErr(filterKey, msg)
		return
	}

	// 0. Detect backend variant (nf_tables / legacy) via read-only `*-save --version`.
	if verOut, _, verErr := env.RunWithLimit(ctx, dockerIPTablesTimeout, dockerIPTablesVersionMaxBytes, nil, binPath, "--version"); verErr == nil {
		variant := parseIPTablesVariant(verOut)
		if v6 {
			fw.IPTablesVariant6 = variant
		} else {
			fw.IPTablesVariant4 = variant
		}
	}

	markLegacyWarning := func(out string) {
		if !hasIPTablesLegacyTablesWarning(out) {
			return
		}
		if v6 {
			fw.LegacyTablesPresent6 = true
		} else {
			fw.LegacyTablesPresent4 = true
		}
	}

	// 1. nat table: extract -A DOCKER ... -j DNAT rules.
	natOut, natTrunc, natErr := env.RunWithLimit(ctx, dockerIPTablesTimeout, dockerIPTablesMaxOutputBytes, nil, binPath, "-t", "nat")
	markLegacyWarning(natOut)
	if natErr != nil {
		recordErr(natKey, natErr.Error())
	} else {
		if v6 {
			fw.NATChecked6 = true
		} else {
			fw.NATChecked4 = true
		}
		if natTrunc {
			fw.DNATTruncated = true
			if len(natOut) > dockerIPTablesMaxOutputBytes {
				natOut = natOut[:dockerIPTablesMaxOutputBytes]
			}
			natOut = trimIncompleteTrailingLine(natOut)
		}
		rules, capped := parseIPTablesSaveDockerDNAT(natOut, v6, dockerMaxDNATRules-len(fw.DNAT))
		fw.DNAT = append(fw.DNAT, rules...)
		if capped {
			fw.DNATTruncated = true
		}
	}

	// 2. filter table: extract -A DOCKER-USER rules.
	filterOut, filterTrunc, filterErr := env.RunWithLimit(ctx, dockerIPTablesTimeout, dockerIPTablesMaxOutputBytes, nil, binPath, "-t", "filter")
	markLegacyWarning(filterOut)
	if filterErr != nil {
		recordErr(filterKey, filterErr.Error())
	} else {
		if v6 {
			fw.DockerUserChecked6 = true
		} else {
			fw.DockerUserChecked4 = true
		}
		if filterTrunc {
			fw.DockerUserTruncated = true
			if len(filterOut) > dockerIPTablesMaxOutputBytes {
				filterOut = filterOut[:dockerIPTablesMaxOutputBytes]
			}
			filterOut = trimIncompleteTrailingLine(filterOut)
		}
		rules, capped := parseIPTablesSaveDockerUser(filterOut, v6, dockerMaxUserRules-len(fw.DockerUserRules))
		fw.DockerUserRules = append(fw.DockerUserRules, rules...)
		if capped {
			fw.DockerUserTruncated = true
		}
	}
}

func trimIncompleteTrailingLine(s string) string {
	idx := strings.LastIndexByte(s, '\n')
	if idx < 0 {
		return ""
	}
	return s[:idx+1]
}

// splitIPTablesRuleTokens splits one iptables-save rule line into tokens while
// preserving quoted strings (e.g. --comment "allow http") so tokens inside
// comments cannot be mistaken for iptables flags or targets.
func splitIPTablesRuleTokens(line string) []string {
	var tokens []string
	var cur strings.Builder
	inQuote := byte(0)
	escaped := false
	hasToken := false

	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			hasToken = true
			continue
		}
		if c == '\\' && inQuote != '\'' {
			escaped = true
			hasToken = true
			continue
		}
		if inQuote != 0 {
			if c == inQuote {
				inQuote = 0
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		if c == '"' || c == '\'' {
			inQuote = c
			hasToken = true
			continue
		}
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			if hasToken {
				tokens = append(tokens, cur.String())
				cur.Reset()
				hasToken = false
			}
			continue
		}
		cur.WriteByte(c)
		hasToken = true
	}
	if hasToken {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

// parseIPTablesSaveDockerDNAT parses `iptables-save -t nat` (or ip6tables-save)
// output and returns up to limit DNAT rules in the DOCKER chain.
func parseIPTablesSaveDockerDNAT(out string, v6 bool, limit int) ([]shared.HealthDockerDNAT, bool) {
	if limit < 0 {
		limit = 0
	}
	var rules []shared.HealthDockerDNAT
	capped := false
	curTable := ""

	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ":") {
			continue
		}
		if strings.HasPrefix(line, "*") {
			curTable = strings.ToLower(strings.TrimSpace(line[1:]))
			continue
		}
		if strings.EqualFold(line, "COMMIT") {
			curTable = ""
			continue
		}
		if curTable != "" && curTable != "nat" {
			continue
		}
		tokens := splitIPTablesRuleTokens(line)
		if len(tokens) < 4 || tokens[0] != "-A" || tokens[1] != "DOCKER" {
			continue
		}

		dnat, ok := parseDockerDNATRuleTokens(tokens[2:], v6)
		if !ok {
			continue
		}
		if len(rules) >= limit {
			capped = true
			break
		}
		rules = append(rules, dnat)
	}
	return rules, capped
}

func parseDockerDNATRuleTokens(tokens []string, v6 bool) (shared.HealthDockerDNAT, bool) {
	var out shared.HealthDockerDNAT
	out.V6 = v6
	target := ""
	negated := false

	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		if tok == "!" {
			negated = true
			continue
		}
		switch tok {
		case "-j", "--jump":
			if i+1 < len(tokens) {
				target = tokens[i+1]
				i++
			}
			negated = false
		case "-p", "--protocol":
			if i+1 < len(tokens) {
				if !negated {
					out.Proto = strings.ToLower(shared.SanitizeHealthField(tokens[i+1], 16))
				}
				i++
			}
			negated = false
		case "-d", "--destination":
			if i+1 < len(tokens) {
				if !negated {
					out.HostIP = normalizeIPTablesHostAddr(tokens[i+1], v6)
				}
				i++
			}
			negated = false
		case "--dport", "--destination-port":
			if i+1 < len(tokens) {
				if !negated {
					if port, err := strconv.Atoi(strings.TrimSpace(tokens[i+1])); err == nil && port >= 1 && port <= 65535 {
						out.HostPort = port
					}
				}
				i++
			}
			negated = false
		case "--to-destination":
			if i+1 < len(tokens) {
				out.ToAddr, out.ToPort = parseDNATDestination(tokens[i+1])
				i++
			}
			negated = false
		case "-i", "--in-interface":
			if i+1 < len(tokens) {
				if negated {
					out.InIfaceNegated = shared.SanitizeHealthField(tokens[i+1], 32)
				}
				i++
			}
			negated = false
		default:
			negated = false
		}
	}

	if target != "DNAT" || out.HostPort <= 0 {
		return shared.HealthDockerDNAT{}, false
	}
	return out, true
}

func normalizeIPTablesHostAddr(raw string, v6 bool) string {
	s := shared.SanitizeHealthField(raw, 64)
	if s == "" {
		return ""
	}
	if pfx, err := netip.ParsePrefix(s); err == nil {
		if pfx.Bits() == 0 {
			return ""
		}
		if (!v6 && pfx.Addr().Is4() && pfx.Bits() == 32) || (v6 && pfx.Addr().Is6() && pfx.Bits() == 128) {
			addr := pfx.Addr().String()
			if addr == "0.0.0.0" || addr == "::" {
				return ""
			}
			return addr
		}
		return pfx.String()
	}
	if ip, err := netip.ParseAddr(s); err == nil {
		addr := ip.String()
		if addr == "0.0.0.0" || addr == "::" {
			return ""
		}
		return addr
	}
	return s
}

func parseDNATDestination(raw string) (addr string, port int) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", 0
	}
	if host, portStr, err := net.SplitHostPort(s); err == nil {
		addr = shared.SanitizeHealthField(host, 64)
		if p, perr := strconv.Atoi(strings.TrimSpace(portStr)); perr == nil && p >= 1 && p <= 65535 {
			port = p
		}
		return addr, port
	}
	// Destination without explicit port (e.g. IP only).
	s = strings.TrimPrefix(strings.TrimSuffix(s, "]"), "[")
	return shared.SanitizeHealthField(s, 64), 0
}

// parseIPTablesSaveDockerUser parses `iptables-save -t filter` (or ip6tables-save)
// output and returns up to limit rules in the DOCKER-USER chain.
func parseIPTablesSaveDockerUser(out string, v6 bool, limit int) ([]shared.HealthDockerUserRule, bool) {
	if limit < 0 {
		limit = 0
	}
	var rules []shared.HealthDockerUserRule
	capped := false
	curTable := ""

	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ":") {
			continue
		}
		if strings.HasPrefix(line, "*") {
			curTable = strings.ToLower(strings.TrimSpace(line[1:]))
			continue
		}
		if strings.EqualFold(line, "COMMIT") {
			curTable = ""
			continue
		}
		if curTable != "" && curTable != "filter" {
			continue
		}
		tokens := splitIPTablesRuleTokens(line)
		if len(tokens) < 3 || tokens[0] != "-A" || tokens[1] != "DOCKER-USER" {
			continue
		}
		if len(rules) >= limit {
			capped = true
			break
		}
		rules = append(rules, parseDockerUserRuleTokens(line, tokens[2:], v6))
	}
	return rules, capped
}

func parseDockerUserRuleTokens(rawLine string, tokens []string, v6 bool) shared.HealthDockerUserRule {
	out := shared.HealthDockerUserRule{
		V6:  v6,
		Raw: shared.SanitizeHealthField(rawLine, dockerUserRawMaxRunes),
	}
	negated := false
	prefixNeg := func(val string, maxRunes int) string {
		clean := shared.SanitizeHealthField(val, maxRunes)
		if clean == "" {
			return ""
		}
		if negated {
			return shared.SanitizeHealthField("!"+clean, maxRunes)
		}
		return clean
	}

	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		if tok == "!" {
			negated = true
			continue
		}
		switch tok {
		case "-j", "--jump", "-g", "--goto":
			if i+1 < len(tokens) {
				out.Target = shared.SanitizeHealthField(tokens[i+1], 64)
				i++
			}
			negated = false
		case "-i", "--in-interface":
			if i+1 < len(tokens) {
				out.InIface = prefixNeg(tokens[i+1], 32)
				i++
			}
			negated = false
		case "-s", "--source":
			if i+1 < len(tokens) {
				out.Source = prefixNeg(tokens[i+1], 64)
				i++
			}
			negated = false
		case "-p", "--protocol":
			if i+1 < len(tokens) {
				out.Proto = strings.ToLower(prefixNeg(tokens[i+1], 16))
				i++
			}
			negated = false
		case "--dport", "--destination-port", "--dports", "--destination-ports":
			if i+1 < len(tokens) {
				out.DPort = prefixNeg(tokens[i+1], 64)
				i++
			}
			negated = false
		default:
			negated = false
		}
	}
	return out
}
