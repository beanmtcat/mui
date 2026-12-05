package agent

import (
	"encoding/json"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"mui/internal/shared"
)

const (
	idsMaxUserRunes    = 64
	idsMaxMethodRunes  = 32
	idsMaxProcessRunes = 64
)

var (
	ssUserProcessRe = regexp.MustCompile(`\("([^"]+)",pid=([0-9]+),fd=[0-9]+\)`)
	sshdTagRe       = regexp.MustCompile(`(?:^|\s)sshd(?:-session)?(?:\[[0-9]+\])?:\s*`)
)

// extractRightmostFromIPPort searches msg from right to left for the last
// " from <valid-IP> port <valid-port>" segment. Matching from the end defeats
// username log-injection attempts such as "x from 1.2.3.4 port 22", because
// OpenSSH always appends the real client IP and port after the attacker-
// controlled username.
func extractRightmostFromIPPort(msg string) (prefix, ip string, port int, ok bool) {
	const needle = " from "
	end := len(msg)
	for end > 0 {
		idx := strings.LastIndex(msg[:end], needle)
		if idx < 0 {
			return "", "", 0, false
		}
		tail := msg[idx+len(needle):]
		ipTok, rest := cutASCIIField(tail)
		normIP := shared.NormalizeIDSIP(ipTok)
		if normIP != "" {
			portKeyword, rest := cutASCIIField(rest)
			if portKeyword == "port" {
				portTok, rest := cutASCIIField(rest)
				p, err := strconv.Atoi(portTok)
				if err == nil && p >= 1 && p <= 65535 && (rest == "" || rest[0] == ' ' || rest[0] == '\t' || rest[0] == '\r' || rest[0] == '\n') {
					return msg[:idx], normIP, p, true
				}
			}
		}
		end = idx
	}
	return "", "", 0, false
}

func cutASCIIField(s string) (field, rest string) {
	i := 0
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	start := i
	for i < len(s) && s[i] != ' ' && s[i] != '\t' && s[i] != '\r' && s[i] != '\n' {
		i++
	}
	return s[start:i], s[i:]
}

// parseSSHLogMessage inspects a single OpenSSH log message (either raw journald
// MESSAGE or the body after syslog prefix) and extracts either a successful
// login or a failed login source IP.
func parseSSHLogMessage(msg string, at time.Time) (login *shared.IDSSSHLogin, failIP string) {
	body := stripSyslogSSHDPrefix(msg)
	if body == "" {
		return nil, ""
	}
	if strings.HasPrefix(body, "Accepted ") {
		prefix, ip, _, ok := extractRightmostFromIPPort(body)
		if !ok {
			return nil, ""
		}
		afterAccepted := prefix[len("Accepted "):]
		forIdx := strings.Index(afterAccepted, " for ")
		if forIdx <= 0 {
			return nil, ""
		}
		method := afterAccepted[:forIdx]
		if strings.ContainsAny(method, " \t\r\n") {
			return nil, ""
		}
		rawUser := afterAccepted[forIdx+len(" for "):]
		user := shared.SanitizeIDSField(rawUser, idsMaxUserRunes)
		if user == "" {
			user = "(unknown)"
		}
		if at.IsZero() {
			at = time.Now().UTC()
		}
		return &shared.IDSSSHLogin{
			At:     at.UTC(),
			User:   user,
			IP:     ip,
			Method: shared.SanitizeIDSField(method, idsMaxMethodRunes),
		}, ""
	}

	if isSSHAuthFailureBody(body) {
		_, ip, _, ok := extractRightmostFromIPPort(body)
		if ok {
			return nil, ip
		}
	}
	return nil, ""
}

func isSSHAuthFailureBody(body string) bool {
	if strings.HasPrefix(body, "Failed password for ") ||
		strings.HasPrefix(body, "Failed none for ") ||
		strings.HasPrefix(body, "Failed keyboard-interactive") && strings.Contains(body, " for ") ||
		strings.HasPrefix(body, "Failed publickey for invalid user ") ||
		strings.HasPrefix(body, "error: maximum authentication attempts exceeded for ") ||
		strings.HasPrefix(body, "maximum authentication attempts exceeded for ") {
		return true
	}
	return false
}

func stripSyslogSSHDPrefix(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "Accepted ") || isSSHAuthFailureBody(s) {
		return s
	}
	if loc := sshdTagRe.FindStringIndex(s); loc != nil {
		return strings.TrimSpace(s[loc[1]:])
	}
	return s
}

// parseJournaldLine decodes one line from `journalctl -o json --show-cursor`.
// journald encodes MESSAGE as a JSON byte array when it contains raw control
// characters or invalid UTF-8, so both string and []byte representations are handled.
func parseJournaldLine(line []byte) (cursor string, at time.Time, msg string, ok bool) {
	trimmed := strings.TrimSpace(string(line))
	if trimmed == "" || trimmed[0] != '{' {
		return "", time.Time{}, "", false
	}
	var entry struct {
		Cursor     string          `json:"__CURSOR"`
		RealtimeUS string          `json:"__REALTIME_TIMESTAMP"`
		Message    json.RawMessage `json:"MESSAGE"`
	}
	if err := json.Unmarshal(line, &entry); err != nil {
		return "", time.Time{}, "", false
	}
	cursor = entry.Cursor
	if us, err := strconv.ParseInt(entry.RealtimeUS, 10, 64); err == nil && us > 0 {
		at = time.UnixMicro(us).UTC()
	}
	if len(entry.Message) > 0 {
		var s string
		if err := json.Unmarshal(entry.Message, &s); err == nil {
			msg = s
		} else {
			var nums []int
			if err := json.Unmarshal(entry.Message, &nums); err == nil {
				buf := make([]byte, 0, len(nums))
				for _, n := range nums {
					if n >= 0 && n <= 255 {
						buf = append(buf, byte(n))
					}
				}
				msg = string(buf)
			}
		}
	}
	return cursor, at, msg, cursor != "" || msg != ""
}

func parseJournaldCursorTrailer(line string) (string, bool) {
	const prefix = "-- cursor: "
	s := strings.TrimSpace(line)
	s = strings.TrimPrefix(s, "#")
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, prefix) {
		cur := strings.TrimSpace(s[len(prefix):])
		if cur != "" {
			return cur, true
		}
	}
	return "", false
}

// parseSyslogLine parses a line from /var/log/auth.log, /var/log/secure, or
// /var/log/messages, filtering to sshd / sshd-session records only.
func parseSyslogLine(line string, now time.Time) (at time.Time, msg string, ok bool) {
	loc := sshdTagRe.FindStringIndex(line)
	if loc == nil {
		return time.Time{}, "", false
	}
	prefix := strings.TrimSpace(line[:loc[0]])
	msg = strings.TrimSpace(line[loc[1]:])
	if msg == "" {
		return time.Time{}, "", false
	}
	at = parseSyslogTimestamp(prefix, now)
	return at, msg, true
}

func parseSyslogTimestamp(prefix string, now time.Time) time.Time {
	fields := strings.Fields(prefix)
	if len(fields) == 0 {
		return now.UTC()
	}
	// ISO-8601 / RFC3339 (Debian 12 / Ubuntu 24.04 rsyslog default).
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, fields[0]); err == nil {
			return t.UTC()
		}
	}
	// Traditional BSD syslog: "Dec  5 00:12:34" (no year).
	if len(fields) >= 3 {
		stamp := fields[0] + " " + fields[1] + " " + fields[2]
		if t, err := time.ParseInLocation("Jan 2 15:04:05", stamp, now.Location()); err == nil {
			cand := time.Date(now.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), 0, now.Location())
			// Handle Dec 31 -> Jan 1 year rollover.
			if cand.After(now.Add(24 * time.Hour)) {
				cand = cand.AddDate(-1, 0, 0)
			}
			return cand.UTC()
		}
	}
	return now.UTC()
}

// parseNonLoopbackTCPListeners parses `ss -H -lntp` output and returns all
// non-loopback TCP LISTEN sockets, deduplicated by port and sorted ascending.
func parseNonLoopbackTCPListeners(out string) []shared.IDSListenPort {
	byPort := map[int]shared.IDSListenPort{}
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
		cur, exists := byPort[port]
		if !exists {
			byPort[port] = shared.IDSListenPort{
				Proto:   "tcp",
				Address: addr,
				Port:    port,
				Process: proc,
				PID:     pid,
			}
			continue
		}
		// Prefer a populated process name and wildcard bind when IPv4 + IPv6
		// both listen on the same port.
		if cur.Process == "" && proc != "" {
			cur.Process, cur.PID = proc, pid
		}
		if (addr == "0.0.0.0" || addr == "*" || addr == "::") && cur.Address != "0.0.0.0" && cur.Address != "*" {
			cur.Address = addr
		}
		byPort[port] = cur
	}
	res := make([]shared.IDSListenPort, 0, len(byPort))
	for _, item := range byPort {
		res = append(res, item)
	}
	slices.SortFunc(res, func(a, b shared.IDSListenPort) int {
		return a.Port - b.Port
	})
	return res
}

func parseNonLoopbackAddressPort(raw string) (host string, port int, ok bool) {
	idx := strings.LastIndexByte(raw, ':')
	if idx < 0 {
		return "", 0, false
	}
	hostPart := strings.Trim(raw[:idx], "[]")
	if zone := strings.LastIndexByte(hostPart, '%'); zone >= 0 {
		hostPart = hostPart[:zone]
	}
	port, err := strconv.Atoi(raw[idx+1:])
	if err != nil || port < 1 || port > 65535 {
		return "", 0, false
	}
	if hostPart == "*" || hostPart == "0.0.0.0" || hostPart == "::" {
		return hostPart, port, true
	}
	addr, err := netip.ParseAddr(hostPart)
	if err != nil {
		return "", 0, false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() {
		return "", 0, false
	}
	return addr.String(), port, true
}
