package shared

import (
	"net/netip"
	"strings"
	"time"
	"unicode"
)

// IDSSSHLogin represents a single successful SSH login observed on a managed host.
type IDSSSHLogin struct {
	At     time.Time `json:"at"`
	User   string    `json:"user"`
	IP     string    `json:"ip"`
	Method string    `json:"method"`
}

// IDSSSHFail represents an aggregated count of failed SSH login attempts from one source IP.
type IDSSSHFail struct {
	IP    string `json:"ip"`
	Count int64  `json:"count"`
}

// IDSListenPort represents a non-loopback TCP LISTEN socket discovered on a host.
type IDSListenPort struct {
	Proto   string `json:"proto"`
	Address string `json:"address,omitempty"`
	Port    int    `json:"port"`
	Process string `json:"process,omitempty"`
	PID     int    `json:"pid,omitempty"`
}

// IDSAllowedPort is a listening port explicitly marked as normal by the operator.
type IDSAllowedPort struct {
	Proto     string    `json:"proto"`
	Port      int       `json:"port"`
	Note      string    `json:"note,omitempty"`
	CreatedAt time.Time `json:"createdAt"`
}

// IDSEvent is one persisted host-security event shown in the admin panel.
type IDSEvent struct {
	ID       string    `json:"id"`
	ServerID string    `json:"serverId"`
	Kind     string    `json:"kind"`     // ssh_login | ssh_compromise | ssh_bruteforce | suspicious_port
	Severity string    `json:"severity"` // info | warn | critical
	At       time.Time `json:"at"`
	IP       string    `json:"ip,omitempty"`
	User     string    `json:"user,omitempty"`
	Detail   string    `json:"detail"`
}

// IDSReport is posted by the Agent to POST /agent/ids. Using a dedicated
// endpoint keeps POST /agent/report strictly compatible with older panels that
// enforce DisallowUnknownFields.
type IDSReport struct {
	SentAt           time.Time       `json:"sentAt"`
	LogSource        string          `json:"logSource,omitempty"`
	SSHLogins        []IDSSSHLogin   `json:"sshLogins,omitempty"`
	SSHFails         []IDSSSHFail    `json:"sshFails,omitempty"`
	BaselineReported bool            `json:"baselineReported,omitempty"`
	BaselinePorts    []IDSListenPort `json:"baselinePorts,omitempty"`
	SuspiciousPorts  []IDSListenPort `json:"suspiciousPorts,omitempty"`
}

// ServerIDSSummary is a compact 24-hour host-security summary attached to GET /api/servers.
type ServerIDSSummary struct {
	SSHFails24h         int64        `json:"sshFails24h"`
	SSHUniqueIPs24h     int          `json:"sshUniqueIps24h"`
	SuspiciousPortCount int          `json:"suspiciousPortCount"`
	LastLogin           *IDSSSHLogin `json:"lastLogin,omitempty"`
	LastReportedAt      *time.Time   `json:"lastReportedAt,omitempty"`
}

// ServerIDSDetail is returned by GET /api/servers/{id}/ids for the host security dialog.
type ServerIDSDetail struct {
	SSHFails24h     int64            `json:"sshFails24h"`
	SSHUniqueIPs24h int              `json:"sshUniqueIps24h"`
	TopFailIPs      []IDSSSHFail     `json:"topFailIps"`
	BaselinePorts   []IDSListenPort  `json:"baselinePorts"`
	AllowedPorts    []IDSAllowedPort `json:"allowedPorts"`
	SuspiciousPorts []IDSListenPort  `json:"suspiciousPorts"`
	Events          []IDSEvent       `json:"events"`
	LogSource       string           `json:"logSource,omitempty"`
	LastReportedAt  *time.Time       `json:"lastReportedAt,omitempty"`
}

// SanitizeIDSField strips ASCII/Unicode control characters (including newlines,
// tabs, ANSI escapes, and NUL), collapses whitespace, and truncates to maxRunes.
// Attacker-controlled SSH usernames and process names must pass through this
// before entering alerts, events, or storage.
func SanitizeIDSField(raw string, maxRunes int) string {
	var b strings.Builder
	prevSpace := false
	for _, r := range raw {
		if r == '\r' || r == '\n' || r == '\t' {
			if !prevSpace && b.Len() > 0 {
				b.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			continue
		}
		if unicode.IsSpace(r) {
			if !prevSpace && b.Len() > 0 {
				b.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		b.WriteRune(r)
		prevSpace = false
	}
	s := strings.TrimSpace(b.String())
	if maxRunes <= 0 {
		return s
	}
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	return string(runes[:maxRunes])
}

// NormalizeIDSIP parses raw as an IPv4/IPv6 address and returns its canonical
// unmapped representation, or "" if invalid.
func NormalizeIDSIP(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if i := strings.IndexByte(s, '%'); i > 0 {
		s = s[:i]
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return ""
	}
	return addr.Unmap().String()
}
