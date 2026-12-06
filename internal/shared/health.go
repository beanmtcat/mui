package shared

import (
	"regexp"
	"strings"
	"time"
	"unicode"
)

const (
	// HealthMinAgentVersion is the first Agent release supporting helper health.scan
	// and POST /agent/health.
	HealthMinAgentVersion = "0.6.37"

	// MaxHealthReportBytes caps POST /agent/health request payloads at 256 KiB.
	MaxHealthReportBytes = 256 << 10

	HealthStatusPass    = "pass"
	HealthStatusFail    = "fail"
	HealthStatusUnknown = "unknown"
	HealthStatusNA      = "na"

	HealthSeverityCritical = "critical"
	HealthSeverityHigh     = "high"
	HealthSeverityMedium   = "medium"
	HealthSeverityLow      = "low"
	HealthSeverityInfo     = "info"

	HealthGradeCritical    = "critical"
	HealthGradeHigh        = "high"
	HealthGradeMedium      = "medium"
	HealthGradeGood        = "good"
	HealthGradeIncomplete  = "incomplete"
	HealthGradeUnscanned   = "unscanned"
	HealthGradeUnsupported = "unsupported"

	HealthCategorySSH      = "ssh"
	HealthCategoryAccount  = "account"
	HealthCategoryExposure = "exposure"
	HealthCategorySystem   = "system"

	HealthBaselineLoginUser = "login_user"
)

var ansiEscapeRe = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[@-Z\\-_]`)

// SanitizeHealthField removes ANSI escape sequences and ASCII/Unicode control
// characters, collapses whitespace to single spaces, trims, and truncates to
// maxRunes. Untrusted host fields (usernames, shells, sudoers lines, command
// errors) must pass through this before leaving the host or entering storage.
func SanitizeHealthField(raw string, maxRunes int) string {
	cleaned := ansiEscapeRe.ReplaceAllString(raw, "")
	var b strings.Builder
	prevSpace := false
	for _, r := range cleaned {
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

// HealthPasswdUser is one sanitized account record read from /etc/passwd.
type HealthPasswdUser struct {
	Name   string `json:"name"`
	UID    int    `json:"uid"`
	Shell  string `json:"shell"`
	IsRoot bool   `json:"isRoot,omitempty"` // True only when raw username was literally "root".
}

// HealthSudoRule is one sanitized NOPASSWD rule found in sudoers.
type HealthSudoRule struct {
	File string `json:"file"`
	Line string `json:"line"`
}

// HealthSSHFacts holds effective sshd -T key/value pairs collected by the helper.
type HealthSSHFacts struct {
	Installed bool              `json:"installed"`
	Global    map[string]string `json:"global,omitempty"`
	Root      map[string]string `json:"root,omitempty"`
}

// HealthAccountFacts holds non-sensitive account facts from /etc/passwd,
// /etc/shadow (empty-password usernames only, never hashes), and sudoers.
type HealthAccountFacts struct {
	PasswdRead         bool               `json:"passwdRead"`
	PasswdTruncated    bool               `json:"passwdTruncated,omitempty"`
	Users              []HealthPasswdUser `json:"users,omitempty"`
	ShadowRead         bool               `json:"shadowRead"`
	EmptyPasswordUsers []string           `json:"emptyPasswordUsers,omitempty"`
	SudoersChecked     bool               `json:"sudoersChecked"`
	SudoersInstalled   bool               `json:"sudoersInstalled"`
	SudoNoPasswd       []HealthSudoRule   `json:"sudoNoPasswd,omitempty"`
}

// HealthUFWRule represents one parsed rule line from `ufw status verbose`.
type HealthUFWRule struct {
	To        string   `json:"to"`
	Action    string   `json:"action"`              // ALLOW | DENY | REJECT | LIMIT
	Direction string   `json:"direction,omitempty"` // IN | OUT | FWD
	From      string   `json:"from"`
	V6        bool     `json:"v6,omitempty"`
	AllPorts  bool     `json:"allPorts,omitempty"`
	PortFrom  int      `json:"portFrom,omitempty"`
	PortTo    int      `json:"portTo,omitempty"`
	Protos    []string `json:"protos,omitempty"`
	App       string   `json:"app,omitempty"`
}

// HealthExposureFacts holds firewall status/rules and non-loopback TCP listeners.
type HealthExposureFacts struct {
	UFWInstalled       bool            `json:"ufwInstalled"`
	UFWStatus          string          `json:"ufwStatus,omitempty"`          // active | inactive | unavailable | unknown
	UFWDefaultIncoming string          `json:"ufwDefaultIncoming,omitempty"` // deny | reject | allow
	UFWDefaultOutgoing string          `json:"ufwDefaultOutgoing,omitempty"`
	UFWDefaultRouted   string          `json:"ufwDefaultRouted,omitempty"`
	UFWRules           []HealthUFWRule `json:"ufwRules,omitempty"`
	ListenersChecked   bool            `json:"listenersChecked"`
	Listeners          []IDSListenPort `json:"listeners,omitempty"`
}

// HealthSystemFacts holds basic host health facts such as clock synchronization.
type HealthSystemFacts struct {
	TimeSyncMethod   string `json:"timeSyncMethod,omitempty"` // timedatectl | openrc | process | none
	TimeSynchronized *bool  `json:"timeSynchronized,omitempty"`
	NTPService       string `json:"ntpService,omitempty"`
	TimeDetail       string `json:"timeDetail,omitempty"`
}

// HealthFacts is the raw, read-only factual snapshot collected on a server.
// Evaluation and grading happen exclusively on the panel.
type HealthFacts struct {
	OSFamily   string               `json:"osFamily,omitempty"` // debian | ubuntu | alpine | ...
	OSID       string               `json:"osId,omitempty"`
	OSVersion  string               `json:"osVersion,omitempty"`
	OSPretty   string               `json:"osPretty,omitempty"`
	InitSystem string               `json:"initSystem,omitempty"` // systemd | openrc | other
	SSH        *HealthSSHFacts      `json:"ssh,omitempty"`
	Accounts   *HealthAccountFacts  `json:"accounts,omitempty"`
	Exposure   *HealthExposureFacts `json:"exposure,omitempty"`
	System     *HealthSystemFacts   `json:"system,omitempty"`
	Errors     map[string]string    `json:"errors,omitempty"`
}

// HealthScanUpload is posted by the Agent to POST /agent/health when a
// health.scan Operation finishes collecting facts.
type HealthScanUpload struct {
	JobID        string      `json:"jobId"`
	FencingToken string      `json:"fencingToken,omitempty"`
	ScannedAt    time.Time   `json:"scannedAt"`
	AgentVersion string      `json:"agentVersion,omitempty"`
	Facts        HealthFacts `json:"facts"`
}

// HealthCounts summarizes check statuses and failure severities for a server.
type HealthCounts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
	Pass     int `json:"pass"`
	Unknown  int `json:"unknown"`
	NA       int `json:"na"`
	Total    int `json:"total"`
}

// HealthRemediation provides OS-specific manual remediation commands.
type HealthRemediation struct {
	Debian string `json:"debian,omitempty"`
	Alpine string `json:"alpine,omitempty"`
}

// HealthCheckResult is one evaluated check shown in GET /api/servers/{id}/health.
type HealthCheckResult struct {
	ID            string             `json:"id"`
	Category      string             `json:"category"`
	Title         string             `json:"title"`
	Status        string             `json:"status"`
	Severity      string             `json:"severity"`
	Summary       string             `json:"summary"`
	Actual        string             `json:"actual,omitempty"`
	Risk          string             `json:"risk,omitempty"`
	Remediation   *HealthRemediation `json:"remediation,omitempty"`
	SSHWarning    bool               `json:"sshWarning,omitempty"`
	CanUpgrade    bool               `json:"canUpgrade,omitempty"`
	FirstFailedAt *time.Time         `json:"firstFailedAt,omitempty"`
}

// HealthScanRef describes an in-flight or most recently failed health.scan job.
type HealthScanRef struct {
	ID        string    `json:"id"`
	Status    string    `json:"status"`
	Error     string    `json:"error,omitempty"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// ServerHealthSummary is returned per server by GET /api/health.
type ServerHealthSummary struct {
	ServerID          string         `json:"serverId"`
	Supported         bool           `json:"supported"`
	UnsupportedReason string         `json:"unsupportedReason,omitempty"`
	Grade             string         `json:"grade"`
	Counts            HealthCounts   `json:"counts"`
	ScannedAt         *time.Time     `json:"scannedAt,omitempty"`
	AgentVersion      string         `json:"agentVersion,omitempty"`
	IncompleteReason  string         `json:"incompleteReason,omitempty"`
	ActiveScan        *HealthScanRef `json:"activeScan,omitempty"`
}

// ServerHealthReport is returned by GET /api/servers/{id}/health.
type ServerHealthReport struct {
	ServerID          string              `json:"serverId"`
	Supported         bool                `json:"supported"`
	UnsupportedReason string              `json:"unsupportedReason,omitempty"`
	MinAgentVersion   string              `json:"minAgentVersion"`
	OSFamily          string              `json:"osFamily,omitempty"`
	OSPretty          string              `json:"osPretty,omitempty"`
	Grade             string              `json:"grade"`
	Counts            HealthCounts        `json:"counts"`
	IncompleteReason  string              `json:"incompleteReason,omitempty"`
	ScannedAt         *time.Time          `json:"scannedAt,omitempty"`
	AgentVersion      string              `json:"agentVersion,omitempty"`
	Checks            []HealthCheckResult `json:"checks"`
	Errors            map[string]string   `json:"errors,omitempty"`
	ActiveScan        *HealthScanRef      `json:"activeScan,omitempty"`
	LastFailedScan    *HealthScanRef      `json:"lastFailedScan,omitempty"`
}
