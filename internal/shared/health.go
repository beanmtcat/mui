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

	HealthCategoryPatch    = "patch"
	HealthCategorySSH      = "ssh"
	HealthCategoryAccount  = "account"
	HealthCategoryExposure = "exposure"
	HealthCategorySystem   = "system"

	HealthBaselineLoginUser = "login_user"
	HealthBaselineSSHKey    = "ssh_key"

	SSHKeyFileIssueOversized  = "oversized"
	SSHKeyFileIssueReadError  = "read_error"
	SSHKeyFileIssueNotRegular = "not_regular"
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

// HealthAuthorizedKey is one sanitized public key entry from authorized_keys.
// Raw key material, option values, and unparseable file lines must never leave the host.
type HealthAuthorizedKey struct {
	User        string   `json:"user"`
	Type        string   `json:"type"`
	Fingerprint string   `json:"fingerprint"`
	RSABits     int      `json:"rsaBits,omitempty"`
	Comment     string   `json:"comment,omitempty"`
	Options     []string `json:"options,omitempty"`
}

// HealthSSHKeyFileIssue records one authorized_keys path that could not be
// audited completely (exceeded 64 KiB, read error, or non-regular file).
type HealthSSHKeyFileIssue struct {
	User   string `json:"user"`
	Path   string `json:"path"`
	Reason string `json:"reason"`          // oversized | read_error | not_regular
	Size   int64  `json:"size,omitempty"`  // populated only when Reason == "oversized"
	Error  string `json:"error,omitempty"` // sanitized error kind only (never file contents)
}

// HealthSSHKeysFacts holds sanitized authorized_keys audit facts collected by the helper.
type HealthSSHKeysFacts struct {
	Checked                  bool                    `json:"checked"`
	AuthorizedKeysFiles      []string                `json:"authorizedKeysFiles,omitempty"`
	UsedDefaultPaths         bool                    `json:"usedDefaultPaths,omitempty"`
	HasAuthorizedKeysCommand bool                    `json:"hasAuthorizedKeysCommand,omitempty"`
	Keys                     []HealthAuthorizedKey   `json:"keys,omitempty"`
	TotalKeys                int                     `json:"totalKeys,omitempty"`
	Truncated                bool                    `json:"truncated,omitempty"`
	IncompleteFiles          []HealthSSHKeyFileIssue `json:"incompleteFiles,omitempty"`
	IncompleteFilesTruncated bool                    `json:"incompleteFilesTruncated,omitempty"`
}

// HealthSSHFacts holds effective sshd -T key/value pairs and authorized key
// audit facts collected by the helper.
type HealthSSHFacts struct {
	Installed bool                `json:"installed"`
	Global    map[string]string   `json:"global,omitempty"`
	Root      map[string]string   `json:"root,omitempty"`
	Keys      *HealthSSHKeysFacts `json:"keys,omitempty"`
}

// HealthPackageUpdate describes one upgradable OS package reported by apt/apk simulation.
type HealthPackageUpdate struct {
	Name      string `json:"name"`
	Current   string `json:"current,omitempty"`
	Candidate string `json:"candidate"`
	Security  bool   `json:"security,omitempty"`
	Critical  bool   `json:"critical,omitempty"`
}

// HealthPatchFacts holds read-only OS patching, reboot, auto-update, and index
// freshness facts collected by the helper.
type HealthPatchFacts struct {
	PackageManager        string                `json:"packageManager,omitempty"` // apt | apk | unknown
	Locked                bool                  `json:"locked,omitempty"`
	LockDetail            string                `json:"lockDetail,omitempty"`
	IndexRefreshedAt      *time.Time            `json:"indexRefreshedAt,omitempty"`
	IndexRefreshAttempted bool                  `json:"indexRefreshAttempted,omitempty"`
	IndexRefreshDisabled  bool                  `json:"indexRefreshDisabled,omitempty"`
	IndexRefreshError     string                `json:"indexRefreshError,omitempty"`
	Simulated             bool                  `json:"simulated,omitempty"`
	TotalUpdates          int                   `json:"totalUpdates,omitempty"`
	SecurityUpdates       int                   `json:"securityUpdates,omitempty"`
	UpdatesTruncated      bool                  `json:"updatesTruncated,omitempty"`
	Updates               []HealthPackageUpdate `json:"updates,omitempty"`

	RebootChecked           bool       `json:"rebootChecked,omitempty"`
	RebootRequiredFile      bool       `json:"rebootRequiredFile,omitempty"`
	RebootRequiredAt        *time.Time `json:"rebootRequiredAt,omitempty"`
	RebootRequiredPkgs      []string   `json:"rebootRequiredPkgs,omitempty"`
	RunningKernel           string     `json:"runningKernel,omitempty"`
	LatestInstalledKernel   string     `json:"latestInstalledKernel,omitempty"`
	LatestKernelInstalledAt *time.Time `json:"latestKernelInstalledAt,omitempty"`

	AutoUpdateChecked            bool   `json:"autoUpdateChecked,omitempty"`
	UnattendedUpgradesInstalled  bool   `json:"unattendedUpgradesInstalled,omitempty"`
	APTPeriodicUnattendedUpgrade string `json:"aptPeriodicUnattendedUpgrade,omitempty"`
	APTDailyUpgradeTimerState    string `json:"aptDailyUpgradeTimerState,omitempty"`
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
	Patches    *HealthPatchFacts    `json:"patches,omitempty"`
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

// HealthScanOptions carries optional per-scan panel settings passed inside
// DesiredState for health.scan operations.
type HealthScanOptions struct {
	SkipIndexRefresh bool `json:"skipIndexRefresh,omitempty"`
}

// HealthRiskyPort defines one high-risk service port monitored by net.risky_service.
type HealthRiskyPort struct {
	Port int    `json:"port"`
	Name string `json:"name"`
}

// HealthSettings stores panel-wide health check configuration.
type HealthSettings struct {
	RefreshIndex bool              `json:"refreshIndex"`
	RiskyPorts   []HealthRiskyPort `json:"riskyPorts"`
}

// HealthSettingsResponse is returned by GET/PUT /api/settings/health.
type HealthSettingsResponse struct {
	RefreshIndex      bool              `json:"refreshIndex"`
	RiskyPorts        []HealthRiskyPort `json:"riskyPorts"`
	DefaultRiskyPorts []HealthRiskyPort `json:"defaultRiskyPorts"`
}

// HealthIgnoreInfo describes an ignore rule attached to a health check item.
type HealthIgnoreInfo struct {
	Reason    string    `json:"reason"`
	Severity  string    `json:"severity,omitempty"`
	Until     time.Time `json:"until"`
	CreatedBy string    `json:"createdBy"`
	CreatedAt time.Time `json:"createdAt"`
}

// HealthLoginUserFinding describes one out-of-baseline interactive login account.
type HealthLoginUserFinding struct {
	Name  string `json:"name"`
	UID   int    `json:"uid"`
	Shell string `json:"shell"`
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
	Ignored  int `json:"ignored"`
	Total    int `json:"total"`
}

// HealthRemediation provides OS-specific manual remediation commands.
type HealthRemediation struct {
	Debian string `json:"debian,omitempty"`
	Alpine string `json:"alpine,omitempty"`
}

// HealthSSHKeyFinding describes one flagged authorized public key shown in the UI.
type HealthSSHKeyFinding struct {
	User        string   `json:"user"`
	Type        string   `json:"type"`
	Fingerprint string   `json:"fingerprint"`
	RSABits     int      `json:"rsaBits,omitempty"`
	Comment     string   `json:"comment,omitempty"`
	Options     []string `json:"options,omitempty"`
	Issue       string   `json:"issue"` // untrusted | weak | untrusted_and_weak
	Reason      string   `json:"reason,omitempty"`
}

// HealthCheckResult is one evaluated check shown in GET /api/servers/{id}/health.
type HealthCheckResult struct {
	ID            string                `json:"id"`
	Category      string                `json:"category"`
	Title         string                `json:"title"`
	Status        string                `json:"status"`
	Severity      string                `json:"severity"`
	Summary       string                `json:"summary"`
	Actual        string                `json:"actual,omitempty"`
	Risk          string                `json:"risk,omitempty"`
	Remediation   *HealthRemediation    `json:"remediation,omitempty"`
	SSHWarning    bool                  `json:"sshWarning,omitempty"`
	CanUpgrade    bool                  `json:"canUpgrade,omitempty"`
	Packages      []HealthPackageUpdate `json:"packages,omitempty"`
	PackagesTotal int                   `json:"packagesTotal,omitempty"`
	RebootDays    *int                  `json:"rebootDays,omitempty"`
	SSHKeys                        []HealthSSHKeyFinding    `json:"sshKeys,omitempty"`
	SSHKeyIncompleteFiles          []HealthSSHKeyFileIssue  `json:"sshKeyIncompleteFiles,omitempty"`
	SSHKeyIncompleteFilesTruncated bool                     `json:"sshKeyIncompleteFilesTruncated,omitempty"`
	SSHKeysTotal                   int                      `json:"sshKeysTotal,omitempty"`
	SSHKeysTruncated               bool                     `json:"sshKeysTruncated,omitempty"`
	NewLoginUsers                  []HealthLoginUserFinding `json:"newLoginUsers,omitempty"`
	FirstFailedAt                  *time.Time               `json:"firstFailedAt,omitempty"`
	Ignored                        bool                     `json:"ignored,omitempty"`
	Ignore                         *HealthIgnoreInfo        `json:"ignore,omitempty"`
	IgnoreExpiredBySeverity        bool                     `json:"ignoreExpiredBySeverity,omitempty"`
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

// HealthBatchSkippedItem explains why a server was skipped in a batch scan.
type HealthBatchSkippedItem struct {
	ServerID   string `json:"serverId"`
	ServerName string `json:"serverName,omitempty"`
	Reason     string `json:"reason"`
}

// HealthBatchStatus summarizes progress of a batch health scan.
type HealthBatchStatus struct {
	BatchID      string                   `json:"batchId"`
	Total        int                      `json:"total"`
	Done         int                      `json:"done"`
	Failed       int                      `json:"failed"`
	Skipped      int                      `json:"skipped,omitempty"`
	Running      int                      `json:"running"`
	Waiting      int                      `json:"waiting"`
	FailedItems  []HealthBatchSkippedItem `json:"failedItems,omitempty"`
	SkippedItems []HealthBatchSkippedItem `json:"skippedItems,omitempty"`
}

// HealthBatchScanResponse is returned by POST /api/health/scan.
type HealthBatchScanResponse struct {
	BatchID string                   `json:"batchId"`
	Queued  []string                 `json:"queued"`
	Skipped []HealthBatchSkippedItem `json:"skipped"`
	Batch   *HealthBatchStatus       `json:"batch,omitempty"`
}

// HealthOverviewResponse is returned by GET /api/health.
type HealthOverviewResponse struct {
	Servers []ServerHealthSummary `json:"servers"`
	Batch   *HealthBatchStatus    `json:"batch,omitempty"`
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
