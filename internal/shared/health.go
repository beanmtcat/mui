package shared

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	// HealthMinAgentVersion is the first Agent release supporting helper health.scan
	// and POST /agent/health.
	HealthMinAgentVersion = "0.6.37"

	// RebootReadinessMinAgentVersion is the first Agent release collecting
	// read-only reboot-readiness facts for patch.reboot.
	RebootReadinessMinAgentVersion = "0.6.42"

	// PinnedSingBoxVersion is the panel's pinned sing-box release version
	// (kept in sync with deploy/build-agent.sh and deploy/Agent.Dockerfile).
	PinnedSingBoxVersion = "1.14.4"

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
	HealthCategoryApp      = "app"
	HealthCategorySystem   = "system"

	HealthBaselineLoginUser = "login_user"
	HealthBaselineSSHKey    = "ssh_key"

	SSHKeyFileIssueOversized  = "oversized"
	SSHKeyFileIssueReadError  = "read_error"
	SSHKeyFileIssueNotRegular = "not_regular"

	PackageOriginDistro     = "distro"
	PackageOriginThirdParty = "third_party"

	ListenerOwnerPackage   = "package"
	ListenerOwnerContainer = "container"
	ListenerOwnerPanel     = "panel"
	ListenerOwnerNone      = "none"
	ListenerOwnerUnknown   = "unknown"

	RedisAuthNone      = "noauth"
	RedisAuthProtected = "protected"
	RedisAuthRequired  = "auth_required"
	RedisAuthUnknown   = "unknown"

	SoftwareSupportMaintained   = "maintained"
	SoftwareSupportExpiringSoon = "expiring_soon"
	SoftwareSupportEOL          = "eol"
	SoftwareSupportUnknown      = "unknown"
	SoftwareSupportNone         = "none"

	ImageScanStatusQueued      = "queued"
	ImageScanStatusRunning     = "running"
	ImageScanStatusDone        = "done"
	ImageScanStatusFailed      = "failed"
	ImageScanStatusUnsupported = "unsupported"
	ImageScanStatusNotQueued   = "notQueued"

	ImageVulnExposurePublished = "published"
	ImageVulnExposureProxy     = "proxy"
	ImageVulnExposureUncertain = "uncertain"
	ImageVulnExposureHost      = "host"
	ImageVulnExposureNone      = "none"

	HealthTableColText  = "text"
	HealthTableColMono  = "mono"
	HealthTableColNum   = "num"
	HealthTableColBadge = "badge"

	HealthTableToneDanger = "danger"
	HealthTableToneWarn   = "warn"
	HealthTableToneMuted  = "muted"
	HealthTableToneOK     = "ok"

	MaxHealthTableRows = 64

	RebootVerdictSafe    = "safe"
	RebootVerdictCaution = "caution"
	RebootVerdictBlocked = "blocked"
	RebootVerdictUnknown = "unknown"

	RebootGroupBoot    = "boot"
	RebootGroupAccess  = "access"
	RebootGroupService = "service"

	RebootItemPass    = "pass"
	RebootItemWarn    = "warn"
	RebootItemFail    = "fail"
	RebootItemUnknown = "unknown"
)

// DockerAllowedVersionEnvVars lists the ONLY container/image environment
// variable names permitted to leave a host during health.scan. Any other
// environment variable name or value (e.g. database passwords) is ignored and
// discarded on both the Agent and the panel.
var DockerAllowedVersionEnvVars = []string{
	"PG_VERSION",
	"NGINX_VERSION",
	"REDIS_VERSION",
	"MYSQL_VERSION",
	"MARIADB_VERSION",
	"MONGO_VERSION",
	"HAPROXY_VERSION",
	"CADDY_VERSION",
	"HTTPD_VERSION",
}

// IsAllowedDockerVersionEnv reports whether name is one of the allowlisted
// Docker software-version environment variables.
func IsAllowedDockerVersionEnv(name string) bool {
	for _, k := range DockerAllowedVersionEnvVars {
		if k == name {
			return true
		}
	}
	return false
}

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
	RootPathsFallback        bool                    `json:"rootPathsFallback,omitempty"`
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
	Simulated               bool                  `json:"simulated,omitempty"`
	SimulateOutputTruncated bool                  `json:"simulateOutputTruncated,omitempty"`
	TotalUpdates            int                   `json:"totalUpdates,omitempty"`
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

	AutoUpdateChecked            bool                        `json:"autoUpdateChecked,omitempty"`
	UnattendedUpgradesInstalled  bool                        `json:"unattendedUpgradesInstalled,omitempty"`
	APTPeriodicUnattendedUpgrade string                      `json:"aptPeriodicUnattendedUpgrade,omitempty"`
	APTDailyUpgradeTimerState    string                      `json:"aptDailyUpgradeTimerState,omitempty"`
	Readiness                    *HealthRebootReadinessFacts `json:"readiness,omitempty"`
}

// HealthUnitState records the boot-enablement state of one systemd unit or OpenRC service.
type HealthUnitState struct {
	Name  string `json:"name"`
	State string `json:"state"`
}

// HealthRebootReadinessFacts holds read-only host facts collected by the Agent
// only when a reboot is needed, enabling the panel to evaluate boot, remote
// access, and service recovery readiness.
type HealthRebootReadinessFacts struct {
	// A. Boot
	TargetKernel        string   `json:"targetKernel,omitempty"`
	TargetKernelFlavor  string   `json:"targetKernelFlavor,omitempty"`
	TargetKernelChecked bool     `json:"targetKernelChecked,omitempty"`
	TargetVmlinuzOK     bool     `json:"targetVmlinuzOk,omitempty"`
	TargetInitrdOK      bool     `json:"targetInitrdOk,omitempty"`
	TargetModulesDepOK  bool     `json:"targetModulesDepOk,omitempty"`
	FallbackKernels     []string `json:"fallbackKernels,omitempty"`

	BootFreeBytes  *uint64 `json:"bootFreeBytes,omitempty"`
	RootFreeBytes  *uint64 `json:"rootFreeBytes,omitempty"`
	BootSameAsRoot bool    `json:"bootSameAsRoot,omitempty"`

	GrubCfgStatus    string `json:"grubCfgStatus,omitempty"` // ok | missing | unreadable
	GrubCfgHasTarget *bool  `json:"grubCfgHasTarget,omitempty"`
	GrubDefault      string `json:"grubDefault,omitempty"`
	GrubTimeout      string `json:"grubTimeout,omitempty"`
	GrubTimeoutStyle string `json:"grubTimeoutStyle,omitempty"`

	DpkgAuditChecked bool     `json:"dpkgAuditChecked,omitempty"`
	DpkgAuditClean   bool     `json:"dpkgAuditClean,omitempty"`
	DpkgAuditIssues  []string `json:"dpkgAuditIssues,omitempty"`

	FstabChecked       bool     `json:"fstabChecked,omitempty"`
	FstabVerifyChecked bool     `json:"fstabVerifyChecked,omitempty"`
	FstabErrorCount    int      `json:"fstabErrorCount,omitempty"`
	FstabErrors        []string `json:"fstabErrors,omitempty"`
	FstabWarningCount  int      `json:"fstabWarningCount,omitempty"`
	FstabWarnings      []string `json:"fstabWarnings,omitempty"`
	FstabNetNoFail     []string `json:"fstabNetNoFail,omitempty"`

	// B. Remote access
	SSHAutoStartChecked bool              `json:"sshAutoStartChecked,omitempty"`
	SSHUnits            []HealthUnitState `json:"sshUnits,omitempty"`
	SSHDTestChecked     bool              `json:"sshdTestChecked,omitempty"`
	SSHDTestOK          bool              `json:"sshdTestOk,omitempty"`
	SSHDTestErrors      []string          `json:"sshdTestErrors,omitempty"`
	SSHPorts            []int             `json:"sshPorts,omitempty"`
	SSHDPorts           []int             `json:"sshdPorts,omitempty"`
	SSHSocketActivated  bool              `json:"sshSocketActivated,omitempty"`
	SSHSocketGenerated  bool              `json:"sshSocketGenerated,omitempty"`
	SSHSocketPorts      []int             `json:"sshSocketPorts,omitempty"`
	SSHPortMismatch     bool              `json:"sshPortMismatch,omitempty"`

	UFWBootChecked     bool   `json:"ufwBootChecked,omitempty"`
	UFWBootEnabled     bool   `json:"ufwBootEnabled,omitempty"`
	UFWCurrentStatus   string `json:"ufwCurrentStatus,omitempty"`
	UFWDefaultIncoming string `json:"ufwDefaultIncoming,omitempty"`
	UFWInactiveNow     bool   `json:"ufwInactiveNow,omitempty"`
	UFWAllowedSSHPorts []int  `json:"ufwAllowedSshPorts,omitempty"`
	UFWMissingSSHPorts []int  `json:"ufwMissingSshPorts,omitempty"`
	UFWRulesReadError  string `json:"ufwRulesReadError,omitempty"`

	NetChecked       bool   `json:"netChecked,omitempty"`
	NetDefaultIface  string `json:"netDefaultIface,omitempty"`
	NetPrimaryIPv4   string `json:"netPrimaryIpv4,omitempty"`
	NetPrimaryIPv6   string `json:"netPrimaryIpv6,omitempty"`
	NetPersisted     bool   `json:"netPersisted,omitempty"`
	NetPersistSource string `json:"netPersistSource,omitempty"`

	// C. Service recovery
	ServiceUnitsChecked  bool              `json:"serviceUnitsChecked,omitempty"`
	ServiceUnits         []HealthUnitState `json:"serviceUnits,omitempty"`
	DockerChecked        bool              `json:"dockerChecked,omitempty"`
	DockerRunningTotal   int               `json:"dockerRunningTotal,omitempty"`
	DockerNoRestart      []string          `json:"dockerNoRestart,omitempty"`
	DockerNoRestartTotal int               `json:"dockerNoRestartTotal,omitempty"`
	DockerOnFailure      []string          `json:"dockerOnFailure,omitempty"`
	DockerOnFailureTotal int               `json:"dockerOnFailureTotal,omitempty"`

	FailedUnitsChecked bool     `json:"failedUnitsChecked,omitempty"`
	FailedUnits        []string `json:"failedUnits,omitempty"`
	FailedUnitsTotal   int      `json:"failedUnitsTotal,omitempty"`

	UptimeSeconds *int64     `json:"uptimeSeconds,omitempty"`
	BootedAt      *time.Time `json:"bootedAt,omitempty"`

	Errors map[string]string `json:"errors,omitempty"`
}

// HealthRebootReadinessItem is one evaluated reboot readiness checklist entry.
type HealthRebootReadinessItem struct {
	ID     string `json:"id"`
	Group  string `json:"group"`  // boot | access | service
	Status string `json:"status"` // pass | warn | fail | unknown
	Title  string `json:"title"`
	Detail string `json:"detail"`
}

// HealthRebootReadiness is the panel-evaluated reboot readiness result attached to patch.reboot.
type HealthRebootReadiness struct {
	Verdict string                      `json:"verdict"` // safe | caution | blocked | unknown
	Summary string                      `json:"summary,omitempty"`
	Items   []HealthRebootReadinessItem `json:"items,omitempty"`
}

// HealthAccountFacts holds non-sensitive account facts from /etc/passwd,
// /etc/shadow (empty-password usernames only, never hashes), and sudoers.
type HealthAccountFacts struct {
	PasswdRead         bool               `json:"passwdRead"`
	PasswdTruncated    bool               `json:"passwdTruncated,omitempty"`
	Users              []HealthPasswdUser `json:"users,omitempty"`
	ShadowRead         bool               `json:"shadowRead"`
	EmptyPasswordUsers []string           `json:"emptyPasswordUsers,omitempty"`
	SudoersChecked        bool               `json:"sudoersChecked"`
	SudoersInstalled      bool               `json:"sudoersInstalled"`
	SudoNoPasswd          []HealthSudoRule   `json:"sudoNoPasswd,omitempty"`
	SudoNoPasswdTruncated bool               `json:"sudoNoPasswdTruncated,omitempty"`
}

// HealthUFWRule represents one parsed rule line from `ufw status verbose`.
type HealthUFWRule struct {
	RuleNumber  int      `json:"ruleNumber,omitempty"`
	To          string   `json:"to"`
	ToAddr      string   `json:"toAddr,omitempty"`
	InInterface string   `json:"inInterface,omitempty"`
	Action      string   `json:"action"`              // ALLOW | DENY | REJECT | LIMIT
	Direction   string   `json:"direction,omitempty"` // IN | OUT | FWD
	From        string   `json:"from"`
	V6          bool     `json:"v6,omitempty"`
	AllPorts    bool     `json:"allPorts,omitempty"`
	PortFrom    int      `json:"portFrom,omitempty"`
	PortTo      int      `json:"portTo,omitempty"`
	Protos      []string `json:"protos,omitempty"`
	App         string   `json:"app,omitempty"`
}

// HealthExposureFacts holds firewall status/rules and non-loopback TCP listeners.
type HealthExposureFacts struct {
	UFWInstalled       bool            `json:"ufwInstalled"`
	UFWStatus          string          `json:"ufwStatus,omitempty"`          // active | inactive | unavailable | unknown
	UFWDefaultIncoming string          `json:"ufwDefaultIncoming,omitempty"` // deny | reject | allow
	UFWDefaultOutgoing string          `json:"ufwDefaultOutgoing,omitempty"`
	UFWDefaultRouted   string          `json:"ufwDefaultRouted,omitempty"`
	UFWRules           []HealthUFWRule `json:"ufwRules,omitempty"`
	UFWRulesTruncated  bool            `json:"ufwRulesTruncated,omitempty"`
	UFWUnparsedRules   int             `json:"ufwUnparsedRules,omitempty"`
	ListenersChecked   bool            `json:"listenersChecked"`
	Listeners          []IDSListenPort `json:"listeners,omitempty"`
	ListenersTruncated bool            `json:"listenersTruncated,omitempty"`
}

// HealthSystemFacts holds basic host health facts such as clock synchronization.
type HealthSystemFacts struct {
	TimeSyncMethod   string `json:"timeSyncMethod,omitempty"` // timedatectl | openrc | process | none
	TimeSynchronized *bool  `json:"timeSynchronized,omitempty"`
	NTPService       string `json:"ntpService,omitempty"`
	TimeDetail       string `json:"timeDetail,omitempty"`
}

// HealthPackageVersion records one installed package from the Agent's watched
// software list together with its candidate update (captured before Updates truncation).
type HealthPackageVersion struct {
	Name              string `json:"name"`
	Version           string `json:"version"`
	Candidate         string `json:"candidate,omitempty"`
	CandidateSecurity bool   `json:"candidateSecurity,omitempty"`
	Origin            string `json:"origin,omitempty"` // distro | third_party | ""
}

// HealthListenerProcess records package/container/panel ownership facts for one
// non-loopback listening process without ever executing the binary.
type HealthListenerProcess struct {
	Path    string `json:"path,omitempty"`
	Process string `json:"process,omitempty"`
	Ports   []int  `json:"ports,omitempty"`
	Owner   string `json:"owner"`             // package | container | panel | none | unknown
	Package string `json:"package,omitempty"` // populated when Owner == "package"
	Deleted bool   `json:"deleted,omitempty"`
}

// HealthRedisProbe records the unauthenticated PING probe outcomes for one Redis listener.
// New Agents populate LoopbackResult and (for non-loopback listeners) ExternalResult / ExternalAddr;
// Result is retained for backward compatibility with older single-probe reports.
type HealthRedisProbe struct {
	Port           int    `json:"port"`
	ConnectAddr    string `json:"connectAddr"`
	ListenAddr     string `json:"listenAddr"`
	ContainerName  string `json:"containerName,omitempty"`
	Result         string `json:"result,omitempty"`         // Legacy single-probe result: noauth | protected | auth_required | unknown
	LoopbackResult string `json:"loopbackResult,omitempty"` // Loopback probe: noauth | protected | auth_required | unknown
	ExternalResult string `json:"externalResult,omitempty"` // Non-loopback-source probe: noauth | protected | auth_required | unknown
	ExternalAddr   string `json:"externalAddr,omitempty"`   // Non-loopback host/listen IP used for ExternalResult
}

// HealthAppsFacts holds watched OS package versions, panel forwarder version,
// non-loopback listener ownership, and Redis no-auth probe results.
type HealthAppsFacts struct {
	PackagesChecked    bool                    `json:"packagesChecked,omitempty"`
	Packages           []HealthPackageVersion  `json:"packages,omitempty"`
	ForwardVersion     string                  `json:"forwardVersion,omitempty"`
	ListenersChecked   bool                    `json:"listenersChecked,omitempty"`
	Listeners          []HealthListenerProcess `json:"listeners,omitempty"`
	ListenersTruncated bool                    `json:"listenersTruncated,omitempty"`
	RedisProbes        []HealthRedisProbe      `json:"redisProbes,omitempty"`
}

// HealthDockerPort describes one published container port binding on the host.
type HealthDockerPort struct {
	HostIP        string `json:"hostIp,omitempty"`
	HostPort      int    `json:"hostPort"`
	ContainerPort int    `json:"containerPort"`
	Proto         string `json:"proto,omitempty"` // tcp | udp
}

// HealthDockerMount describes one container mount point.
type HealthDockerMount struct {
	Source      string `json:"source,omitempty"`
	Destination string `json:"destination,omitempty"`
	RW          bool   `json:"rw,omitempty"`
	Type        string `json:"type,omitempty"`
}

// HealthDockerContainer holds read-only facts collected for one running Docker container.
type HealthDockerContainer struct {
	ID              string              `json:"id,omitempty"`
	Name            string              `json:"name"`
	Image           string              `json:"image"`
	ImageID         string              `json:"imageId,omitempty"`
	RepoTags        []string            `json:"repoTags,omitempty"`
	RepoDigests     []string            `json:"repoDigests,omitempty"`
	ImageCreatedAt  *time.Time          `json:"imageCreatedAt,omitempty"`
	ImageOS         string              `json:"imageOs,omitempty"`
	ImageArch       string              `json:"imageArch,omitempty"`
	ImageVariant    string              `json:"imageVariant,omitempty"`
	ImageStore      string              `json:"imageStore,omitempty"`     // "containerd" | "classic"; empty when image inspect failed
	ImageSource     string              `json:"imageSource,omitempty"`    // "pull" | "build" | "unknown"; only set when ImageStore == "containerd"
	ImagePullRepos  []string            `json:"imagePullRepos,omitempty"` // from Identity.Pull[].Repository
	Privileged      bool                `json:"privileged,omitempty"`
	NetworkMode     string              `json:"networkMode,omitempty"`
	RestartPolicy   string              `json:"restartPolicy,omitempty"`
	Ports           []HealthDockerPort  `json:"ports,omitempty"`
	PortsTruncated  bool                `json:"portsTruncated,omitempty"`
	Mounts          []HealthDockerMount `json:"mounts,omitempty"`
	MountsTruncated bool                `json:"mountsTruncated,omitempty"`
	VersionEnv      map[string]string   `json:"versionEnv,omitempty"`
	InspectError    string              `json:"inspectError,omitempty"`
}

// HealthDockerDNAT describes one DNAT rule parsed from the nat table DOCKER chain.
type HealthDockerDNAT struct {
	V6             bool   `json:"v6,omitempty"`
	Proto          string `json:"proto,omitempty"`          // tcp | udp
	HostIP         string `json:"hostIp,omitempty"`         // -d host IP (empty if rule omits -d / matches 0.0.0.0/0 or ::/0)
	HostPort       int    `json:"hostPort"`                 // --dport
	ToAddr         string `json:"toAddr,omitempty"`         // --to-destination IP
	ToPort         int    `json:"toPort,omitempty"`         // --to-destination port
	InIfaceNegated string `json:"inIfaceNegated,omitempty"` // ! -i <bridge>
}

// HealthDockerUserRule describes one rule parsed from the filter table DOCKER-USER chain.
type HealthDockerUserRule struct {
	V6      bool   `json:"v6,omitempty"`
	Raw     string `json:"raw"`               // sanitized & truncated to 300 runes
	Target  string `json:"target,omitempty"`  // -j / -g target
	InIface string `json:"inIface,omitempty"` // -i interface (prefixed with ! if negated)
	Source  string `json:"source,omitempty"`  // -s source (prefixed with ! if negated)
	Proto   string `json:"proto,omitempty"`   // -p proto
	DPort   string `json:"dport,omitempty"`   // --dport / --dports
}

// HealthDockerFirewallFacts captures read-only Docker daemon firewall settings
// and live iptables/ip6tables nat DOCKER + filter DOCKER-USER rules.
type HealthDockerFirewallFacts struct {
	Checked                bool                   `json:"checked"`
	DaemonConfigRead       bool                   `json:"daemonConfigRead,omitempty"`
	IPTables               *bool                  `json:"iptables,omitempty"`
	IP6Tables              *bool                  `json:"ip6tables,omitempty"`
	UserlandProxy          *bool                  `json:"userlandProxy,omitempty"`
	FirewallBackend        string                 `json:"firewallBackend,omitempty"`
	CmdlineIPTables        *bool                  `json:"cmdlineIptables,omitempty"`
	CmdlineIP6Tables       *bool                  `json:"cmdlineIp6tables,omitempty"`
	CmdlineUserlandProxy   *bool                  `json:"cmdlineUserlandProxy,omitempty"`
	CmdlineFirewallBackend string                 `json:"cmdlineFirewallBackend,omitempty"`
	IPTablesVariant4       string                 `json:"iptablesVariant4,omitempty"`
	IPTablesVariant6       string                 `json:"iptablesVariant6,omitempty"`
	LegacyTablesPresent4   bool                   `json:"legacyTablesPresent4,omitempty"`
	LegacyTablesPresent6   bool                   `json:"legacyTablesPresent6,omitempty"`
	NATChecked4            bool                   `json:"natChecked4,omitempty"`
	NATChecked6            bool                   `json:"natChecked6,omitempty"`
	DNAT                   []HealthDockerDNAT     `json:"dnat,omitempty"`
	DNATTruncated          bool                   `json:"dnatTruncated,omitempty"`
	DockerUserChecked4     bool                   `json:"dockerUserChecked4,omitempty"`
	DockerUserChecked6     bool                   `json:"dockerUserChecked6,omitempty"`
	DockerUserRules        []HealthDockerUserRule `json:"dockerUserRules,omitempty"`
	DockerUserTruncated    bool                   `json:"dockerUserTruncated,omitempty"`
	Errors                 map[string]string      `json:"errors,omitempty"`
}

// HealthDockerFacts holds read-only facts collected from the local Docker Engine socket.
type HealthDockerFacts struct {
	DockerPresent       bool                       `json:"dockerPresent"`
	Version             string                     `json:"version,omitempty"`
	Containers          []HealthDockerContainer    `json:"containers,omitempty"`
	ContainersTruncated bool                       `json:"containersTruncated,omitempty"`
	TotalContainers     int                        `json:"totalContainers,omitempty"`
	Firewall            *HealthDockerFirewallFacts `json:"firewall,omitempty"`
}

// HealthImageVulnItem describes one fixable CRITICAL or HIGH vulnerability
// extracted from a Trivy image scan (capped at 200 items per image).
type HealthImageVulnItem struct {
	ID               string `json:"id"`
	PkgName          string `json:"pkgName"`
	InstalledVersion string `json:"installedVersion"`
	FixedVersion     string `json:"fixedVersion"`
	Severity         string `json:"severity"` // critical | high
	Title            string `json:"title,omitempty"`
}

// HealthImageScanResult is the compact, sanitized vulnerability summary stored
// in mui_image_scans.result (raw Trivy JSON is never persisted).
type HealthImageScanResult struct {
	CriticalFixable int                   `json:"criticalFixable"`
	HighFixable     int                   `json:"highFixable"`
	CriticalUnfixed int                   `json:"criticalUnfixed"`
	HighUnfixed     int                   `json:"highUnfixed"`
	Medium          int                   `json:"medium"`
	Low             int                   `json:"low"`
	Unknown         int                   `json:"unknown,omitempty"`
	Total           int                   `json:"total"`
	Findings        []HealthImageVulnItem `json:"findings,omitempty"`
	Truncated       bool                  `json:"truncated,omitempty"`
	JavaDBSkipped   bool                  `json:"javaDbSkipped,omitempty"`
}

// HealthImageContainerScan describes the vulnerability scan state and findings
// for one running Docker container on a server.
type HealthImageContainerScan struct {
	ContainerName      string                 `json:"containerName"`
	Image              string                 `json:"image"`
	ImageRef           string                 `json:"imageRef,omitempty"`
	Digest             string                 `json:"digest,omitempty"`
	Platform           string                 `json:"platform,omitempty"`
	Exposed            bool                   `json:"exposed,omitempty"`
	Status             string                 `json:"status"` // queued | running | done | failed | unsupported | notQueued
	Error              string                 `json:"error,omitempty"`
	FinishedAt         *time.Time             `json:"finishedAt,omitempty"`
	DBUpdatedAt        *time.Time             `json:"dbUpdatedAt,omitempty"`
	TrivyVersion       string                 `json:"trivyVersion,omitempty"`
	Result             *HealthImageScanResult `json:"result,omitempty"`
	Rescanning         bool                   `json:"rescanning,omitempty"`
	PreviousFinishedAt *time.Time             `json:"previousFinishedAt,omitempty"`
}

// HealthTrivyStatus summarizes mui-trivy configuration, vulnerability DB freshness,
// Trivy client version, and active image scan queue counts for the settings page.
type HealthTrivyStatus struct {
	Configured   bool       `json:"configured"`
	DBUpdatedAt  *time.Time `json:"dbUpdatedAt,omitempty"`
	DBStale      bool       `json:"dbStale,omitempty"`
	TrivyVersion string     `json:"trivyVersion,omitempty"`
	Running      int        `json:"running"`
	Queued       int        `json:"queued"`
}

// HealthSoftwareVersion describes one row in the per-server Software Versions table.
type HealthSoftwareVersion struct {
	Name              string `json:"name"`
	Package           string `json:"package,omitempty"`
	Source            string `json:"source"`
	SourceKind        string `json:"sourceKind,omitempty"`
	CurrentVersion    string `json:"currentVersion"`
	CandidateVersion  string `json:"candidateVersion,omitempty"`
	CandidateNote     string `json:"candidateNote,omitempty"`
	CandidateSecurity bool   `json:"candidateSecurity,omitempty"`
	CandidatePinned   bool   `json:"candidatePinned,omitempty"`
	UpstreamLatest    string `json:"upstreamLatest,omitempty"`
	UpstreamRefOnly   bool   `json:"upstreamRefOnly,omitempty"`
	SupportStatus     string `json:"supportStatus,omitempty"` // maintained | expiring_soon | eol | unknown | none
	SupportEOLDate    string `json:"supportEolDate,omitempty"`
	PatchBehind       bool   `json:"patchBehind,omitempty"`
	Note              string `json:"note,omitempty"`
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
	Apps       *HealthAppsFacts     `json:"apps,omitempty"`
	Docker     *HealthDockerFacts   `json:"docker,omitempty"`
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
	RefreshIndex     bool              `json:"refreshIndex"`
	FetchVersionData bool              `json:"fetchVersionData"`
	ImageScanEnabled bool              `json:"imageScanEnabled"`
	RiskyPorts       []HealthRiskyPort `json:"riskyPorts"`
}

// HealthDockerHubStatus exposes only whether Docker Hub credentials are
// configured and the saved username; passwords/tokens are never returned.
type HealthDockerHubStatus struct {
	Configured bool   `json:"configured"`
	Username   string `json:"username,omitempty"`
}

// HealthVersionDataProductStatus describes the cached / built-in status of one tracked version-data product.
type HealthVersionDataProductStatus struct {
	Product           string     `json:"product"`
	Label             string     `json:"label"`
	Source            string     `json:"source"` // cache | builtin | missing
	FetchedAt         *time.Time `json:"fetchedAt,omitempty"`
	Error             string     `json:"error,omitempty"`
	ErrorAt           *time.Time `json:"errorAt,omitempty"`
	RetryAt           *time.Time `json:"retryAt,omitempty"`
	RetryAfterSeconds int        `json:"retryAfterSeconds,omitempty"`
}

// HealthVersionDataStatus summarizes online version-data refresh state and per-product cache timestamps.
type HealthVersionDataStatus struct {
	Enabled            bool                             `json:"enabled"`
	Refreshing         bool                             `json:"refreshing"`
	Started            bool                             `json:"started,omitempty"`
	CooldownSeconds    int                              `json:"cooldownSeconds,omitempty"`
	BuiltinGeneratedAt string                           `json:"builtinGeneratedAt,omitempty"`
	Products           []HealthVersionDataProductStatus `json:"products"`
}

// HealthSettingsResponse is returned by GET/PUT /api/settings/health.
type HealthSettingsResponse struct {
	RefreshIndex      bool                     `json:"refreshIndex"`
	FetchVersionData  bool                     `json:"fetchVersionData"`
	ImageScanEnabled  bool                     `json:"imageScanEnabled"`
	RiskyPorts        []HealthRiskyPort        `json:"riskyPorts"`
	DefaultRiskyPorts []HealthRiskyPort        `json:"defaultRiskyPorts"`
	VersionData       *HealthVersionDataStatus `json:"versionData,omitempty"`
	DockerHub         *HealthDockerHubStatus   `json:"dockerHub,omitempty"`
	Trivy             *HealthTrivyStatus       `json:"trivy,omitempty"`
}

// HealthIgnoreInfo describes an ignore rule attached to a health check item.
type HealthIgnoreInfo struct {
	Version   string    `json:"version,omitempty"`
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

// HealthTableColumn defines one column in a generic HealthResultTable.
type HealthTableColumn struct {
	Label string `json:"label"`
	Kind  string `json:"kind,omitempty"` // "text" (default) | "mono" | "num" | "badge"
}

// HealthTableCell defines one cell in a generic HealthResultTable row.
type HealthTableCell struct {
	Text  string `json:"text"`
	Tone  string `json:"tone,omitempty"`  // "" | "danger" | "warn" | "muted" | "ok"
	Title string `json:"title,omitempty"` // hover tooltip, e.g. full image name
}

// HealthResultTable is a generic structured table attached to a HealthCheckResult
// for readable display of multi-item findings without altering Actual.
type HealthResultTable struct {
	Columns   []HealthTableColumn `json:"columns"`
	Rows      [][]HealthTableCell `json:"rows"`                // len(row) == len(Columns)
	RowsTotal int                 `json:"rowsTotal,omitempty"` // set only when truncated beyond MaxHealthTableRows
	Notes     []string            `json:"notes,omitempty"`     // deduplicated supplementary lines below table
}

// NewHealthTable initializes a HealthResultTable with sanitized column headers.
func NewHealthTable(cols ...HealthTableColumn) *HealthResultTable {
	outCols := make([]HealthTableColumn, len(cols))
	for i, c := range cols {
		outCols[i] = HealthTableColumn{
			Label: SanitizeHealthField(c.Label, 64),
			Kind:  c.Kind,
		}
	}
	return &HealthResultTable{Columns: outCols}
}

// Add appends one sanitized row to the table, panicking if the cell count does
// not match the column count. Rows beyond MaxHealthTableRows are truncated and
// counted in RowsTotal.
func (t *HealthResultTable) Add(cells ...HealthTableCell) {
	if len(cells) != len(t.Columns) {
		panic(fmt.Sprintf("HealthResultTable.Add: got %d cells for %d columns", len(cells), len(t.Columns)))
	}
	if len(t.Rows) >= MaxHealthTableRows {
		if t.RowsTotal == 0 {
			t.RowsTotal = len(t.Rows)
		}
		t.RowsTotal++
		return
	}
	row := make([]HealthTableCell, len(cells))
	for i, c := range cells {
		row[i] = HealthTableCell{
			Text:  SanitizeHealthField(c.Text, 256),
			Tone:  c.Tone,
			Title: SanitizeHealthField(c.Title, 256),
		}
	}
	t.Rows = append(t.Rows, row)
}

// AddNote appends a sanitized, deduplicated supplementary note below the table.
func (t *HealthResultTable) AddNote(note string) {
	clean := SanitizeHealthField(note, 300)
	if clean == "" {
		return
	}
	for _, existing := range t.Notes {
		if existing == clean {
			return
		}
	}
	t.Notes = append(t.Notes, clean)
}

// HealthImageUnsupportedRow describes one container image skipped from remote
// vulnerability scanning (displayed as scan coverage below image.vuln).
type HealthImageUnsupportedRow struct {
	Container string `json:"container"`
	Image     string `json:"image"`
	Kind      string `json:"kind"`   // local_build | unknown_source | retagged | no_repo_digest | registry_not_allowed | platform | invalid_ref
	Reason    string `json:"reason"` // original Chinese reason
}

// HealthImageVulnRow describes one container with fixable critical/high
// image vulnerabilities for structured table display in image.vuln.
type HealthImageVulnRow struct {
	Container         string `json:"container"`
	Image             string `json:"image"`
	Exposure          string `json:"exposure"`               // published | proxy | uncertain | host | none
	ExposureNote      string `json:"exposureNote,omitempty"` // per-container exposure explanation
	CriticalFixable   int    `json:"criticalFixable"`
	HighFixable       int    `json:"highFixable"`
	CriticalUnfixable int    `json:"criticalUnfixable"`
	HighUnfixable     int    `json:"highUnfixable"`
	Medium            int    `json:"medium"`
	Low               int    `json:"low"`
}

// HealthCheckResult is one evaluated check shown in GET /api/servers/{id}/health.
type HealthCheckResult struct {
	ID                             string                   `json:"id"`
	Category                       string                   `json:"category"`
	Title                          string                   `json:"title"`
	Status                         string                   `json:"status"`
	Severity                       string                   `json:"severity"`
	Summary                        string                   `json:"summary"`
	Actual                         string                   `json:"actual,omitempty"`
	Risk                           string                   `json:"risk,omitempty"`
	Remediation                    *HealthRemediation       `json:"remediation,omitempty"`
	SSHWarning                     bool                     `json:"sshWarning,omitempty"`
	CanUpgrade                     bool                     `json:"canUpgrade,omitempty"`
	Packages                       []HealthPackageUpdate    `json:"packages,omitempty"`
	PackagesTotal                  int                      `json:"packagesTotal,omitempty"`
	RebootDays                     *int                   `json:"rebootDays,omitempty"`
	RebootReadiness                *HealthRebootReadiness `json:"rebootReadiness,omitempty"`
	SSHKeys                        []HealthSSHKeyFinding  `json:"sshKeys,omitempty"`
	SSHKeyIncompleteFiles          []HealthSSHKeyFileIssue  `json:"sshKeyIncompleteFiles,omitempty"`
	SSHKeyIncompleteFilesTruncated bool                     `json:"sshKeyIncompleteFilesTruncated,omitempty"`
	SSHKeysTotal                   int                      `json:"sshKeysTotal,omitempty"`
	SSHKeysTruncated               bool                     `json:"sshKeysTruncated,omitempty"`
	NewLoginUsers                  []HealthLoginUserFinding `json:"newLoginUsers,omitempty"`
	FirstFailedAt                  *time.Time               `json:"firstFailedAt,omitempty"`
	Ignored                        bool                     `json:"ignored,omitempty"`
	IgnoreVersion                  string                   `json:"ignoreVersion,omitempty"`
	Ignore                         *HealthIgnoreInfo        `json:"ignore,omitempty"`
	IgnoreExpiredBySeverity        bool                     `json:"ignoreExpiredBySeverity,omitempty"`
	IgnorePausedByReenroll         bool                     `json:"ignorePausedByReenroll,omitempty"`
	ImageScanPending               bool                     `json:"imageScanPending,omitempty"`
	ImageVulnRows                  []HealthImageVulnRow        `json:"imageVulnRows,omitempty"`
	ImageVulnRowsTotal             int                         `json:"imageVulnRowsTotal,omitempty"`
	ImageVulnCleanCount            int                         `json:"imageVulnCleanCount,omitempty"`
	ImageVulnPending               []string                    `json:"imageVulnPending,omitempty"`
	ImageUnsupportedRows           []HealthImageUnsupportedRow `json:"imageUnsupportedRows,omitempty"`
	ImageUnsupportedTotal          int                         `json:"imageUnsupportedTotal,omitempty"`
	Table                          *HealthResultTable          `json:"table,omitempty"`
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
	AgentVersion       string         `json:"agentVersion,omitempty"`
	IncompleteReason   string         `json:"incompleteReason,omitempty"`
	StaleAfterReenroll bool           `json:"staleAfterReenroll,omitempty"`
	RebootSummary      string         `json:"rebootSummary,omitempty"`
	ActiveScan         *HealthScanRef `json:"activeScan,omitempty"`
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

// HealthFleetSoftwareServer identifies one server running a specific software version.
type HealthFleetSoftwareServer struct {
	ServerID   string `json:"serverId"`
	ServerName string `json:"serverName"`
}

// HealthFleetSoftwareVersion summarizes one version bucket within a software group.
type HealthFleetSoftwareVersion struct {
	Version           string                      `json:"version"`
	Count             int                         `json:"count"`
	Servers           []HealthFleetSoftwareServer `json:"servers"`
	HasSecurityUpdate bool                        `json:"hasSecurityUpdate,omitempty"`
	EOL               bool                        `json:"eol,omitempty"`
	PatchBehind       bool                        `json:"patchBehind,omitempty"`
}

// HealthFleetSoftwareItem groups all observed versions of one software across scanned servers.
type HealthFleetSoftwareItem struct {
	Name         string                       `json:"name"`
	TotalServers int                          `json:"totalServers"`
	Versions     []HealthFleetSoftwareVersion `json:"versions"`
}

// HealthFleetSoftwareResponse is returned by GET /api/health/software.
type HealthFleetSoftwareResponse struct {
	ScannedServers       int                       `json:"scannedServers"`
	TotalSupported       int                       `json:"totalSupported"`
	VersionDataStale     bool                      `json:"versionDataStale,omitempty"`
	VersionDataUpdatedAt string                    `json:"versionDataUpdatedAt,omitempty"`
	Items                []HealthFleetSoftwareItem `json:"items"`
}

// ServerHealthReport is returned by GET /api/servers/{id}/health.
type ServerHealthReport struct {
	ServerID             string                  `json:"serverId"`
	Supported            bool                    `json:"supported"`
	UnsupportedReason    string                  `json:"unsupportedReason,omitempty"`
	MinAgentVersion      string                  `json:"minAgentVersion"`
	OSFamily             string                  `json:"osFamily,omitempty"`
	OSPretty             string                  `json:"osPretty,omitempty"`
	Grade                string                  `json:"grade"`
	Counts               HealthCounts            `json:"counts"`
	IncompleteReason     string                  `json:"incompleteReason,omitempty"`
	ReportVersion        string                  `json:"reportVersion,omitempty"`
	StaleAfterReenroll   bool                    `json:"staleAfterReenroll,omitempty"`
	ScannedAt            *time.Time              `json:"scannedAt,omitempty"`
	AgentVersion         string                  `json:"agentVersion,omitempty"`
	VersionDataStale     bool                    `json:"versionDataStale,omitempty"`
	VersionDataUpdatedAt string                  `json:"versionDataUpdatedAt,omitempty"`
	Checks                  []HealthCheckResult        `json:"checks"`
	SoftwareVersions        []HealthSoftwareVersion    `json:"softwareVersions,omitempty"`
	ImageScans              []HealthImageContainerScan `json:"imageScans,omitempty"`
	ImageScanPendingCount   int                        `json:"imageScanPendingCount,omitempty"`
	ImageScanDBUpdatedAt    *time.Time                 `json:"imageScanDbUpdatedAt,omitempty"`
	ImageScanDBStale        bool                       `json:"imageScanDbStale,omitempty"`
	ImageScanDisabledReason string                     `json:"imageScanDisabledReason,omitempty"`
	Errors                  map[string]string          `json:"errors,omitempty"`
	ActiveScan        *HealthScanRef          `json:"activeScan,omitempty"`
	LastFailedScan    *HealthScanRef          `json:"lastFailedScan,omitempty"`
}

// IsInstalledKernelNewer reports whether installedKernel is strictly newer than
// runningKernel, accounting for Alpine's `uname -r` vs apk version format.
func IsInstalledKernelNewer(isAlpine bool, runningKernel, installedKernel string) bool {
	run := strings.TrimSpace(runningKernel)
	inst := strings.TrimSpace(installedKernel)
	if run == "" || inst == "" {
		return false
	}
	if isAlpine {
		normRun := NormalizeAlpineRunningKernelVersion(run)
		if normRun == "" {
			return false
		}
		return CompareHealthVersions(inst, normRun) > 0
	}
	return CompareHealthVersions(inst, run) > 0
}

// NormalizeAlpineRunningKernelVersion converts `uname -r` such as
// "6.6.58-0-virt" or "6.6.65-0-lts" into Alpine package version form "6.6.58-r0".
func NormalizeAlpineRunningKernelVersion(running string) string {
	parts := strings.Split(strings.TrimSpace(running), "-")
	if len(parts) < 3 {
		return ""
	}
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

// CompareHealthVersions compares dot/dash-separated version strings numerically
// where segments contain digits.
func CompareHealthVersions(a, b string) int {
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
