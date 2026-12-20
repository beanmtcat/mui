package shared

import (
	"encoding/json"
	"time"
)

type Server struct {
	ManagementMode string `json:"managementMode"`
	// Retained across exports so the installation guide can explain how to
	// retire the other local service before installing this management mode.
	ManagementMigrationFrom string     `json:"managementMigrationFrom,omitempty"`
	OfflineExportedRevision int64      `json:"offlineExportedRevision"`
	OfflineExportedAt       *time.Time `json:"offlineExportedAt,omitempty"`
	ID                      string     `json:"id"`
	Name                    string     `json:"name"`
	// Roles is any combination of entry, line, transit, exit and other. Online
	// transit and exit servers may run sing-box and carry nodes.
	Roles    []string `json:"roles"`
	Country  string   `json:"country"`
	Region   string   `json:"region"`
	City     string   `json:"city"`
	Provider string   `json:"provider"`
	Tags     string   `json:"tags"`
	Notes    string   `json:"notes"`
	IPv4     string   `json:"ipv4"`
	IPv6     string   `json:"ipv6"`
	Domain   string   `json:"domain"`
	// AutoSyncPublicIP updates configured addresses from local public interfaces.
	// A panel-observed NAT IPv4 may update an existing IPv4 only when it
	// matched the previously detected address; it never fills an empty IPv4.
	AutoSyncPublicIP bool `json:"autoSyncPublicIp,omitempty"`
	// InternalAddress is how other servers on the same private network or
	// dedicated line (IPLC/IEPL) reach this one; a route hop can use it.
	InternalAddress              string               `json:"internalAddress"`
	OutboundInterface            string               `json:"outboundInterface,omitempty"`
	OutboundBindingSupport       bool                 `json:"outboundBindingSupport,omitempty"`
	OutboundIPSupport            bool                 `json:"outboundIpSupport,omitempty"`
	OutboundIPs                  []InterfaceIP        `json:"outboundIps,omitempty"`
	AgentProxySwitchPending      bool                 `json:"agentProxySwitchPending,omitempty"`
	AgentProxyPreviousInternal   bool                 `json:"agentProxyPreviousInternal,omitempty"`
	AgentProxyPreviousSourceMode string               `json:"agentProxyPreviousSourceMode,omitempty"`
	AgentProxyPreviousNodeID     string               `json:"agentProxyPreviousNodeId,omitempty"`
	AgentProxyNodeID             string               `json:"agentProxyNodeId,omitempty"`
	AgentProxyInternal           bool                 `json:"agentProxyInternal,omitempty"`
	AgentProxySourceMode         string               `json:"agentProxySourceMode,omitempty"`
	AgentProxySupport            bool                 `json:"agentProxySupport,omitempty"`
	FirewallMode                 string               `json:"firewallMode"`
	ManualFirewallSupport        bool                 `json:"manualFirewallSupport"`
	Status                       string               `json:"status"`
	OS                           string               `json:"os"`
	Arch                         string               `json:"arch"`
	AgentVersion                 string               `json:"agentVersion"`
	AgentBuild                   string               `json:"agentBuild"`
	AgentSelfUpdate              bool                 `json:"agentSelfUpdate"`
	NodeFirewallPolicies         bool                 `json:"nodeFirewallPolicies"`
	NodeDomainBlock              bool                 `json:"nodeDomainBlock,omitempty"`
	NodeSOCKSOutbound            bool                 `json:"nodeSocksOutbound,omitempty"`
	MultiUserStats               bool                 `json:"multiUserStats"`
	ForwardTCPUDP                bool                         `json:"forwardTcpUdp"`
	ForwardSupport               bool                         `json:"forwardSupport"`
	ForwardTrafficLimitSupport   bool                         `json:"forwardTrafficLimitSupport,omitempty"`
	ShadowTLSAuth                bool                         `json:"shadowTlsAuth"`
	SnellFixedPort               bool                         `json:"snellFixedPort"`
	SnellV6                      bool                         `json:"snellV6"`
	HostMonitor                  bool                         `json:"hostMonitor,omitempty"`
	ReleaseKeyPinned             bool                         `json:"releaseKeyPinned"`
	ExpiresAt                    *time.Time                   `json:"expiresAt,omitempty"`
	BillingAnchorDay             int                          `json:"billingAnchorDay,omitempty"`
	Price                        float64                      `json:"price,omitempty"`
	Currency                     string                       `json:"currency,omitempty"`
	BillingCycle                 string                       `json:"billingCycle,omitempty"`
	BillingCycleDays             int                          `json:"billingCycleDays,omitempty"`
	AutoRenew                    bool                         `json:"autoRenew,omitempty"`
	TrafficLimit                 int64                        `json:"trafficLimit,omitempty"`
	TrafficLimitType             string                       `json:"trafficLimitType,omitempty"`
	TrafficResetDay              int                          `json:"trafficResetDay,omitempty"`
	TrafficProtectionEnabled     bool                         `json:"trafficProtectionEnabled,omitempty"`
	TrafficProtectionThreshold   int                          `json:"trafficProtectionThreshold,omitempty"`
	TrafficProtectionState       *EntryTrafficProtectionState `json:"trafficProtectionState,omitempty"`
	Group                        string               `json:"group,omitempty"`
	SortWeight                   int                  `json:"sortWeight,omitempty"`
	AlertMuted                   bool                 `json:"alertMuted,omitempty"`
	CycleTraffic                 *CycleTrafficSummary `json:"cycleTraffic,omitempty"`
	PublicNote                   string               `json:"publicNote,omitempty"`
	PublicVisible                bool                 `json:"publicVisible,omitempty"`
	PublicName                   string               `json:"publicName,omitempty"`
	AppliedRevision              int64                `json:"appliedRevision"`
	ReapplyPending               bool                 `json:"reapplyPending,omitempty"`
	EnrollGeneration             int64                `json:"enrollGeneration,omitempty"`
	CoreVersion                  string               `json:"coreVersion"`
	CoreBuild                    string               `json:"coreBuild"`
	CoreSelfUpdate               bool                 `json:"coreSelfUpdate"`
	UFWStatus                    string               `json:"ufwStatus"`
	StatsStatus                  string               `json:"statsStatus"`
	NetworkRx                    int64                `json:"networkRx"`
	NetworkTx                    int64                `json:"networkTx"`
	LastSeen                     *time.Time           `json:"lastSeen"`
	Revision                     int64                `json:"revision"`
	// Reported by the agent; never edited by the administrator.
	DetectedIPv4 string `json:"detectedIpv4"`
	DetectedIPv6 string `json:"detectedIpv6"`
	// Recent TCP connect timings from this server to the next route hop.
	RouteLatencies         []RouteLatency                   `json:"routeLatencies,omitempty"`
	RelayStates            []RelayStateSample               `json:"relayStates,omitempty"`
	RelayDownstream        map[string]RelayDownstreamStatus `json:"relayDownstream,omitempty"`
	RelayDownstreamPending map[string]time.Time             `json:"relayDownstreamPending,omitempty"`
	ClockSkewSeconds       int64                            `json:"clockSkewSeconds"`
	SSHPorts               []int                            `json:"sshPorts"`
	FirewallConflict       string                           `json:"firewallConflict"`
	UFWRules               []string                         `json:"ufwRules"`
	// FaultMark is an operator's manual "this server is broken" flag. It never
	// changes forwarding; subscriptions append a fault suffix to affected names.
	FaultMark *ServerFaultMark `json:"faultMark,omitempty"`
	// IDSSummary is computed for GET /api/servers and never stored in mui_servers.
	IDSSummary *ServerIDSSummary `json:"idsSummary,omitempty"`
}

type ServerFaultMark struct {
	Note  string     `json:"note,omitempty"`
	Since time.Time  `json:"since"`
	Until *time.Time `json:"until,omitempty"`
}

// ServerFaultActive reports whether s carries an unexpired manual fault mark at now.
func ServerFaultActive(s Server, now time.Time) bool {
	return s.FaultMark != nil && (s.FaultMark.Until == nil || now.Before(*s.FaultMark.Until))
}

type Node struct {
	ID       string `json:"id"`
	ServerID string `json:"serverId"`
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
	// SingleUser keeps the node's original login for all subscriptions.
	// Absent on existing records, so their current multi-user behavior stays.
	SingleUser        bool   `json:"singleUser,omitempty"`
	Username          string `json:"username,omitempty"`
	Port              int    `json:"port"`
	Listen            string `json:"listen"`
	PublishAddress    string `json:"publishAddress"`
	OutboundMode      string `json:"outboundMode,omitempty"`
	OutboundInterface string `json:"outboundInterface,omitempty"`
	OutboundIP        string `json:"outboundIp,omitempty"`
	// OutboundNodeID is the external SOCKS5 node that "socks5" mode sends this
	// node's traffic through.
	OutboundNodeID string `json:"outboundNodeId,omitempty"`
	// BlockedDomains are dropped by sing-box, each with its subdomains. Empty
	// keeps the generated configuration identical to one without this field.
	BlockedDomains []string `json:"blockedDomains,omitempty"`
	Method         string   `json:"method"`
	SnellVersion   int      `json:"snellVersion"`
	// omitempty: a node without an inner Snell port encodes exactly as it
	// did before the field existed.
	SnellPort       int    `json:"snellPort,omitempty"`
	Obfs            string `json:"obfs"`
	ShadowTLSHost   string `json:"shadowTlsHost"`
	TLSName         string `json:"tlsName"`
	CertificateID   string `json:"certificateId"`
	FirewallPolicy  string `json:"firewallPolicy"`
	FirewallSources string `json:"firewallSources"`
	// Direct allows clients to connect to the node itself, so it can be put
	// into a subscription as is. Without it the node is reachable only through
	// routes and explicitly assigned Agent proxies.
	Direct bool `json:"direct"`
	// RouteSources is computed by the panel from the routes ending at this
	// node: the addresses their last hops connect from.
	RouteSources string `json:"routeSources"`
	// Panel metadata only; converted to FirewallSources before sending jobs.
	AgentProxySources string    `json:"agentProxySources,omitempty"`
	Enabled           bool      `json:"enabled"`
	Deleting          bool      `json:"deleting"`
	Status            string    `json:"status"`
	Error             string    `json:"error"`
	Uplink            int64     `json:"uplink"`
	Downlink          int64     `json:"downlink"`
	CreatedAt         time.Time `json:"createdAt"`
	// MigratingFromServerID is set while the node is being moved to ServerID;
	// cleared once the target server applies the configuration cleanly.
	MigratingFromServerID string `json:"migratingFromServerId,omitempty"`
	// MigratedAt records the most recent migration timestamp (for display and
	// the 24-hour traffic reporting grace period from PreviousServerID).
	MigratedAt *time.Time `json:"migratedAt,omitempty"`
	// PreviousServerID records the server the node most recently migrated from.
	PreviousServerID string `json:"previousServerId,omitempty"`
	// MigrationSnapshot preserves pre-migration server-bound fields so the old
	// server keeps serving seamlessly during migration and rollback can restore them.
	MigrationSnapshot *NodeMigrationSnapshot `json:"migrationSnapshot,omitempty"`
}

type NodeMigrationSnapshot struct {
	Port                        int      `json:"port"`
	SnellPort                   int      `json:"snellPort,omitempty"`
	Listen                      string   `json:"listen"`
	PublishAddress              string   `json:"publishAddress,omitempty"`
	OutboundMode                string   `json:"outboundMode,omitempty"`
	OutboundInterface           string   `json:"outboundInterface,omitempty"`
	OutboundIP                  string   `json:"outboundIp,omitempty"`
	CertificateID               string   `json:"certificateId,omitempty"`
	TLSName                     string   `json:"tlsName,omitempty"`
	ClearedNodeInternalRouteIDs []string `json:"clearedNodeInternalRouteIds,omitempty"`
	ClearedProxyInternalIDs     []string `json:"clearedProxyInternalIds,omitempty"`
}

// NodeTemplate stores reusable node settings without a server-specific address
// or certificate. Its optional password is stored separately and encrypted.
type NodeTemplate struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Protocol      string `json:"protocol"`
	Username      string `json:"username,omitempty"`
	Port          int    `json:"port"`
	Listen        string `json:"listen"`
	Method        string `json:"method"`
	SnellVersion  int    `json:"snellVersion"`
	SnellPort     int    `json:"snellPort"`
	Obfs          string `json:"obfs"`
	ShadowTLSHost string `json:"shadowTlsHost"`
	TLSName       string `json:"tlsName"`
}

type Certificate struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Domain    string    `json:"domain"`
	DNSNames  []string  `json:"dnsNames,omitempty"`
	PEM       string    `json:"pem,omitempty"`
	Key       string    `json:"key,omitempty"`
	ExpiresAt time.Time `json:"expiresAt"`
	// Derived by the server from ExpiresAt via CertExpiryStatus; never
	// stored, so list/create responses always agree on expiry state.
	DaysUntilExpiry int  `json:"daysUntilExpiry"`
	ExpiringSoon    bool `json:"expiringSoon"`
}

type FirewallRule struct {
	ID       string `json:"id"`
	ServerID string `json:"serverId"`
	PortFrom int    `json:"portFrom"`
	PortTo   int    `json:"portTo"`
	Network  string `json:"network"`
	Source   string `json:"source"`
	// Family limits a rule to "ipv4" or "ipv6"; empty means both. With a
	// source, the source decides. omitempty keeps older agents verifying.
	Family   string `json:"family,omitempty"`
	Action   string `json:"action"`
	Comment  string `json:"comment"`
	Owner    string `json:"owner"`
	Deleting bool   `json:"deleting"`
	Status   string `json:"status"`
}

// ForwardTarget is one destination of a forward.
type ForwardTarget struct {
	Host          string     `json:"host"`
	Port          int        `json:"port"`
	ServerID      string     `json:"serverId,omitempty"`
	Override      string     `json:"override,omitempty"`
	OverrideUntil *time.Time `json:"overrideUntil,omitempty"`
	Downstream    string     `json:"downstream,omitempty"`
}

// ForwardRule terminates an inbound TCP connection or UDP association on the
// managed server and opens a new connection to one of its destinations. With
// several destinations, Balance picks among the healthy ones: "failover" uses
// the first healthy one in order, "round-robin" spreads new connections.
type ForwardRule struct {
	ID       string          `json:"id"`
	ServerID string          `json:"serverId"`
	Name     string          `json:"name"`
	Network  string          `json:"network"`
	Listen   string          `json:"listen"`
	Port     int             `json:"port"`
	Targets  []ForwardTarget `json:"targets"`
	Balance  string          `json:"balance"`
	// Empty uses protocol defaults for each socket: TCP probing for TCP,
	// passive errors for UDP, including tcp+udp rules.
	HealthCheck string `json:"healthCheck,omitempty"`
	// RouteID marks a forward the panel generated for a route; it is edited
	// through the route, never directly.
	RouteID string `json:"routeId,omitempty"`
	// RouteIDs lists routes using a shared listener. On a manual forward,
	// RouteID stays empty and the original firewall is saved below so removing
	// the last route restores the administrator's rule.
	RouteIDs          []string        `json:"routeIds,omitempty"`
	ManualBasePolicy  string          `json:"manualBasePolicy,omitempty"`
	ManualBaseSources string          `json:"manualBaseSources,omitempty"`
	ManualBaseTargets []ForwardTarget `json:"manualBaseTargets,omitempty"`
	ObserveClients                 bool            `json:"observeClients,omitempty"`
	ClientNodeID                   string          `json:"clientNodeId,omitempty"`
	EntryHop                       bool            `json:"entryHop,omitempty"`
	RouteTrafficLimit              int64           `json:"routeTrafficLimit,omitempty"`
	RouteTrafficLimitType          string          `json:"routeTrafficLimitType,omitempty"`
	RouteTrafficResetDay           int             `json:"routeTrafficResetDay,omitempty"`
	RouteTrafficTimezone           string          `json:"routeTrafficTimezone,omitempty"`
	RouteTrafficTZOffset           int             `json:"routeTrafficTzOffset,omitempty"`
	RouteUpSpeedLimitBps           int64           `json:"routeUpSpeedLimitBps,omitempty"`
	RouteDownSpeedLimitBps         int64           `json:"routeDownSpeedLimitBps,omitempty"`
	RouteTrafficBaselineUp         int64           `json:"routeTrafficBaselineUp,omitempty"`
	RouteTrafficBaselineDown       int64           `json:"routeTrafficBaselineDown,omitempty"`
	RouteTrafficBaselineCycleStart int64           `json:"routeTrafficBaselineCycleStart,omitempty"`
	EntryProtectionBlocked         bool            `json:"entryProtectionBlocked,omitempty"`
	EntryProtectionCycleStart      int64           `json:"entryProtectionCycleStart,omitempty"`
	EntryProtectionCycleEnd        int64           `json:"entryProtectionCycleEnd,omitempty"`
	FirewallPolicy                 string          `json:"firewallPolicy"`
	FirewallSources   string          `json:"firewallSources"`
	Enabled           bool            `json:"enabled"`
	Deleting          bool            `json:"deleting"`
	Status            string          `json:"status"`
	Error             string          `json:"error"`
	Uplink            int64           `json:"uplink"`
	Downlink          int64           `json:"downlink"`
}

type Subscription struct {
	ID              string     `json:"id"`
	Name            string     `json:"name"`
	CustomerID      string     `json:"customerId"`
	Format          string     `json:"format"`
	SurgeTemplateID string     `json:"surgeTemplateId,omitempty"`
	// MihomoTemplateID picks the template for ?target=mihomo&profile=1;
	// empty is the default template.
	MihomoTemplateID string `json:"mihomoTemplateId,omitempty"`
	NodeIDs         []string   `json:"nodeIds"`
	RouteIDs        []string   `json:"routeIds"`
	Enabled         bool       `json:"enabled"`
	ExpiresAt       *time.Time `json:"expiresAt"`
	URL             string     `json:"url,omitempty"`
	Uplink          int64      `json:"uplink"`
	Downlink        int64      `json:"downlink"`
	// Filled in for the list view only: nodes this subscription names whose
	// configuration is not live on their server yet, and whether the link can
	// be shown again.
	PendingNodeIDs  []string `json:"pendingNodeIds,omitempty"`
	PendingRouteIDs []string `json:"pendingRouteIds,omitempty"`
	LinkAvailable   bool     `json:"linkAvailable,omitempty"`
}

// Server roles. A server may hold several.
const (
	RoleEntry   = "entry"   // first hop of a route; subscribable
	RoleLine    = "line"    // first or middle hop of a route; subscribable
	RoleTransit = "transit" // middle hop; may also host nodes
	RoleExit    = "exit"    // hosts nodes and installs sing-box on enrollment
	RoleOther   = "other"   // general-purpose server outside route/node roles
)

func HasRole(s Server, role string) bool {
	for _, r := range s.Roles {
		if r == role {
			return true
		}
	}
	return false
}

// CanHostNodes separates node placement from route hop roles. Offline-managed
// transit servers only run the standalone forwarder and cannot host nodes.
func CanHostNodes(s Server) bool {
	return ExternalManaged(s) && HasRole(s, RoleExit) || !NoAgentManaged(s) && (HasRole(s, RoleExit) || HasRole(s, RoleTransit))
}

// InstallsCore says whether the enrollment installer includes sing-box: an
// exit always does, and a transit keeps the core it already installed so a
// repair reinstall does not strand its nodes.
func InstallsCore(s Server) bool {
	return !NoAgentManaged(s) && (HasRole(s, RoleExit) || CanHostNodes(s) && s.CoreBuild != "")
}

// Route carries clients from a first-hop server through zero or more middle
// hops to a node on an exit or transit server. Every hop listens on the same Port; the
// panel generates the forwards.
type Route struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	EntryServerID string `json:"entryServerId"`
	// ClientAddressMode selects which entry address subscriptions hand to
	// clients: "" (auto: domain → IPv4 → IPv6), "domain", "ipv4", "ipv6" or "custom".
	ClientAddressMode string `json:"clientAddressMode,omitempty"`
	// ClientAddress is the literal host published when ClientAddressMode is "custom".
	ClientAddress string `json:"clientAddress,omitempty"`
	// EntryFirewallPolicy controls which clients may reach the first hop.
	// Empty preserves the unrestricted behavior of existing routes.
	EntryFirewallPolicy  string     `json:"entryFirewallPolicy,omitempty"`
	EntryFirewallSources string     `json:"entryFirewallSources,omitempty"`
	Hops                 []RouteHop `json:"hops"`
	NodeID               string     `json:"nodeId"`
	// NodeInternal makes the last hop reach the exit server by its internal
	// address instead of its public one.
	NodeInternal bool `json:"nodeInternal"`
	// NodeSourceMode selects the last hop's address used by the exit UFW
	// allowlist, independently of the destination address selection.
	NodeSourceMode string `json:"nodeSourceMode,omitempty"`
	// NodeSourceFamily limits the exit allowlist to IPv4, IPv6 or both.
	// Empty keeps the pre-existing destination-family behavior.
	NodeSourceFamily string `json:"nodeSourceFamily,omitempty"`
	Port                     int        `json:"port"`
	Enabled                  bool       `json:"enabled"`
	Notes                    string     `json:"notes"`
	TrafficLimit             int64      `json:"trafficLimit,omitempty"`
	TrafficLimitType         string     `json:"trafficLimitType,omitempty"`
	TrafficResetDay          int        `json:"trafficResetDay,omitempty"`
	UpSpeedLimitMbps         float64    `json:"upSpeedLimitMbps,omitempty"`
	DownSpeedLimitMbps       float64    `json:"downSpeedLimitMbps,omitempty"`
	TrafficMeteringStartedAt *time.Time `json:"trafficMeteringStartedAt,omitempty"`
	// Filled in for the list view: whether every hop has applied its forward.
	Status string `json:"status,omitempty"`
	// Error is calculated for the list view and is not stored with the route.
	Error string `json:"error,omitempty"`
	// Filled in for the list view; never persisted with the route definition.
	CycleTraffic          *RouteCycleTrafficSummary `json:"cycleTraffic,omitempty"`
	EnforcementCapability string                    `json:"enforcementCapability,omitempty"`
	EnforcementNote       string                    `json:"enforcementNote,omitempty"`
	EdgeLatencies         []RouteEdgeLatency        `json:"edgeLatencies,omitempty"`
	RelayEdges            []RelayEdge               `json:"relayEdges,omitempty"`
	HealthLabel           string                    `json:"healthLabel,omitempty"`
	HealthReasons         []string                  `json:"healthReasons,omitempty"`
}

type RouteLatency struct {
	ForwardID string    `json:"forwardId"`
	Host      string    `json:"host"`
	Port      int       `json:"port"`
	TCPMs     int64     `json:"tcpMs"`
	OK        bool      `json:"ok"`
	At        time.Time `json:"at"`
}

type RouteEdgeLatency struct {
	FromServerID string    `json:"fromServerId"`
	ToServerID   string    `json:"toServerId"`
	TCPMs        int64     `json:"tcpMs"`
	OK           bool      `json:"ok"`
	At           time.Time `json:"at"`
}

// RouteHop is one middle hop. With several servers it is a load-balanced
// group: the previous hop sends to the healthy ones as Balance says.
type RouteHop struct {
	ServerIDs []string `json:"serverIds"`
	Balance   string   `json:"balance"`
	// Internal makes the previous hop reach these servers by their internal
	// addresses by default. AddressModes overrides individual group members.
	Internal bool `json:"internal"`
	// A mixed group may reach some members by public address and others by
	// internal address. Omitted members keep the group default above.
	AddressModes map[string]string `json:"addressModes,omitempty"`
	// SourceMode selects the previous hop's UFW source: auto, public or
	// internal. It does not bind the outgoing connection to an interface.
	SourceMode string `json:"sourceMode,omitempty"`
	// SourceFamily limits the UFW allowlist to IPv4, IPv6 or both. Empty
	// preserves the pre-existing destination-family behavior.
	SourceFamily string `json:"sourceFamily,omitempty"`
}

func (h RouteHop) UsesInternal(serverID string) bool {
	switch h.AddressModes[serverID] {
	case "public":
		return false
	case "internal":
		return true
	default:
		return h.Internal
	}
}

type Customer struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Notes     string    `json:"notes"`
	CreatedAt time.Time `json:"createdAt"`
}

type SubscriptionAccess struct {
	ID             string    `json:"id"`
	SubscriptionID string    `json:"subscriptionId"`
	CustomerID     string    `json:"customerId"`
	IP             string    `json:"ip"`
	At             time.Time `json:"at"`
	// UserAgent is what the client sent; Client is the software recognised
	// from it, empty when unknown.
	UserAgent string `json:"userAgent,omitempty"`
	Client    string `json:"client,omitempty"`
	// Target is the format served, empty for downloads before it was logged.
	Target string `json:"target,omitempty"`
}

type ConnectionIP struct {
	ClientIP   string    `json:"clientIp,omitempty"`
	RouteID    string    `json:"routeId,omitempty"`
	SourceKind string    `json:"sourceKind"`
	PeerIP     string    `json:"peerIp,omitempty"`
	ServerID   string    `json:"serverId"`
	NodeID     string    `json:"nodeId"`
	IP         string    `json:"ip"`
	LastSeen   time.Time `json:"lastSeen"`
	Cursor     string    `json:"cursor,omitempty"`
}

// Forward observations come only from the first hop, before source addresses
// are replaced by a relay. They do not assert a successful proxy login.
type ForwardConnectionPoint struct {
	ForwardID string    `json:"forwardId"`
	RouteID   string    `json:"routeId"`
	NodeID    string    `json:"nodeId"`
	IP        string    `json:"ip"`
	At        time.Time `json:"at"`
}

type ConnectionPoint struct {
	NodeID string `json:"nodeId"`
	IP     string `json:"ip"`
}

type Operation struct {
	ID          string `json:"id"`
	ServerID    string `json:"serverId"`
	Kind        string `json:"kind"`
	Status           string `json:"status"`
	Error            string `json:"error"`
	Revision         int64  `json:"revision"`
	EnrollGeneration int64  `json:"enrollGeneration,omitempty"`
	TargetBuild      string `json:"targetBuild,omitempty"`
	// FencingToken is issued at claim time; a report for this operation is
	// accepted only when it carries the same token, so a stale claim cannot
	// overwrite the result of a newer one.
	FencingToken string    `json:"fencingToken"`
	CreatedAt    time.Time `json:"createdAt"`
	UpdatedAt    time.Time `json:"updatedAt"`
	// Deployed summarises the node configuration this job carries, so that a
	// success report tells the panel exactly what is live on the server.
	Deployed map[string]NodeDeployment `json:"deployed,omitempty"`
}

// NodeDeployment records what one node looks like on its server: a fingerprint
// of everything a client depends on, the subscriptions with a login on it,
// and the firewall sources the server successfully applied.
type NodeDeployment struct {
	Fingerprint     string   `json:"fingerprint"`
	Subscriptions   []string `json:"subscriptions"`
	FirewallPolicy  string   `json:"firewallPolicy"`
	FirewallSources string   `json:"firewallSources"`
}

type ManagedNode struct {
	Node              Node       `json:"node"`
	Password          string     `json:"password"`
	ShadowTLSPassword string     `json:"shadowTlsPassword,omitempty"`
	Users             []NodeUser `json:"users,omitempty"`
	CertificatePEM    string     `json:"certificatePem,omitempty"`
	CertificateKey    string     `json:"certificateKey,omitempty"`
	// Upstream is the resolved SOCKS5 server for OutboundMode "socks5".
	Upstream *SOCKS5Proxy `json:"upstream,omitempty"`
}

// NodeUser is one subscription's login on a managed node. Name is unique
// across all inbounds so sing-box's user counters can be attributed exactly.
type NodeUser struct {
	SubscriptionID    string `json:"subscriptionId"`
	Name              string `json:"name"`
	Password          string `json:"password"`
	ShadowTLSPassword string `json:"shadowTlsPassword,omitempty"`
}

type SOCKS5Proxy struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username"`
	Password string `json:"password"`
}

type DesiredState struct {
	OutboundInterface      string                        `json:"outboundInterface,omitempty"`
	AgentProxy             *SOCKS5Proxy                  `json:"agentProxy,omitempty"`
	FirewallMode           string                        `json:"firewallMode,omitempty"`
	EntryTrafficProtection *EntryTrafficProtectionPolicy `json:"entryTrafficProtection,omitempty"`
	Revision               int64                         `json:"revision"`
	ProtocolVersion   int            `json:"protocolVersion"`
	Signature         string         `json:"signature"`
	UpgradeSHA256     string         `json:"upgradeSha256,omitempty"`
	CoreUpgradeSHA256 string         `json:"coreUpgradeSha256,omitempty"`
	UpgradeRelease    string         `json:"upgradeRelease,omitempty"`
	Nodes             []ManagedNode  `json:"nodes"`
	Rules             []FirewallRule `json:"rules"`
	Forwards          []ForwardRule  `json:"forwards"`
	// HostRules are the rule lines (as `ufw status numbered` prints them,
	// without the number) a "ufw.delete" job removes, each on its own.
	HostRules  []string           `json:"hostRules,omitempty"`
	HealthScan *HealthScanOptions `json:"healthScan,omitempty"`
}

type Job struct {
	ID           string       `json:"id"`
	ServerID     string       `json:"serverId"`
	Kind         string       `json:"kind"`
	FencingToken string       `json:"fencingToken"`
	State        DesiredState `json:"state"`
	// StateRaw is State exactly as the panel sent it, kept by the agent when
	// it decodes a job; the panel's signature covers these bytes. It is
	// written out only by the agent, so a saved job keeps them.
	StateRaw json.RawMessage `json:"stateRaw,omitempty"`
}

// UnmarshalJSON keeps the state's bytes as received next to the decoded
// state. A job the agent saved itself carries them as stateRaw.
func (j *Job) UnmarshalJSON(data []byte) error {
	type plain Job
	var aux struct {
		plain
		State json.RawMessage `json:"state"`
	}
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	*j = Job(aux.plain)
	raw := aux.StateRaw
	if len(raw) == 0 {
		raw = aux.State
	}
	if len(raw) == 0 || string(raw) == "null" {
		j.StateRaw = nil
		return nil
	}
	j.StateRaw = append(json.RawMessage(nil), raw...)
	return json.Unmarshal(raw, &j.State)
}

type TrafficPoint struct {
	NodeID     string    `json:"nodeId"`
	InstanceID string    `json:"instanceId"`
	Sequence   int64     `json:"sequence"`
	Uplink     int64     `json:"uplink"`
	Downlink   int64     `json:"downlink"`
	At         time.Time `json:"at"`
}

type UserTrafficPoint struct {
	NodeID         string    `json:"nodeId"`
	SubscriptionID string    `json:"subscriptionId"`
	InstanceID     string    `json:"instanceId"`
	Sequence       int64     `json:"sequence"`
	Uplink         int64     `json:"uplink"`
	Downlink       int64     `json:"downlink"`
	At             time.Time `json:"at"`
}

type ForwardTrafficPoint struct {
	ForwardID  string    `json:"forwardId"`
	InstanceID string    `json:"instanceId"`
	Uplink     int64     `json:"uplink"`
	Downlink   int64     `json:"downlink"`
	UpdatedAt  time.Time `json:"updatedAt"`
}

type ServerTrafficPoint struct {
	BootID    string    `json:"bootId"`
	Interface string    `json:"interface"`
	Sequence  int64     `json:"sequence"`
	Rx        int64     `json:"rx"`
	Tx        int64     `json:"tx"`
	At        time.Time `json:"at"`
}

type AgentReport struct {
	ForwardConnections     []ForwardConnectionPoint `json:"forwardConnections,omitempty"`
	RouteLatencies         []RouteLatency           `json:"routeLatencies,omitempty"`
	RelayStates            []RelayState             `json:"relayStates,omitempty"`
	ObservedIPv4           string                   `json:"observedIpv4,omitempty"`
	OutboundBindingSupport bool                     `json:"outboundBindingSupport,omitempty"`
	OutboundIPSupport      bool                     `json:"outboundIpSupport,omitempty"`
	OutboundIPs            []InterfaceIP            `json:"outboundIps,omitempty"`
	ManualFirewallSupport  bool                     `json:"manualFirewallSupport,omitempty"`
	JobID                  string                   `json:"jobId,omitempty"`
	JobKind                string                   `json:"jobKind,omitempty"`
	JobStatus              string                   `json:"jobStatus,omitempty"`
	JobError               string                   `json:"jobError,omitempty"`
	FencingToken           string                   `json:"fencingToken,omitempty"`
	OS                     string                   `json:"os,omitempty"`
	Arch                   string                   `json:"arch,omitempty"`
	AgentVersion           string                   `json:"agentVersion,omitempty"`
	AgentBuild             string                   `json:"agentBuild,omitempty"`
	AgentSelfUpdate        bool                     `json:"agentSelfUpdate,omitempty"`
	NodeFirewallPolicies   bool                     `json:"nodeFirewallPolicies,omitempty"`
	NodeDomainBlock        bool                     `json:"nodeDomainBlock,omitempty"`
	NodeSOCKSOutbound      bool                     `json:"nodeSocksOutbound,omitempty"`
	MultiUserStats         bool                     `json:"multiUserStats,omitempty"`
	ForwardSupport             bool                         `json:"forwardSupport,omitempty"`
	ForwardTCPUDP              bool                         `json:"forwardTcpUdp,omitempty"`
	ForwardTrafficLimitSupport bool                         `json:"forwardTrafficLimitSupport,omitempty"`
	ShadowTLSAuth              bool                         `json:"shadowTlsAuth,omitempty"`
	SnellFixedPort         bool                     `json:"snellFixedPort,omitempty"`
	SnellV6                bool                     `json:"snellV6,omitempty"`
	HostMonitor            bool                     `json:"hostMonitor,omitempty"`
	AgentProxySupport      bool                     `json:"agentProxySupport,omitempty"`
	ReleaseKeyPinned       bool                     `json:"releaseKeyPinned,omitempty"`
	CoreVersion            string                   `json:"coreVersion,omitempty"`
	CoreBuild              string                   `json:"coreBuild,omitempty"`
	BuildDigest            string                   `json:"buildDigest,omitempty"`
	CoreDigest             string                   `json:"coreDigest,omitempty"`
	CoreSelfUpdate         bool                     `json:"coreSelfUpdate,omitempty"`
	UFWStatus              string                   `json:"ufwStatus,omitempty"`
	StatsStatus            string                   `json:"statsStatus,omitempty"`
	IPv4                   string                   `json:"ipv4,omitempty"`
	IPv6                   string                   `json:"ipv6,omitempty"`
	Traffic                []TrafficPoint           `json:"traffic,omitempty"`
	UserTraffic            []UserTrafficPoint       `json:"userTraffic,omitempty"`
	ForwardTraffic         []ForwardTrafficPoint        `json:"forwardTraffic,omitempty"`
	RouteTrafficStates     []RouteTrafficState          `json:"routeTrafficStates,omitempty"`
	EntryProtectionState   *EntryTrafficProtectionState `json:"entryProtectionState,omitempty"`
	ServerTraffic          []ServerTrafficPoint         `json:"serverTraffic,omitempty"`
	Connections            []ConnectionPoint        `json:"connections,omitempty"`
	// HostReported marks a report that carries the host firewall fields below,
	// so that empty values mean "none" rather than "not sampled".
	HostReported     bool       `json:"hostReported,omitempty"`
	SSHPorts         []int      `json:"sshPorts,omitempty"`
	FirewallConflict string     `json:"firewallConflict,omitempty"`
	UFWRules         []string   `json:"ufwRules,omitempty"`
	AgentTime        *time.Time `json:"agentTime,omitempty"`
}

type MonitorSample struct {
	At           time.Time `json:"at"`
	CPU          float64   `json:"cpu"`
	Load1        float64   `json:"load1"`
	Load5        float64   `json:"load5"`
	Load15       float64   `json:"load15"`
	RAMUsed      int64     `json:"ramUsed"`
	RAMTotal     int64     `json:"ramTotal"`
	SwapUsed     int64     `json:"swapUsed"`
	SwapTotal    int64     `json:"swapTotal"`
	DiskUsed     int64     `json:"diskUsed"`
	DiskTotal    int64     `json:"diskTotal"`
	NetUp        int64     `json:"netUp"`
	NetDown      int64     `json:"netDown"`
	NetTotalUp   int64     `json:"netTotalUp"`
	NetTotalDown int64     `json:"netTotalDown"`
	TCP          int       `json:"tcp"`
	UDP          int       `json:"udp"`
	Process      int       `json:"process"`
	Uptime       int64     `json:"uptime"`
}

type MonitorHost struct {
	CPUName          string `json:"cpuName"`
	CPUCores         int    `json:"cpuCores"`
	CPUPhysicalCores int    `json:"cpuPhysicalCores"`
	Arch             string `json:"arch"`
	OS               string `json:"os"`
	Kernel           string `json:"kernel"`
	Virtualization   string `json:"virtualization"`
	MemTotal         int64  `json:"memTotal"`
	SwapTotal        int64  `json:"swapTotal"`
	DiskTotal        int64  `json:"diskTotal"`
}

type PingTask struct {
	ID              string `json:"id"`
	Target          string `json:"target"`
	IntervalSeconds int    `json:"intervalSeconds"`
}

// PingResult reports one probe cycle for a ping task.
// Current agents send a 5-packet sequential burst per cycle (200ms gap, 1s per-probe
// timeout; RTT >= 1s is counted as packet loss). Legacy agents omit Sent/Lost (Sent == 0)
// and are ingested as a single-packet probe for backwards compatibility.
type PingResult struct {
	TaskID string    `json:"taskId"`
	At     time.Time `json:"at"`
	Ms     int       `json:"ms"`             // average RTT of the successful probes in this burst; -1 when all were lost
	Sent   int       `json:"sent,omitempty"` // probes sent in this burst; 0/absent = legacy agent, ingested as one probe
	Lost   int       `json:"lost,omitempty"` // probes lost in this burst
}

type MonitorRequest struct {
	SentAt time.Time     `json:"sentAt,omitempty"`
	Sample MonitorSample `json:"sample"`
	Host   *MonitorHost  `json:"host,omitempty"`
	Pings  []PingResult  `json:"pings,omitempty"`
}

type MonitorResponse struct {
	Pings []PingTask `json:"pings"`
}

type CycleTrafficSummary struct {
	StartAt time.Time `json:"startAt"`
	ResetAt time.Time `json:"resetAt"`
	Rx      int64     `json:"rx"`
	Tx      int64     `json:"tx"`
	Used    int64     `json:"used"`
	Limit   int64     `json:"limit"`
	Type    string    `json:"type"`
}

// RouteCycleTrafficSummary is the panel-computed current-cycle metering view
// attached to Route responses. MeteringStartedAt marks when cycle metering
// began so pre-existing cumulative history is never confused with cycle usage.
type RouteCycleTrafficSummary struct {
	StartAt           time.Time  `json:"startAt"`
	ResetAt           time.Time  `json:"resetAt"`
	MeteringStartedAt *time.Time `json:"meteringStartedAt,omitempty"`
	HasHistoricalGap  bool       `json:"hasHistoricalGap,omitempty"`
	Uplink            int64      `json:"uplink"`
	Downlink          int64      `json:"downlink"`
	Used              int64      `json:"used"`
	Limit             int64      `json:"limit"`
	Type              string     `json:"type"`
	AutoPaused        bool       `json:"autoPaused,omitempty"`
	PauseReason       string     `json:"pauseReason,omitempty"`
	PausedAt          *time.Time `json:"pausedAt,omitempty"`
}

// RouteTrafficState is reported by mui-forward on the entry server for each
// entry-hop route. Both TCP and UDP entry listeners for a route share one record.
type RouteTrafficState struct {
	RouteID      string     `json:"routeId"`
	CycleStartMs int64      `json:"cycleStartMs"`
	CycleEndMs   int64      `json:"cycleEndMs"`
	Uplink       int64      `json:"uplink"`
	Downlink     int64      `json:"downlink"`
	Used         int64      `json:"used"`
	Limit        int64      `json:"limit"`
	LimitType    string     `json:"limitType"`
	ResetDay     int        `json:"resetDay,omitempty"`
	Timezone     string     `json:"timezone,omitempty"`
	TZOffset     int        `json:"tzOffset,omitempty"`
	Paused       bool       `json:"paused,omitempty"`
	PausedAt     *time.Time `json:"pausedAt,omitempty"`
	InstanceID   string     `json:"instanceId,omitempty"`
	UpdatedAt    time.Time  `json:"updatedAt,omitempty"`
}

// EntryTrafficProtectionPolicy is pushed to entry/line servers in DesiredState
// so the local Agent can enforce total traffic protection even if the panel
// becomes unreachable.
type EntryTrafficProtectionPolicy struct {
	Enabled          bool   `json:"enabled"`
	LimitBytes       int64  `json:"limitBytes"`
	ThresholdPercent int    `json:"thresholdPercent"`
	LimitType        string `json:"limitType"`
	ResetDay         int    `json:"resetDay"`
	Timezone         string `json:"timezone,omitempty"`
	TZOffset         int    `json:"tzOffset,omitempty"`
	CycleStartMs     int64  `json:"cycleStartMs"`
	CycleEndMs       int64  `json:"cycleEndMs,omitempty"`
	BaselineRx       int64  `json:"baselineRx"`
	BaselineTx       int64  `json:"baselineTx"`
}

// EntryTrafficProtectionState records whether entry server total traffic
// protection is currently active for the current billing cycle.
type EntryTrafficProtectionState struct {
	Active           bool       `json:"active"`
	CycleStartMs     int64      `json:"cycleStartMs,omitempty"`
	TriggeredAt      *time.Time `json:"triggeredAt,omitempty"`
	TriggeredUsed    int64      `json:"triggeredUsed,omitempty"`
	ThresholdBytes   int64      `json:"thresholdBytes,omitempty"`
	LimitBytes       int64      `json:"limitBytes,omitempty"`
	AffectedRouteIDs []string   `json:"affectedRouteIds,omitempty"`
	Source           string     `json:"source,omitempty"`
}
