// Online transit and exit servers may host nodes. Entry and line servers
// can be the first hop of a route; transit and line servers a middle hop;
// other marks general-purpose servers outside route and node roles.
export type Role = "entry" | "line" | "transit" | "exit" | "other";
export type OfflineInstallGuide = {
    migrationCommand?: string;
    proxyNotice?: string;
    command: string;
    signed: boolean;
    exampleConfig?: string;
    downloads: { arch: string; command: string; files: { name: string; url: string }[] }[];
};
export type InstallGuide = {
  installCommand: string;
  offlineInstall: OfflineInstallGuide;
  standaloneInstall: OfflineInstallGuide;
};
export const roleLabels: Record<Role, string> = { entry: "入口", line: "线路", transit: "中转", exit: "落地", other: "其他" };
export type BillingCycle = "" | "month" | "quarter" | "halfyear" | "year" | "2year" | "3year" | "days";
export type TrafficLimitType = "sum" | "up" | "down" | "max" | "min";
export type RouteTrafficLimitType = "sum" | "up" | "down";
export type CycleTrafficSummary = {
  startAt: string;
  resetAt: string;
  rx: number;
  tx: number;
  used: number;
  limit: number;
  type: TrafficLimitType;
};
export type RouteCycleTrafficSummary = {
  startAt: string;
  resetAt: string;
  meteringStartedAt?: string;
  hasHistoricalGap?: boolean;
  uplink: number;
  downlink: number;
  used: number;
  limit: number;
  type: RouteTrafficLimitType;
  autoPaused?: boolean;
  pauseReason?: "route_quota" | "entry_protection" | "";
  pausedAt?: string;
};
export type EntryTrafficProtectionState = {
  active: boolean;
  cycleStartMs?: number;
  triggeredAt?: string;
  triggeredUsed?: number;
  thresholdBytes?: number;
  limitBytes?: number;
  affectedRouteIds?: string[];
  source?: string;
};
export type Server = {
  managementMode?: "online" | "offline" | "external";
  managementMigrationFrom?: "online" | "offline";
  offlineExportedRevision?: number;
  offlineExportedAt?: string;
  id: string;
  name: string;
  roles: Role[];
  internalAddress: string;
  outboundInterface?: string;
  outboundBindingSupport?: boolean;
  outboundIpSupport?: boolean;
  outboundIps?: { interface: string; ip: string }[];
  nodeDomainBlock?: boolean;
  nodeSocksOutbound?: boolean;
  firewallMode?: "ufw" | "manual";
  agentProxyNodeId?: string;
  agentProxyInternal?: boolean;
  agentProxySourceMode?: "" | "auto" | "public" | "internal";
  agentProxySupport?: boolean;
  manualFirewallSupport?: boolean;
  country: string;
  region: string;
  city: string;
  provider: string;
  tags: string;
  notes: string;
  ipv4: string;
  ipv6: string;
  autoSyncPublicIp?: boolean;
  domain: string;
  expiresAt?: string;
  price?: number;
  currency?: string;
  billingCycle?: BillingCycle;
  billingCycleDays?: number;
  autoRenew?: boolean;
  trafficLimit?: number;
  trafficLimitType?: TrafficLimitType;
  trafficResetDay?: number;
  trafficProtectionEnabled?: boolean;
  trafficProtectionThreshold?: number;
  trafficProtectionState?: EntryTrafficProtectionState;
  group?: string;
  sortWeight?: number;
  alertMuted?: boolean;
  cycleTraffic?: CycleTrafficSummary;
  publicNote?: string;
  publicVisible?: boolean;
  publicName?: string;
  status: string;
  os: string;
  arch: string;
  agentVersion: string;
  agentBuild: string;
  agentSelfUpdate: boolean;
  nodeFirewallPolicies: boolean;
  multiUserStats: boolean;
  forwardSupport: boolean;
  forwardTcpUdp?: boolean;
  forwardTrafficLimitSupport?: boolean;
  shadowTlsAuth?: boolean;
  snellFixedPort?: boolean;
  snellV6?: boolean;
  hostMonitor?: boolean;
  releaseKeyPinned?: boolean;
  appliedRevision: number;
  reapplyPending?: boolean;
  coreVersion: string;
  coreBuild: string;
  coreSelfUpdate: boolean;
  ufwStatus: string;
  statsStatus: string;
  networkRx: number;
  networkTx: number;
  lastSeen?: string;
  revision: number;
  detectedIpv4?: string;
  detectedIpv6?: string;
  clockSkewSeconds?: number;
  sshPorts?: number[] | null;
  firewallConflict?: string;
  ufwRules?: string[] | null;
  faultMark?: ServerFaultMark;
  idsSummary?: ServerIDSSummary;
};
export type ServerFaultMark = {
  note?: string;
  since: string;
  until?: string;
};
export type IDSSSHLogin = {
  at: string;
  user: string;
  ip: string;
  method: string;
};
export type IDSSSHFail = {
  ip: string;
  count: number;
};
export type IDSListenPort = {
  proto: string;
  address?: string;
  port: number;
  process?: string;
  pid?: number;
};
export type IDSAllowedPort = {
  proto: string;
  port: number;
  note?: string;
  createdAt: string;
};
export type IDSEvent = {
  id: string;
  serverId: string;
  kind: "ssh_login" | "ssh_compromise" | "ssh_bruteforce" | "suspicious_port" | string;
  severity: "info" | "warn" | "critical" | string;
  at: string;
  ip?: string;
  user?: string;
  detail: string;
};
export type ServerIDSSummary = {
  sshFails24h: number;
  sshUniqueIps24h: number;
  suspiciousPortCount: number;
  lastLogin?: IDSSSHLogin;
  lastReportedAt?: string;
};
export type ServerIDSDetail = {
  sshFails24h: number;
  sshUniqueIps24h: number;
  topFailIps: IDSSSHFail[];
  baselinePorts: IDSListenPort[];
  allowedPorts: IDSAllowedPort[];
  suspiciousPorts: IDSListenPort[];
  events: IDSEvent[];
  logSource?: string;
  lastReportedAt?: string;
};
export type HealthGrade = "critical" | "high" | "medium" | "good" | "incomplete" | "unscanned" | "unsupported";
export type HealthSeverity = "critical" | "high" | "medium" | "low" | "info";
export type HealthCounts = {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  pass: number;
  unknown: number;
  na: number;
  ignored?: number;
  total: number;
};
export type HealthRemediation = {
  debian?: string;
  alpine?: string;
};
export type HealthPackageUpdate = {
  name: string;
  current?: string;
  candidate: string;
  security?: boolean;
  critical?: boolean;
};
export type HealthSSHKeyFinding = {
  user: string;
  type: string;
  fingerprint: string;
  rsaBits?: number;
  comment?: string;
  options?: string[];
  issue: "untrusted" | "weak" | "untrusted_and_weak" | string;
  reason?: string;
};
export type HealthSSHKeyFileIssue = {
  user: string;
  path: string;
  reason: "oversized" | "read_error" | "not_regular" | string;
  size?: number;
  error?: string;
};
export type HealthIgnoreInfo = {
  version?: string;
  reason: string;
  severity?: HealthSeverity | string;
  until: string;
  createdBy: string;
  createdAt: string;
};
export type HealthLoginUserFinding = {
  name: string;
  uid: number;
  shell: string;
};
export type HealthRiskyPort = {
  port: number;
  name: string;
};
export type HealthVersionDataProductStatus = {
  product: string;
  label: string;
  source: "cache" | "builtin" | "missing" | string;
  fetchedAt?: string;
  error?: string;
  errorAt?: string;
  retryAt?: string;
  retryAfterSeconds?: number;
};
export type HealthVersionDataStatus = {
  enabled: boolean;
  refreshing: boolean;
  started?: boolean;
  cooldownSeconds?: number;
  builtinGeneratedAt?: string;
  products: HealthVersionDataProductStatus[];
};
export type HealthDockerHubStatus = {
  configured: boolean;
  username?: string;
};
export type HealthTrivyStatus = {
  configured: boolean;
  dbUpdatedAt?: string;
  dbStale?: boolean;
  trivyVersion?: string;
  running: number;
  queued: number;
};
export type HealthSettingsResponse = {
  refreshIndex: boolean;
  fetchVersionData: boolean;
  imageScanEnabled: boolean;
  riskyPorts: HealthRiskyPort[];
  defaultRiskyPorts: HealthRiskyPort[];
  versionData?: HealthVersionDataStatus;
  dockerHub?: HealthDockerHubStatus;
  trivy?: HealthTrivyStatus;
};
export type HealthBatchSkippedItem = {
  serverId: string;
  serverName?: string;
  reason: string;
};
export type HealthBatchStatus = {
  batchId: string;
  total: number;
  done: number;
  failed: number;
  skipped?: number;
  running: number;
  waiting: number;
  failedItems?: HealthBatchSkippedItem[];
  skippedItems?: HealthBatchSkippedItem[];
};
export type HealthBatchScanResponse = {
  batchId: string;
  queued: string[];
  skipped: HealthBatchSkippedItem[];
  batch?: HealthBatchStatus;
};
export type HealthOverviewResponse = {
  servers: ServerHealthSummary[];
  batch?: HealthBatchStatus;
};
export type HealthTableColumnKind = "text" | "mono" | "num" | "badge" | string;
export type HealthTableTone = "" | "danger" | "warn" | "muted" | "ok" | string;
export type HealthTableColumn = {
  label: string;
  kind?: HealthTableColumnKind;
};
export type HealthTableCell = {
  text: string;
  tone?: HealthTableTone;
  title?: string;
};
export type HealthResultTable = {
  columns: HealthTableColumn[];
  rows: HealthTableCell[][];
  rowsTotal?: number;
  notes?: string[];
};
export type HealthImageUnsupportedRow = {
  container: string;
  image: string;
  kind: string;
  reason: string;
};
export type HealthImageVulnExposure = "published" | "proxy" | "uncertain" | "host" | "none" | string;
export type HealthImageVulnRow = {
  container: string;
  image: string;
  exposure: HealthImageVulnExposure;
  exposureNote?: string;
  criticalFixable: number;
  highFixable: number;
  criticalUnfixable: number;
  highUnfixable: number;
  medium: number;
  low: number;
};
export type HealthRebootReadinessVerdict = "safe" | "caution" | "blocked" | "unknown";
export type HealthRebootReadinessGroup = "boot" | "access" | "service";
export type HealthRebootReadinessItemStatus = "pass" | "warn" | "fail" | "unknown";
export type HealthRebootReadinessItem = {
  id: string;
  group: HealthRebootReadinessGroup | string;
  status: HealthRebootReadinessItemStatus | string;
  title: string;
  detail: string;
};
export type HealthRebootReadiness = {
  verdict: HealthRebootReadinessVerdict | string;
  summary?: string;
  items?: HealthRebootReadinessItem[];
};
export type HealthCheckResult = {
  id: string;
  category: "patch" | "ssh" | "account" | "exposure" | "app" | "system" | string;
  title: string;
  status: "pass" | "fail" | "unknown" | "na" | string;
  severity: HealthSeverity | string;
  summary: string;
  actual?: string;
  risk?: string;
  remediation?: HealthRemediation;
  sshWarning?: boolean;
  canUpgrade?: boolean;
  packages?: HealthPackageUpdate[];
  packagesTotal?: number;
  rebootDays?: number;
  rebootReadiness?: HealthRebootReadiness;
  sshKeys?: HealthSSHKeyFinding[];
  sshKeyIncompleteFiles?: HealthSSHKeyFileIssue[];
  sshKeyIncompleteFilesTruncated?: boolean;
  sshKeysTotal?: number;
  sshKeysTruncated?: boolean;
  newLoginUsers?: HealthLoginUserFinding[];
  firstFailedAt?: string;
  ignored?: boolean;
  ignoreVersion?: string;
  ignore?: HealthIgnoreInfo;
  ignoreExpiredBySeverity?: boolean;
  ignorePausedByReenroll?: boolean;
  imageScanPending?: boolean;
  imageVulnRows?: HealthImageVulnRow[];
  imageVulnRowsTotal?: number;
  imageVulnCleanCount?: number;
  imageVulnPending?: string[];
  imageUnsupportedRows?: HealthImageUnsupportedRow[];
  imageUnsupportedTotal?: number;
  table?: HealthResultTable;
};
export type HealthScanRef = {
  id: string;
  status: string;
  error?: string;
  createdAt: string;
  updatedAt: string;
};
export type ServerHealthSummary = {
  serverId: string;
  supported: boolean;
  unsupportedReason?: string;
  grade: HealthGrade;
  counts: HealthCounts;
  scannedAt?: string;
  agentVersion?: string;
  incompleteReason?: string;
  staleAfterReenroll?: boolean;
  rebootSummary?: string;
  activeScan?: HealthScanRef;
};
export type HealthSoftwareVersion = {
  name: string;
  package?: string;
  source: string;
  sourceKind?: "package" | "third_party" | "container" | "panel" | "unmanaged" | string;
  currentVersion: string;
  candidateVersion?: string;
  candidateNote?: string;
  candidateSecurity?: boolean;
  candidatePinned?: boolean;
  upstreamLatest?: string;
  upstreamRefOnly?: boolean;
  supportStatus?: "maintained" | "expiring_soon" | "eol" | "unknown" | "none" | string;
  supportEolDate?: string;
  patchBehind?: boolean;
  note?: string;
};
export type HealthFleetSoftwareServer = {
  serverId: string;
  serverName: string;
};
export type HealthFleetSoftwareVersion = {
  version: string;
  count: number;
  servers: HealthFleetSoftwareServer[];
  hasSecurityUpdate?: boolean;
  eol?: boolean;
  patchBehind?: boolean;
};
export type HealthFleetSoftwareItem = {
  name: string;
  totalServers: number;
  versions: HealthFleetSoftwareVersion[];
};
export type HealthFleetSoftwareResponse = {
  scannedServers: number;
  totalSupported: number;
  versionDataStale?: boolean;
  versionDataUpdatedAt?: string;
  items: HealthFleetSoftwareItem[];
};
export type HealthImageVulnItem = {
  id: string;
  pkgName: string;
  installedVersion: string;
  fixedVersion: string;
  severity: "critical" | "high" | string;
  title?: string;
};
export type HealthImageScanResult = {
  criticalFixable: number;
  highFixable: number;
  criticalUnfixed: number;
  highUnfixed: number;
  medium: number;
  low: number;
  unknown?: number;
  total: number;
  findings?: HealthImageVulnItem[];
  truncated?: boolean;
  javaDbSkipped?: boolean;
};
export type HealthImageContainerScan = {
  containerName: string;
  image: string;
  imageRef?: string;
  digest?: string;
  platform?: string;
  exposed?: boolean;
  status: "queued" | "running" | "done" | "failed" | "unsupported" | "notQueued" | string;
  error?: string;
  finishedAt?: string;
  dbUpdatedAt?: string;
  trivyVersion?: string;
  result?: HealthImageScanResult;
  rescanning?: boolean;
  previousFinishedAt?: string;
};
export type ServerHealthReport = {
  serverId: string;
  supported: boolean;
  unsupportedReason?: string;
  minAgentVersion: string;
  osFamily?: string;
  osPretty?: string;
  grade: HealthGrade;
  counts: HealthCounts;
  incompleteReason?: string;
  scannedAt?: string;
  agentVersion?: string;
  reportVersion?: string;
  staleAfterReenroll?: boolean;
  versionDataStale?: boolean;
  versionDataUpdatedAt?: string;
  checks: HealthCheckResult[];
  softwareVersions?: HealthSoftwareVersion[];
  imageScans?: HealthImageContainerScan[];
  imageScanPendingCount?: number;
  imageScanDbUpdatedAt?: string;
  imageScanDbStale?: boolean;
  imageScanDisabledReason?: string;
  errors?: Record<string, string>;
  activeScan?: HealthScanRef;
  lastFailedScan?: HealthScanRef;
};
export const canHostNodes = (server: Partial<Server>) =>
  (server.managementMode === "external" && !!server.roles?.includes("exit") ||
    server.managementMode !== "offline" && server.managementMode !== "external" && !!server.roles?.some((r) => r === "exit" || r === "transit"));

export const canMigrateTargetServer = (server: Partial<Server>, excludeServerId: string) =>
  !!server.id &&
  server.id !== excludeServerId &&
  server.managementMode !== "external" &&
  server.managementMode !== "offline" &&
  canHostNodes(server) &&
  server.status === "online";

export type Node = {
  id: string;
  serverId: string;
  name: string;
  protocol: "ss" | "snell" | "anytls" | "socks5";
  singleUser?: boolean;
  username?: string;
  port: number;
  listen: string;
  publishAddress: string;
  outboundMode?: "inherit" | "system" | "interface" | "ip" | "socks5" | "";
  outboundInterface?: string;
  outboundIp?: string;
  outboundNodeId?: string;
  blockedDomains?: string[];
  method: string;
  snellVersion: number;
  snellPort?: number;
  obfs: string;
  shadowTlsHost: string;
  tlsName: string;
  certificateId: string;
  firewallPolicy: "all" | "restricted" | "manual";
  firewallSources: string;
  // Off: ordinary clients use routes. Assigned Agents get independent
  // source rules, regardless of client subscription visibility.
  direct: boolean;
  routeSources?: string;
  agentProxySources?: string;
  enabled: boolean;
  deleting?: boolean;
  migratingFromServerId?: string;
  migratedAt?: string;
  previousServerId?: string;
  status: string;
  error: string;
  uplink: number;
  downlink: number;
  createdAt: string;
};
export type NodeMigrateRequest = {
  targetServerId?: string;
  port?: number;
  snellPort?: number;
  listen?: string;
  publishAddress?: string;
  outboundMode?: string;
  outboundIp?: string;
  outboundInterface?: string;
  certificateId?: string;
  tlsName?: string;
  force?: boolean;
};
export type NodeMigrateSuggested = {
  port: number;
  portReusable: boolean;
  snellPort?: number;
  snellPortReusable?: boolean;
  listen: string;
  publishAddress: string;
  outboundMode: string;
  outboundIp?: string;
  outboundInterface: string;
  certificateId?: string;
  tlsName?: string;
};
export type NodeMigrateImpact = {
  routes: string[];
  subscriptions: string[];
  agentProxies: string[];
  upstreamUsers: string[];
};
export type NodeMigratePreview = {
  nodeId: string;
  nodeName: string;
  protocol: Node["protocol"];
  sourceServerId: string;
  sourceServerName: string;
  targetServerId: string;
  targetServerName: string;
  canMigrate: boolean;
  blockers: string[];
  warnings: string[];
  suggested: NodeMigrateSuggested;
  impact: NodeMigrateImpact;
};
export type ServerBatchMigratePreview = {
  sourceServerId: string;
  sourceServerName: string;
  targetServerId: string;
  targetServerName: string;
  canMigrate: boolean;
  blockers: string[];
  warnings: string[];
  nodes: NodeMigratePreview[];
};
export type NodeTemplate = {
  id: string;
  name: string;
  protocol: Node["protocol"];
  username?: string;
  port: number;
  listen: string;
  method: string;
  snellVersion: number;
  snellPort?: number;
  obfs: string;
  shadowTlsHost: string;
  tlsName: string;
};
export type Certificate = {
  id: string;
  name: string;
  domain: string;
  pendingServers?: string[];
  dnsNames?: string[];
  pem: string;
  key?: string;
  expiresAt: string;
  // Served by the backend: days until expiry and the <=30 day alert flag.
  // The frontend never computes expiry itself; missing fields mean "not expiring".
  daysUntilExpiry?: number;
  expiringSoon?: boolean;
};
export type FirewallRule = {
  id: string;
  serverId: string;
  portFrom: number;
  portTo: number;
  network: string;
  source: string;
  // Empty applies to IPv4 and IPv6; with a source, the source decides.
  family?: "" | "ipv4" | "ipv6";
  action: string;
  comment: string;
  owner: string;
  deleting?: boolean;
  status: string;
};
export type ForwardRule = {
  id: string;
  serverId: string;
  name: string;
  network: "tcp" | "udp" | "tcp+udp";
  listen: string;
  port: number;
  targets: { host: string; port: number }[];
  balance: "failover" | "round-robin" | "";
  healthCheck?: "tcp" | "none" | "";
  // Set on forwards the panel generated for a route; edit the route instead.
  routeId?: string;
  routeIds?: string[];
  firewallPolicy: "all" | "restricted" | "manual" | "closed";
  firewallSources: string;
  enabled: boolean;
  deleting: boolean;
  status: string;
  error: string;
  uplink: number;
  downlink: number;
};
export type Subscription = {
  id: string;
  name: string;
  customerId?: string;
  format: string;
  surgeTemplateId?: string;
  mihomoTemplateId?: string;
  nodeIds: string[];
  routeIds: string[];
  enabled: boolean;
  expiresAt?: string;
  url?: string;
  uplink: number;
  downlink: number;
  pendingNodeIds?: string[];
  pendingRouteIds?: string[];
  linkAvailable?: boolean;
};
export type SurgeTemplate = { id: string; name: string; template: string; custom?: boolean };
// Mihomo complete-configuration templates have the same shape.
export type ProfileTemplate = SurgeTemplate;
// Paste import of seller share links (POST /api/nodes/import/parse). The
// preview never carries passwords.
export type NodeImportStatus = "create" | "duplicate" | "unsupported" | "invalid";
export type NodeImportLine = {
  line: number; status: NodeImportStatus; reason?: string; scheme?: string; protocol?: Node["protocol"]; method?: string;
  name?: string; address?: string; port?: number; serverKey?: string;
};
export type NodeImportServer = { key: string; id?: string; new: boolean; name: string; country: string; address: string };
export type NodeImportPlan = { lines: NodeImportLine[]; servers: NodeImportServer[] };
export type NodeImportResult = { servers: Server[]; nodes: Node[]; skipped: NodeImportLine[] };
export type RouteSourceMode = "auto" | "public" | "internal";
export type RouteSourceFamily = "ipv4" | "ipv6" | "both";
export type RouteHop = { serverIds: string[]; balance: "failover" | "round-robin"; internal: boolean; addressModes?: Record<string, "public" | "internal">; sourceMode?: RouteSourceMode; sourceFamily?: RouteSourceFamily };
export type RelayStatus = "normal" | "degraded" | "down";
export type RelayAutoState = RelayStatus | "probation";
export type RelayReport = {
  forwardId: string; serverId: string; host: string; port: number;
  state: RelayAutoState; source: "manual" | "auto"; autoState: RelayAutoState;
  reason: "probe_failed" | "dial_failed" | "manual" | "healthy" | "slow_handshake" | "probe_loss" | "blackhole" | "recovering" | "downstream_down";
  since: string; autoSince?: string; autoReason?: RelayReport["reason"];
  stats?: { probeSuccesses: number; medianMs: number; baselineMs: number; passiveBadPercent: number; passiveSamples: number };
};
export type RelayOverride = { fromServerId: string; toServerId: string; state: RelayStatus; until?: string; note: string };
export type RelayEdge = {
  fromServerId: string;
  toServerId: string;
  reported?: RelayReport;
  override?: RelayOverride;
  availability?: "offline" | "upgrade";
  downstreamFlapping?: boolean;
};
export type RouteClientAddressMode = "" | "domain" | "ipv4" | "ipv6" | "custom";
export type Route = {
  id: string;
  name: string;
  entryServerId: string;
  clientAddressMode?: RouteClientAddressMode;
  clientAddress?: string;
  entryFirewallPolicy?: "all" | "restricted";
  entryFirewallSources?: string;
  hops: RouteHop[];
  nodeId: string;
  nodeInternal: boolean;
  nodeSourceMode?: RouteSourceMode;
  nodeSourceFamily?: RouteSourceFamily;
  port: number;
  enabled: boolean;
  notes: string;
  trafficLimit?: number;
  trafficLimitType?: RouteTrafficLimitType;
  trafficResetDay?: number;
  upSpeedLimitMbps?: number;
  downSpeedLimitMbps?: number;
  trafficMeteringStartedAt?: string;
  status?: string;
  error?: string;
  cycleTraffic?: RouteCycleTrafficSummary;
  enforcementCapability?: "full" | "upgrade_required" | "offline" | "manual_firewall" | "unavailable";
  enforcementNote?: string;
  relayEdges?: RelayEdge[];
  edgeLatencies?: { fromServerId: string; toServerId: string; tcpMs: number; ok: boolean; at: string }[];
  healthLabel?: "" | "partial" | "fault";
  healthReasons?: string[];
};
export type AuditEntry = { id: string; at: string; action: string; target: string; detail: string; ip: string };
export type TelegramEvents = {
  relayState: { enabled: boolean };
  serverOffline: { enabled: boolean; offlineMinutes: number };
  applyFailed: { enabled: boolean };
  certExpiring: { enabled: boolean };
  subscriptionExpiring: { enabled: boolean };
  serverExpiring: { enabled: boolean };
  serverRenewed: { enabled: boolean };
  resource: { enabled: boolean; minutes: number; threshold: number };
  trafficLimit: { enabled: boolean; threshold: number };
  trafficReport: { daily: boolean; weekly: boolean; monthly: boolean };
  security: { enabled: boolean };
  hostSecurity: {
    enabled: boolean;
    bruteForceNotify: boolean;
    bruteForceThreshold: number;
    trustedIps: string[];
  };
};
export type TelegramSettings = {
  enabled: boolean;
  botTokenSet: boolean;
  chatId: string;
  threadId: number;
  apiBase: string;
  events: TelegramEvents;
};
export type StatusPageSettings = {
  enabled: boolean;
  title: string;
  description: string;
  showTraffic: boolean;
  showPing: boolean;
  showTopology: boolean;
  topologyDefaultView: boolean;
  topologyShowLatency: boolean;
  cardOpacity: number;
  backgroundBlur: number;
  backgroundSet: boolean;
  backgroundVersion: string;
  listenConfigured: boolean;
  statusUrl: string;
};
export type Customer = { id: string; name: string; notes: string; createdAt: string };
export type SubscriptionAccess = { id: string; subscriptionId: string; customerId: string; ip: string; at: string; userAgent?: string; client?: string; target?: string };
export type ConnectionIP = { serverId: string; nodeId: string; ip: string; clientIp?: string; peerIp?: string; routeId?: string; sourceKind?: "entry" | "direct" | "relay" | "agent" | "unknown"; lastSeen: string; cursor: string };
export type ClientActivity = { accesses: SubscriptionAccess[]; connections: ConnectionIP[] };
export type Operation = {
  id: string;
  serverId: string;
  kind: string;
  status: string;
  error: string;
  targetBuild?: string;
  createdAt: string;
  updatedAt: string;
};
export type MonitorSample = {
  at: string;
  cpu: number;
  load1: number;
  load5: number;
  load15: number;
  ramUsed: number;
  ramTotal: number;
  swapUsed: number;
  swapTotal: number;
  diskUsed: number;
  diskTotal: number;
  netUp: number;
  netDown: number;
  netTotalUp: number;
  netTotalDown: number;
  tcp: number;
  udp: number;
  process: number;
  uptime: number;
};
export type MonitorHost = {
  cpuName: string;
  cpuCores: number;
  cpuPhysicalCores: number;
  arch: string;
  os: string;
  kernel: string;
  virtualization: string;
  memTotal: number;
  swapTotal: number;
  diskTotal: number;
};
export type MonitorOverviewItem = {
  serverId: string;
  online: boolean;
  hostMonitor: boolean;
  sample?: MonitorSample;
  host?: MonitorHost;
  cycleTraffic?: CycleTrafficSummary;
};
export type MonitorRecord = {
  at: string;
  cpu: number;
  load1: number;
  ramUsed: number;
  ramTotal: number;
  swapUsed: number;
  diskUsed: number;
  diskTotal: number;
  netUp: number;
  netDown: number;
  netUpPeak: number;
  netDownPeak: number;
  totalUp: number;
  totalDown: number;
  tcp: number;
  udp: number;
  process: number;
};
export type PingTask = {
  id: string;
  name: string;
  target: string;
  intervalSeconds: number;
  serverIds: string[];
};
export type PingMinuteRecord = {
  serverId: string;
  at: string;
  msAvg: number;
  msMax: number;
  sent: number;
  lost: number;
};
export class ApiError extends Error {
  status: number;
  path: string;
  detail: string;
  constructor(status: number, path: string, detail: string) {
    super(`${path}: ${detail}`);
    this.name = "ApiError";
    this.status = status;
    this.path = path;
    this.detail = detail;
  }
}
export function apiErrorDetail(err: unknown): string {
  if (err instanceof ApiError) return err.detail;
  return (err instanceof Error ? err.message : String(err)).replace(/^\/api\/[^\s:]+:\s*/, "");
}
export async function api<T>(
  path: string,
  options: RequestInit = {},
): Promise<T> {
  // Spread options first: its own headers must be merged, not replace these.
  const res = await fetch(path, {
    ...options,
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", ...options.headers },
  });
  if (res.status === 204) return undefined as T;
  const body = await res.json().catch(() => ({ error: "服务器响应无效" }));
  if (!res.ok) {
    if (res.status === 401 && path !== "/api/login" && path !== "/api/me" && typeof window !== "undefined") {
      window.dispatchEvent(new Event("mui:session-expired"));
    }
    const detail = body.error === "服务器响应无效" ? `HTTP ${res.status}` : body.error || `HTTP ${res.status}`;
    throw new ApiError(res.status, path, detail);
  }
  return body as T;
}
export function mutation<T>(path: string, method: string, data?: unknown) {
  return api<T>(path, {
    method,
    // Custom CSRF header: non-simple request, so a cross-site form cannot
    // forge it. Pairs with the server's Origin check on state-changing calls.
    headers: { "X-Requested-With": "XMLHttpRequest" },
    body: data === undefined ? undefined : JSON.stringify(data),
  });
}
// Paged list envelope from the server: { items, nextCursor, total }.
// Older endpoints still return a bare array; list() normalises both.
export type Paged<T> = { items: T[]; nextCursor: string | null; total: number | null };
export async function list<T>(
  path: string,
  opts: { limit?: number; cursor?: string } = {},
): Promise<Paged<T>> {
  const limit = Math.min(Math.max(opts.limit ?? 100, 1), 500);
  const sep = path.includes("?") ? "&" : "?";
  const url = `${path}${sep}limit=${limit}` + (opts.cursor ? `&cursor=${encodeURIComponent(opts.cursor)}` : "");
  const body = await api<unknown>(url);
  if (Array.isArray(body)) return { items: body as T[], nextCursor: null, total: body.length };
  const page = body as { items?: T[]; nextCursor?: string | null; total?: number };
  return {
    items: Array.isArray(page.items) ? page.items : [],
    nextCursor: page.nextCursor ?? null,
    total: typeof page.total === "number" ? page.total : null,
  };
}
export function bytes(v: number) {
  if (!Number.isFinite(v)) return "—";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}
