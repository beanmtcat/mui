import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  api,
  mutation,
  type HealthCheckResult,
  type HealthCounts,
  type HealthGrade,
  type HealthPackageUpdate,
  type HealthSSHKeyFileIssue,
  type HealthSSHKeyFinding,
  type Operation,
  type ServerHealthReport,
  type ServerHealthSummary,
} from "../api";
import { useApp } from "../app/context";
import { supportsGitHubUpgrade } from "../app/helpers";

export const HEALTH_GRADE_META: Record<HealthGrade, { label: string; cls: string }> = {
  critical: { label: "危险", cls: "pill bad" },
  high: { label: "需处理", cls: "pill orange" },
  medium: { label: "注意", cls: "pill warn" },
  good: { label: "良好", cls: "pill good" },
  incomplete: { label: "检查不完整", cls: "pill neutral" },
  unscanned: { label: "未体检", cls: "pill neutral" },
  unsupported: { label: "不支持", cls: "pill neutral" },
};

const SEVERITY_META: Record<string, { label: string; cls: string; order: number }> = {
  critical: { label: "严重", cls: "pill bad", order: 0 },
  high: { label: "高", cls: "pill orange", order: 1 },
  medium: { label: "中", cls: "pill warn", order: 2 },
  low: { label: "低", cls: "pill accent", order: 3 },
  info: { label: "提示", cls: "pill neutral", order: 4 },
};

const CATEGORY_ORDER: { id: string; label: string }[] = [
  { id: "patch", label: "补丁与漏洞" },
  { id: "ssh", label: "SSH" },
  { id: "account", label: "账户与权限" },
  { id: "exposure", label: "暴露面" },
  { id: "system", label: "系统基础" },
];

export function formatHealthCounts(counts: HealthCounts): string {
  const parts: string[] = [];
  if (counts.critical > 0) parts.push(`严重 ${counts.critical}`);
  if (counts.high > 0) parts.push(`高 ${counts.high}`);
  if (counts.medium > 0) parts.push(`中 ${counts.medium}`);
  if (counts.low > 0) parts.push(`低 ${counts.low}`);
  if (counts.info > 0) parts.push(`提示 ${counts.info}`);
  if (counts.unknown > 0) parts.push(`未知 ${counts.unknown}`);
  return parts.join(" · ");
}

export function formatRelativeAge(iso?: string, nowMs = Date.now()): string {
  if (!iso) return "";
  const ms = Date.parse(iso);
  if (!Number.isFinite(ms)) return "";
  const diffSec = Math.max(0, Math.floor((nowMs - ms) / 1000));
  if (diffSec < 60) return "刚刚";
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin} 分钟前`;
  const diffHour = Math.floor(diffMin / 60);
  if (diffHour < 24) return `${diffHour} 小时前`;
  const diffDay = Math.floor(diffHour / 24);
  return `${diffDay} 天前`;
}

export function healthStaleDays(iso?: string, nowMs = Date.now()): number {
  if (!iso) return 0;
  const ms = Date.parse(iso);
  if (!Number.isFinite(ms)) return 0;
  const diffMs = nowMs - ms;
  if (diffMs <= 7 * 86400000) return 0;
  return Math.floor(diffMs / 86400000);
}

export function buildHealthTooltip(summary?: ServerHealthSummary): string {
  if (!summary) return "尚未体检，点击打开安全体检";
  const meta = HEALTH_GRADE_META[summary.grade] || HEALTH_GRADE_META.unscanned;
  const lines: string[] = [];
  if (!summary.supported && summary.grade === "unsupported") {
    lines.push(summary.unsupportedReason || "当前不支持体检");
    return lines.join("\n");
  }
  if (summary.grade === "unscanned") {
    lines.push("尚未体检，点击发起安全体检");
    if (summary.activeScan) {
      lines.push(`体检任务：${summary.activeScan.status === "running" ? "执行中" : "排队中"}`);
    }
    return lines.join("\n");
  }
  const countsText = formatHealthCounts(summary.counts);
  lines.push(countsText ? `${meta.label} · ${countsText}` : `${meta.label} · 全部通过`);
  lines.push(`通过 ${summary.counts.pass} 项 · 未知 ${summary.counts.unknown} 项 · 不适用 ${summary.counts.na} 项`);
  if (summary.incompleteReason) {
    lines.push(summary.incompleteReason);
  }
  if (summary.scannedAt) {
    lines.push(`上次体检：${new Date(summary.scannedAt).toLocaleString()}（${formatRelativeAge(summary.scannedAt)}）`);
  }
  if (summary.activeScan) {
    lines.push(`体检进行中（${summary.activeScan.status === "running" ? "执行中" : "排队中"}）`);
  }
  return lines.join("\n");
}

const PATCH_PKG_COLLAPSE_LIMIT = 20;

function PatchPackagesBlock({
  packages,
  total,
}: {
  packages: HealthPackageUpdate[];
  total?: number;
}) {
  const [expanded, setExpanded] = useState(false);
  const totalCount = total && total > packages.length ? total : packages.length;
  const truncatedUpload = totalCount > packages.length;
  const canCollapse = packages.length > PATCH_PKG_COLLAPSE_LIMIT;
  const visible = canCollapse && !expanded ? packages.slice(0, PATCH_PKG_COLLAPSE_LIMIT) : packages;

  return (
    <div className="healthDetailListBlock">
      <div className="healthDetailListHead">
        <span className="healthFieldLabel">可升级包</span>
        <span className="hint">
          共 {totalCount} 个
          {truncatedUpload ? `（仅展示关键包明细 ${packages.length} 个）` : ""}
        </span>
      </div>
      <ul className="healthPkgList">
        {visible.map((pkg) => (
          <li key={`${pkg.name}@${pkg.candidate}`} className="healthPkgRow">
            <div className="healthPkgNameWrap">
              {pkg.critical && <span className="pill orange healthMiniPill">关键</span>}
              <code className="mono healthPkgName">{pkg.name}</code>
            </div>
            <span className="mono hint healthPkgVer">
              {pkg.current ? `${pkg.current} → ${pkg.candidate}` : `新安装 ${pkg.candidate}`}
            </span>
          </li>
        ))}
      </ul>
      {canCollapse && (
        <button
          type="button"
          className="textButton healthListToggle"
          onClick={() => setExpanded((v) => !v)}
        >
          {expanded
            ? "收起可升级包列表"
            : `展开其余 ${packages.length - PATCH_PKG_COLLAPSE_LIMIT} 个包（共 ${totalCount} 个）`}
        </button>
      )}
    </div>
  );
}

function SSHKeysBlock({ keys }: { keys: HealthSSHKeyFinding[] }) {
  const issueBadge = (issue: string) => {
    if (issue === "untrusted_and_weak") return { label: "基线外 · 弱密钥", cls: "pill bad healthMiniPill" };
    if (issue === "untrusted") return { label: "基线外", cls: "pill orange healthMiniPill" };
    return { label: "弱密钥", cls: "pill accent healthMiniPill" };
  };

  return (
    <div className="healthDetailListBlock">
      <div className="healthDetailListHead">
        <span className="healthFieldLabel">异常公钥</span>
        <span className="hint">共 {keys.length} 把</span>
      </div>
      <ul className="healthKeyList">
        {keys.map((item) => {
          const badge = issueBadge(item.issue);
          return (
            <li key={`${item.user}:${item.fingerprint}`} className="healthKeyRow">
              <div className="healthKeyHead">
                <span className={badge.cls}>{badge.label}</span>
                <strong className="healthKeyUser">{item.user}</strong>
                <code className="mono healthKeyType">
                  {item.rsaBits ? `${item.type} (${item.rsaBits} 位)` : item.type}
                </code>
                {item.options && item.options.length > 0 && (
                  <span className="mono hint healthKeyOpts">{item.options.join(", ")}</span>
                )}
              </div>
              <code className="mono healthKeyFp">{item.fingerprint}</code>
              {(item.comment || item.reason) && (
                <div className="healthKeyMeta hint">
                  {item.comment && <span>注释：{item.comment}</span>}
                  {item.comment && item.reason && <span> · </span>}
                  {item.reason && <span>{item.reason}</span>}
                </div>
              )}
            </li>
          );
        })}
      </ul>
    </div>
  );
}

function formatFileBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "";
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${bytes} B`;
}

function SSHIncompleteFilesBlock({
  files,
  filesTruncated,
  keysTotal,
  keysTruncated,
}: {
  files: HealthSSHKeyFileIssue[];
  filesTruncated?: boolean;
  keysTotal?: number;
  keysTruncated?: boolean;
}) {
  const reasonMeta = (reason: string) => {
    if (reason === "oversized") return { label: "超过 64 KB", cls: "pill bad healthMiniPill" };
    if (reason === "not_regular") return { label: "非普通文件", cls: "pill warn healthMiniPill" };
    return { label: "读取失败", cls: "pill orange healthMiniPill" };
  };

  return (
    <div className="healthDetailListBlock">
      <div className="healthDetailListHead">
        <span className="healthFieldLabel">未完整审计</span>
        <span className="hint">
          {files.length > 0 && `共 ${files.length} 个文件${filesTruncated ? "（已截断）" : ""}`}
          {files.length > 0 && keysTruncated ? " · " : ""}
          {keysTruncated && `公钥共 ${keysTotal ?? 500} 把，仅审计前 500 把`}
        </span>
      </div>
      {files.length > 0 && (
        <ul className="healthKeyList">
          {files.map((item) => {
            const meta = reasonMeta(item.reason);
            const isOversized = item.reason === "oversized";
            return (
              <li
                key={`${item.user}:${item.path}:${item.reason}`}
                className={isOversized ? "healthIncompleteFileRow isOversized" : "healthIncompleteFileRow"}
              >
                <div className="healthKeyHead">
                  <span className={meta.cls}>{meta.label}</span>
                  <strong className="healthKeyUser">{item.user}</strong>
                  {isOversized && typeof item.size === "number" && item.size > 0 && (
                    <span className="mono healthFileSize">
                      {formatFileBytes(item.size)}（{item.size.toLocaleString()} B）
                    </span>
                  )}
                </div>
                <code className="mono healthKeyFp">{item.path}</code>
                {isOversized && (
                  <span className="healthOversizedWarn">
                    正常的 authorized_keys 不会超过 64 KB，可能被人为填充用来隐藏公钥。
                  </span>
                )}
                {item.reason === "read_error" && (
                  <span className="hint">
                    {item.error ? `错误类型：${item.error}` : "无法读取该文件"}
                  </span>
                )}
                {item.reason === "not_regular" && (
                  <span className="hint">路径指向目录、FIFO 或其他非普通文件，已跳过读取。</span>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}

function RemediationBlock({
  check,
  defaultOs,
  onCopy,
}: {
  check: HealthCheckResult;
  defaultOs: "debian" | "alpine";
  onCopy: (text: string) => void;
}) {
  const [osTab, setOsTab] = useState<"debian" | "alpine">(defaultOs);
  useEffect(() => {
    setOsTab(defaultOs);
  }, [defaultOs]);

  const rem = check.remediation;
  if (!rem || (!rem.debian && !rem.alpine)) return null;
  const cmd = osTab === "alpine" ? (rem.alpine || rem.debian || "") : (rem.debian || rem.alpine || "");
  const hasBoth = !!rem.debian && !!rem.alpine && rem.debian !== rem.alpine;

  return (
    <div className="healthRemediation">
      <div className="healthRemediationHead">
        <span className="healthFieldLabel">修复命令</span>
        <div className="healthRemediationTools">
          {hasBoth && (
            <div className="dashSegTabs healthOsTabs" role="group" aria-label="选择系统类型">
              <button
                type="button"
                aria-pressed={osTab === "debian"}
                className={osTab === "debian" ? "active" : ""}
                onClick={() => setOsTab("debian")}
              >
                Debian / Ubuntu
              </button>
              <button
                type="button"
                aria-pressed={osTab === "alpine"}
                className={osTab === "alpine" ? "active" : ""}
                onClick={() => setOsTab("alpine")}
              >
                Alpine
              </button>
            </div>
          )}
          <button type="button" className="ghost healthCopyBtn" onClick={() => onCopy(cmd)}>
            复制
          </button>
        </div>
      </div>
      <pre className="healthCmdPre"><code className="mono">{cmd}</code></pre>
      {check.sshWarning && (
        <div className="healthSSHWarning" role="note">
          提示：修改前保持当前会话不断开，另开窗口确认能登录。
        </div>
      )}
    </div>
  );
}

export default function ServerHealthTab({
  serverId,
  onSwitchToIDS,
  onBusyChange,
}: {
  serverId: string;
  onSwitchToIDS: () => void;
  onBusyChange?: (busy: boolean) => void;
}) {
  const { servers, operations, agentReleases, act, copy, reloadHealth } = useApp();
  const server = servers.find((s) => s.id === serverId);
  const [report, setReport] = useState<ServerHealthReport | null>(null);
  const [loadError, setLoadError] = useState("");
  const [triggering, setTriggering] = useState(false);
  const [upgrading, setUpgrading] = useState(false);
  const wasScanningRef = useRef(false);

  const load = useCallback(async (silent = false) => {
    if (!silent) setLoadError("");
    try {
      const data = await api<ServerHealthReport>(`/api/servers/${encodeURIComponent(serverId)}/health`);
      setReport(data);
      setLoadError("");
      const nowScanning = !!data.activeScan;
      if (wasScanningRef.current && !nowScanning) {
        void reloadHealth();
      }
      wasScanningRef.current = nowScanning;
    } catch (e) {
      if (!silent) setLoadError((e as Error).message);
    }
  }, [serverId, reloadHealth]);

  useEffect(() => {
    wasScanningRef.current = false;
    void load(false);
  }, [load]);

  const isScanning = !!report?.activeScan || triggering;

  useEffect(() => {
    onBusyChange?.(triggering || upgrading);
  }, [triggering, upgrading, onBusyChange]);

  // Poll every 2s while a scan operation is queued or running.
  useEffect(() => {
    if (!report?.activeScan) return;
    const timer = setInterval(() => {
      void load(true);
    }, 2000);
    return () => clearInterval(timer);
  }, [report?.activeScan, load]);

  const startScan = async () => {
    setTriggering(true);
    try {
      const op = await mutation<Operation>(`/api/servers/${encodeURIComponent(serverId)}/health/scan`, "POST");
      wasScanningRef.current = true;
      setReport((prev) => prev ? {
        ...prev,
        activeScan: {
          id: op.id,
          status: op.status,
          error: op.error,
          createdAt: op.createdAt,
          updatedAt: op.updatedAt,
        },
      } : prev);
      void reloadHealth();
      void load(true);
    } catch (e) {
      setLoadError((e as Error).message);
    } finally {
      setTriggering(false);
    }
  };

  const agentUpgradeRunning = useMemo(
    () => operations.some((o) => o.serverId === serverId && ["agent.upgrade", "core.upgrade"].includes(o.kind) && ["queued", "running", "activating"].includes(o.status)),
    [operations, serverId],
  );
  const agentUpgradeEligible = useMemo(() => {
    if (!server) return false;
    const ghReady = !agentReleases.releaseVersion || supportsGitHubUpgrade(server.agentVersion || "");
    return server.status !== "revoked" && server.agentSelfUpdate && ghReady && !!agentReleases[server.arch] && server.agentBuild !== agentReleases[server.arch] && !agentUpgradeRunning;
  }, [server, agentReleases, agentUpgradeRunning]);

  const triggerAgentUpgrade = async () => {
    if (!server) return;
    setUpgrading(true);
    try {
      await act(
        () => mutation(`/api/servers/${encodeURIComponent(server.id)}/agent/upgrade`, "POST"),
        `已为「${server.name}」下发 Agent 升级任务`,
      );
    } finally {
      setUpgrading(false);
    }
  };

  const defaultOs: "debian" | "alpine" = useMemo(() => {
    if (report?.osFamily === "alpine") return "alpine";
    if (server?.os && /alpine/i.test(server.os)) return "alpine";
    return "debian";
  }, [report?.osFamily, server?.os]);

  const { failedByCategory, passedChecks, unknownChecks, naChecks } = useMemo(() => {
    const checks = report?.checks || [];
    const failed = checks
      .filter((c) => c.status === "fail")
      .sort((a, b) => (SEVERITY_META[a.severity]?.order ?? 9) - (SEVERITY_META[b.severity]?.order ?? 9));
    const grouped = CATEGORY_ORDER.map((cat) => ({
      ...cat,
      items: failed.filter((c) => c.category === cat.id),
    })).filter((g) => g.items.length > 0);
    return {
      failedByCategory: grouped,
      passedChecks: checks.filter((c) => c.status === "pass"),
      unknownChecks: checks.filter((c) => c.status === "unknown"),
      naChecks: checks.filter((c) => c.status === "na"),
    };
  }, [report?.checks]);

  if (loadError && !report) {
    return (
      <div role="alert" className="healthErrorBox">
        <p className="bad">{loadError}</p>
        <button type="button" className="ghost" onClick={() => void load(false)}>重试</button>
      </div>
    );
  }
  if (!report) {
    return <p className="hint" role="status">正在读取安全体检报告…</p>;
  }

  const gradeMeta = HEALTH_GRADE_META[report.grade] || HEALTH_GRADE_META.unscanned;
  const countsText = formatHealthCounts(report.counts);
  const showLastFail = report.lastFailedScan && (!report.scannedAt || Date.parse(report.lastFailedScan.updatedAt) > Date.parse(report.scannedAt));

  return (
    <div className="healthTabBody">
      <div className="healthSummaryBar">
        <div className="healthSummaryLeft">
          <div className="healthGradeRow">
            <span className={gradeMeta.cls}>{gradeMeta.label}</span>
            {report.scannedAt && countsText && <span className="healthCountsText">{countsText}</span>}
            {report.scannedAt && !countsText && report.grade === "good" && (
              <span className="healthCountsText">未发现未通过项</span>
            )}
          </div>
          <div className="healthMetaLine">
            {report.scannedAt ? (
              <span title={new Date(report.scannedAt).toLocaleString()}>
                上次体检 {formatRelativeAge(report.scannedAt)}
                {report.osPretty ? ` · ${report.osPretty}` : ""}
              </span>
            ) : report.supported ? (
              <span>尚未执行过安全体检，点击右侧「立即体检」发起一次只读检查。</span>
            ) : (
              <span>{report.unsupportedReason || `需要升级 Agent 到 ${report.minAgentVersion} 或更高版本`}</span>
            )}
          </div>
        </div>
        <div className="healthSummaryActions">
          <button
            type="button"
            className="primary"
            disabled={!report.supported || isScanning}
            title={!report.supported ? (report.unsupportedReason || "需要升级 Agent") : undefined}
            onClick={() => void startScan()}
          >
            {isScanning ? "体检中…" : "立即体检"}
          </button>
        </div>
      </div>

      {!report.supported && (
        <div className="healthNoticeBox" role="status">
          <strong>当前无法发起体检：</strong>
          <span>{report.unsupportedReason || `需要升级 Agent 到 ${report.minAgentVersion} 或更高版本。`}</span>
        </div>
      )}

      {loadError && (
        <div className="healthErrorBanner" role="alert">
          <span>{loadError}</span>
        </div>
      )}

      {report.activeScan && (
        <div className="healthProgressBanner" role="status">
          <span>
            正在执行安全体检（任务状态：{report.activeScan.status === "running" ? "执行中" : "排队中"}），完成后会自动刷新报告…
          </span>
        </div>
      )}

      {showLastFail && report.lastFailedScan && (
        <div className="healthErrorBanner" role="alert">
          <strong>最近一次体检失败：</strong>
          <span>{report.lastFailedScan.error || "执行失败，请查看操作记录"}</span>
        </div>
      )}

      {report.grade === "incomplete" && report.incompleteReason && (
        <div className="healthNoticeBox" role="status">
          <strong>检查不完整：</strong>
          <span>{report.incompleteReason}</span>
        </div>
      )}

      {report.scannedAt && (
        <>
          {failedByCategory.length > 0 ? (
            <div className="healthCategoryList">
              {failedByCategory.map((group) => (
                <section className="healthCategory" key={group.id}>
                  <div className="healthCategoryHead">
                    <h3>{group.label}</h3>
                    {group.id === "exposure" && (
                      <button type="button" className="textButton" onClick={onSwitchToIDS}>
                        查看可疑监听端口（入侵告警）→
                      </button>
                    )}
                  </div>
                  <div className="healthCheckList">
                    {group.items.map((check) => {
                      const sev = SEVERITY_META[check.severity] || SEVERITY_META.info;
                      return (
                        <article className="healthCheckCard" key={check.id}>
                          <div className="healthCheckHead">
                            <span className={sev.cls}>{sev.label}</span>
                            <strong className="healthCheckSummary">{check.summary}</strong>
                            <code className="healthCheckId mono">{check.id}</code>
                          </div>
                          {check.actual && (
                            <div className="healthFieldRow">
                              <span className="healthFieldLabel">实际值</span>
                              <span className="mono healthActualValue">{check.actual}</span>
                            </div>
                          )}
                          {check.id === "patch.reboot" && typeof check.rebootDays === "number" && (
                            <div className="healthFieldRow">
                              <span className="healthFieldLabel">已等待</span>
                              <span>{check.rebootDays === 0 ? "不足 1 天" : `${check.rebootDays} 天`}</span>
                            </div>
                          )}
                          {check.risk && (
                            <div className="healthFieldRow">
                              <span className="healthFieldLabel">风险说明</span>
                              <span>{check.risk}</span>
                            </div>
                          )}
                          {check.packages && check.packages.length > 0 && (
                            <PatchPackagesBlock packages={check.packages} total={check.packagesTotal} />
                          )}
                          {check.sshKeys && check.sshKeys.length > 0 && (
                            <SSHKeysBlock keys={check.sshKeys} />
                          )}
                          {((check.sshKeyIncompleteFiles && check.sshKeyIncompleteFiles.length > 0) || check.sshKeysTruncated) && (
                            <SSHIncompleteFilesBlock
                              files={check.sshKeyIncompleteFiles || []}
                              filesTruncated={check.sshKeyIncompleteFilesTruncated}
                              keysTotal={check.sshKeysTotal}
                              keysTruncated={check.sshKeysTruncated}
                            />
                          )}
                          {check.id === "sys.agent_version" && check.canUpgrade ? (
                            <div className="healthUpgradeAction">
                              <button
                                type="button"
                                className="ghost"
                                disabled={!agentUpgradeEligible || upgrading}
                                title={agentUpgradeRunning ? "已有升级任务在进行" : !agentUpgradeEligible ? "当前服务器不可在线升级 Agent" : "在线升级 Agent 到面板当前发布版本"}
                                onClick={() => void triggerAgentUpgrade()}
                              >
                                {agentUpgradeRunning || upgrading ? "升级中…" : "升级 Agent"}
                              </button>
                              <span className="hint">升级过程不会中断节点转发服务。</span>
                            </div>
                          ) : (
                            <RemediationBlock check={check} defaultOs={defaultOs} onCopy={copy} />
                          )}
                        </article>
                      );
                    })}
                  </div>
                </section>
              ))}
            </div>
          ) : (
            <div className="healthAllClear">
              <span>未发现未通过的检查项。</span>
              <button type="button" className="textButton" onClick={onSwitchToIDS}>
                查看入侵告警与监听端口 →
              </button>
            </div>
          )}

          <div className="healthCollapsedGroup">
            {unknownChecks.length > 0 && (
              <details className="healthCollapsed">
                <summary>未知 {unknownChecks.length} 项（采集失败或超时）</summary>
                <ul className="healthCompactList">
                  {unknownChecks.map((c) => (
                    <li key={c.id}>
                      <div className="healthCompactHead">
                        <span className="pill neutral">未知</span>
                        <strong>{c.title}</strong>
                        <code className="healthCheckId mono">{c.id}</code>
                      </div>
                      <p>{c.summary}</p>
                      {c.risk && <p className="hint">{c.risk}</p>}
                      {c.actual && <p className="mono hint">{c.actual}</p>}
                    </li>
                  ))}
                </ul>
              </details>
            )}

            {passedChecks.length > 0 && (
              <details className="healthCollapsed">
                <summary>已通过 {passedChecks.length} 项</summary>
                <ul className="healthCompactList">
                  {passedChecks.map((c) => (
                    <li key={c.id}>
                      <div className="healthCompactHead">
                        <span className="healthPassMark" aria-hidden="true">✓</span>
                        <strong>{c.summary}</strong>
                        <code className="healthCheckId mono">{c.id}</code>
                      </div>
                      {c.actual && <p className="mono hint">{c.actual}</p>}
                    </li>
                  ))}
                </ul>
              </details>
            )}

            {naChecks.length > 0 && (
              <details className="healthCollapsed">
                <summary>不适用 {naChecks.length} 项</summary>
                <ul className="healthCompactList">
                  {naChecks.map((c) => (
                    <li key={c.id}>
                      <div className="healthCompactHead">
                        <span className="pill neutral">不适用</span>
                        <strong>{c.title}</strong>
                        <code className="healthCheckId mono">{c.id}</code>
                      </div>
                      <p className="hint">{c.summary}{c.actual ? `（${c.actual}）` : ""}</p>
                    </li>
                  ))}
                </ul>
              </details>
            )}
          </div>
        </>
      )}
    </div>
  );
}
