import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { createPortal } from "react-dom";
import {
  api,
  apiErrorDetail,
  mutation,
  type HealthCheckResult,
  type HealthCounts,
  type HealthGrade,
  type HealthImageContainerScan,
  type HealthImageUnsupportedRow,
  type HealthImageVulnRow,
  type HealthLoginUserFinding,
  type HealthPackageUpdate,
  type HealthRebootReadiness,
  type HealthResultTable,
  type HealthSSHKeyFileIssue,
  type HealthSSHKeyFinding,
  type Operation,
  type ServerHealthReport,
  type ServerHealthSummary,
} from "../api";
import { useApp } from "../app/context";
import { setNotice } from "../app/feedback";
import { supportsGitHubUpgrade } from "../app/helpers";
import {
  IMAGE_VULN_COLLAPSE_LIMIT,
  formatImageRescanningNote,
  formatImageScanDBStatus,
  formatImageScanStatusBadge,
  formatImageScanStatusLine,
  formatImageUnsupportedSummary,
  formatImageVulnExposureBadge,
  formatImageVulnFooterParts,
  imageUnsupportedRowsToTable,
  isImageScanPollTimedOut,
  shouldShowImageVulnTable,
  sortImageVulnRows,
  truncateImageRef,
  vulnerabilityAdvisoryURL,
} from "./healthImageHelpers";
import {
  HEALTH_TABLE_COLLAPSE_LIMIT,
  computeTableCollapse,
  formatTableTruncationNote,
  normalizeTableColumnKind,
  shouldShowResultTable,
  tableBadgeClass,
  tableTextToneClass,
} from "./healthTableHelpers";
import {
  formatRebootVerdictMeta,
  groupRebootReadinessItems,
  rebootItemDotClass,
} from "./healthRebootHelpers";
import {
  runConfirmHealthBaseline,
  runRemoveHealthIgnore,
  runSubmitHealthIgnore,
} from "./healthMutationHelpers";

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
  { id: "app", label: "应用与容器" },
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
  if (summary.staleAfterReenroll) {
    lines.push("重新接入后待体检（当前仅保留重接入前的历史记录）");
    if (summary.scannedAt) {
      lines.push(`历史体检：${new Date(summary.scannedAt).toLocaleString()}（${formatRelativeAge(summary.scannedAt)}）`);
    }
    if (summary.activeScan) {
      lines.push(`体检任务：${summary.activeScan.status === "running" ? "执行中" : "排队中"}`);
    }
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
  const ignoredPart = summary.counts.ignored ? ` · 已忽略 ${summary.counts.ignored} 项` : "";
  lines.push(`通过 ${summary.counts.pass} 项 · 未知 ${summary.counts.unknown} 项 · 不适用 ${summary.counts.na} 项${ignoredPart}`);
  if (summary.incompleteReason) {
    lines.push(summary.incompleteReason);
  }
  if (summary.rebootSummary) {
    lines.push(summary.rebootSummary);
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

function RebootReadinessBlock({ readiness }: { readiness: HealthRebootReadiness }) {
  const meta = formatRebootVerdictMeta(readiness);
  const groups = useMemo(() => groupRebootReadinessItems(readiness.items ?? []), [readiness.items]);
  const attentionGroups = groups.filter((g) => g.attention.length > 0);
  const passedGroups = groups.filter((g) => g.passed.length > 0);
  const passCount = passedGroups.reduce((sum, g) => sum + g.passed.length, 0);
  const attentionCount = attentionGroups.reduce((sum, g) => sum + g.attention.length, 0);

  return (
    <div className="healthRebootBlock">
      <div className="healthRebootHead">
        <span className="healthFieldLabel">重启评估</span>
        <span className={meta.badgeClass}>{meta.label}</span>
        {readiness.verdict === "unknown" && readiness.summary && (
          <span className="healthRebootUnknownNote">{readiness.summary}</span>
        )}
      </div>

      {attentionGroups.length > 0 && (
        <div className="healthRebootGroups">
          {attentionGroups.map((g) => (
            <div key={g.id} className="healthRebootGroup">
              <div className="healthRebootGroupTitle">{g.label}</div>
              <ul className="healthRebootList">
                {g.attention.map((item) => (
                  <li key={item.id} className={`healthRebootRow is-${item.status}`}>
                    <span className={rebootItemDotClass(item.status)} aria-hidden="true" />
                    <span className="healthRebootItemTitle">{item.title}</span>
                    <span className="mono healthRebootItemDetail">{item.detail}</span>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </div>
      )}

      {passCount > 0 && (
        <details className="healthRebootPassDetails">
          <summary>{attentionCount > 0 ? `另有 ${passCount} 项通过` : `共 ${passCount} 项通过`}</summary>
          <div className="healthRebootPassBody">
            {passedGroups.map((g) => (
              <div key={g.id} className="healthRebootGroup">
                <div className="healthRebootGroupTitle">{g.label}</div>
                <ul className="healthRebootList">
                  {g.passed.map((item) => (
                    <li key={item.id} className="healthRebootRow is-pass">
                      <span className={rebootItemDotClass(item.status)} aria-hidden="true" />
                      <span className="healthRebootItemTitle">{item.title}</span>
                      <span className="mono healthRebootItemDetail">{item.detail}</span>
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
        </details>
      )}
    </div>
  );
}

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

function ImageVulnTable({
  rows,
  total,
  cleanCount,
  pending,
}: {
  rows: HealthImageVulnRow[];
  total?: number;
  cleanCount?: number;
  pending?: string[];
}) {
  const [expanded, setExpanded] = useState(false);
  const sorted = useMemo(() => sortImageVulnRows(rows), [rows]);
  const canCollapse = sorted.length > IMAGE_VULN_COLLAPSE_LIMIT;
  const visible = canCollapse && !expanded ? sorted.slice(0, IMAGE_VULN_COLLAPSE_LIMIT) : sorted;
  const footerParts = formatImageVulnFooterParts({
    shownCount: sorted.length,
    totalCount: total,
    cleanCount,
    pending,
  });

  return (
    <div className="healthDetailListBlock healthVulnBlock">
      <div className="healthDetailListHead">
        <span className="healthFieldLabel">实际值</span>
        <span className="hint">共 {total && total > sorted.length ? total : sorted.length} 个存在可修复严重/高危漏洞的容器</span>
      </div>
      <div className="healthVulnTableWrap">
        <table className="healthSwTable healthVulnTable">
          <thead>
            <tr>
              <th>容器</th>
              <th>镜像</th>
              <th>暴露</th>
              <th className="healthVulnNum">严重（可修）</th>
              <th className="healthVulnNum">高危（可修）</th>
              <th className="healthVulnNum">严重 / 高危（无修复）</th>
              <th className="healthVulnNum">中 / 低</th>
            </tr>
          </thead>
          <tbody>
            {visible.map((row, idx) => {
              const badge = formatImageVulnExposureBadge(row.exposure);
              const unfixableZero = row.criticalUnfixable === 0 && row.highUnfixable === 0;
              const medLowZero = row.medium === 0 && row.low === 0;
              return (
                <tr key={`${row.container}:${row.image}:${idx}`}>
                  <td>
                    <code className="mono healthVulnContainer">{row.container}</code>
                  </td>
                  <td>
                    <code className="mono healthVulnImage" title={row.image}>
                      {truncateImageRef(row.image)}
                    </code>
                  </td>
                  <td>
                    <div className="healthVulnExpCell" title={row.exposureNote || undefined}>
                      {badge ? (
                        <span className={badge.cls}>{badge.label}</span>
                      ) : (
                        <span className="hint">—</span>
                      )}
                      {row.exposureNote && (
                        <span className="hint healthVulnExpNote">{row.exposureNote}</span>
                      )}
                    </div>
                  </td>
                  <td className="mono healthVulnNum">
                    <span className={row.criticalFixable > 0 ? "healthVulnCrit" : "hint"}>
                      {row.criticalFixable}
                    </span>
                  </td>
                  <td className="mono healthVulnNum">
                    <span className={row.highFixable > 0 ? "healthVulnHigh" : "hint"}>
                      {row.highFixable}
                    </span>
                  </td>
                  <td className={`mono healthVulnNum${unfixableZero ? " hint" : ""}`}>
                    {row.criticalUnfixable} / {row.highUnfixable}
                  </td>
                  <td className={`mono healthVulnNum${medLowZero ? " hint" : ""}`}>
                    {row.medium} / {row.low}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      {canCollapse && (
        <button
          type="button"
          className="textButton healthListToggle"
          onClick={() => setExpanded((v) => !v)}
        >
          {expanded
            ? "收起容器列表"
            : `展开其余 ${sorted.length - IMAGE_VULN_COLLAPSE_LIMIT} 个`}
        </button>
      )}
      {footerParts.length > 0 && (
        <div className="hint healthVulnFooter">{footerParts.join(" · ")}</div>
      )}
    </div>
  );
}

function HealthResultTableBlock({
  table,
  hideHead = false,
}: {
  table: HealthResultTable;
  hideHead?: boolean;
}) {
  const [expanded, setExpanded] = useState(false);
  const rows = table.rows || [];
  const cols = table.columns || [];
  const totalCount = table.rowsTotal && table.rowsTotal > rows.length ? table.rowsTotal : rows.length;
  const { canCollapse, visibleCount, hiddenCount } = computeTableCollapse(
    rows.length,
    expanded,
    HEALTH_TABLE_COLLAPSE_LIMIT,
  );
  const visibleRows = rows.slice(0, visibleCount);
  const truncNote = formatTableTruncationNote(rows.length, table.rowsTotal);
  const notes = table.notes || [];

  return (
    <div className={`healthDetailListBlock healthVulnBlock${hideHead ? " healthGenericNestedBlock" : ""}`}>
      {!hideHead && (
        <div className="healthDetailListHead">
          <span className="healthFieldLabel">实际值</span>
          <span className="hint">共 {totalCount} 项</span>
        </div>
      )}
      <div className="healthVulnTableWrap">
        <table className="healthSwTable healthGenericTable">
          <thead>
            <tr>
              {cols.map((col, ci) => {
                const kind = normalizeTableColumnKind(col.kind);
                return (
                  <th key={`${col.label}:${ci}`} className={kind === "num" ? "healthVulnNum" : undefined}>
                    {col.label}
                  </th>
                );
              })}
            </tr>
          </thead>
          <tbody>
            {visibleRows.map((row, ri) => (
              <tr key={ri}>
                {cols.map((col, ci) => {
                  const cell = row[ci] || { text: "" };
                  const kind = normalizeTableColumnKind(col.kind);
                  const text = (cell.text || "").trim();
                  const title = cell.title || undefined;

                  if (!text) {
                    return (
                      <td key={ci} className={kind === "num" ? "healthVulnNum" : undefined} title={title}>
                        <span className="hint">—</span>
                      </td>
                    );
                  }
                  if (kind === "badge") {
                    if (text === "—") {
                      return (
                        <td key={ci} title={title}>
                          <span className="hint">—</span>
                        </td>
                      );
                    }
                    return (
                      <td key={ci} title={title}>
                        <span className={tableBadgeClass(cell.tone)}>{text}</span>
                      </td>
                    );
                  }
                  if (kind === "mono") {
                    const toneCls = tableTextToneClass(cell.tone);
                    const display = title && text === title && text.length > 48 && text.includes("@sha256:")
                      ? truncateImageRef(text)
                      : text;
                    return (
                      <td key={ci} title={title}>
                        <code className={`mono healthGenericMono${toneCls ? ` ${toneCls}` : ""}`}>{display}</code>
                      </td>
                    );
                  }
                  if (kind === "num") {
                    const toneCls = tableTextToneClass(cell.tone);
                    return (
                      <td key={ci} className="mono healthVulnNum" title={title}>
                        <span className={toneCls || undefined}>{text}</span>
                      </td>
                    );
                  }
                  const toneCls = tableTextToneClass(cell.tone);
                  return (
                    <td key={ci} className={toneCls || undefined} title={title}>
                      {text}
                    </td>
                  );
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {canCollapse && (
        <button
          type="button"
          className="textButton healthListToggle"
          onClick={() => setExpanded((v) => !v)}
        >
          {expanded ? "收起列表" : `展开其余 ${hiddenCount} 个`}
        </button>
      )}
      {(truncNote || notes.length > 0) && (
        <div className="healthTableNotes">
          {truncNote && <div className="hint healthVulnFooter">{truncNote}</div>}
          {notes.map((note, idx) => (
            <div key={idx} className="hint healthVulnFooter">{note}</div>
          ))}
        </div>
      )}
    </div>
  );
}

function ImageUnsupportedBlock({
  rows,
  total,
}: {
  rows: HealthImageUnsupportedRow[];
  total?: number;
}) {
  const [open, setOpen] = useState(false);
  const summary = formatImageUnsupportedSummary(rows, total);
  const table = useMemo(() => imageUnsupportedRowsToTable(rows, total), [rows, total]);
  if (!summary) return null;

  return (
    <div className="healthUnsupportedBlock">
      <div className="healthUnsupportedHead">
        <span className="hint">{summary}</span>
        <button
          type="button"
          className="textButton healthListToggle"
          aria-expanded={open}
          onClick={() => setOpen((v) => !v)}
        >
          {open ? "收起" : "展开"}
        </button>
      </div>
      {open && <HealthResultTableBlock table={table} hideHead />}
    </div>
  );
}

const IGNORE_DAYS_OPTIONS = [7, 30, 90, 180, 365] as const;
const MAX_IGNORE_REASON_RUNES = 200;

function isBaselineOnlyCheck(id: string): boolean {
  return id === "ssh.keys" || id === "acct.new_login_user";
}

function isUntrustedSSHKey(item: HealthSSHKeyFinding): boolean {
  return item.issue === "untrusted" || item.issue === "untrusted_and_weak";
}

function sshKeyBaselineVal(item: HealthSSHKeyFinding): string {
  return `${item.user}:${item.fingerprint}`;
}

type BaselineModalState = {
  kind: "ssh_key" | "login_user";
  all: boolean;
  reportVersion?: string;
  incompleteNote?: string;
  items: { value: string; label: string; detail?: string }[];
};

type IgnoreModalState = {
  check: HealthCheckResult;
  reportVersion?: string;
  ignoreVersion?: string;
};

function SSHKeysBlock({
  keys,
  busy,
  onAddOne,
  onAddAll,
}: {
  keys: HealthSSHKeyFinding[];
  busy: boolean;
  onAddOne: (item: HealthSSHKeyFinding) => void;
  onAddAll: (items: HealthSSHKeyFinding[]) => void;
}) {
  const issueBadge = (issue: string) => {
    if (issue === "untrusted_and_weak") return { label: "基线外 · 弱密钥", cls: "pill bad healthMiniPill" };
    if (issue === "untrusted") return { label: "基线外", cls: "pill orange healthMiniPill" };
    return { label: "弱密钥", cls: "pill accent healthMiniPill" };
  };
  const untrusted = keys.filter(isUntrustedSSHKey);

  return (
    <div className="healthDetailListBlock">
      <div className="healthDetailListHead">
        <span className="healthFieldLabel">异常公钥</span>
        <div className="healthDetailHeadTools">
          <span className="hint">共 {keys.length} 把</span>
          {untrusted.length > 0 && (
            <button
              type="button"
              className="ghost healthActionBtn"
              disabled={busy}
              onClick={() => onAddAll(untrusted)}
            >
              全部加入基线
            </button>
          )}
        </div>
      </div>
      <ul className="healthKeyList">
        {keys.map((item) => {
          const badge = issueBadge(item.issue);
          const canBaseline = isUntrustedSSHKey(item);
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
                {canBaseline && (
                  <button
                    type="button"
                    className="ghost healthActionBtn healthRowAction"
                    disabled={busy}
                    onClick={() => onAddOne(item)}
                  >
                    加入基线
                  </button>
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

function NewLoginUsersBlock({
  users,
  busy,
  onAddOne,
  onAddAll,
}: {
  users: HealthLoginUserFinding[];
  busy: boolean;
  onAddOne: (user: HealthLoginUserFinding) => void;
  onAddAll: (users: HealthLoginUserFinding[]) => void;
}) {
  return (
    <div className="healthDetailListBlock">
      <div className="healthDetailListHead">
        <span className="healthFieldLabel">基线外账户</span>
        <div className="healthDetailHeadTools">
          <span className="hint">共 {users.length} 个</span>
          <button
            type="button"
            className="ghost healthActionBtn"
            disabled={busy}
            onClick={() => onAddAll(users)}
          >
            全部加入基线
          </button>
        </div>
      </div>
      <ul className="healthKeyList">
        {users.map((u) => (
          <li key={u.name} className="healthKeyRow">
            <div className="healthKeyHead">
              <span className="pill warn healthMiniPill">基线外</span>
              <strong className="healthKeyUser">{u.name}</strong>
              <span className="mono hint healthKeyType">UID {u.uid}</span>
              <code className="mono healthKeyType">{u.shell}</code>
              <button
                type="button"
                className="ghost healthActionBtn healthRowAction"
                disabled={busy}
                onClick={() => onAddOne(u)}
              >
                加入基线
              </button>
            </div>
          </li>
        ))}
      </ul>
    </div>
  );
}

function IgnoreCheckModal({
  check,
  busy,
  error,
  onCancel,
  onSubmit,
}: {
  check: HealthCheckResult;
  busy: boolean;
  error: string;
  onCancel: () => void;
  onSubmit: (reason: string, days: number) => void;
}) {
  const [reason, setReason] = useState("");
  const [days, setDays] = useState<number>(90);
  const [localError, setLocalError] = useState("");
  const sev = SEVERITY_META[check.severity] || SEVERITY_META.info;
  const trimmed = reason.trim().replace(/\s+/g, " ");
  const charCount = [...trimmed].length;

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !busy) {
        e.preventDefault();
        e.stopPropagation();
        onCancel();
      }
    };
    document.addEventListener("keydown", onKey, true);
    return () => document.removeEventListener("keydown", onKey, true);
  }, [busy, onCancel]);

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (charCount === 0) {
      setLocalError("请填写忽略原因");
      return;
    }
    if (charCount > MAX_IGNORE_REASON_RUNES) {
      setLocalError(`忽略原因不能超过 ${MAX_IGNORE_REASON_RUNES} 个字符`);
      return;
    }
    setLocalError("");
    onSubmit(trimmed, days);
  };

  return createPortal(
    <div
      className="overlay confirmationOverlay"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget && !busy) onCancel();
      }}
    >
      <div className="modal healthSubModal" role="dialog" aria-modal="true" aria-labelledby="health-ignore-title">
        <div className="modalHead">
          <h2 id="health-ignore-title">忽略检查项</h2>
          <button type="button" className="iconButton" aria-label="关闭" disabled={busy} onClick={onCancel}>×</button>
        </div>
        <form className="healthSubModalBody" onSubmit={handleSubmit}>
          <div className="healthSubModalTarget">
            <span className={sev.cls}>{sev.label}</span>
            <strong>{check.title}</strong>
            <code className="mono hint">{check.id}</code>
          </div>
          {(localError || error) && (
            <div className="healthErrorBanner" role="alert">{localError || error}</div>
          )}
          <label className="field">
            <div className="healthSubFieldHead">
              <span>忽略原因（必填）</span>
              <small className="hint">{charCount} / {MAX_IGNORE_REASON_RUNES}</small>
            </div>
            <textarea
              rows={3}
              required
              autoFocus
              maxLength={MAX_IGNORE_REASON_RUNES}
              placeholder="例如：该服务仅供内网访问，已有上游云安全组限制来源"
              value={reason}
              onChange={(e) => {
                setReason(e.target.value);
                if (localError) setLocalError("");
              }}
            />
          </label>
          <div className="field">
            <span>忽略期限（不提供永久忽略）</span>
            <div className="healthDaysRow" role="radiogroup" aria-label="选择忽略天数">
              {IGNORE_DAYS_OPTIONS.map((d) => (
                <button
                  key={d}
                  type="button"
                  role="radio"
                  aria-checked={days === d}
                  className={days === d ? "healthDayBtn active" : "healthDayBtn"}
                  onClick={() => setDays(d)}
                >
                  {d} 天{d === 90 ? "（默认）" : ""}
                </button>
              ))}
            </div>
            <small className="hint">到期后自动恢复检查；若后续体检该项等级升高，忽略会自动失效。</small>
          </div>
          <div className="confirmActions healthSubActions">
            <button type="button" className="ghost" disabled={busy} onClick={onCancel}>取消</button>
            <button type="submit" className="primary" disabled={busy || charCount === 0}>
              {busy ? "提交中…" : "确认忽略"}
            </button>
          </div>
        </form>
      </div>
    </div>,
    document.body,
  );
}

function BaselineConfirmModal({
  state,
  busy,
  error,
  onCancel,
  onConfirm,
}: {
  state: BaselineModalState;
  busy: boolean;
  error: string;
  onCancel: () => void;
  onConfirm: () => void;
}) {
  const isKey = state.kind === "ssh_key";

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !busy) {
        e.preventDefault();
        e.stopPropagation();
        onCancel();
      }
    };
    document.addEventListener("keydown", onKey, true);
    return () => document.removeEventListener("keydown", onKey, true);
  }, [busy, onCancel]);

  return createPortal(
    <div
      className="overlay confirmationOverlay"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget && !busy) onCancel();
      }}
    >
      <div className="modal healthSubModal" role="alertdialog" aria-modal="true" aria-labelledby="health-baseline-title">
        <div className="modalHead">
          <h2 id="health-baseline-title">
            {state.all
              ? (isKey ? "全部加入公钥基线" : "全部加入可登录账户基线")
              : (isKey ? "确认加入公钥基线" : "确认加入可登录账户基线")}
          </h2>
          <button type="button" className="iconButton" aria-label="关闭" disabled={busy} onClick={onCancel}>×</button>
        </div>
        <div className="healthSubModalBody">
          <div className="healthBaselineWarn" role="alert">
            加入后这些{isKey ? "公钥" : "账户"}不再提醒。如果不是你添加的，说明服务器可能已被入侵，不要加入。
          </div>
          {state.incompleteNote && (
            <div className="healthNoticeBox" role="note">
              <strong>采集范围不完整提示：</strong>
              <span>{state.incompleteNote}</span>
            </div>
          )}
          {error && <div className="healthErrorBanner" role="alert">{error}</div>}
          <div className="healthBaselineSection">
            <span className="healthFieldLabel">即将加入基线（共 {state.items.length} 项）</span>
            <ul className="healthBaselineList">
              {state.items.map((item) => (
                <li key={item.value}>
                  <code className="mono">{item.label}</code>
                  {item.detail && <small className="hint">{item.detail}</small>}
                </li>
              ))}
            </ul>
          </div>
          <div className="confirmActions healthSubActions">
            <button type="button" className="ghost" disabled={busy} onClick={onCancel}>取消</button>
            <button type="button" className="primary" disabled={busy} onClick={onConfirm}>
              {busy ? "确认中…" : "确认加入基线"}
            </button>
          </div>
        </div>
      </div>
    </div>,
    document.body,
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

function ImageVulnSection({
  scans,
  pendingCount,
  pollTimedOut,
  dbUpdatedAt,
  dbStale,
}: {
  scans: HealthImageContainerScan[];
  pendingCount: number;
  pollTimedOut?: boolean;
  dbUpdatedAt?: string;
  dbStale?: boolean;
}) {
  const dbInfo = formatImageScanDBStatus(dbUpdatedAt, dbStale);
  const hasFixable = scans.some((s) => (s.result?.criticalFixable ?? 0) > 0 || (s.result?.highFixable ?? 0) > 0);
  const anyJavaSkipped = scans.some((s) => s.status === "done" && s.result?.javaDbSkipped);

  return (
    <details className="healthCollapsed healthImgSection" open={pendingCount > 0 || hasFixable}>
      <summary>
        镜像漏洞（{scans.length} 个容器{pendingCount > 0 ? ` · ${pendingCount} 个扫描中` : ""}）
      </summary>
      <div className="healthImgBody">
        <div className="healthImgMetaBar">
          <span className="hint">{dbInfo.text}</span>
          {dbInfo.stale && (
            <span className="pill warn healthMiniPill">漏洞库可能已过期</span>
          )}
          {anyJavaSkipped && (
            <span className="pill neutral healthMiniPill">Java 依赖未扫描</span>
          )}
          {pendingCount > 0 && (
            pollTimedOut ? (
              <span className="pill warn healthMiniPill">扫描时间较长，请稍后手动刷新</span>
            ) : (
              <span className="pill accent healthMiniPill">扫描中，每 10 秒自动刷新</span>
            )
          )}
        </div>

        <div className="healthImgList">
          {scans.map((scan, idx) => {
            const badge = formatImageScanStatusBadge(scan);
            const summaryLine = formatImageScanStatusLine(scan);
            const rescanNote = formatImageRescanningNote(scan);
            const result = scan.result;
            const findings = result?.findings ?? [];
            const unfixedTotal = (result?.criticalUnfixed ?? 0) + (result?.highUnfixed ?? 0);

            return (
              <div key={`${scan.containerName}:${scan.digest || scan.image}:${idx}`} className="healthImgCard">
                <div className="healthImgCardHead">
                  <div className="healthImgCardTitle">
                    <strong>{scan.containerName || "未知容器"}</strong>
                    {scan.platform && <code className="mono hint healthImgPlatform">{scan.platform}</code>}
                    {scan.exposed && <span className="pill orange healthMiniPill">对外暴露</span>}
                    <span className={badge.cls}>{badge.label}</span>
                  </div>
                  <div className="healthImgStatusLine mono">{summaryLine}</div>
                  {rescanNote && (
                    <div className="hint healthImgNote">{rescanNote}</div>
                  )}
                </div>

                {scan.status === "done" && result && (
                  <details className="healthImgExpand" open={findings.length > 0 && scans.length <= 3}>
                    <summary>
                      查看漏洞明细（有修复版本：严重 {result.criticalFixable} · 高危 {result.highFixable}；中危 {result.medium} · 低危 {result.low}）
                    </summary>
                    <div className="healthImgExpandBody">
                      {findings.length > 0 ? (
                        <div className="cardTable healthImgVulnCardTable">
                          <table>
                            <thead>
                              <tr>
                                <th>漏洞 ID</th>
                                <th>软件包</th>
                                <th>当前版本</th>
                                <th>修复版本</th>
                              </tr>
                            </thead>
                            <tbody>
                              {findings.map((v, vIdx) => {
                                const url = vulnerabilityAdvisoryURL(v.id);
                                const sevCls = v.severity === "critical" ? "pill bad healthMiniPill" : "pill orange healthMiniPill";
                                const sevLabel = v.severity === "critical" ? "严重" : "高危";
                                return (
                                  <tr key={`${v.id}:${v.pkgName}:${v.installedVersion}:${vIdx}`}>
                                    <td data-label="漏洞 ID">
                                      <div className="healthImgIdCell">
                                        <span className={sevCls}>{sevLabel}</span>
                                        {url ? (
                                          <a
                                            href={url}
                                            target="_blank"
                                            rel="noopener noreferrer"
                                            className="mono healthImgVulnLink"
                                          >
                                            {v.id}
                                          </a>
                                        ) : (
                                          <code className="mono">{v.id}</code>
                                        )}
                                      </div>
                                      {v.title && <div className="hint healthImgVulnTitle">{v.title}</div>}
                                    </td>
                                    <td data-label="软件包">
                                      <code className="mono healthImgBreak">{v.pkgName}</code>
                                    </td>
                                    <td data-label="当前版本">
                                      <code className="mono healthImgBreak">{v.installedVersion || "—"}</code>
                                    </td>
                                    <td data-label="修复版本">
                                      <code className="mono healthImgBreak">{v.fixedVersion || "已标记修复"}</code>
                                    </td>
                                  </tr>
                                );
                              })}
                            </tbody>
                          </table>
                        </div>
                      ) : (
                        <p className="hint healthImgCleanNote">未发现有修复版本的严重或高危漏洞。</p>
                      )}

                      {result.truncated && (
                        <p className="hint healthImgNote">
                          明细已截断：仅展示前 {findings.length} 条有修复版本的严重/高危漏洞（总计严重 {result.criticalFixable} · 高危 {result.highFixable}）。
                        </p>
                      )}

                      <div className="healthImgExtraCounts">
                        <details className="healthImgUnfixed">
                          <summary>
                            无修复版本：严重 {result.criticalUnfixed} · 高危 {result.highUnfixed}
                          </summary>
                          <p className="hint healthImgNote">
                            {unfixedTotal > 0
                              ? `共 ${unfixedTotal} 条严重/高危漏洞上游暂无修复版本（仅作参考，不触发告警，不展开单条明细）。`
                              : "当前无未修复的严重或高危漏洞。"}
                          </p>
                        </details>
                        <span className="hint">
                          中危 {result.medium} · 低危 {result.low}
                          {result.javaDbSkipped ? " · Java 依赖未扫描" : ""}
                        </span>
                      </div>
                    </div>
                  </details>
                )}
              </div>
            );
          })}
        </div>
      </div>
    </details>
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
  const [mutating, setMutating] = useState(false);
  const [ignoreTarget, setIgnoreTarget] = useState<IgnoreModalState | null>(null);
  const [ignoreError, setIgnoreError] = useState("");
  const [baselineModal, setBaselineModal] = useState<BaselineModalState | null>(null);
  const [baselineError, setBaselineError] = useState("");
  const [imagePollTimedOut, setImagePollTimedOut] = useState(false);
  const wasScanningRef = useRef(false);
  const wasImageScanningRef = useRef(false);
  const imagePollStartedAtRef = useRef<number>(0);
  const imagePollReportKeyRef = useRef<string>("");

  const load = useCallback(async (silent = false, preserveError = false) => {
    if (!silent && !preserveError) setLoadError("");
    try {
      const data = await api<ServerHealthReport>(`/api/servers/${encodeURIComponent(serverId)}/health`);
      setReport(data);
      if (!preserveError) setLoadError("");
      const nowScanning = !!data.activeScan;
      if (wasScanningRef.current && !nowScanning) {
        void reloadHealth();
      }
      wasScanningRef.current = nowScanning;
      const nowImageScanning = (data.imageScanPendingCount ?? 0) > 0;
      if (wasImageScanningRef.current && !nowImageScanning) {
        void reloadHealth();
      }
      wasImageScanningRef.current = nowImageScanning;
    } catch (e) {
      if (!silent) setLoadError(apiErrorDetail(e));
    }
  }, [serverId, reloadHealth]);

  useEffect(() => {
    wasScanningRef.current = false;
    wasImageScanningRef.current = false;
    void load(false);
  }, [load]);

  const isScanning = !!report?.activeScan || triggering;
  const imageScanPending = (report?.imageScanPendingCount ?? 0) > 0;
  const imagePollReportKey = report ? `${serverId}|${report.scannedAt || ""}` : serverId;

  useEffect(() => {
    onBusyChange?.(triggering || upgrading || mutating);
  }, [triggering, upgrading, mutating, onBusyChange]);

  // Poll every 2s while a scan operation is queued or running.
  useEffect(() => {
    if (!report?.activeScan) return;
    const timer = setInterval(() => {
      void load(true);
    }, 2000);
    return () => clearInterval(timer);
  }, [report?.activeScan, load]);

  // Poll every 10s while container image vulnerability scans are still running,
  // stopping after 20 minutes of continuous polling on the same report.
  useEffect(() => {
    if (!imageScanPending) {
      imagePollStartedAtRef.current = 0;
      imagePollReportKeyRef.current = imagePollReportKey;
      setImagePollTimedOut(false);
      return;
    }
    if (imagePollReportKeyRef.current !== imagePollReportKey || imagePollStartedAtRef.current <= 0) {
      imagePollReportKeyRef.current = imagePollReportKey;
      imagePollStartedAtRef.current = Date.now();
      setImagePollTimedOut(false);
    }
    if (isImageScanPollTimedOut(imagePollStartedAtRef.current, Date.now())) {
      setImagePollTimedOut(true);
      return;
    }
    const timer = setInterval(() => {
      if (isImageScanPollTimedOut(imagePollStartedAtRef.current, Date.now())) {
        setImagePollTimedOut(true);
        clearInterval(timer);
        return;
      }
      void load(true);
    }, 10_000);
    return () => clearInterval(timer);
  }, [imageScanPending, imagePollReportKey, load]);

  const startScan = async () => {
    setLoadError("");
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
      setLoadError((e as Error).message.replace(/^\/api\/[^\s:]+:\s*/, ""));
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

  const submitIgnore = async (reason: string, days: number) => {
    if (!ignoreTarget) return;
    setMutating(true);
    try {
      await runSubmitHealthIgnore(
        mutation,
        {
          serverId,
          check: ignoreTarget.check,
          reason,
          days,
          reportVersion: ignoreTarget.reportVersion,
          ignoreVersion: ignoreTarget.ignoreVersion,
        },
        {
          setReport,
          setNotice,
          setLoadError,
          setModalError: setIgnoreError,
          closeModal: () => setIgnoreTarget(null),
          reloadReport: () => void load(true, true),
          reloadOverview: () => void reloadHealth(),
        },
      );
    } finally {
      setMutating(false);
    }
  };

  const removeIgnore = async (check: HealthCheckResult) => {
    setMutating(true);
    try {
      await runRemoveHealthIgnore(
        mutation,
        { serverId, check },
        {
          setReport,
          setNotice,
          setLoadError,
          reloadReport: () => void load(true, true),
          reloadOverview: () => void reloadHealth(),
        },
      );
    } finally {
      setMutating(false);
    }
  };

  const openSSHKeyBaseline = (check: HealthCheckResult, items: HealthSSHKeyFinding[], all: boolean) => {
    setBaselineError("");
    let incompleteNote = "";
    const hasIncompleteFiles = (check.sshKeyIncompleteFiles && check.sshKeyIncompleteFiles.length > 0) || !!check.sshKeysTruncated;
    const hasConfigGap = !!check.actual && (check.actual.includes("root 生效") || check.actual.includes("sshd -T") || check.actual.includes("超过读取上限"));
    if (hasIncompleteFiles || hasConfigGap) {
      incompleteNote = "当前授权公钥审计覆盖不完整（存在截断、读取受限或 SSH 配置读取失败）；本次仅会将下方已审计到的公钥加入基线，完整审计前该检查项不会判定为通过。";
    }
    setBaselineModal({
      kind: "ssh_key",
      all,
      reportVersion: report?.reportVersion,
      incompleteNote: incompleteNote || undefined,
      items: items.map((k) => ({
        value: sshKeyBaselineVal(k),
        label: sshKeyBaselineVal(k),
        detail: [k.rsaBits ? `${k.type} (${k.rsaBits} 位)` : k.type, k.comment ? `注释：${k.comment}` : ""].filter(Boolean).join(" · "),
      })),
    });
  };

  const openLoginUserBaseline = (check: HealthCheckResult, users: HealthLoginUserFinding[], all: boolean) => {
    setBaselineError("");
    const incompleteNote = check.actual && check.actual.includes("截断")
      ? "当前 /etc/passwd 采集超过读取上限，本次仅会将下方已展示的账户加入基线。"
      : undefined;
    setBaselineModal({
      kind: "login_user",
      all,
      reportVersion: report?.reportVersion,
      incompleteNote,
      items: users.map((u) => ({
        value: u.name,
        label: u.name,
        detail: `UID ${u.uid} · ${u.shell}`,
      })),
    });
  };

  const confirmBaseline = async () => {
    if (!baselineModal) return;
    setMutating(true);
    try {
      await runConfirmHealthBaseline(
        mutation,
        {
          serverId,
          kind: baselineModal.kind,
          all: baselineModal.all,
          values: baselineModal.items.map((i) => i.value),
          reportVersion: baselineModal.reportVersion,
        },
        {
          setReport,
          setNotice,
          setLoadError,
          setModalError: setBaselineError,
          closeModal: () => setBaselineModal(null),
          reloadReport: () => void load(true, true),
          reloadOverview: () => void reloadHealth(),
        },
      );
    } finally {
      setMutating(false);
    }
  };

  const defaultOs: "debian" | "alpine" = useMemo(() => {
    if (report?.osFamily === "alpine") return "alpine";
    if (server?.os && /alpine/i.test(server.os)) return "alpine";
    return "debian";
  }, [report?.osFamily, server?.os]);

  const { failedByCategory, ignoredChecks, pausedIgnoreCount, passedChecks, unknownChecks, naChecks } = useMemo(() => {
    const checks = report?.checks || [];
    const failed = checks
      .filter((c) => c.status === "fail" && !c.ignored)
      .sort((a, b) => (SEVERITY_META[a.severity]?.order ?? 9) - (SEVERITY_META[b.severity]?.order ?? 9));
    const grouped = CATEGORY_ORDER.map((cat) => ({
      ...cat,
      items: failed.filter((c) => c.category === cat.id),
    })).filter((g) => g.items.length > 0);
    return {
      failedByCategory: grouped,
      ignoredChecks: checks.filter((c) => !!c.ignored),
      pausedIgnoreCount: checks.filter((c) => !!c.ignorePausedByReenroll).length,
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

  const gradeMeta = report.staleAfterReenroll
    ? { label: "重新接入后待体检", cls: "pill warn" }
    : (HEALTH_GRADE_META[report.grade] || HEALTH_GRADE_META.unscanned);
  const countsText = formatHealthCounts(report.counts);
  const showLastFail = report.lastFailedScan && (!report.scannedAt || Date.parse(report.lastFailedScan.updatedAt) > Date.parse(report.scannedAt));

  return (
    <div className="healthTabBody">
      <div className="healthSummaryBar">
        <div className="healthSummaryLeft">
          <div className="healthGradeRow">
            <span className={gradeMeta.cls}>{gradeMeta.label}</span>
            {!report.staleAfterReenroll && report.scannedAt && countsText && <span className="healthCountsText">{countsText}</span>}
            {!report.staleAfterReenroll && report.scannedAt && !countsText && report.grade === "good" && (
              <span className="healthCountsText">未发现未通过项</span>
            )}
            {report.scannedAt && (report.counts.ignored || 0) > 0 && (
              <span className="pill neutral healthMiniPill">已忽略 {report.counts.ignored} 项</span>
            )}
          </div>
          <div className="healthMetaLine">
            {report.staleAfterReenroll && report.scannedAt ? (
              <span title={new Date(report.scannedAt).toLocaleString()}>
                历史体检 {formatRelativeAge(report.scannedAt)}（重接入前）
                {report.osPretty ? ` · ${report.osPretty}` : ""}
              </span>
            ) : report.scannedAt ? (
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

      {report.supported && !report.activeScan && !loadError && (server?.status === "offline" || server?.status === "pending") && (
        <div className="healthNoticeBox" role="status">
          <strong>当前无法发起体检：</strong>
          <span>Agent 离线，暂时无法体检</span>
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

      {report.staleAfterReenroll && (
        <div className="healthNoticeBox" role="status">
          <strong>重新接入后待体检：</strong>
          <span>
            {report.incompleteReason || "服务器已重新接入，下方展示的是重接入前的历史体检报告，不能代表当前主机状态。请先执行「立即体检」"}
            {pausedIgnoreCount > 0 ? `；原 ${pausedIgnoreCount} 项重接入前的忽略记录已自动暂停，新体检后需重新核准或清除。` : "。"}
          </span>
        </div>
      )}

      {report.grade === "incomplete" && report.incompleteReason && (
        <div className="healthNoticeBox" role="status">
          <strong>检查不完整：</strong>
          <span>{report.incompleteReason}</span>
        </div>
      )}

      {report.scannedAt && report.versionDataStale && (
        <p className="healthVersionStaleNote" role="note">
          版本数据可能过期（最后更新：{report.versionDataUpdatedAt || "未知"}）
        </p>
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
                      const canIgnore = !isBaselineOnlyCheck(check.id);
                      const prevIgnoreSev = check.ignore?.severity ? (SEVERITY_META[check.ignore.severity]?.label || check.ignore.severity) : "";
                      return (
                        <article
                          className={check.ignoreExpiredBySeverity || check.ignorePausedByReenroll ? "healthCheckCard isExpiredIgnore" : "healthCheckCard"}
                          key={check.id}
                        >
                          <div className="healthCheckHead">
                            <span className={sev.cls}>{sev.label}</span>
                            <strong className="healthCheckSummary">{check.summary}</strong>
                            <div className="healthCheckHeadTools">
                              <code className="healthCheckId mono">{check.id}</code>
                              {canIgnore && !report.staleAfterReenroll && (
                                <button
                                  type="button"
                                  className="ghost healthActionBtn"
                                  disabled={mutating}
                                  onClick={() => {
                                    setIgnoreError("");
                                    setIgnoreTarget({
                                      check,
                                      reportVersion: report.reportVersion,
                                      ignoreVersion: check.ignoreVersion || check.ignore?.version || "",
                                    });
                                  }}
                                >
                                  {check.ignorePausedByReenroll ? "重新忽略" : "忽略"}
                                </button>
                              )}
                            </div>
                          </div>
                          {check.ignorePausedByReenroll && (
                            <div className="healthExpiredIgnoreBanner" role="note">
                              <span className="pill warn healthMiniPill">重新接入后原忽略已暂停，请复核</span>
                              <span>
                                {check.ignore?.reason ? `原原因：${check.ignore.reason}` : "重接入前曾忽略该项"}
                                {check.ignore?.until ? ` · 原到期：${new Date(check.ignore.until).toLocaleString()}` : ""}
                              </span>
                              <button
                                type="button"
                                className="ghost healthActionBtn healthRowAction"
                                disabled={mutating}
                                onClick={() => void removeIgnore(check)}
                              >
                                清除旧忽略
                              </button>
                            </div>
                          )}
                          {check.ignoreExpiredBySeverity && (
                            <div className="healthExpiredIgnoreBanner" role="note">
                              <span className="pill bad healthMiniPill">等级已升高，忽略已失效</span>
                              <span>
                                {prevIgnoreSev ? `原忽略等级：${prevIgnoreSev}` : "该检查项风险等级已升高"}
                                {check.ignore?.reason ? ` · 原原因：${check.ignore.reason}` : ""}
                              </span>
                            </div>
                          )}
                          {shouldShowImageVulnTable(check) ? (
                            <ImageVulnTable
                              rows={check.imageVulnRows!}
                              total={check.imageVulnRowsTotal}
                              cleanCount={check.imageVulnCleanCount}
                              pending={check.imageVulnPending}
                            />
                          ) : shouldShowResultTable(check) ? (
                            <HealthResultTableBlock table={check.table!} />
                          ) : (
                            check.actual && (
                              <div className="healthFieldRow">
                                <span className="healthFieldLabel">实际值</span>
                                <span className="mono healthActualValue">{check.actual}</span>
                              </div>
                            )
                          )}
                          {check.imageUnsupportedRows && check.imageUnsupportedRows.length > 0 && (
                            <ImageUnsupportedBlock
                              rows={check.imageUnsupportedRows}
                              total={check.imageUnsupportedTotal}
                            />
                          )}
                          {check.id === "patch.reboot" && typeof check.rebootDays === "number" && (
                            <div className="healthFieldRow">
                              <span className="healthFieldLabel">已等待</span>
                              <span>{check.rebootDays === 0 ? "不足 1 天" : `${check.rebootDays} 天`}</span>
                            </div>
                          )}
                          {check.id === "patch.reboot" && check.rebootReadiness && (
                            <RebootReadinessBlock readiness={check.rebootReadiness} />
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
                            <SSHKeysBlock
                              keys={check.sshKeys}
                              busy={mutating || !!report.staleAfterReenroll}
                              onAddOne={(item) => openSSHKeyBaseline(check, [item], false)}
                              onAddAll={(items) => openSSHKeyBaseline(check, items, true)}
                            />
                          )}
                          {check.newLoginUsers && check.newLoginUsers.length > 0 && (
                            <NewLoginUsersBlock
                              users={check.newLoginUsers}
                              busy={mutating || !!report.staleAfterReenroll}
                              onAddOne={(u) => openLoginUserBaseline(check, [u], false)}
                              onAddAll={(users) => openLoginUserBaseline(check, users, true)}
                            />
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
            {report.imageScans && report.imageScans.length > 0 && (
              <ImageVulnSection
                scans={report.imageScans}
                pendingCount={report.imageScanPendingCount ?? 0}
                pollTimedOut={imagePollTimedOut}
                dbUpdatedAt={report.imageScanDbUpdatedAt}
                dbStale={report.imageScanDbStale}
              />
            )}

            {report.softwareVersions && report.softwareVersions.length > 0 && (
              <details className="healthCollapsed healthSwSection">
                <summary>软件版本（{report.softwareVersions.length} 项）</summary>
                <div className="healthSwTableWrap">
                  <table className="healthSwTable">
                    <thead>
                      <tr>
                        <th>软件</th>
                        <th>来源</th>
                        <th>当前版本</th>
                        <th>可升级到</th>
                        <th>上游最新</th>
                        <th>支持状态</th>
                      </tr>
                    </thead>
                    <tbody>
                      {report.softwareVersions.map((sw, idx) => {
                        const renderSupport = () => {
                          if (sw.supportStatus === "none" || sw.sourceKind === "panel") {
                            return <span className="hint">—</span>;
                          }
                          if (sw.supportStatus === "maintained") {
                            return (
                              <span className="healthSwSupportCell" title={sw.supportEolDate ? `支持截止 ${sw.supportEolDate}` : undefined}>
                                <span className="pill good healthMiniPill">维护中</span>
                                {sw.supportEolDate && <span className="mono hint healthSwSub healthSwDate">{sw.supportEolDate}</span>}
                              </span>
                            );
                          }
                          if (sw.supportStatus === "expiring_soon") {
                            return (
                              <span className="healthSwSupportCell" title={sw.supportEolDate ? `支持截止 ${sw.supportEolDate}` : undefined}>
                                <span className="pill warn healthMiniPill">即将停止</span>
                                {sw.supportEolDate && <span className="mono hint healthSwSub healthSwDate">{sw.supportEolDate}</span>}
                              </span>
                            );
                          }
                          if (sw.supportStatus === "eol") {
                            return (
                              <span className="healthSwSupportCell" title={sw.supportEolDate ? `已于 ${sw.supportEolDate} 停止维护` : undefined}>
                                <span className="pill bad healthMiniPill">已停止</span>
                                {sw.supportEolDate && <span className="mono hint healthSwSub healthSwDate">{sw.supportEolDate}</span>}
                              </span>
                            );
                          }
                          return <span className="hint">未知</span>;
                        };
                        return (
                          <tr key={`${sw.source}:${sw.package || sw.name}:${idx}`}>
                            <td>
                              <div className="healthSwNameCell">
                                <strong>{sw.name}</strong>
                                {sw.package && sw.package.toLowerCase() !== sw.name.toLowerCase() && (
                                  <code className="mono hint healthSwSub">{sw.package}</code>
                                )}
                                {sw.note && (
                                  <span className="mono hint healthSwSub">{sw.note}</span>
                                )}
                              </div>
                            </td>
                            <td className="healthSwSource">{sw.source}</td>
                            <td className={sw.currentVersion === "未知" ? "hint" : "mono healthSwVer"}>
                              {sw.currentVersion}
                            </td>
                            <td>
                              {sw.candidateVersion ? (
                                <span className="healthSwCandCell">
                                  <code className="mono healthSwVer">{sw.candidateVersion}</code>
                                  {sw.candidateSecurity && (
                                    <span className="pill orange healthMiniPill">安全</span>
                                  )}
                                  {sw.candidatePinned && (
                                    <span className="pill neutral healthMiniPill">面板固定</span>
                                  )}
                                </span>
                              ) : sw.candidateNote ? (
                                <div className="healthSwUpstreamCell">
                                  <span className="hint">—</span>
                                  <span className="hint healthSwSub">{sw.candidateNote}</span>
                                </div>
                              ) : (
                                <span className="hint">—</span>
                              )}
                            </td>
                            <td>
                              {sw.upstreamLatest ? (
                                <div className="healthSwUpstreamCell">
                                  <code className="mono healthSwVer">{sw.upstreamLatest}</code>
                                  {sw.upstreamRefOnly && (
                                    <span className="hint healthSwSub">发行版有回移补丁，仅供参考</span>
                                  )}
                                </div>
                              ) : sw.upstreamRefOnly ? (
                                <div className="healthSwUpstreamCell">
                                  <span className="hint">—</span>
                                  <span className="hint healthSwSub">发行版有回移补丁，仅供参考</span>
                                </div>
                              ) : (
                                <span className="hint">—</span>
                              )}
                            </td>
                            <td>{renderSupport()}</td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </details>
            )}

            {ignoredChecks.length > 0 && (
              <details className="healthCollapsed">
                <summary>已忽略 {ignoredChecks.length} 项</summary>
                <ul className="healthCompactList">
                  {ignoredChecks.map((c) => {
                    const sev = SEVERITY_META[c.severity] || SEVERITY_META.info;
                    return (
                      <li key={c.id} className="healthIgnoredItem">
                        <div className="healthCompactHead">
                          <span className={sev.cls}>{sev.label}</span>
                          <strong>{c.title}</strong>
                          <code className="healthCheckId mono">{c.id}</code>
                          <button
                            type="button"
                            className="ghost healthActionBtn healthRowAction"
                            disabled={mutating}
                            onClick={() => void removeIgnore(c)}
                          >
                            取消忽略
                          </button>
                        </div>
                        <p>{c.summary}</p>
                        {c.ignore && (
                          <div className="healthIgnoredMeta">
                            <span>原因：{c.ignore.reason}</span>
                            <span>到期：{new Date(c.ignore.until).toLocaleString()}</span>
                            <span>操作人：{c.ignore.createdBy}</span>
                          </div>
                        )}
                      </li>
                    );
                  })}
                </ul>
              </details>
            )}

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
                      {shouldShowImageVulnTable(c) ? (
                        <ImageVulnTable
                          rows={c.imageVulnRows!}
                          total={c.imageVulnRowsTotal}
                          cleanCount={c.imageVulnCleanCount}
                          pending={c.imageVulnPending}
                        />
                      ) : shouldShowResultTable(c) ? (
                        <HealthResultTableBlock table={c.table!} />
                      ) : (
                        c.actual && <p className="mono hint">{c.actual}</p>
                      )}
                      {c.imageUnsupportedRows && c.imageUnsupportedRows.length > 0 && (
                        <ImageUnsupportedBlock
                          rows={c.imageUnsupportedRows}
                          total={c.imageUnsupportedTotal}
                        />
                      )}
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
                      {c.imageUnsupportedRows && c.imageUnsupportedRows.length > 0 && (
                        <ImageUnsupportedBlock
                          rows={c.imageUnsupportedRows}
                          total={c.imageUnsupportedTotal}
                        />
                      )}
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
                      {c.imageUnsupportedRows && c.imageUnsupportedRows.length > 0 && (
                        <ImageUnsupportedBlock
                          rows={c.imageUnsupportedRows}
                          total={c.imageUnsupportedTotal}
                        />
                      )}
                    </li>
                  ))}
                </ul>
              </details>
            )}
          </div>
        </>
      )}
      {ignoreTarget && (
        <IgnoreCheckModal
          check={ignoreTarget.check}
          busy={mutating}
          error={ignoreError}
          onCancel={() => setIgnoreTarget(null)}
          onSubmit={(reason, days) => void submitIgnore(reason, days)}
        />
      )}
      {baselineModal && (
        <BaselineConfirmModal
          state={baselineModal}
          busy={mutating}
          error={baselineError}
          onCancel={() => setBaselineModal(null)}
          onConfirm={() => void confirmBaseline()}
        />
      )}
    </div>
  );
}
