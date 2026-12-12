import type {
  HealthCheckResult,
  HealthImageContainerScan,
  HealthImageUnsupportedRow,
  HealthImageVulnRow,
  HealthResultTable,
} from "../api.ts";

const CVE_ID_RE = /^CVE-\d{4}-\d+$/;
const GHSA_ID_RE = /^GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}$/;

export const IMAGE_SCAN_POLL_MAX_MS = 20 * 60 * 1000;

export function isImageScanPollTimedOut(startedAtMs: number, nowMs: number): boolean {
  if (!Number.isFinite(startedAtMs) || startedAtMs <= 0) return false;
  return nowMs - startedAtMs >= IMAGE_SCAN_POLL_MAX_MS;
}

/**
 * Builds an official advisory link solely from a validated vulnerability ID.
 * Never trusts or uses URLs emitted by Trivy output.
 */
export function vulnerabilityAdvisoryURL(rawId: string): string | null {
  const id = (rawId || "").trim();
  if (CVE_ID_RE.test(id)) {
    return `https://nvd.nist.gov/vuln/detail/${id}`;
  }
  if (GHSA_ID_RE.test(id)) {
    return `https://github.com/advisories/${id}`;
  }
  return null;
}

export type ImageScanStatusBadge = {
  label: string;
  cls: string;
};

export function formatImageScanStatusBadge(scan: Pick<HealthImageContainerScan, "status" | "result">): ImageScanStatusBadge {
  switch (scan.status) {
    case "queued":
    case "running":
      return { label: "扫描中", cls: "pill neutral healthMiniPill" };
    case "unsupported":
      return { label: "未扫描", cls: "pill neutral healthMiniPill" };
    case "notQueued":
      return { label: "未入队", cls: "pill neutral healthMiniPill" };
    case "failed":
      return { label: "扫描失败", cls: "pill warn healthMiniPill" };
    case "done": {
      const r = scan.result;
      if (r && r.criticalFixable > 0) {
        return { label: `严重 ${r.criticalFixable}`, cls: "pill bad healthMiniPill" };
      }
      if (r && r.highFixable > 0) {
        return { label: `高危 ${r.highFixable}`, cls: "pill orange healthMiniPill" };
      }
      return { label: "无高危可修复", cls: "pill good healthMiniPill" };
    }
    default:
      return { label: "未知", cls: "pill neutral healthMiniPill" };
  }
}

export function formatImageScanStatusLine(scan: Pick<HealthImageContainerScan, "image" | "status" | "error" | "result">): string {
  const img = (scan.image || "").trim() || "未知镜像";
  switch (scan.status) {
    case "queued":
    case "running":
      return `${img} · 扫描中`;
    case "unsupported":
      return scan.error ? `${img} · 未扫描（${scan.error}）` : `${img} · 未扫描`;
    case "notQueued":
      return `${img} · ${scan.error || "尚未加入扫描队列，下次体检时扫描"}`;
    case "failed":
      return scan.error ? `${img} · 扫描失败（${scan.error}）` : `${img} · 扫描失败`;
    case "done": {
      const crit = scan.result?.criticalFixable ?? 0;
      const high = scan.result?.highFixable ?? 0;
      return `${img} · 有修复版本：严重 ${crit} · 高危 ${high}`;
    }
    default:
      return `${img} · 状态未知`;
  }
}

export function formatImageRescanningNote(
  scan: Pick<HealthImageContainerScan, "rescanning" | "previousFinishedAt">,
  formatTime?: (iso: string) => string,
): string | null {
  if (!scan.rescanning) return null;
  if (scan.previousFinishedAt) {
    const ms = Date.parse(scan.previousFinishedAt);
    if (Number.isFinite(ms)) {
      const formatted = formatTime ? formatTime(scan.previousFinishedAt) : new Date(ms).toLocaleString();
      return `正在重新扫描（显示 ${formatted} 的结果）`;
    }
  }
  return "正在重新扫描（显示上次扫描的结果）";
}

export function formatImageScanDBStatus(dbUpdatedAt?: string, dbStale?: boolean, formatTime?: (iso: string) => string): { text: string; stale: boolean } {
  if (!dbUpdatedAt) {
    return { text: "漏洞库时间未知", stale: false };
  }
  const ms = Date.parse(dbUpdatedAt);
  if (!Number.isFinite(ms)) {
    return { text: "漏洞库时间未知", stale: false };
  }
  const formatted = formatTime ? formatTime(dbUpdatedAt) : new Date(ms).toLocaleString();
  return {
    text: `漏洞库更新于 ${formatted}`,
    stale: !!dbStale,
  };
}

export const IMAGE_VULN_COLLAPSE_LIMIT = 10;
export const IMAGE_NAME_MAX_DISPLAY_LEN = 48;

export function shouldShowImageVulnTable(check: Pick<HealthCheckResult, "imageVulnRows">): boolean {
  return Array.isArray(check.imageVulnRows) && check.imageVulnRows.length > 0;
}

function imageVulnExposureRank(exposure: string): number {
  switch (exposure) {
    case "published":
      return 0;
    case "proxy":
      return 1;
    case "uncertain":
      return 2;
    case "host":
      return 3;
    default:
      return 4;
  }
}

export function sortImageVulnRows(rows: HealthImageVulnRow[]): HealthImageVulnRow[] {
  return [...rows].sort((a, b) => {
    const expDiff = imageVulnExposureRank(a.exposure) - imageVulnExposureRank(b.exposure);
    if (expDiff !== 0) return expDiff;
    if (b.criticalFixable !== a.criticalFixable) return b.criticalFixable - a.criticalFixable;
    if (b.highFixable !== a.highFixable) return b.highFixable - a.highFixable;
    if (a.container !== b.container) return a.container < b.container ? -1 : 1;
    if (a.image !== b.image) return a.image < b.image ? -1 : 1;
    return 0;
  });
}

export function formatImageVulnExposureBadge(exposure: string): ImageScanStatusBadge | null {
  switch (exposure) {
    case "published":
      return { label: "绕过 UFW", cls: "pill bad healthMiniPill" };
    case "proxy":
      return { label: "UFW 放行", cls: "pill orange healthMiniPill" };
    case "uncertain":
      return { label: "无法确认", cls: "pill neutral healthMiniPill" };
    case "host":
      return { label: "宿主机网络", cls: "pill orange healthMiniPill" };
    default:
      return null;
  }
}

/**
 * Truncates long container image references for single-line table cells.
 * When exceeding maxLen and containing an @sha256: digest, keeps the leading
 * repo/tag and shortens the digest (e.g. aquasec/trivy:0.77.0@sha256:6c905f…).
 */
export function truncateImageRef(image: string, maxLen = IMAGE_NAME_MAX_DISPLAY_LEN): string {
  const s = image || "";
  if (s.length <= maxLen || maxLen < 8) {
    return s;
  }
  const digestMarker = "@sha256:";
  const idx = s.indexOf(digestMarker);
  if (idx >= 0) {
    const prefix = s.slice(0, idx);
    const digest = s.slice(idx + digestMarker.length);
    const shortDigest = digest.slice(0, 6);
    const suffix = `${digestMarker}${shortDigest}…`;
    if (prefix.length + suffix.length <= maxLen) {
      return `${prefix}${suffix}`;
    }
    const avail = maxLen - suffix.length - 1;
    if (avail >= 4) {
      const headLen = Math.ceil(avail / 2);
      const tailLen = Math.floor(avail / 2);
      return `${prefix.slice(0, headLen)}…${prefix.slice(prefix.length - tailLen)}${suffix}`;
    }
  }
  const headLen = Math.ceil((maxLen - 1) / 2);
  const tailLen = Math.floor((maxLen - 1) / 2);
  return `${s.slice(0, headLen)}…${s.slice(s.length - tailLen)}`;
}

export function formatImageVulnFooterParts(opts: {
  shownCount: number;
  totalCount?: number;
  cleanCount?: number;
  pending?: string[];
}): string[] {
  const parts: string[] = [];
  if (opts.cleanCount && opts.cleanCount > 0) {
    parts.push(`另有 ${opts.cleanCount} 个镜像无可修复的严重 / 高危漏洞`);
  }
  if (opts.pending && opts.pending.length > 0) {
    parts.push(`扫描中：${opts.pending.join("、")}`);
  }
  if (opts.totalCount && opts.totalCount > opts.shownCount) {
    parts.push(`仅显示前 ${opts.shownCount} 个`);
  }
  return parts;
}

export function imageUnsupportedKindLabel(kind: string): string {
  switch (kind) {
    case "local_build":
      return "本地构建";
    case "unknown_source":
      return "来源未知";
    case "retagged":
      return "重打标签";
    case "no_repo_digest":
      return "未推送";
    case "registry_not_allowed":
      return "仓库不在范围";
    case "platform":
      return "平台信息缺失";
    case "invalid_ref":
      return "引用无效";
    default:
      return "其他";
  }
}

export function formatImageUnsupportedSummary(
  rows: HealthImageUnsupportedRow[],
  total?: number,
): string {
  const count = total && total > rows.length ? total : rows.length;
  if (count <= 0) {
    return "";
  }
  const counts = new Map<string, number>();
  for (const row of rows) {
    const label = imageUnsupportedKindLabel(row.kind);
    counts.set(label, (counts.get(label) ?? 0) + 1);
  }
  const ordered = [...counts.entries()].sort((a, b) => {
    if (b[1] !== a[1]) return b[1] - a[1];
    return a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0;
  });
  const detailParts = ordered.map(([label, n]) => `${label} ${n}`);
  if (total && total > rows.length) {
    detailParts.push(`仅显示前 ${rows.length} 项`);
  }
  return detailParts.length > 0
    ? `另有 ${count} 个镜像不支持远程扫描（${detailParts.join("、")}）`
    : `另有 ${count} 个镜像不支持远程扫描`;
}

export function imageUnsupportedRowsToTable(
  rows: HealthImageUnsupportedRow[],
  total?: number,
): HealthResultTable {
  return {
    columns: [
      { label: "容器", kind: "mono" },
      { label: "镜像", kind: "mono" },
      { label: "类型", kind: "badge" },
      { label: "原因", kind: "text" },
    ],
    rows: rows.map((row) => [
      { text: row.container },
      { text: truncateImageRef(row.image), title: row.image },
      { text: imageUnsupportedKindLabel(row.kind), tone: "muted" },
      { text: row.reason },
    ]),
    rowsTotal: total && total > rows.length ? total : undefined,
  };
}
