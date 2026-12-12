import type { HealthImageContainerScan } from "../api.ts";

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
