import type { HealthCheckResult } from "../api.ts";

export const HEALTH_TABLE_COLLAPSE_LIMIT = 10;

export type NormalizedTableColumnKind = "text" | "mono" | "num" | "badge";
export type NormalizedTableTone = "" | "danger" | "warn" | "muted" | "ok";

export function normalizeTableColumnKind(kind?: string): NormalizedTableColumnKind {
  switch (kind) {
    case "mono":
    case "num":
    case "badge":
    case "text":
      return kind;
    default:
      return "text";
  }
}

export function normalizeTableTone(tone?: string): NormalizedTableTone {
  switch (tone) {
    case "danger":
    case "warn":
    case "muted":
    case "ok":
      return tone;
    default:
      return "";
  }
}

export function tableBadgeClass(tone?: string): string {
  switch (normalizeTableTone(tone)) {
    case "danger":
      return "pill bad healthMiniPill";
    case "warn":
      return "pill orange healthMiniPill";
    case "ok":
      return "pill good healthMiniPill";
    case "muted":
    default:
      return "pill neutral healthMiniPill";
  }
}

export function tableTextToneClass(tone?: string): string {
  switch (normalizeTableTone(tone)) {
    case "danger":
      return "healthTableToneDanger";
    case "warn":
      return "healthTableToneWarn";
    case "muted":
      return "hint";
    case "ok":
      return "healthTableToneOk";
    default:
      return "";
  }
}

export function computeTableCollapse(
  rowCount: number,
  expanded: boolean,
  limit = HEALTH_TABLE_COLLAPSE_LIMIT,
): { canCollapse: boolean; visibleCount: number; hiddenCount: number } {
  const safeCount = Math.max(0, rowCount);
  const safeLimit = Math.max(1, limit);
  const canCollapse = safeCount > safeLimit;
  const visibleCount = canCollapse && !expanded ? safeLimit : safeCount;
  const hiddenCount = canCollapse ? safeCount - safeLimit : 0;
  return { canCollapse, visibleCount, hiddenCount };
}

export function formatTableTruncationNote(shownCount: number, rowsTotal?: number): string | null {
  if (rowsTotal && rowsTotal > shownCount) {
    return `仅显示前 ${shownCount} 项`;
  }
  return null;
}

export function shouldShowResultTable(
  check: Pick<HealthCheckResult, "imageVulnRows" | "table">,
): boolean {
  if (Array.isArray(check.imageVulnRows) && check.imageVulnRows.length > 0) {
    return false;
  }
  return !!check.table && Array.isArray(check.table.rows) && check.table.rows.length > 0;
}
