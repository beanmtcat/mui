// Unified NOC telemetry thresholds & rate formatting for status-web.

export function clamp(value: number, min: number, max: number) {
  if (!Number.isFinite(value)) return min;
  return Math.min(max, Math.max(min, value));
}

/**
 * Unified NOC metric bar threshold color:
 *   <= 80%: cyan (--noc-accent)
 *   80% < pct <= 95%: amber (--noc-warn)
 *   > 95%: red (--noc-error)
 */
export function nocThresholdColor(pct: number): string {
  const p = clamp(pct, 0, 100);
  if (p > 95) return "var(--noc-error)";
  if (p > 80) return "var(--noc-warn)";
  return "var(--noc-accent)";
}

export type ByteRateDisplay = {
  value: string;
  unit: "B/s" | "KB/s" | "MB/s" | "GB/s" | "TB/s";
};

const RATE_UNITS: ByteRateDisplay["unit"][] = ["B/s", "KB/s", "MB/s", "GB/s", "TB/s"];

export function formatByteRate(bytesPerSec: number | undefined): ByteRateDisplay {
  const safe = bytesPerSec && Number.isFinite(bytesPerSec) && bytesPerSec > 0 ? bytesPerSec : 0;
  if (safe < 1024) {
    return { value: Math.round(safe).toString(), unit: "B/s" };
  }
  let val = safe;
  let idx = 0;
  while (val >= 1024 && idx < RATE_UNITS.length - 1) {
    val /= 1024;
    idx += 1;
  }
  const decimals = val >= 100 ? 0 : val >= 10 ? 1 : 2;
  return { value: val.toFixed(decimals), unit: RATE_UNITS[idx] };
}

export const LATENCY_BASELINE_MIN_SAMPLES = 5;

/**
 * Minute loss at which the latency bar itself turns red. A burst is 5 probes, so one lost probe
 * is already 20%; 40% (2+ lost) keeps sporadic single-probe loss on the loss strip only.
 */
export const LATENCY_LOSS_ALERT_PCT = 40;

/**
 * Compute per-line median latency (ms) over successful samples in the window.
 * Returns null when fewer than LATENCY_BASELINE_MIN_SAMPLES valid samples exist.
 */
export function computeLatencyBaseline(
  buckets: ReadonlyArray<{ ms: number }> | undefined,
): number | null {
  if (!buckets || buckets.length < LATENCY_BASELINE_MIN_SAMPLES) return null;
  const valid: number[] = [];
  for (const bucket of buckets) {
    if (Number.isFinite(bucket.ms) && bucket.ms >= 0) {
      valid.push(bucket.ms);
    }
  }
  if (valid.length < LATENCY_BASELINE_MIN_SAMPLES) return null;
  valid.sort((a, b) => a - b);
  const mid = Math.floor(valid.length / 2);
  return valid.length % 2 === 1 ? valid[mid] : (valid[mid - 1] + valid[mid]) / 2;
}

/**
 * 3-tier NOC status colors for latency bars & values:
 * - All-lost (ms < 0) or high packet loss (lossPct >= LATENCY_LOSS_ALERT_PCT): red (--noc-error)
 * - When a positive per-line baseline (>= 5 samples) is available:
 *     <= baseline * 1.3 -> smooth cyan (--noc-accent)
 *     <= baseline * 2   -> degraded amber (--noc-warn)
 *     >  baseline * 2   -> fault red (--noc-error)
 * - Fallback (< 5 samples or 0ms baseline): Komari absolute thresholds (<=100 cyan, <=280 amber, >280 red)
 */
export function latencyHeatColor(
  ms: number | null | undefined,
  baselineMs?: number | null,
  lossPct?: number | null,
): string {
  if (ms == null || !Number.isFinite(ms)) {
    return "var(--noc-text-dim)";
  }
  if (ms < 0) return "var(--noc-error)";
  if (lossPct != null && Number.isFinite(lossPct) && lossPct >= LATENCY_LOSS_ALERT_PCT) {
    return "var(--noc-error)";
  }
  if (baselineMs != null && Number.isFinite(baselineMs) && baselineMs > 0) {
    if (ms > baselineMs * 2) return "var(--noc-error)";
    if (ms > baselineMs * 1.3) return "var(--noc-warn)";
    return "var(--noc-accent)";
  }
  if (ms > 280) return "var(--noc-error)";
  if (ms > 100) return "var(--noc-warn)";
  return "var(--noc-accent)";
}

/**
 * 3-tier NOC status colors for packet loss bars (calibrated for 5-probe bursts = 20% step):
 * - 0%               -> smooth cyan (--noc-accent)
 * - 0% < loss <= 20% -> degraded amber (--noc-warn, 1/5 lost on 60s or 1-2/10 on 30s)
 * - > 20%            -> fault red (--noc-error, 2+/5 = 40%+ on 60s or 3+/10 = 30%+ on 30s)
 */
export function lossHeatColor(lossPct: number | null | undefined): string {
  if (lossPct == null || !Number.isFinite(lossPct) || lossPct < 0) {
    return "var(--noc-text-dim)";
  }
  if (lossPct > 20) return "var(--noc-error)";
  if (lossPct > 0) return "var(--noc-warn)";
  return "var(--noc-accent)";
}

/**
 * Ping bar emphasis: healthy (cyan) slots recede so a row of normal history reads as a quiet
 * baseline, and only degraded / failed slots light up at full strength.
 */
export function pingTone(color: string): "ok" | "alert" {
  return color === "var(--noc-accent)" ? "ok" : "alert";
}

export type ExpireVisual = {
  daysRemaining: number;
  tone: "critical" | "warning" | "normal";
  color: string;
  badgeText: string;
};

export function resolveExpireVisual(expiresAt: string | undefined): ExpireVisual | null {
  if (!expiresAt) return null;
  const exp = new Date(expiresAt);
  if (Number.isNaN(exp.getTime())) return null;
  const diffMs = exp.getTime() - Date.now();
  if (diffMs <= 0) {
    const daysAgo = Math.floor(-diffMs / 86_400_000);
    return {
      daysRemaining: -daysAgo,
      tone: "critical",
      color: "var(--noc-error)",
      badgeText: daysAgo > 0 ? `已过期 ${daysAgo} 天` : "已过期",
    };
  }
  const days = Math.max(1, Math.ceil(diffMs / 86_400_000));
  if (days <= 3) {
    return {
      daysRemaining: days,
      tone: "critical",
      color: "var(--noc-error)",
      badgeText: `剩 ${days} 天`,
    };
  }
  if (days <= 7) {
    return {
      daysRemaining: days,
      tone: "warning",
      color: "var(--noc-warn)",
      badgeText: `剩 ${days} 天`,
    };
  }
  return {
    daysRemaining: days,
    tone: "normal",
    color: "var(--noc-text-secondary)",
    badgeText: `剩 ${days} 天`,
  };
}
