// Shared pure SVG chart math & formatting helpers (DOM-free, zero runtime dependencies).
// Used by both Dashboard TrafficChart and MonitorCharts.

export type ChartXY = {
  x: number;
  y: number;
};

export type CubicSegment = {
  p0: ChartXY;
  c1: ChartXY;
  c2: ChartXY;
  p1: ChartXY;
  linear?: boolean;
};

export type YScaleKind = "bytes" | "bytesPerSec" | "percent" | "count" | "ms";

export type YAxisTick = {
  value: number;
  label: string;
};

export type YAxisScale = {
  ceiling: number;
  step: number;
  unit: string;
  unitFactor: number;
  stepInUnit: number;
  ticks: YAxisTick[];
  isEmpty: boolean;
};

export type TimeXTick = {
  t: number;
  x: number;
  label: string;
};

export type DownsampledBucket = {
  t: number;
  tStart: number;
  tEnd: number;
  mean: number;
  min: number;
  max: number;
  count: number;
};

export type DataGap = {
  startMs: number;
  endMs: number;
};

const BYTE_UNITS = ["B", "KB", "MB", "GB", "TB"] as const;
const EPS = 1e-9;

export function formatCleanNumber(n: number): string {
  if (Math.abs(n) < EPS) return "0";
  return String(Number(n.toPrecision(10)));
}

export function formatFixedBytesLabel(value: number, suffix = ""): string {
  if (!Number.isFinite(value) || value <= 0) return "0";
  let val = value;
  let i = 0;
  while (val >= 1024 && i < BYTE_UNITS.length - 1) {
    val /= 1024;
    i += 1;
  }
  const num = i === 0 ? String(Math.round(val)) : val.toFixed(1).replace(/\.0$/, "");
  return `${num} ${BYTE_UNITS[i]}${suffix}`;
}

export function formatMsAxisLabel(value: number): string {
  if (!Number.isFinite(value) || Math.abs(value) < EPS) return "0";
  if (value >= 1000 - EPS) {
    return `${formatCleanNumber(value / 1000)} s`;
  }
  return `${formatCleanNumber(value)} ms`;
}

export function formatMsValue(value: number): string {
  if (!Number.isFinite(value)) return "—";
  if (value >= 1000) return `${(value / 1000).toFixed(2)} s`;
  if (value > 0 && value < 10) return `${value.toFixed(1)} ms`;
  return `${Math.round(value)} ms`;
}

/**
 * Pick the smallest "nice" step >= rawStep from {1, 2, 2.5, 5} * 10^n.
 */
export function niceStep(rawStep: number): number {
  if (!Number.isFinite(rawStep) || rawStep <= 0) return 1;
  const exp = Math.floor(Math.log10(rawStep));
  const mag = 10 ** exp;
  const norm = rawStep / mag;
  let mult = 10;
  if (norm <= 1 + EPS) mult = 1;
  else if (norm <= 2 + EPS) mult = 2;
  else if (norm <= 2.5 + EPS) mult = 2.5;
  else if (norm <= 5 + EPS) mult = 5;
  return Number((mult * mag).toPrecision(10));
}

/**
 * Integer-only variant of niceStep for count axes (avoids fractional 0.25/0.5/2.5 steps).
 */
function niceIntStep(rawStep: number): number {
  if (!Number.isFinite(rawStep) || rawStep <= 1 + EPS) return 1;
  if (rawStep <= 2 + EPS) return 2;
  if (rawStep <= 5 + EPS) return 5;
  const step = niceStep(rawStep);
  return Math.max(1, Math.round(step));
}

function selectByteUnit(value: number): { unit: string; unitIndex: number; unitFactor: number; valInUnit: number } {
  let unitIndex = 0;
  let valInUnit = value;
  while (valInUnit >= 1024 && unitIndex < BYTE_UNITS.length - 1) {
    valInUnit /= 1024;
    unitIndex += 1;
  }
  return {
    unit: BYTE_UNITS[unitIndex],
    unitIndex,
    unitFactor: 1024 ** unitIndex,
    valInUnit,
  };
}

/**
 * Compute a clean Y-axis scale for bytes, bytes/s, percent, integer count, or ms.
 * Ensures peak <= 92% of ceiling (except percent and when capped by fixedCeiling).
 */
export function computeYScale(
  peak: number,
  kind: YScaleKind,
  fixedCeiling?: number,
): YAxisScale {
  if (kind === "percent") {
    return {
      ceiling: 100,
      step: 25,
      unit: "%",
      unitFactor: 1,
      stepInUnit: 25,
      ticks: [0, 25, 50, 75, 100].map((v) => ({ value: v, label: `${v}%` })),
      isEmpty: false,
    };
  }

  const safePeak = Number.isFinite(peak) && peak > 0 ? peak : 0;
  const hasFixed = typeof fixedCeiling === "number" && Number.isFinite(fixedCeiling) && fixedCeiling > 0;
  const suffix = kind === "bytesPerSec" ? "/s" : "";

  // Fixed ceiling mode (e.g. physical RAM total): ceiling = fixedCeiling (unless peak exceeds it),
  // interior ticks stay clean nice numbers, top tick is always fixedCeiling.
  if (hasFixed && safePeak <= fixedCeiling + EPS) {
    if (kind === "bytes" || kind === "bytesPerSec") {
      const { unit, unitIndex, unitFactor, valInUnit } = selectByteUnit(fixedCeiling);
      let stepInUnit = niceStep(valInUnit / 4);
      if (unitIndex === 0 && stepInUnit < 1) stepInUnit = 1;
      const ticks: YAxisTick[] = [{ value: 0, label: "0" }];
      const maxInterior = valInUnit - stepInUnit * 0.35;
      for (let i = 1; i * stepInUnit <= maxInterior + EPS; i++) {
        const vUnit = Number((i * stepInUnit).toPrecision(10));
        ticks.push({
          value: vUnit * unitFactor,
          label: `${formatCleanNumber(vUnit)} ${unit}${suffix}`,
        });
      }
      ticks.push({
        value: fixedCeiling,
        label: formatFixedBytesLabel(fixedCeiling, suffix),
      });
      return {
        ceiling: fixedCeiling,
        step: stepInUnit * unitFactor,
        unit,
        unitFactor,
        stepInUnit,
        ticks,
        isEmpty: false,
      };
    }

    const step = kind === "count" ? niceIntStep(fixedCeiling / 4) : niceStep(fixedCeiling / 4);
    const fmt = (v: number) =>
      kind === "ms" ? formatMsAxisLabel(v) : formatCleanNumber(v);
    const ticks: YAxisTick[] = [{ value: 0, label: "0" }];
    const maxInterior = fixedCeiling - step * 0.35;
    for (let i = 1; i * step <= maxInterior + EPS; i++) {
      const val = Number((i * step).toPrecision(10));
      ticks.push({ value: val, label: fmt(val) });
    }
    ticks.push({ value: fixedCeiling, label: fmt(fixedCeiling) });
    return {
      ceiling: fixedCeiling,
      step,
      unit: kind === "ms" ? "ms" : "",
      unitFactor: 1,
      stepInUnit: step,
      ticks,
      isEmpty: false,
    };
  }

  if (safePeak <= 0) {
    return {
      ceiling: 1,
      step: 0,
      unit: kind === "bytes" || kind === "bytesPerSec" ? "B" : kind === "ms" ? "ms" : "",
      unitFactor: 1,
      stepInUnit: 0,
      ticks: [{ value: 0, label: "0" }],
      isEmpty: true,
    };
  }

  if (kind === "bytes" || kind === "bytesPerSec") {
    const { unit, unitIndex, unitFactor, valInUnit: peakInUnit } = selectByteUnit(safePeak);
    let stepInUnit = niceStep(peakInUnit / 4);
    if (unitIndex === 0 && stepInUnit < 1) {
      stepInUnit = 1;
    }

    let stepsCount = Math.max(1, Math.ceil((peakInUnit - EPS) / stepInUnit));
    let ceilingInUnit = Number((stepsCount * stepInUnit).toPrecision(10));
    while (peakInUnit > ceilingInUnit * 0.92 + EPS) {
      stepsCount += 1;
      ceilingInUnit = Number((stepsCount * stepInUnit).toPrecision(10));
    }

    const ticks: YAxisTick[] = [];
    for (let i = 0; i <= stepsCount; i++) {
      const valInUnit = Number((i * stepInUnit).toPrecision(10));
      ticks.push({
        value: valInUnit * unitFactor,
        label: i === 0 ? "0" : `${formatCleanNumber(valInUnit)} ${unit}${suffix}`,
      });
    }

    return {
      ceiling: ceilingInUnit * unitFactor,
      step: stepInUnit * unitFactor,
      unit,
      unitFactor,
      stepInUnit,
      ticks,
      isEmpty: false,
    };
  }

  // Decimal kinds: "count" (integer-only) and "ms"
  const step = kind === "count" ? niceIntStep(safePeak / 4) : niceStep(safePeak / 4);
  let stepsCount = Math.max(1, Math.ceil((safePeak - EPS) / step));
  let ceiling = Number((stepsCount * step).toPrecision(10));
  while (safePeak > ceiling * 0.92 + EPS) {
    stepsCount += 1;
    ceiling = Number((stepsCount * step).toPrecision(10));
  }

  const ticks: YAxisTick[] = [];
  for (let i = 0; i <= stepsCount; i++) {
    const val = Number((i * step).toPrecision(10));
    ticks.push({
      value: val,
      label:
        i === 0
          ? "0"
          : kind === "ms"
            ? formatMsAxisLabel(val)
            : formatCleanNumber(val),
    });
  }

  return {
    ceiling,
    step,
    unit: kind === "ms" ? "ms" : "",
    unitFactor: 1,
    stepInUnit: step,
    ticks,
    isEmpty: false,
  };
}

/**
 * Estimate SVG left padding required to display Y-axis labels without clipping.
 */
export function estimateYAxisWidth(ticks: readonly { label: string }[]): number {
  const maxChars = ticks.reduce((acc, tick) => Math.max(acc, tick.label.length), 1);
  // 11px monospace glyphs are ~6.6px wide; add 8px gap to plot + 6px left margin.
  return Math.max(44, Math.ceil(maxChars * 7) + 14);
}

/**
 * Fritsch-Carlson monotone cubic Hermite interpolation converted to cubic
 * Bezier segments. Guarantees zero overshoot/undershoot: every control point's
 * y lies strictly within [min(p0.y, p1.y), max(p0.y, p1.y)].
 * Uses a straight line when there are only 2 points.
 */
export function buildMonotoneCubicSegments(points: readonly ChartXY[]): CubicSegment[] {
  const n = points.length;
  if (n < 2) return [];
  if (n === 2) {
    return [{
      p0: points[0],
      c1: points[0],
      c2: points[1],
      p1: points[1],
      linear: true,
    }];
  }

  const h = new Array<number>(n - 1);
  const delta = new Array<number>(n - 1);
  for (let i = 0; i < n - 1; i++) {
    h[i] = points[i + 1].x - points[i].x;
    delta[i] = h[i] !== 0 ? (points[i + 1].y - points[i].y) / h[i] : 0;
  }

  const m = new Array<number>(n).fill(0);
  m[0] = delta[0];
  m[n - 1] = delta[n - 2];

  for (let i = 1; i < n - 1; i++) {
    if (delta[i - 1] * delta[i] <= 0) {
      m[i] = 0;
    } else {
      const w1 = 2 * h[i] + h[i - 1];
      const w2 = h[i] + 2 * h[i - 1];
      m[i] = (w1 + w2) / (w1 / delta[i - 1] + w2 / delta[i]);
    }
  }

  for (let i = 0; i < n - 1; i++) {
    if (Math.abs(delta[i]) < EPS) {
      m[i] = 0;
      m[i + 1] = 0;
      continue;
    }
    const alpha = m[i] / delta[i];
    const beta = m[i + 1] / delta[i];
    if (alpha < 0) m[i] = 0;
    if (beta < 0) m[i + 1] = 0;
    const a = Math.max(0, alpha);
    const b = Math.max(0, beta);
    const magSq = a * a + b * b;
    if (magSq > 9) {
      const tau = 3 / Math.sqrt(magSq);
      m[i] = tau * a * delta[i];
      m[i + 1] = tau * b * delta[i];
    }
  }

  const segments: CubicSegment[] = [];
  for (let i = 0; i < n - 1; i++) {
    const p0 = points[i];
    const p1 = points[i + 1];
    const minY = Math.min(p0.y, p1.y);
    const maxY = Math.max(p0.y, p1.y);
    const dx = h[i] / 3;
    const c1y = Math.min(maxY, Math.max(minY, p0.y + dx * m[i]));
    const c2y = Math.min(maxY, Math.max(minY, p1.y - dx * m[i + 1]));
    segments.push({
      p0,
      c1: { x: p0.x + dx, y: c1y },
      c2: { x: p1.x - dx, y: c2y },
      p1,
    });
  }

  return segments;
}

function fmtCoord(v: number): string {
  return v.toFixed(2);
}

export function segmentsToLinePath(segments: readonly CubicSegment[]): string {
  if (!segments.length) return "";
  const first = segments[0].p0;
  let d = `M${fmtCoord(first.x)},${fmtCoord(first.y)}`;
  for (const seg of segments) {
    if (seg.linear) {
      d += ` L${fmtCoord(seg.p1.x)},${fmtCoord(seg.p1.y)}`;
    } else {
      d += ` C${fmtCoord(seg.c1.x)},${fmtCoord(seg.c1.y)} ${fmtCoord(seg.c2.x)},${fmtCoord(seg.c2.y)} ${fmtCoord(seg.p1.x)},${fmtCoord(seg.p1.y)}`;
    }
  }
  return d;
}

export function segmentsToAreaPath(segments: readonly CubicSegment[], baselineY: number): string {
  if (!segments.length) return "";
  const line = segmentsToLinePath(segments);
  const first = segments[0].p0;
  const last = segments[segments.length - 1].p1;
  return `${line} L${fmtCoord(last.x)},${fmtCoord(baselineY)} L${fmtCoord(first.x)},${fmtCoord(baselineY)} Z`;
}

export function pointsToLinearPath(points: readonly ChartXY[]): string {
  if (points.length < 2) return "";
  let d = `M${fmtCoord(points[0].x)},${fmtCoord(points[0].y)}`;
  for (let i = 1; i < points.length; i++) {
    d += ` L${fmtCoord(points[i].x)},${fmtCoord(points[i].y)}`;
  }
  return d;
}

export function pointsToLinearAreaPath(points: readonly ChartXY[], baselineY: number): string {
  if (points.length < 2) return "";
  const line = pointsToLinearPath(points);
  const first = points[0];
  const last = points[points.length - 1];
  return `${line} L${fmtCoord(last.x)},${fmtCoord(baselineY)} L${fmtCoord(first.x)},${fmtCoord(baselineY)} Z`;
}

export function formatMonthDay(d: Date): string {
  return `${d.getMonth() + 1}/${d.getDate()}`;
}

export function formatHourMinute(d: Date): string {
  return `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}`;
}

export function localDateKey(d: Date): string {
  return `${d.getFullYear()}-${d.getMonth()}-${d.getDate()}`;
}

function generateMinuteTicks(firstMs: number, lastMs: number, stepMin: number): number[] {
  const stepMs = stepMin * 60_000;
  const start = new Date(firstMs);
  start.setSeconds(0, 0);
  const rem = start.getMinutes() % stepMin;
  if (rem !== 0 || start.getTime() < firstMs) {
    start.setMinutes(start.getMinutes() + (rem === 0 ? stepMin : stepMin - rem));
  }
  // If firstMs itself was exactly aligned, include it
  const firstExact = new Date(firstMs);
  if (
    firstExact.getSeconds() === 0 &&
    firstExact.getMilliseconds() === 0 &&
    firstExact.getMinutes() % stepMin === 0
  ) {
    start.setTime(firstMs);
  }
  const out: number[] = [];
  for (let t = start.getTime(); t <= lastMs + EPS; t += stepMs) {
    if (t >= firstMs - EPS) out.push(t);
  }
  return out;
}

function generateHourTicks(firstMs: number, lastMs: number, stepHours: number): number[] {
  const start = new Date(firstMs);
  const base = new Date(start.getFullYear(), start.getMonth(), start.getDate(), 0, 0, 0, 0);
  const out: number[] = [];
  // Step in calendar hours from local midnight of first day so ticks always land on 00:00, step:00, ...
  for (let offset = 0; offset < 24 * 10; offset += stepHours) {
    const d = new Date(base.getFullYear(), base.getMonth(), base.getDate(), offset, 0, 0, 0);
    const t = d.getTime();
    if (t > lastMs + EPS) break;
    if (t >= firstMs - EPS) out.push(t);
  }
  return out;
}

function generateDayTicks(firstMs: number, lastMs: number, stepDays: number): number[] {
  const endD = new Date(lastMs);
  const lastMidnight = new Date(endD.getFullYear(), endD.getMonth(), endD.getDate(), 0, 0, 0, 0);
  const out: number[] = [];
  for (let k = 0; k < 400; k++) {
    const d = new Date(
      lastMidnight.getFullYear(),
      lastMidnight.getMonth(),
      lastMidnight.getDate() - k * stepDays,
      0,
      0,
      0,
      0,
    );
    const t = d.getTime();
    if (t < firstMs - EPS) break;
    if (t <= lastMs + EPS) out.push(t);
  }
  out.reverse();
  return out;
}

/**
 * Compute time-aligned X-axis ticks on whole minutes, hours, or days based on
 * time span and available plot width, keeping adjacent labels >= minSpacing px apart.
 * - <= 1h: 10/15/20/30 min (or finer for <40m spans)
 * - ~6h: 1/2/3/6 hour
 * - ~24h: 2/3/4/6/12 hour
 * - ~7d: 1/2/3/7 day
 * - ~30d: 3/5/7/10/15 day
 * Midnight / day-crossing ticks on sub-day spans are labeled "M/D"; others "HH:mm".
 */
export function computeTimeXTicks(
  firstMs: number,
  lastMs: number,
  plotInnerWidth: number,
  leftPad: number,
  minSpacing = 64,
): TimeXTick[] {
  if (!Number.isFinite(firstMs) || !Number.isFinite(lastMs) || plotInnerWidth <= 0) return [];
  const spanMs = lastMs - firstMs;
  if (spanMs <= 0) {
    const d = new Date(firstMs);
    return [{ t: firstMs, x: leftPad + plotInnerWidth / 2, label: formatHourMinute(d) }];
  }

  const xAt = (t: number) => leftPad + ((t - firstMs) / spanMs) * plotInnerWidth;
  const HOUR = 3_600_000;
  const DAY = 86_400_000;

  type StepSpec =
    | { mode: "min"; step: number }
    | { mode: "hour"; step: number }
    | { mode: "day"; step: number };

  let candidates: StepSpec[];
  let isDayLevel = false;

  if (spanMs <= 2 * HOUR) {
    const mins = spanMs < 40 * 60_000 ? [1, 2, 5, 10, 15, 20, 30] : [10, 15, 20, 30, 60];
    candidates = mins.map((step) =>
      step === 60 ? { mode: "hour", step: 1 } : { mode: "min", step },
    );
  } else if (spanMs <= 12 * HOUR) {
    candidates = [1, 2, 3, 6].map((step) => ({ mode: "hour", step }));
  } else if (spanMs <= 48 * HOUR) {
    candidates = [2, 3, 4, 6, 12].map((step) => ({ mode: "hour", step }));
  } else if (spanMs <= 14 * DAY) {
    isDayLevel = true;
    candidates = [1, 2, 3, 7].map((step) => ({ mode: "day", step }));
  } else {
    isDayLevel = true;
    candidates = [3, 5, 7, 10, 15].map((step) => ({ mode: "day", step }));
  }

  let chosen: number[] | null = null;
  for (const spec of candidates) {
    const times =
      spec.mode === "min"
        ? generateMinuteTicks(firstMs, lastMs, spec.step)
        : spec.mode === "hour"
          ? generateHourTicks(firstMs, lastMs, spec.step)
          : generateDayTicks(firstMs, lastMs, spec.step);
    if (times.length === 0) continue;
    let ok = true;
    for (let i = 1; i < times.length; i++) {
      if (xAt(times[i]) - xAt(times[i - 1]) < minSpacing - EPS) {
        ok = false;
        break;
      }
    }
    if (ok) {
      chosen = times;
      break;
    }
  }

  if (!chosen) {
    // Fallback for ultra-narrow widths: take the coarsest candidate and greedily enforce minSpacing
    const lastSpec = candidates[candidates.length - 1];
    const pool =
      lastSpec.mode === "min"
        ? generateMinuteTicks(firstMs, lastMs, lastSpec.step)
        : lastSpec.mode === "hour"
          ? generateHourTicks(firstMs, lastMs, lastSpec.step)
          : generateDayTicks(firstMs, lastMs, lastSpec.step);
    const filtered: number[] = [];
    for (const t of pool) {
      if (!filtered.length || xAt(t) - xAt(filtered[filtered.length - 1]) >= minSpacing - EPS) {
        filtered.push(t);
      }
    }
    chosen = filtered.length ? filtered : [firstMs, lastMs];
  }

  if (isDayLevel) {
    return chosen.map((t) => ({
      t,
      x: xAt(t),
      label: formatMonthDay(new Date(t)),
    }));
  }

  let prevDay: string | null = null;
  return chosen.map((t) => {
    const d = new Date(t);
    const dayKey = localDateKey(d);
    const isMidnight = d.getHours() === 0 && d.getMinutes() === 0;
    const crossedDay = prevDay !== null && dayKey !== prevDay;
    prevDay = dayKey;
    return {
      t,
      x: xAt(t),
      label: isMidnight || crossedDay ? formatMonthDay(d) : formatHourMinute(d),
    };
  });
}

/**
 * Downsample a time series into floor(pixelWidth / 2) equal-time buckets when
 * points.length > floor(pixelWidth / 2).
 * - Each non-empty bucket outputs { t, tStart, tEnd, mean, min, max, count }.
 * - Buckets with only null/non-finite values (or zero samples) output null to keep gaps broken.
 * - When points.length <= floor(pixelWidth / 2), returns raw points with min = max = mean.
 */
export function downsampleToBuckets<T extends { at: string }>(
  points: readonly T[],
  valueFn: (point: T) => number | null,
  pixelWidth: number,
): (DownsampledBucket | null)[] {
  const n = points.length;
  if (n === 0) return [];

  const maxBuckets = Math.max(2, Math.floor(pixelWidth / 2));

  if (n <= maxBuckets) {
    return points.map((p) => {
      const t = new Date(p.at).getTime();
      const v = valueFn(p);
      if (!Number.isFinite(t) || v === null || !Number.isFinite(v)) {
        return null;
      }
      return { t, tStart: t, tEnd: t, mean: v, min: v, max: v, count: 1 };
    });
  }

  const times = points.map((p) => new Date(p.at).getTime());
  const firstMs = times[0];
  const lastMs = times[n - 1];
  const span = lastMs - firstMs;
  const useTime = Number.isFinite(firstMs) && Number.isFinite(lastMs) && span > 0;

  const sums = new Float64Array(maxBuckets);
  const mins = new Float64Array(maxBuckets).fill(Infinity);
  const maxs = new Float64Array(maxBuckets).fill(-Infinity);
  const counts = new Int32Array(maxBuckets);

  for (let i = 0; i < n; i++) {
    const t = times[i];
    const v = valueFn(points[i]);
    if (!Number.isFinite(t) || v === null || !Number.isFinite(v)) continue;
    const rawIdx = useTime
      ? Math.floor(((t - firstMs) / span) * maxBuckets)
      : Math.floor((i / n) * maxBuckets);
    const b = Math.min(maxBuckets - 1, Math.max(0, rawIdx));
    sums[b] += v;
    if (v < mins[b]) mins[b] = v;
    if (v > maxs[b]) maxs[b] = v;
    counts[b] += 1;
  }

  const bucketDur = useTime ? span / maxBuckets : 0;
  const out: (DownsampledBucket | null)[] = new Array(maxBuckets);
  for (let b = 0; b < maxBuckets; b++) {
    const c = counts[b];
    if (c === 0) {
      out[b] = null;
      continue;
    }
    const tStart = useTime ? Math.round(firstMs + b * bucketDur) : times[Math.floor((b / maxBuckets) * n)];
    const tEnd = useTime ? Math.round(firstMs + (b + 1) * bucketDur) : times[Math.min(n - 1, Math.floor(((b + 1) / maxBuckets) * n))];
    out[b] = {
      t: Math.round((tStart + tEnd) / 2),
      tStart,
      tEnd,
      mean: sums[b] / c,
      min: mins[b],
      max: maxs[b],
      count: c,
    };
  }
  return out;
}

/**
 * Estimate typical sampling interval (ms) using the median of positive adjacent deltas.
 */
export function estimateSamplingIntervalMs(times: readonly number[], fallbackMs = 60_000): number {
  const deltas: number[] = [];
  for (let i = 1; i < times.length; i++) {
    const dt = times[i] - times[i - 1];
    if (Number.isFinite(dt) && dt > 0) deltas.push(dt);
  }
  if (deltas.length === 0) return fallbackMs;
  deltas.sort((a, b) => a - b);
  return deltas[Math.floor(deltas.length / 2)];
}

/**
 * Detect "no data" intervals exceeding 3 sampling intervals:
 *  - Timestamp gaps between consecutive records > 3 * intervalMs
 *  - Contiguous runs where all visible series are null (and not an explicit packet-loss point)
 *    spanning > 3 * intervalMs
 */
export function detectDataGaps(
  times: readonly number[],
  hasDataAt: readonly boolean[],
  isExplicitLossAt: readonly boolean[] | null,
  intervalMs: number,
): DataGap[] {
  const n = times.length;
  if (n < 2 || intervalMs <= 0) return [];
  const threshold = intervalMs * 3;
  const gaps: DataGap[] = [];

  for (let i = 1; i < n; i++) {
    if (times[i] - times[i - 1] > threshold) {
      gaps.push({ startMs: times[i - 1], endMs: times[i] });
    }
  }

  let runStart = -1;
  for (let i = 0; i < n; i++) {
    const missing = !hasDataAt[i] && !(isExplicitLossAt && isExplicitLossAt[i]);
    if (missing) {
      if (runStart < 0) runStart = i;
    } else if (runStart >= 0) {
      const spanStart = runStart > 0 ? times[runStart - 1] : times[runStart];
      const spanEnd = times[i];
      if (spanEnd - spanStart > threshold) {
        gaps.push({ startMs: times[runStart], endMs: times[i - 1] });
      }
      runStart = -1;
    }
  }
  if (runStart >= 0) {
    const spanStart = runStart > 0 ? times[runStart - 1] : times[runStart];
    const spanEnd = times[n - 1];
    if (spanEnd - spanStart > threshold) {
      gaps.push({ startMs: times[runStart], endMs: times[n - 1] });
    }
  }

  if (gaps.length <= 1) return gaps;
  gaps.sort((a, b) => a.startMs - b.startMs);
  const merged: DataGap[] = [gaps[0]];
  for (let i = 1; i < gaps.length; i++) {
    const prev = merged[merged.length - 1];
    if (gaps[i].startMs < prev.endMs) {
      prev.endMs = Math.max(prev.endMs, gaps[i].endMs);
    } else {
      merged.push({ ...gaps[i] });
    }
  }
  return merged;
}
