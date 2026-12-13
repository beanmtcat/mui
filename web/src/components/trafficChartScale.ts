export type TrafficChartPoint = {
  at: string;
  uplink: number;
  downlink: number;
};

export type TrafficYTick = {
  valueBytes: number;
  label: string;
};

export type TrafficYScale = {
  ceilingBytes: number;
  unit: string;
  unitFactor: number;
  stepInUnit: number;
  ticks: TrafficYTick[];
  isEmpty: boolean;
};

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

export type TrafficXTick = {
  index: number;
  x: number;
  label: string;
};

const BYTE_UNITS = ["B", "KB", "MB", "GB", "TB"] as const;
const HOUR_STEPS = [1, 2, 3, 4, 6, 12] as const;
const DAY_STEPS = [1, 2, 3, 7] as const;
const EPS = 1e-9;

function formatCleanNumber(n: number): string {
  if (Math.abs(n) < EPS) return "0";
  return String(Number(n.toPrecision(10)));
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
 * Compute a base-1024 Y-axis scale with clean tick steps and >= 8% top headroom
 * (peak <= 92% of ceiling).
 */
export function computeTrafficYScale(peakBytes: number): TrafficYScale {
  if (!Number.isFinite(peakBytes) || peakBytes <= 0) {
    return {
      ceilingBytes: 1,
      unit: "B",
      unitFactor: 1,
      stepInUnit: 0,
      ticks: [{ valueBytes: 0, label: "0" }],
      isEmpty: true,
    };
  }

  let unitIndex = 0;
  let peakInUnit = peakBytes;
  while (peakInUnit >= 1024 && unitIndex < BYTE_UNITS.length - 1) {
    peakInUnit /= 1024;
    unitIndex++;
  }

  const unit = BYTE_UNITS[unitIndex];
  const unitFactor = 1024 ** unitIndex;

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

  const ticks: TrafficYTick[] = [];
  for (let i = 0; i <= stepsCount; i++) {
    const valInUnit = Number((i * stepInUnit).toPrecision(10));
    ticks.push({
      valueBytes: valInUnit * unitFactor,
      label: i === 0 ? "0" : `${formatCleanNumber(valInUnit)} ${unit}`,
    });
  }

  return {
    ceilingBytes: ceilingInUnit * unitFactor,
    unit,
    unitFactor,
    stepInUnit,
    ticks,
    isEmpty: false,
  };
}

/**
 * Estimate SVG left padding required to display Y-axis labels comfortably.
 */
export function estimateYAxisWidth(ticks: TrafficYTick[]): number {
  const maxChars = ticks.reduce((acc, tick) => Math.max(acc, tick.label.length), 1);
  // 11px monospace glyphs are ~6.6px wide; add right gap (8px) + left breathing room (6px).
  return Math.max(44, Math.ceil(maxChars * 7) + 14);
}

/**
 * Fritsch-Carlson monotone cubic Hermite interpolation converted to cubic
 * Bezier segments. Guarantees zero overshoot/undershoot: every control point's
 * y lies strictly within [min(p0.y, p1.y), max(p0.y, p1.y)].
 * Uses a straight line when there are only 2 points.
 */
export function buildMonotoneCubicSegments(points: ChartXY[]): CubicSegment[] {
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
      // Weighted harmonic mean (Fritsch-Butland / Brodlie) preserves monotonicity for any spacing.
      const w1 = 2 * h[i] + h[i - 1];
      const w2 = h[i] + 2 * h[i - 1];
      m[i] = (w1 + w2) / (w1 / delta[i - 1] + w2 / delta[i]);
    }
  }

  // Fritsch-Carlson circle clamping (alpha^2 + beta^2 <= 9) guarantees both
  // curve monotonicity and Bezier control points remaining inside [y_i, y_{i+1}].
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

export function segmentsToLinePath(segments: CubicSegment[]): string {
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

export function segmentsToAreaPath(segments: CubicSegment[], baselineY: number): string {
  if (!segments.length) return "";
  const line = segmentsToLinePath(segments);
  const first = segments[0].p0;
  const last = segments[segments.length - 1].p1;
  return `${line} L${fmtCoord(last.x)},${fmtCoord(baselineY)} L${fmtCoord(first.x)},${fmtCoord(baselineY)} Z`;
}

function formatMonthDay(d: Date): string {
  return `${d.getMonth() + 1}/${d.getDate()}`;
}

function formatHourLabel(d: Date): string {
  return `${String(d.getHours()).padStart(2, "0")}:00`;
}

function localDateKey(d: Date): string {
  return `${d.getFullYear()}-${d.getMonth()}-${d.getDate()}`;
}

/**
 * Compute X-axis tick positions and labels cleanly on whole hours or days,
 * ensuring adjacent labels are separated by at least `minSpacing` pixels.
 */
export function computeTrafficXTicks(
  points: TrafficChartPoint[],
  granularity: "hour" | "day",
  plotInnerWidth: number,
  leftPad: number,
  minSpacing = 64,
): TrafficXTick[] {
  const n = points.length;
  if (n === 0) return [];

  const xAt = (idx: number) =>
    n === 1 ? leftPad + plotInnerWidth / 2 : leftPad + (idx / (n - 1)) * plotInnerWidth;

  if (n === 1) {
    const d = new Date(points[0].at);
    const label = granularity === "day" || (d.getHours() === 0 && d.getMinutes() === 0)
      ? formatMonthDay(d)
      : formatHourLabel(d);
    return [{ index: 0, x: xAt(0), label }];
  }

  const dates = points.map((p) => new Date(p.at));

  if (granularity === "day") {
    let chosenIndices: number[] | null = null;
    for (const step of DAY_STEPS) {
      const idxs: number[] = [];
      for (let i = n - 1; i >= 0; i -= step) {
        idxs.push(i);
      }
      idxs.reverse();
      let ok = true;
      for (let k = 1; k < idxs.length; k++) {
        if (xAt(idxs[k]) - xAt(idxs[k - 1]) < minSpacing - EPS) {
          ok = false;
          break;
        }
      }
      if (ok) {
        chosenIndices = idxs;
        break;
      }
    }

    if (!chosenIndices) {
      const pxPerPoint = plotInnerWidth / (n - 1);
      const step = Math.max(7, Math.ceil(minSpacing / Math.max(pxPerPoint, 0.1)));
      const idxs: number[] = [];
      for (let i = n - 1; i >= 0; i -= step) {
        idxs.push(i);
      }
      idxs.reverse();
      chosenIndices = idxs;
    }

    return chosenIndices.map((index) => ({
      index,
      x: xAt(index),
      label: formatMonthDay(dates[index]),
    }));
  }

  // Hour granularity: snap ticks to whole hours (00:00, step:00, ...)
  let chosenIndices: number[] | null = null;
  for (const step of HOUR_STEPS) {
    const idxs: number[] = [];
    for (let i = 0; i < n; i++) {
      const d = dates[i];
      if (d.getMinutes() === 0 && d.getHours() % step === 0) {
        idxs.push(i);
      }
    }
    if (idxs.length === 0) continue;
    let ok = true;
    for (let k = 1; k < idxs.length; k++) {
      if (xAt(idxs[k]) - xAt(idxs[k - 1]) < minSpacing - EPS) {
        ok = false;
        break;
      }
    }
    if (ok) {
      chosenIndices = idxs;
      break;
    }
  }

  if (!chosenIndices) {
    // Fallback for very narrow viewports or non-aligned timestamps: filter greedily by minSpacing
    const midnightOrTwelve = dates
      .map((d, i) => ({ d, i }))
      .filter(({ d }) => d.getMinutes() === 0 && d.getHours() % 12 === 0)
      .map(({ i }) => i);
    const pool = midnightOrTwelve.length ? midnightOrTwelve : Array.from({ length: n }, (_, i) => i);
    const filtered: number[] = [];
    for (const idx of pool) {
      if (!filtered.length || xAt(idx) - xAt(filtered[filtered.length - 1]) >= minSpacing - EPS) {
        filtered.push(idx);
      }
    }
    chosenIndices = filtered.length ? filtered : [0];
  }

  let prevDay: string | null = null;
  return chosenIndices.map((index) => {
    const d = dates[index];
    const dayKey = localDateKey(d);
    const isMidnight = d.getHours() === 0 && d.getMinutes() === 0;
    const crossedDay = prevDay !== null && dayKey !== prevDay;
    prevDay = dayKey;
    return {
      index,
      x: xAt(index),
      label: isMidnight || crossedDay ? formatMonthDay(d) : formatHourLabel(d),
    };
  });
}

/**
 * Whether a traffic bucket is still in progress (unfinished current hour / day).
 */
export function isTrafficBucketOngoing(
  at: string,
  granularity: "hour" | "day",
  nowMs = Date.now(),
): boolean {
  const ts = new Date(at).getTime();
  if (!Number.isFinite(ts)) return false;
  if (granularity === "day") {
    const d = new Date(ts);
    const nextDayMs = new Date(d.getFullYear(), d.getMonth(), d.getDate() + 1).getTime();
    return nextDayMs > nowMs;
  }
  return ts + 3_600_000 > nowMs;
}

/**
 * Format tooltip header time: "12/13 15:00–16:00" (hour) or "12/13" (day).
 */
export function formatTrafficTooltipTime(at: string, granularity: "hour" | "day"): string {
  const d = new Date(at);
  if (Number.isNaN(d.getTime())) return at;
  if (granularity === "day") {
    return formatMonthDay(d);
  }
  const h = d.getHours();
  const start = `${String(h).padStart(2, "0")}:00`;
  const end = `${String(h + 1).padStart(2, "0")}:00`;
  return `${formatMonthDay(d)} ${start}–${end}`;
}

export function computeTrafficSummary(points: TrafficChartPoint[]) {
  let totalUp = 0;
  let totalDown = 0;
  let peak = 0;
  for (const p of points) {
    totalUp += p.uplink;
    totalDown += p.downlink;
    if (p.uplink > peak) peak = p.uplink;
    if (p.downlink > peak) peak = p.downlink;
  }
  return { totalUp, totalDown, peak };
}
