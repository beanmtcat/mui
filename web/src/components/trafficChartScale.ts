import {
  buildMonotoneCubicSegments,
  computeYScale,
  estimateYAxisWidth,
  formatMonthDay,
  localDateKey,
  niceStep,
  segmentsToAreaPath,
  segmentsToLinePath,
  type ChartXY,
  type CubicSegment,
} from "./chartCore.ts";

export {
  buildMonotoneCubicSegments,
  estimateYAxisWidth,
  niceStep,
  segmentsToAreaPath,
  segmentsToLinePath,
  type ChartXY,
  type CubicSegment,
};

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

export type TrafficXTick = {
  index: number;
  x: number;
  label: string;
};

const HOUR_STEPS = [1, 2, 3, 4, 6, 12] as const;
const DAY_STEPS = [1, 2, 3, 7] as const;
const EPS = 1e-9;

/**
 * Compute a base-1024 Y-axis scale with clean tick steps and >= 8% top headroom
 * (delegates to shared computeYScale(peakBytes, "bytes")).
 */
export function computeTrafficYScale(peakBytes: number): TrafficYScale {
  const scale = computeYScale(peakBytes, "bytes");
  return {
    ceilingBytes: scale.ceiling,
    unit: scale.unit,
    unitFactor: scale.unitFactor,
    stepInUnit: scale.stepInUnit,
    ticks: scale.ticks.map((t) => ({ valueBytes: t.value, label: t.label })),
    isEmpty: scale.isEmpty,
  };
}

function formatHourLabel(d: Date): string {
  return `${String(d.getHours()).padStart(2, "0")}:00`;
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
