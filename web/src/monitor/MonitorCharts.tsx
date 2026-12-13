// Counterpart in status-web/src/monitor/MonitorCharts.tsx — keep chart layout & styles in sync.

import {
  memo,
  useCallback,
  useEffect,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type CSSProperties,
  type KeyboardEvent,
  type PointerEvent,
} from "react";
import {
  buildMonotoneCubicSegments,
  computeTimeXTicks,
  computeYScale,
  detectDataGaps,
  downsampleToBuckets,
  estimateSamplingIntervalMs,
  estimateYAxisWidth,
  formatHourMinute,
  formatMonthDay,
  formatMsValue,
  localDateKey,
  pointsToLinearAreaPath,
  pointsToLinearPath,
  segmentsToAreaPath,
  segmentsToLinePath,
  type ChartXY,
  type DownsampledBucket,
  type YScaleKind,
} from "../components/chartCore";
import { formatBytes } from "./format";
import { latencyHeatColor } from "./monitorTone";
import type { MonitorRange, SharedMonitorRecord, SharedPingPoint } from "./types";

export type { MonitorRange };

type SeriesTone =
  | "cpu"
  | "memory"
  | "swap"
  | "up"
  | "down"
  | "network"
  | "load"
  | "latency"
  | "latencyMax"
  | "series3"
  | "series4"
  | "series5"
  | "series6";

type SeriesDef<T> = {
  key: string;
  label: string;
  tone: SeriesTone;
  dashed?: boolean;
  value: (point: T) => number | null;
};

const COMPACT_MEDIA = "(max-width: 760px)";
const TOP_PAD = 10;
const RIGHT_PAD = 8;
const BOTTOM_PAD = 22;
const TOUCH_HIDE_DELAY_MS = 1500;
const CUBIC_MAX_BUCKETS = 120;

function readIsCompact(): boolean {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") return false;
  return window.matchMedia(COMPACT_MEDIA).matches;
}

function fallbackSamplingIntervalMs(range: MonitorRange): number {
  return range === "7d" || range === "30d" ? 3_600_000 : 60_000;
}

function formatTooltipTimestamp(
  tStart: number,
  tEnd: number,
  isDownsampled: boolean,
  range: MonitorRange,
  chartCrossesDay: boolean,
): string {
  const dStart = new Date(tStart);
  if (Number.isNaN(dStart.getTime())) return "";
  const showDate = range === "7d" || range === "30d" || chartCrossesDay;

  if (!isDownsampled || tEnd <= tStart) {
    return showDate
      ? `${formatMonthDay(dStart)} ${formatHourMinute(dStart)}`
      : formatHourMinute(dStart);
  }

  const dEnd = new Date(tEnd);
  const sameDay = localDateKey(dStart) === localDateKey(dEnd);
  if (sameDay) {
    const timePart = `${formatHourMinute(dStart)}–${formatHourMinute(dEnd)}`;
    return showDate ? `${formatMonthDay(dStart)} ${timePart}` : timePart;
  }
  return `${formatMonthDay(dStart)} ${formatHourMinute(dStart)}–${formatMonthDay(dEnd)} ${formatHourMinute(dEnd)}`;
}

function resolveVisibleKeys(
  hidden: Readonly<Record<string, boolean>>,
  keys: readonly string[],
): Set<string> {
  const visible = new Set<string>();
  for (const k of keys) {
    if (!hidden[k]) visible.add(k);
  }
  if (visible.size === 0) {
    for (const k of keys) visible.add(k);
  }
  return visible;
}

function toggleSeriesVisibility(
  prev: Readonly<Record<string, boolean>>,
  keys: readonly string[],
  key: string,
): Record<string, boolean> {
  if (keys.length <= 1) return {};
  const visible = resolveVisibleKeys(prev, keys);
  const isCurrentlyVisible = visible.has(key);
  // Clicking the sole remaining visible series restores all series.
  if (isCurrentlyVisible && visible.size <= 1) {
    return {};
  }
  const next: Record<string, boolean> = {};
  for (const k of keys) {
    const nextVisible = k === key ? !isCurrentlyVisible : visible.has(k);
    if (!nextVisible) {
      next[k] = true;
    }
  }
  return next;
}

type BucketSlot<T> = {
  t: number;
  tStart: number;
  tEnd: number;
  rawPoints: T[];
};

type RenderedSeries = {
  key: string;
  label: string;
  tone: SeriesTone;
  dashed?: boolean;
  buckets: (DownsampledBucket | null)[];
  linePath: string;
  areaPath: string;
  bandPath: string;
  isolatedDots: ChartXY[];
};

function buildBandRunPath(
  run: readonly { x: number; yMax: number; yMin: number }[],
): string {
  if (run.length < 2) return "";
  let hasSpread = false;
  for (const pt of run) {
    if (Math.abs(pt.yMin - pt.yMax) > 0.25) {
      hasSpread = true;
      break;
    }
  }
  if (!hasSpread) return "";
  let d = `M${run[0].x.toFixed(2)},${run[0].yMax.toFixed(2)}`;
  for (let i = 1; i < run.length; i++) {
    d += ` L${run[i].x.toFixed(2)},${run[i].yMax.toFixed(2)}`;
  }
  for (let i = run.length - 1; i >= 0; i--) {
    d += ` L${run[i].x.toFixed(2)},${run[i].yMin.toFixed(2)}`;
  }
  return `${d} Z`;
}

export function MonitorSeriesChart<T extends { at: string }>({
  title,
  subtitle,
  accent,
  latencyColor,
  points,
  series,
  range,
  yKind,
  fixedCeiling,
  fixedCeilingKey,
  formatValue,
  emptyLabel = "暂无采样数据",
  extraReadout,
  isPointLoss,
  isSeriesLostInBucket,
  hiddenKeys,
  onToggleSeries,
}: {
  title: string;
  subtitle?: string;
  accent?: string;
  latencyColor?: string;
  points: T[];
  series: SeriesDef<T>[];
  range: MonitorRange;
  yKind: YScaleKind;
  fixedCeiling?: number;
  fixedCeilingKey?: string;
  formatValue: (v: number) => string;
  emptyLabel?: string;
  extraReadout?: (bucketPoints: readonly T[], visibleKeys: ReadonlySet<string>) => string | null;
  isPointLoss?: (point: T, visibleKeys: ReadonlySet<string>) => boolean;
  isSeriesLostInBucket?: (seriesKey: string, bucketPoints: readonly T[]) => boolean;
  hiddenKeys?: Readonly<Record<string, boolean>>;
  onToggleSeries?: (key: string) => void;
}) {
  const uid = useId().replace(/:/g, "");
  const plotRef = useRef<HTMLDivElement | null>(null);
  const tooltipRef = useRef<HTMLDivElement | null>(null);
  const hideTimerRef = useRef<number | null>(null);

  // Store hover position by timestamp so 5s / 30s data refreshes never jump or reset hover.
  const [hoverTime, setHoverTime] = useState<number | null>(null);
  const [hoveredLegendKey, setHoveredLegendKey] = useState<string | null>(null);
  const [internalHidden, setInternalHidden] = useState<Record<string, boolean>>({});
  const [plotWidth, setPlotWidth] = useState(0);
  const [isCompact, setIsCompact] = useState(readIsCompact);
  const [tooltipWidth, setTooltipWidth] = useState(196);

  const effectiveHidden = hiddenKeys ?? internalHidden;
  const seriesKeysKey = series.map((s) => s.key).join("\0");
  const visibleSet = useMemo(
    () => resolveVisibleKeys(effectiveHidden, series.map((s) => s.key)),
    [effectiveHidden, seriesKeysKey],
  );
  const visibleSeries = useMemo(
    () => series.filter((s) => visibleSet.has(s.key)),
    [series, visibleSet],
  );
  const visibleKeysSig = visibleSeries.map((s) => s.key).join("\0");
  const canToggle = series.length > 1;

  const clearHideTimer = useCallback(() => {
    if (hideTimerRef.current !== null) {
      window.clearTimeout(hideTimerRef.current);
      hideTimerRef.current = null;
    }
  }, []);

  const scheduleHide = useCallback(() => {
    clearHideTimer();
    hideTimerRef.current = window.setTimeout(() => {
      hideTimerRef.current = null;
      setHoverTime(null);
    }, TOUCH_HIDE_DELAY_MS);
  }, [clearHideTimer]);

  useEffect(() => clearHideTimer, [clearHideTimer]);

  // Reset hover only when switching time range (not on background data refresh).
  useEffect(() => {
    clearHideTimer();
    setHoverTime(null);
  }, [range, clearHideTimer]);

  // Responsive height: 180px desktop, 160px on <=760px
  useEffect(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") return;
    const mql = window.matchMedia(COMPACT_MEDIA);
    const onChange = () => setIsCompact(mql.matches);
    onChange();
    if (typeof mql.addEventListener === "function") {
      mql.addEventListener("change", onChange);
      return () => mql.removeEventListener("change", onChange);
    }
    mql.addListener(onChange);
    return () => mql.removeListener(onChange);
  }, []);

  // Measure actual container pixel width via ResizeObserver (never reset across refreshes)
  useLayoutEffect(() => {
    const el = plotRef.current;
    if (!el) return;
    const updateWidth = (raw: number) => {
      const next = Math.max(0, Math.round(raw));
      if (next > 0) setPlotWidth((prev) => (prev === next ? prev : next));
    };
    updateWidth(el.getBoundingClientRect().width);
    if (typeof ResizeObserver === "undefined") {
      const onResize = () => updateWidth(el.getBoundingClientRect().width || 560);
      window.addEventListener("resize", onResize);
      return () => window.removeEventListener("resize", onResize);
    }
    const observer = new ResizeObserver((entries) => {
      const width = entries[0]?.contentRect.width ?? el.getBoundingClientRect().width;
      updateWidth(width);
    });
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  const svgHeight = isCompact ? 160 : 180;

  const handleToggle = (key: string) => {
    if (!canToggle) return;
    if (onToggleSeries) {
      onToggleSeries(key);
      return;
    }
    setInternalHidden((prev) =>
      toggleSeriesVisibility(prev, series.map((s) => s.key), key),
    );
  };

  // Heavy computation (downsampling, Y/X scales, gaps, loss ticks, SVG paths) is strictly memoized
  // and does NOT depend on hoverTime or hoveredLegendKey.
  const model = useMemo(() => {
    const n = points.length;
    const pointTimes = points.map((p) => new Date(p.at).getTime());
    const firstMs = n > 0 ? pointTimes[0] : NaN;
    const lastMs = n > 0 ? pointTimes[n - 1] : NaN;
    const spanMs = lastMs - firstMs;
    const hasTimeScale = n > 1 && Number.isFinite(firstMs) && Number.isFinite(lastMs) && spanMs > 0;
    const chartCrossesDay =
      hasTimeScale && localDateKey(new Date(firstMs)) !== localDateKey(new Date(lastMs));
    const intervalMs = estimateSamplingIntervalMs(pointTimes, fallbackSamplingIntervalMs(range));

    let peak = 0;
    for (let i = 0; i < n; i++) {
      const p = points[i];
      for (const s of visibleSeries) {
        const v = s.value(p);
        if (v !== null && Number.isFinite(v) && v > peak) peak = v;
      }
    }

    const useFixedCeiling =
      fixedCeiling && fixedCeiling > 0
        ? fixedCeilingKey
          ? visibleSet.has(fixedCeilingKey)
          : visibleSeries.length === series.length
        : false;
    const yScale = computeYScale(peak, yKind, useFixedCeiling ? fixedCeiling : undefined);
    const leftPad = estimateYAxisWidth(yScale.ticks);
    const baselineY = svgHeight - BOTTOM_PAD;
    const plotInnerHeight = Math.max(1, baselineY - TOP_PAD);
    const plotInnerWidth = Math.max(1, plotWidth - leftPad - RIGHT_PAD);

    const yAt = (value: number) => {
      if (yScale.ceiling <= 0) return baselineY;
      const clamped = Math.max(0, Math.min(yScale.ceiling, value));
      return baselineY - (clamped / yScale.ceiling) * plotInnerHeight;
    };

    const xAtTime = (t: number, fallbackIdx = 0, total = n) => {
      if (total <= 1) return leftPad + plotInnerWidth / 2;
      if (hasTimeScale) {
        return leftPad + Math.max(0, Math.min(1, (t - firstMs) / spanMs)) * plotInnerWidth;
      }
      return leftPad + (fallbackIdx / (total - 1)) * plotInnerWidth;
    };

    if (plotWidth <= 0 || n === 0) {
      return {
        yScale,
        leftPad,
        baselineY,
        plotInnerWidth,
        firstMs,
        lastMs,
        spanMs,
        hasTimeScale,
        chartCrossesDay,
        isDownsampled: false,
        bucketSlots: [] as BucketSlot<T>[],
        renderedSeries: [] as RenderedSeries[],
        xTicks: [] as ReturnType<typeof computeTimeXTicks>,
        gapBars: [] as { x1: number; x2: number }[],
        lossTickXs: [] as number[],
        xAtTime,
        yAt,
      };
    }

    const maxBuckets = Math.max(2, Math.floor(plotInnerWidth / 2));
    const isDownsampled = n > maxBuckets;
    const bucketCount = isDownsampled ? maxBuckets : n;

    // Build shared bucket slots so hover, tooltip, and extraReadout align across all series.
    const bucketSlots: BucketSlot<T>[] = [];
    if (!isDownsampled) {
      for (let i = 0; i < n; i++) {
        const t = pointTimes[i];
        bucketSlots.push({ t, tStart: t, tEnd: t, rawPoints: [points[i]] });
      }
    } else {
      const rawPerBucket: T[][] = Array.from({ length: bucketCount }, () => []);
      for (let i = 0; i < n; i++) {
        const t = pointTimes[i];
        if (!Number.isFinite(t)) continue;
        const rawIdx = hasTimeScale
          ? Math.floor(((t - firstMs) / spanMs) * bucketCount)
          : Math.floor((i / n) * bucketCount);
        const b = Math.min(bucketCount - 1, Math.max(0, rawIdx));
        rawPerBucket[b].push(points[i]);
      }
      const bucketDur = hasTimeScale ? spanMs / bucketCount : 0;
      for (let b = 0; b < bucketCount; b++) {
        const tStart = hasTimeScale
          ? Math.round(firstMs + b * bucketDur)
          : pointTimes[Math.floor((b / bucketCount) * n)];
        const tEnd = hasTimeScale
          ? Math.round(firstMs + (b + 1) * bucketDur)
          : pointTimes[Math.min(n - 1, Math.floor(((b + 1) / bucketCount) * n))];
        bucketSlots.push({
          t: Math.round((tStart + tEnd) / 2),
          tStart,
          tEnd,
          rawPoints: rawPerBucket[b],
        });
      }
    }

    const useCubic = bucketCount <= CUBIC_MAX_BUCKETS;
    const isSingleSeries = series.length === 1;
    const gapBreakThreshold = intervalMs * 3;

    const renderedSeries: RenderedSeries[] = visibleSeries.map((s) => {
      const buckets = downsampleToBuckets(points, s.value, plotInnerWidth);
      const lineParts: string[] = [];
      const areaParts: string[] = [];
      const bandParts: string[] = [];
      const isolatedDots: ChartXY[] = [];

      let meanRun: ChartXY[] = [];
      let bandRun: { x: number; yMax: number; yMin: number }[] = [];
      let prevT = NaN;

      const flushRun = () => {
        if (meanRun.length === 1) {
          isolatedDots.push(meanRun[0]);
        } else if (meanRun.length >= 2) {
          if (useCubic) {
            const segs = buildMonotoneCubicSegments(meanRun);
            lineParts.push(segmentsToLinePath(segs));
            if (isSingleSeries) areaParts.push(segmentsToAreaPath(segs, baselineY));
          } else {
            lineParts.push(pointsToLinearPath(meanRun));
            if (isSingleSeries) areaParts.push(pointsToLinearAreaPath(meanRun, baselineY));
          }
          if (isDownsampled) {
            const bPath = buildBandRunPath(bandRun);
            if (bPath) bandParts.push(bPath);
          }
        }
        meanRun = [];
        bandRun = [];
      };

      for (let i = 0; i < buckets.length; i++) {
        const b = buckets[i];
        if (!b) {
          flushRun();
          prevT = NaN;
          continue;
        }
        // When not downsampled, break line across missing-sample timestamp gaps > 3 intervals.
        if (!isDownsampled && Number.isFinite(prevT) && b.t - prevT > gapBreakThreshold) {
          flushRun();
        }
        const px = xAtTime(b.t, i, buckets.length);
        meanRun.push({ x: px, y: yAt(b.mean) });
        if (isDownsampled) {
          bandRun.push({ x: px, yMax: yAt(b.max), yMin: yAt(b.min) });
        }
        prevT = b.t;
      }
      flushRun();

      return {
        key: s.key,
        label: s.label,
        tone: s.tone,
        dashed: s.dashed,
        buckets,
        linePath: lineParts.join(" "),
        areaPath: areaParts.join(" "),
        bandPath: bandParts.join(" "),
        isolatedDots,
      };
    });

    // Detect "no data" gaps (> 3 sampling intervals) and explicit 100% packet-loss markers
    const hasDataAt = new Array<boolean>(n);
    const isLossAt = isPointLoss ? new Array<boolean>(n) : null;
    const lossTickXs: number[] = [];
    let lastLossX = -Infinity;

    for (let i = 0; i < n; i++) {
      const p = points[i];
      let any = false;
      for (const s of visibleSeries) {
        const v = s.value(p);
        if (v !== null && Number.isFinite(v)) {
          any = true;
          break;
        }
      }
      hasDataAt[i] = any;
      if (isPointLoss && isLossAt) {
        const lost = isPointLoss(p, visibleSet);
        isLossAt[i] = lost;
        if (lost && Number.isFinite(pointTimes[i])) {
          const lx = xAtTime(pointTimes[i], i, n);
          if (lx - lastLossX >= 2.5) {
            lossTickXs.push(lx);
            lastLossX = lx;
          }
        }
      }
    }

    const rawGaps = hasTimeScale
      ? detectDataGaps(pointTimes, hasDataAt, isLossAt, intervalMs)
      : [];
    const gapBars = rawGaps.map((g) => {
      const x1 = xAtTime(g.startMs);
      const x2 = Math.max(x1 + 2, xAtTime(g.endMs));
      return { x1, x2: Math.min(plotWidth - RIGHT_PAD, x2) };
    });

    const xTicks = hasTimeScale
      ? computeTimeXTicks(firstMs, lastMs, plotInnerWidth, leftPad, 64)
      : n === 1 && Number.isFinite(firstMs)
        ? [{ t: firstMs, x: leftPad + plotInnerWidth / 2, label: formatHourMinute(new Date(firstMs)) }]
        : [];

    return {
      yScale,
      leftPad,
      baselineY,
      plotInnerWidth,
      firstMs,
      lastMs,
      spanMs,
      hasTimeScale,
      chartCrossesDay,
      isDownsampled,
      bucketSlots,
      renderedSeries,
      xTicks,
      gapBars,
      lossTickXs,
      xAtTime,
      yAt,
    };
  }, [
    points,
    series,
    visibleSeries,
    visibleSet,
    visibleKeysSig,
    plotWidth,
    svgHeight,
    yKind,
    fixedCeiling,
    fixedCeilingKey,
    range,
    isPointLoss,
  ]);

  // Resolve active bucket index by nearest timestamp to hoverTime (stable across refreshes)
  const activeSlotIndex = useMemo(() => {
    if (hoverTime === null || model.bucketSlots.length === 0) return null;
    const slots = model.bucketSlots;
    let lo = 0;
    let hi = slots.length - 1;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (slots[mid].t < hoverTime) lo = mid + 1;
      else hi = mid;
    }
    if (lo > 0 && Math.abs(slots[lo - 1].t - hoverTime) < Math.abs(slots[lo].t - hoverTime)) {
      return lo - 1;
    }
    return lo;
  }, [hoverTime, model.bucketSlots]);

  // Measure tooltip width synchronously before paint so right-edge flipping never flickers
  useLayoutEffect(() => {
    if (activeSlotIndex === null) return;
    const tipEl = tooltipRef.current;
    if (!tipEl) return;
    const w = Math.ceil(tipEl.getBoundingClientRect().width);
    if (w > 0 && Math.abs(w - tooltipWidth) > 1) {
      setTooltipWidth(w);
    }
  }, [activeSlotIndex, tooltipWidth]);

  const timeFromClientX = useCallback(
    (clientX: number): number | null => {
      const el = plotRef.current;
      const slots = model.bucketSlots;
      if (!el || slots.length === 0 || plotWidth <= 0) return null;
      if (slots.length === 1) return slots[0].t;
      const rect = el.getBoundingClientRect();
      const relX = clientX - rect.left;
      const ratio = Math.max(0, Math.min(1, (relX - model.leftPad) / model.plotInnerWidth));
      if (model.hasTimeScale) {
        const targetMs = model.firstMs + ratio * model.spanMs;
        let lo = 0;
        let hi = slots.length - 1;
        while (lo < hi) {
          const mid = (lo + hi) >> 1;
          if (slots[mid].t < targetMs) lo = mid + 1;
          else hi = mid;
        }
        const best =
          lo > 0 && Math.abs(slots[lo - 1].t - targetMs) < Math.abs(slots[lo].t - targetMs)
            ? lo - 1
            : lo;
        return slots[best].t;
      }
      const idx = Math.round(ratio * (slots.length - 1));
      return slots[idx].t;
    },
    [model.bucketSlots, model.leftPad, model.plotInnerWidth, model.hasTimeScale, model.firstMs, model.spanMs, plotWidth],
  );

  const handlePointerDown = (event: PointerEvent<HTMLDivElement>) => {
    if (model.bucketSlots.length === 0) return;
    clearHideTimer();
    const t = timeFromClientX(event.clientX);
    if (t !== null) setHoverTime(t);
  };

  const handlePointerMove = (event: PointerEvent<HTMLDivElement>) => {
    if (model.bucketSlots.length === 0) return;
    if (event.pointerType !== "mouse" && event.buttons === 0 && event.pressure === 0) return;
    clearHideTimer();
    const t = timeFromClientX(event.clientX);
    if (t !== null) setHoverTime(t);
  };

  const handlePointerUp = (event: PointerEvent<HTMLDivElement>) => {
    if (event.pointerType !== "mouse") {
      scheduleHide();
    }
  };

  const handlePointerCancel = (event: PointerEvent<HTMLDivElement>) => {
    if (event.pointerType !== "mouse") {
      scheduleHide();
    }
  };

  const handlePointerLeave = (event: PointerEvent<HTMLDivElement>) => {
    if (event.pointerType === "mouse") {
      clearHideTimer();
      setHoverTime(null);
    }
  };

  const handleKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    const slots = model.bucketSlots;
    if (slots.length === 0) return;
    if (event.key === "ArrowRight") {
      event.preventDefault();
      clearHideTimer();
      const next = activeSlotIndex === null ? 0 : Math.min(slots.length - 1, activeSlotIndex + 1);
      setHoverTime(slots[next].t);
    } else if (event.key === "ArrowLeft") {
      event.preventDefault();
      clearHideTimer();
      const next = activeSlotIndex === null ? slots.length - 1 : Math.max(0, activeSlotIndex - 1);
      setHoverTime(slots[next].t);
    } else if (event.key === "Home") {
      event.preventDefault();
      clearHideTimer();
      setHoverTime(slots[0].t);
    } else if (event.key === "End") {
      event.preventDefault();
      clearHideTimer();
      setHoverTime(slots[slots.length - 1].t);
    } else if (event.key === "Escape") {
      event.preventDefault();
      clearHideTimer();
      setHoverTime(null);
    }
  };

  const activeSlot = activeSlotIndex !== null ? model.bucketSlots[activeSlotIndex] : null;
  const activeX =
    activeSlot !== null && activeSlotIndex !== null && plotWidth > 0
      ? model.xAtTime(activeSlot.t, activeSlotIndex, model.bucketSlots.length)
      : 0;

  let tooltipLeft = 4;
  if (activeSlot && plotWidth > 0) {
    const gap = 12;
    const preferRight = activeX + gap + tooltipWidth <= plotWidth - 4;
    const rawLeft = preferRight ? activeX + gap : activeX - gap - tooltipWidth;
    tooltipLeft = Math.max(4, Math.min(plotWidth - tooltipWidth - 4, rawLeft));
  }

  const activeDimKey =
    hoveredLegendKey !== null && visibleSeries.length > 1 && visibleSet.has(hoveredLegendKey)
      ? hoveredLegendKey
      : null;

  const activeTimeLabel = activeSlot
    ? formatTooltipTimestamp(
        activeSlot.tStart,
        activeSlot.tEnd,
        model.isDownsampled,
        range,
        model.chartCrossesDay,
      )
    : "";

  const activeExtraText =
    activeSlot && extraReadout && activeSlot.rawPoints.length > 0
      ? extraReadout(activeSlot.rawPoints, visibleSet)
      : null;

  const liveAnnouncement = activeSlot && activeSlotIndex !== null
    ? [
        activeTimeLabel,
        ...model.renderedSeries.map((rs) => {
          const b = rs.buckets[activeSlotIndex];
          if (!b) {
            const lost = isSeriesLostInBucket && isSeriesLostInBucket(rs.key, activeSlot.rawPoints);
            return `${rs.label} ${lost ? "丢包 100%" : "无数据"}`;
          }
          const peakText =
            model.isDownsampled && b.count > 1 && b.max > b.mean + 1e-6
              ? `，峰值 ${formatValue(b.max)}`
              : "";
          return `${rs.label} ${formatValue(b.mean)}${peakText}`;
        }),
        ...(activeExtraText ? [activeExtraText] : []),
      ].join("，")
    : "";

  const cardStyle = {
    ...(accent ? { "--mon-chart-accent": accent } : {}),
    ...(latencyColor ? { "--mon-chart-latency": latencyColor } : {}),
  } as CSSProperties;

  const singleAreaGradId = `mon-area-${uid}`;
  const singleTone = series.length === 1 ? series[0].tone : "";

  return (
    <div className="monChartCard monTabular" style={cardStyle}>
      <div className="monChartHead">
        <div className="monChartHeadText">
          <strong className="monChartTitle">{title}</strong>
          {subtitle && <span className="monChartSub">{subtitle}</span>}
        </div>
        <div className="monChartLegend">
          {series.map((s) => {
            const isHidden = !visibleSet.has(s.key);
            if (!canToggle) {
              return (
                <span
                  key={s.key}
                  className={`monChartLegendItem monSeries-${s.tone}`}
                >
                  {s.label}
                </span>
              );
            }
            const titleText = isHidden
              ? `点击显示「${s.label}」`
              : visibleSeries.length <= 1
                ? "点击恢复全部指标"
                : `点击隐藏「${s.label}」`;
            return (
              <button
                key={s.key}
                type="button"
                className={`monChartLegendBtn monSeries-${s.tone}${isHidden ? " is-hidden" : ""}${activeDimKey && activeDimKey !== s.key ? " is-dimmed" : ""}`}
                aria-pressed={!isHidden}
                title={titleText}
                onClick={() => handleToggle(s.key)}
                onMouseEnter={() => setHoveredLegendKey(s.key)}
                onMouseLeave={() => setHoveredLegendKey((cur) => (cur === s.key ? null : cur))}
                onFocus={() => setHoveredLegendKey(s.key)}
                onBlur={() => setHoveredLegendKey((cur) => (cur === s.key ? null : cur))}
              >
                {s.label}
              </button>
            );
          })}
        </div>
      </div>

      <div
        ref={plotRef}
        className="monChartPlot"
        tabIndex={0}
        role="group"
        aria-label={`${title}图表，按左右方向键查看各时刻数值`}
        onPointerDown={handlePointerDown}
        onPointerMove={handlePointerMove}
        onPointerUp={handlePointerUp}
        onPointerCancel={handlePointerCancel}
        onPointerLeave={handlePointerLeave}
        onKeyDown={handleKeyDown}
        onBlur={() => {
          clearHideTimer();
          setHoverTime(null);
        }}
      >
        {plotWidth > 0 && (
          <svg
            viewBox={`0 0 ${plotWidth} ${svgHeight}`}
            width={plotWidth}
            height={svgHeight}
            aria-hidden="true"
          >
            {series.length === 1 && (
              <defs>
                <linearGradient
                  id={singleAreaGradId}
                  gradientUnits="userSpaceOnUse"
                  x1="0"
                  y1={TOP_PAD}
                  x2="0"
                  y2={model.baselineY}
                >
                  <stop offset="0%" className={`monChartAreaStop monSeries-${singleTone}`} />
                  <stop offset="100%" className={`monChartAreaStop monSeries-${singleTone} end`} />
                </linearGradient>
              </defs>
            )}

            {/* Horizontal gridlines + Y-axis labels */}
            {model.yScale.ticks.map((tick) => {
              const rawY = model.yAt(tick.value);
              const lineY = Math.round(rawY) + 0.5;
              const isZero = tick.value === 0;
              return (
                <g key={tick.value}>
                  <line
                    className={isZero ? "monChartGridLine baseline" : "monChartGridLine"}
                    x1={model.leftPad}
                    x2={plotWidth - RIGHT_PAD}
                    y1={lineY}
                    y2={lineY}
                  />
                  <text
                    className="monChartAxisLabel"
                    x={model.leftPad - 8}
                    y={rawY}
                    textAnchor="end"
                    dominantBaseline="central"
                  >
                    {tick.label}
                  </text>
                </g>
              );
            })}

            {/* X-axis short ticks + labels */}
            {model.xTicks.map((tick) => {
              const tickX = Math.round(tick.x) + 0.5;
              const anchor =
                tick.x >= plotWidth - 26
                  ? "end"
                  : tick.x <= 24
                    ? "start"
                    : "middle";
              return (
                <g key={`${tick.t}-${tick.label}`}>
                  <line
                    className="monChartAxisTick"
                    x1={tickX}
                    x2={tickX}
                    y1={Math.round(model.baselineY) + 0.5}
                    y2={Math.round(model.baselineY) + 4.5}
                  />
                  <text
                    className="monChartAxisLabel"
                    x={tick.x}
                    y={model.baselineY + 15}
                    textAnchor={anchor}
                  >
                    {tick.label}
                  </text>
                </g>
              );
            })}

            {/* "No data" interval markers (> 3 sampling intervals) above X-axis */}
            {model.gapBars.map((gap, i) => (
              <line
                key={`gap-${i}`}
                className="monChartGapBar"
                x1={gap.x1}
                x2={gap.x2}
                y1={Math.round(model.baselineY) - 2.5}
                y2={Math.round(model.baselineY) - 2.5}
              />
            ))}

            {/* 100% packet-loss red ticks above X-axis */}
            {model.lossTickXs.map((lx, i) => (
              <rect
                key={`loss-${i}`}
                className="monChartLossTick"
                x={lx - 1}
                y={model.baselineY - 6}
                width="2"
                height="5"
                rx="0.5"
              />
            ))}

            {/* Single-series gradient area (e.g. CPU) */}
            {series.length === 1 &&
              model.renderedSeries.map((rs) =>
                rs.areaPath ? (
                  <path
                    key={`area-${rs.key}`}
                    className="monChartArea"
                    fill={`url(#${singleAreaGradId})`}
                    d={rs.areaPath}
                  />
                ) : null,
              )}

            {/* Min-max bands (when downsampled) */}
            {model.isDownsampled &&
              model.renderedSeries.map((rs) =>
                rs.bandPath ? (
                  <path
                    key={`band-${rs.key}`}
                    className={`monChartBand monSeries-${rs.tone}${activeDimKey && activeDimKey !== rs.key ? " is-dimmed" : ""}`}
                    d={rs.bandPath}
                  />
                ) : null,
              )}

            {/* Mean lines & isolated single-point dots */}
            {model.renderedSeries.map((rs) => {
              const dimCls = activeDimKey && activeDimKey !== rs.key ? " is-dimmed" : "";
              return (
                <g key={`series-${rs.key}`}>
                  {rs.linePath && (
                    <path
                      className={`monChartLine monSeries-${rs.tone}${rs.dashed ? " is-dashed" : ""}${dimCls}`}
                      d={rs.linePath}
                    />
                  )}
                  {rs.isolatedDots.map((dot, idx) => (
                    <circle
                      key={`iso-${idx}`}
                      className={`monChartIsoDot monSeries-${rs.tone}${dimCls}`}
                      cx={dot.x}
                      cy={dot.y}
                      r="2.5"
                    />
                  ))}
                </g>
              );
            })}

            {/* Active hover / focus vertical crosshair & circular dots */}
            {activeSlot && activeSlotIndex !== null && (
              <g>
                <line
                  className="monChartCursor"
                  x1={Math.round(activeX) + 0.5}
                  x2={Math.round(activeX) + 0.5}
                  y1={TOP_PAD}
                  y2={model.baselineY}
                />
                {model.renderedSeries.map((rs) => {
                  const b = rs.buckets[activeSlotIndex];
                  if (!b) return null;
                  const dimCls = activeDimKey && activeDimKey !== rs.key ? " is-dimmed" : "";
                  return (
                    <circle
                      key={`dot-${rs.key}`}
                      className={`monChartDot monSeries-${rs.tone}${dimCls}`}
                      cx={activeX}
                      cy={model.yAt(b.mean)}
                      r="3.5"
                    />
                  );
                })}
              </g>
            )}
          </svg>
        )}

        {points.length === 0 && <div className="monChartZero">{emptyLabel}</div>}

        {activeSlot && activeSlotIndex !== null && plotWidth > 0 && (
          <div
            ref={tooltipRef}
            className="monChartTooltip"
            style={{ left: `${tooltipLeft}px` }}
            role="presentation"
          >
            <div className="monChartTooltipHead">{activeTimeLabel}</div>
            {model.renderedSeries.map((rs) => {
              const b = rs.buckets[activeSlotIndex];
              const lost =
                !b && isSeriesLostInBucket && isSeriesLostInBucket(rs.key, activeSlot.rawPoints);
              const showPeak =
                !!b && model.isDownsampled && b.count > 1 && b.max > b.mean + 1e-6;
              return (
                <div key={rs.key} className="monChartTooltipRow">
                  <span className="monChartTooltipLabel">
                    <span className={`monChartTooltipSwatch monSeries-${rs.tone}`} aria-hidden="true" />
                    <span className="monChartTooltipName">{rs.label}</span>
                  </span>
                  <span className="monChartTooltipValues">
                    {lost ? (
                      <span className="monChartTooltipLoss">丢包 100%</span>
                    ) : !b ? (
                      <span className="monChartTooltipMuted">—</span>
                    ) : (
                      <>
                        <span className="monChartTooltipVal">{formatValue(b.mean)}</span>
                        {showPeak && (
                          <span className="monChartTooltipPeak">峰值 {formatValue(b.max)}</span>
                        )}
                      </>
                    )}
                  </span>
                </div>
              );
            })}
            {activeExtraText && <div className="monChartTooltipExtra">{activeExtraText}</div>}
          </div>
        )}

        <div className="monChartSrOnly" aria-live="polite" aria-atomic="true">
          {liveAnnouncement}
        </div>
      </div>
    </div>
  );
}

export const MonitorMetricsCharts = memo(function MonitorMetricsCharts({
  records,
  range,
}: {
  records: SharedMonitorRecord[];
  range: MonitorRange;
}) {
  const lastRamTotal = records.length ? records[records.length - 1].ramTotal : 0;
  const swapAllZero = useMemo(
    () => records.length > 0 && records.every((r) => r.swapUsed === 0),
    [records],
  );

  const cpuSeries = useMemo<SeriesDef<SharedMonitorRecord>[]>(
    () => [{ key: "cpu", label: "CPU", tone: "cpu", value: (p) => p.cpu }],
    [],
  );
  const memSeries = useMemo<SeriesDef<SharedMonitorRecord>[]>(
    () => [
      { key: "ram", label: "内存已用", tone: "memory", value: (p) => p.ramUsed },
      {
        key: "swap",
        label: swapAllZero ? "Swap 已用（0）" : "Swap 已用",
        tone: "swap",
        value: (p) => p.swapUsed,
      },
    ],
    [swapAllZero],
  );
  const netSeries = useMemo<SeriesDef<SharedMonitorRecord>[]>(
    () => [
      { key: "up", label: "上行速率", tone: "up", value: (p) => p.netUp },
      { key: "down", label: "下行速率", tone: "down", value: (p) => p.netDown },
    ],
    [],
  );
  const connSeries = useMemo<SeriesDef<SharedMonitorRecord>[]>(
    () => [
      { key: "tcp", label: "TCP", tone: "up", value: (p) => p.tcp },
      { key: "udp", label: "UDP", tone: "down", value: (p) => p.udp },
      { key: "proc", label: "进程", tone: "series3", value: (p) => p.process },
    ],
    [],
  );

  const cpuExtra = useCallback((pts: readonly SharedMonitorRecord[]) => {
    const avgLoad = pts.reduce((acc, p) => acc + p.load1, 0) / pts.length;
    return `1 分钟负载：${avgLoad.toFixed(2)}`;
  }, []);

  const memExtra = useCallback(
    (pts: readonly SharedMonitorRecord[], visibleKeys: ReadonlySet<string>) => {
      if (!visibleKeys.has("ram")) return null;
      const latestTotal = pts[pts.length - 1].ramTotal;
      if (latestTotal <= 0) return null;
      const avgUsed = pts.reduce((acc, p) => acc + p.ramUsed, 0) / pts.length;
      return `内存占比 ${((avgUsed / latestTotal) * 100).toFixed(1)}%`;
    },
    [],
  );

  const netExtra = useCallback(
    (pts: readonly SharedMonitorRecord[], visibleKeys: ReadonlySet<string>) => {
      let upPeak = 0;
      let downPeak = 0;
      for (const p of pts) {
        if (p.netUpPeak > upPeak) upPeak = p.netUpPeak;
        if (p.netDownPeak > downPeak) downPeak = p.netDownPeak;
      }
      const parts: string[] = [];
      if (visibleKeys.has("up")) parts.push(`↑ ${formatBytes(upPeak)}/s`);
      if (visibleKeys.has("down")) parts.push(`↓ ${formatBytes(downPeak)}/s`);
      return parts.length > 0 ? `采样峰值 ${parts.join(" · ")}` : null;
    },
    [],
  );

  const fmtPct = useCallback((v: number) => `${v.toFixed(1)}%`, []);
  const fmtBytes = useCallback((v: number) => formatBytes(v), []);
  const fmtRate = useCallback((v: number) => `${formatBytes(v)}/s`, []);
  const fmtInt = useCallback((v: number) => `${Math.round(v)}`, []);

  return (
    <div className="monitorChartsGrid">
      <MonitorSeriesChart
        title="CPU 使用率"
        subtitle={range === "7d" || range === "30d" ? "按小时均值" : "按分钟均值"}
        accent="var(--mon-progress-cpu)"
        points={records}
        range={range}
        yKind="percent"
        fixedCeiling={100}
        series={cpuSeries}
        formatValue={fmtPct}
        extraReadout={cpuExtra}
      />
      <MonitorSeriesChart
        title="内存与交换分区"
        subtitle={lastRamTotal > 0 ? `物理内存总量 ${formatBytes(lastRamTotal)}` : undefined}
        accent="var(--mon-progress-memory)"
        points={records}
        range={range}
        yKind="bytes"
        fixedCeiling={lastRamTotal > 0 ? lastRamTotal : undefined}
        fixedCeilingKey="ram"
        series={memSeries}
        formatValue={fmtBytes}
        extraReadout={memExtra}
      />
      <MonitorSeriesChart
        title="网络速率"
        subtitle="均值与峰值"
        accent="var(--mon-progress-network)"
        points={records}
        range={range}
        yKind="bytesPerSec"
        series={netSeries}
        formatValue={fmtRate}
        extraReadout={netExtra}
      />
      <MonitorSeriesChart
        title="连接数与进程数"
        accent="var(--mon-progress-load)"
        points={records}
        range={range}
        yKind="count"
        series={connSeries}
        formatValue={fmtInt}
      />
    </div>
  );
});

// High-contrast NOC palette avoiding adjacent cyan/emerald hues:
// blue, amber, violet, emerald, rose, indigo
const PING_SERIES_TONES: SeriesTone[] = [
  "up",
  "series3",
  "series4",
  "down",
  "series5",
  "series6",
];

type CombinedPingPoint = {
  at: string;
  ms: (number | null)[];
  sent: number[];
  lost: number[];
};

export const PingCombinedChart = memo(function PingCombinedChart({
  tasks,
  range,
}: {
  tasks: { id: string; name: string; records: SharedPingPoint[] }[];
  range: MonitorRange;
}) {
  const [hiddenKeys, setHiddenKeys] = useState<Record<string, boolean>>({});
  const taskKeys = useMemo(() => tasks.map((t) => t.id), [tasks]);
  const visibleTaskSet = useMemo(
    () => resolveVisibleKeys(hiddenKeys, taskKeys),
    [hiddenKeys, taskKeys],
  );
  const visibleTaskCount = visibleTaskSet.size;

  const { points, avgMs, totalSent, totalLost } = useMemo(() => {
    const byTime = new Map<number, CombinedPingPoint>();
    let sentSum = 0;
    let lostSum = 0;
    let okCount = 0;
    let weightedMs = 0;

    tasks.forEach((task, taskIndex) => {
      if (!visibleTaskSet.has(task.id)) return;
      for (const r of task.records) {
        const key = new Date(r.at).getTime();
        if (!Number.isFinite(key)) continue;
        let point = byTime.get(key);
        if (!point) {
          point = {
            at: r.at,
            ms: tasks.map(() => null),
            sent: tasks.map(() => 0),
            lost: tasks.map(() => 0),
          };
          byTime.set(key, point);
        }
        const ok = r.sent - r.lost;
        point.ms[taskIndex] = ok > 0 ? r.msAvg : null;
        point.sent[taskIndex] = r.sent;
        point.lost[taskIndex] = r.lost;
        sentSum += r.sent;
        lostSum += r.lost;
        if (ok > 0) {
          okCount += ok;
          weightedMs += r.msAvg * ok;
        }
      }
    });

    const sorted = [...byTime.entries()]
      .sort((a, b) => a[0] - b[0])
      .map(([, point]) => point);
    return {
      points: sorted,
      avgMs: okCount > 0 ? weightedMs / okCount : null,
      totalSent: sentSum,
      totalLost: lostSum,
    };
  }, [tasks, visibleTaskSet]);

  const series = useMemo<SeriesDef<CombinedPingPoint>[]>(
    () =>
      tasks.map((task, taskIndex) => ({
        key: task.id,
        label: task.name,
        tone: PING_SERIES_TONES[taskIndex % PING_SERIES_TONES.length],
        value: (p: CombinedPingPoint) => p.ms[taskIndex],
      })),
    [tasks],
  );

  const taskIndexByKey = useMemo(() => {
    const map = new Map<string, number>();
    tasks.forEach((t, i) => map.set(t.id, i));
    return map;
  }, [tasks]);

  const isPointLoss = useCallback(
    (p: CombinedPingPoint, visibleKeys: ReadonlySet<string>) => {
      for (let i = 0; i < tasks.length; i++) {
        if (!visibleKeys.has(tasks[i].id)) continue;
        if (p.ms[i] === null && p.sent[i] > 0 && p.lost[i] === p.sent[i]) {
          return true;
        }
      }
      return false;
    },
    [tasks],
  );

  const isSeriesLostInBucket = useCallback(
    (seriesKey: string, bucketPoints: readonly CombinedPingPoint[]) => {
      const idx = taskIndexByKey.get(seriesKey);
      if (idx === undefined) return false;
      let sent = 0;
      let lost = 0;
      for (const p of bucketPoints) {
        sent += p.sent[idx] || 0;
        lost += p.lost[idx] || 0;
      }
      return sent > 0 && lost === sent;
    },
    [taskIndexByKey],
  );

  const extraReadout = useCallback(
    (bucketPoints: readonly CombinedPingPoint[], visibleKeys: ReadonlySet<string>) => {
      const parts: string[] = [];
      for (let i = 0; i < tasks.length; i++) {
        if (!visibleKeys.has(tasks[i].id)) continue;
        let sent = 0;
        let lost = 0;
        for (const p of bucketPoints) {
          sent += p.sent[i] || 0;
          lost += p.lost[i] || 0;
        }
        if (sent > 0 && lost > 0) {
          parts.push(`${tasks[i].name} ${Math.round((lost / sent) * 100)}%`);
        }
      }
      return parts.length > 0 ? `丢包 ${parts.join("、")}` : null;
    },
    [tasks],
  );

  const handleToggleSeries = useCallback(
    (key: string) => setHiddenKeys((prev) => toggleSeriesVisibility(prev, taskKeys, key)),
    [taskKeys],
  );

  const latColor = avgMs !== null ? latencyHeatColor(avgMs) : "var(--mon-latency-excellent)";
  const subParts: string[] = [
    visibleTaskCount === tasks.length
      ? `${tasks.length} 个任务`
      : `已选 ${visibleTaskCount}/${tasks.length} 个任务`,
  ];
  if (avgMs !== null) subParts.push(`均值 ${avgMs.toFixed(0)} ms`);
  if (totalSent > 0) {
    subParts.push(`丢包率 ${((totalLost / totalSent) * 100).toFixed(1)}%（${totalLost}/${totalSent}）`);
  }

  return (
    <div className="monitorChartWide">
      <MonitorSeriesChart
        title="延迟"
        subtitle={subParts.join(" · ")}
        accent={latColor}
        latencyColor={latColor}
        points={points}
        range={range}
        yKind="ms"
        hiddenKeys={hiddenKeys}
        onToggleSeries={handleToggleSeries}
        series={series}
        formatValue={formatMsValue}
        emptyLabel="暂无 TCP 延迟记录"
        isPointLoss={isPointLoss}
        isSeriesLostInBucket={isSeriesLostInBucket}
        extraReadout={extraReadout}
      />
    </div>
  );
});
