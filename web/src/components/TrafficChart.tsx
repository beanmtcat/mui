import {
  memo,
  useCallback,
  useEffect,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent,
  type PointerEvent,
} from "react";
import { bytes } from "../api";
import {
  buildMonotoneCubicSegments,
  computeTrafficSummary,
  computeTrafficXTicks,
  computeTrafficYScale,
  estimateYAxisWidth,
  formatTrafficTooltipTime,
  isTrafficBucketOngoing,
  segmentsToAreaPath,
  segmentsToLinePath,
  type ChartXY,
} from "./trafficChartScale";

export type TrafficPoint = { at: string; uplink: number; downlink: number };

function trafficTime(at: string, granularity: "hour" | "day") {
  if (granularity === "day") {
    return new Date(at).toLocaleDateString("zh-CN", { month: "numeric", day: "numeric" });
  }
  return new Date(at).toLocaleString("zh-CN", {
    month: "numeric", day: "numeric", hour: "2-digit", minute: "2-digit",
  });
}

type TrafficChartProps = {
  points: TrafficPoint[];
  subtitle?: string;
  emptyText?: string;
  detailsLabel?: string;
  granularity?: "hour" | "day";
};

const COMPACT_MEDIA = "(max-width: 760px)";
const TOP_PAD = 12;
const RIGHT_PAD = 8;
const BOTTOM_PAD = 24;
const TOUCH_HIDE_DELAY_MS = 1500;

function readIsCompact(): boolean {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") return false;
  return window.matchMedia(COMPACT_MEDIA).matches;
}

// Hand-drawn pixel-accurate SVG area/line chart (no chart library).
// Memoized: re-renders only when props change.
function TrafficChart({
  points,
  subtitle = "近 24 小时，按小时汇总",
  emptyText = "近 24 小时流量为 0",
  detailsLabel = "查看逐小时数据",
  granularity = "hour",
}: TrafficChartProps) {
  const uid = useId().replace(/:/g, "");
  const plotRef = useRef<HTMLDivElement | null>(null);
  const tooltipRef = useRef<HTMLDivElement | null>(null);
  const hideTimerRef = useRef<number | null>(null);

  const [plotWidth, setPlotWidth] = useState(0);
  const [isCompact, setIsCompact] = useState(readIsCompact);
  const [activeIndex, setActiveIndex] = useState<number | null>(null);
  const [tooltipWidth, setTooltipWidth] = useState(196);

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
      setActiveIndex(null);
    }, TOUCH_HIDE_DELAY_MS);
  }, [clearHideTimer]);

  useEffect(() => clearHideTimer, [clearHideTimer]);

  // Clear selection when granularity switches (e.g. today -> week -> month)
  useEffect(() => {
    clearHideTimer();
    setActiveIndex(null);
  }, [granularity, clearHideTimer]);

  // Responsive SVG height: 220px desktop, 180px on <=760px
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

  // Measure actual container pixel width via ResizeObserver (no viewBox distortion)
  useLayoutEffect(() => {
    const el = plotRef.current;
    if (!el) return;
    const updateWidth = (raw: number) => {
      const next = Math.max(0, Math.round(raw));
      if (next > 0) setPlotWidth((prev) => (prev === next ? prev : next));
    };
    updateWidth(el.getBoundingClientRect().width);
    if (typeof ResizeObserver === "undefined") {
      const onResize = () => updateWidth(el.getBoundingClientRect().width || 720);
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

  const svgHeight = isCompact ? 180 : 220;

  const summary = useMemo(() => computeTrafficSummary(points), [points]);
  const yScale = useMemo(() => computeTrafficYScale(summary.peak), [summary.peak]);
  const leftPad = useMemo(() => estimateYAxisWidth(yScale.ticks), [yScale.ticks]);

  const safeActiveIndex =
    activeIndex !== null && points.length > 0
      ? Math.max(0, Math.min(activeIndex, points.length - 1))
      : null;

  // Measure tooltip width synchronously before paint so right-edge flipping never flickers
  useLayoutEffect(() => {
    if (safeActiveIndex === null) return;
    const tipEl = tooltipRef.current;
    if (!tipEl) return;
    const w = Math.ceil(tipEl.getBoundingClientRect().width);
    if (w > 0 && Math.abs(w - tooltipWidth) > 1) {
      setTooltipWidth(w);
    }
  }, [safeActiveIndex, tooltipWidth]);

  const isLastOngoing = useMemo(() => {
    if (points.length === 0) return false;
    return isTrafficBucketOngoing(points[points.length - 1].at, granularity);
  }, [points, granularity]);

  const plotInnerWidth = Math.max(1, plotWidth - leftPad - RIGHT_PAD);
  const baselineY = svgHeight - BOTTOM_PAD;
  const plotInnerHeight = Math.max(1, baselineY - TOP_PAD);

  const xAt = useCallback(
    (index: number) =>
      points.length <= 1
        ? leftPad + plotInnerWidth / 2
        : leftPad + (index / (points.length - 1)) * plotInnerWidth,
    [points.length, leftPad, plotInnerWidth],
  );

  const yAt = useCallback(
    (value: number) => {
      if (yScale.isEmpty || yScale.ceilingBytes <= 0) return baselineY;
      const clamped = Math.max(0, Math.min(value, yScale.ceilingBytes));
      return baselineY - (clamped / yScale.ceilingBytes) * plotInnerHeight;
    },
    [yScale.isEmpty, yScale.ceilingBytes, baselineY, plotInnerHeight],
  );

  const xTicks = useMemo(() => {
    if (plotWidth <= 0) return [];
    return computeTrafficXTicks(points, granularity, plotInnerWidth, leftPad, 64);
  }, [points, granularity, plotWidth, plotInnerWidth, leftPad]);

  const series = useMemo(() => {
    if (plotWidth <= 0 || yScale.isEmpty || points.length < 2) {
      return null;
    }
    const downPts: ChartXY[] = points.map((p, i) => ({ x: xAt(i), y: yAt(p.downlink) }));
    const upPts: ChartXY[] = points.map((p, i) => ({ x: xAt(i), y: yAt(p.uplink) }));
    const downSegs = buildMonotoneCubicSegments(downPts);
    const upSegs = buildMonotoneCubicSegments(upPts);

    if (isLastOngoing && downSegs.length >= 1) {
      const solidDown = downSegs.slice(0, -1);
      const ongoingDown = downSegs.slice(-1);
      const solidUp = upSegs.slice(0, -1);
      const ongoingUp = upSegs.slice(-1);
      return {
        downSolidLine: segmentsToLinePath(solidDown),
        downSolidArea: segmentsToAreaPath(solidDown, baselineY),
        downOngoingLine: segmentsToLinePath(ongoingDown),
        downOngoingArea: segmentsToAreaPath(ongoingDown, baselineY),
        upSolidLine: segmentsToLinePath(solidUp),
        upSolidArea: segmentsToAreaPath(solidUp, baselineY),
        upOngoingLine: segmentsToLinePath(ongoingUp),
        upOngoingArea: segmentsToAreaPath(ongoingUp, baselineY),
        lastDown: downPts[downPts.length - 1],
        lastUp: upPts[upPts.length - 1],
      };
    }

    return {
      downSolidLine: segmentsToLinePath(downSegs),
      downSolidArea: segmentsToAreaPath(downSegs, baselineY),
      downOngoingLine: "",
      downOngoingArea: "",
      upSolidLine: segmentsToLinePath(upSegs),
      upSolidArea: segmentsToAreaPath(upSegs, baselineY),
      upOngoingLine: "",
      upOngoingArea: "",
      lastDown: null,
      lastUp: null,
    };
  }, [plotWidth, yScale.isEmpty, points, xAt, yAt, isLastOngoing, baselineY]);

  const indexFromClientX = useCallback(
    (clientX: number): number | null => {
      const el = plotRef.current;
      if (!el || points.length === 0 || plotWidth <= 0) return null;
      if (points.length === 1) return 0;
      const rect = el.getBoundingClientRect();
      const relX = clientX - rect.left;
      const ratio = (relX - leftPad) / plotInnerWidth;
      const clamped = Math.max(0, Math.min(1, ratio));
      return Math.round(clamped * (points.length - 1));
    },
    [points.length, plotWidth, leftPad, plotInnerWidth],
  );

  const handlePointerDown = (event: PointerEvent<HTMLDivElement>) => {
    if (points.length === 0) return;
    clearHideTimer();
    const idx = indexFromClientX(event.clientX);
    if (idx !== null) setActiveIndex(idx);
  };

  const handlePointerMove = (event: PointerEvent<HTMLDivElement>) => {
    if (points.length === 0) return;
    if (event.pointerType !== "mouse" && event.buttons === 0 && event.pressure === 0) return;
    clearHideTimer();
    const idx = indexFromClientX(event.clientX);
    if (idx !== null) setActiveIndex(idx);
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
      setActiveIndex(null);
    }
  };

  const handleKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    if (points.length === 0) return;
    if (event.key === "ArrowRight") {
      event.preventDefault();
      clearHideTimer();
      setActiveIndex((prev) => (prev === null ? 0 : Math.min(points.length - 1, prev + 1)));
    } else if (event.key === "ArrowLeft") {
      event.preventDefault();
      clearHideTimer();
      setActiveIndex((prev) => (prev === null ? points.length - 1 : Math.max(0, prev - 1)));
    } else if (event.key === "Home") {
      event.preventDefault();
      clearHideTimer();
      setActiveIndex(0);
    } else if (event.key === "End") {
      event.preventDefault();
      clearHideTimer();
      setActiveIndex(points.length - 1);
    } else if (event.key === "Escape") {
      event.preventDefault();
      clearHideTimer();
      setActiveIndex(null);
    }
  };

  const activePoint = safeActiveIndex !== null ? points[safeActiveIndex] : null;
  const activeIsOngoing = safeActiveIndex !== null && safeActiveIndex === points.length - 1 && isLastOngoing;
  const activeX = safeActiveIndex !== null && plotWidth > 0 ? xAt(safeActiveIndex) : 0;

  let tooltipLeft = 4;
  if (activePoint && plotWidth > 0) {
    const gap = 12;
    const preferRight = activeX + gap + tooltipWidth <= plotWidth - 4;
    const rawLeft = preferRight ? activeX + gap : activeX - gap - tooltipWidth;
    tooltipLeft = Math.max(4, Math.min(plotWidth - tooltipWidth - 4, rawLeft));
  }

  const periodUnit = granularity === "day" ? "天" : "时";
  const downGradId = `traffic-down-${uid}`;
  const upGradId = `traffic-up-${uid}`;

  const singleBar =
    plotWidth > 0 && !yScale.isEmpty && points.length === 1
      ? (() => {
          const p = points[0];
          const cx = xAt(0);
          const barW = 14;
          const gap = 6;
          const upY = yAt(p.uplink);
          const downY = yAt(p.downlink);
          return {
            upX: cx - barW - gap / 2,
            upY,
            upH: p.uplink > 0 ? Math.max(2, baselineY - upY) : 0,
            downX: cx + gap / 2,
            downY,
            downH: p.downlink > 0 ? Math.max(2, baselineY - downY) : 0,
            barW,
          };
        })()
      : null;

  const liveAnnouncement = activePoint
    ? `${formatTrafficTooltipTime(activePoint.at, granularity)}${activeIsOngoing ? "（进行中）" : ""}，上行 ${bytes(activePoint.uplink)}，下行 ${bytes(activePoint.downlink)}，合计 ${bytes(activePoint.uplink + activePoint.downlink)}`
    : "";

  return (
    <div className="trafficChart">
      <div className="trafficChartHead">
        <p className="hint">{subtitle}</p>
        <div className="trafficChartMeta">
          <div className="trafficSummary">
            合计 ↑ {bytes(summary.totalUp)} · ↓ {bytes(summary.totalDown)} · 峰值 {bytes(summary.peak)}/{periodUnit}
          </div>
          <div className="trafficLegend" aria-hidden="true">
            <span className="up">上行</span>
            <span className="down">下行</span>
          </div>
        </div>
      </div>

      <div
        ref={plotRef}
        className="trafficPlot"
        tabIndex={0}
        role="group"
        aria-label={`${subtitle}节点流量图表，按左右方向键查看各时段数据`}
        onPointerDown={handlePointerDown}
        onPointerMove={handlePointerMove}
        onPointerUp={handlePointerUp}
        onPointerCancel={handlePointerCancel}
        onPointerLeave={handlePointerLeave}
        onKeyDown={handleKeyDown}
        onBlur={() => {
          clearHideTimer();
          setActiveIndex(null);
        }}
      >
        {plotWidth > 0 && (
          <svg
            viewBox={`0 0 ${plotWidth} ${svgHeight}`}
            width={plotWidth}
            height={svgHeight}
            aria-hidden="true"
          >
            <defs>
              <linearGradient
                id={downGradId}
                gradientUnits="userSpaceOnUse"
                x1="0"
                y1={TOP_PAD}
                x2="0"
                y2={baselineY}
              >
                <stop offset="0%" className="trafficAreaStop down" />
                <stop offset="100%" className="trafficAreaStop down end" />
              </linearGradient>
              <linearGradient
                id={upGradId}
                gradientUnits="userSpaceOnUse"
                x1="0"
                y1={TOP_PAD}
                x2="0"
                y2={baselineY}
              >
                <stop offset="0%" className="trafficAreaStop up" />
                <stop offset="100%" className="trafficAreaStop up end" />
              </linearGradient>
            </defs>

            {/* Horizontal gridlines + Y-axis labels */}
            {yScale.ticks.map((tick) => {
              const rawY = yAt(tick.valueBytes);
              const lineY = Math.round(rawY) + 0.5;
              const isZero = tick.valueBytes === 0;
              return (
                <g key={tick.valueBytes}>
                  <line
                    className={isZero ? "trafficGridLine baseline" : "trafficGridLine"}
                    x1={leftPad}
                    x2={plotWidth - RIGHT_PAD}
                    y1={lineY}
                    y2={lineY}
                  />
                  <text
                    className="trafficAxisLabel"
                    x={leftPad - 8}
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
            {xTicks.map((tick) => {
              const tickX = Math.round(tick.x) + 0.5;
              const anchor =
                tick.x >= plotWidth - 26 ? "end" :
                tick.x <= 24 ? "start" :
                "middle";
              return (
                <g key={`${tick.index}-${tick.label}`}>
                  <line
                    className="trafficAxisTick"
                    x1={tickX}
                    x2={tickX}
                    y1={Math.round(baselineY) + 0.5}
                    y2={Math.round(baselineY) + 4.5}
                  />
                  <text
                    className="trafficAxisLabel"
                    x={tick.x}
                    y={baselineY + 16}
                    textAnchor={anchor}
                  >
                    {tick.label}
                  </text>
                </g>
              );
            })}

            {/* Multi-point areas & curves: downlink beneath uplink */}
            {series && (
              <>
                {series.downSolidArea && (
                  <path className="trafficArea" fill={`url(#${downGradId})`} d={series.downSolidArea} />
                )}
                {series.downOngoingArea && (
                  <path className="trafficArea ongoing" fill={`url(#${downGradId})`} d={series.downOngoingArea} />
                )}
                {series.upSolidArea && (
                  <path className="trafficArea" fill={`url(#${upGradId})`} d={series.upSolidArea} />
                )}
                {series.upOngoingArea && (
                  <path className="trafficArea ongoing" fill={`url(#${upGradId})`} d={series.upOngoingArea} />
                )}

                {series.downSolidLine && <path className="trafficLine down" d={series.downSolidLine} />}
                {series.downOngoingLine && <path className="trafficLine down ongoing" d={series.downOngoingLine} />}
                {series.upSolidLine && <path className="trafficLine up" d={series.upSolidLine} />}
                {series.upOngoingLine && <path className="trafficLine up ongoing" d={series.upOngoingLine} />}

                {series.lastDown && (
                  <circle
                    className="trafficOngoingDot down"
                    cx={series.lastDown.x}
                    cy={series.lastDown.y}
                    r="3.5"
                  />
                )}
                {series.lastUp && (
                  <circle
                    className="trafficOngoingDot up"
                    cx={series.lastUp.x}
                    cy={series.lastUp.y}
                    r="3.5"
                  />
                )}
              </>
            )}

            {/* Single-point bars */}
            {singleBar && (
              <g className={isLastOngoing ? "trafficSingleBars ongoing" : "trafficSingleBars"}>
                {singleBar.upH > 0 && (
                  <rect
                    className="trafficBar up"
                    x={singleBar.upX}
                    y={singleBar.upY}
                    width={singleBar.barW}
                    height={singleBar.upH}
                    rx="2"
                  />
                )}
                {singleBar.downH > 0 && (
                  <rect
                    className="trafficBar down"
                    x={singleBar.downX}
                    y={singleBar.downY}
                    width={singleBar.barW}
                    height={singleBar.downH}
                    rx="2"
                  />
                )}
              </g>
            )}

            {/* Active hover / focus crosshair & circular points */}
            {activePoint && (
              <g>
                <line
                  className="trafficCursor"
                  x1={Math.round(activeX) + 0.5}
                  x2={Math.round(activeX) + 0.5}
                  y1={TOP_PAD}
                  y2={baselineY}
                />
                {!yScale.isEmpty && points.length >= 2 && (
                  <>
                    <circle
                      className="trafficDot down"
                      cx={activeX}
                      cy={yAt(activePoint.downlink)}
                      r="4"
                    />
                    <circle
                      className="trafficDot up"
                      cx={activeX}
                      cy={yAt(activePoint.uplink)}
                      r="4"
                    />
                  </>
                )}
              </g>
            )}
          </svg>
        )}

        {yScale.isEmpty && <div className="trafficZero">{emptyText}</div>}

        {activePoint && plotWidth > 0 && (
          <div
            ref={tooltipRef}
            className="trafficTooltip"
            style={{ left: `${tooltipLeft}px` }}
            role="presentation"
          >
            <div className="trafficTooltipHead">
              <span className="trafficTooltipTime">
                {formatTrafficTooltipTime(activePoint.at, granularity)}
              </span>
              {activeIsOngoing && <span className="trafficTooltipTag">进行中</span>}
            </div>
            <div className="trafficTooltipRow">
              <span className="trafficTooltipLabel">
                <span className="trafficSwatch up" aria-hidden="true" />↑ 上行
              </span>
              <span className="trafficTooltipVal">{bytes(activePoint.uplink)}</span>
            </div>
            <div className="trafficTooltipRow">
              <span className="trafficTooltipLabel">
                <span className="trafficSwatch down" aria-hidden="true" />↓ 下行
              </span>
              <span className="trafficTooltipVal">{bytes(activePoint.downlink)}</span>
            </div>
            <div className="trafficTooltipRow total">
              <span className="trafficTooltipLabel">合计</span>
              <span className="trafficTooltipVal">
                {bytes(activePoint.uplink + activePoint.downlink)}
              </span>
            </div>
          </div>
        )}

        <div className="trafficSrOnly" aria-live="polite" aria-atomic="true">
          {liveAnnouncement}
        </div>
      </div>

      <details className="trafficDetails">
        <summary>{detailsLabel}</summary>
        <div className="trafficDetailTable">
          {[...points].reverse().map((point) => (
            <div key={point.at}>
              <time dateTime={point.at}>{trafficTime(point.at, granularity)}</time>
              <span>↑ {bytes(point.uplink)}</span>
              <span>↓ {bytes(point.downlink)}</span>
            </div>
          ))}
        </div>
      </details>
    </div>
  );
}

export default memo(TrafficChart);
