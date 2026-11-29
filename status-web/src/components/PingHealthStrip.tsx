import { memo, useLayoutEffect, useMemo, useRef, useState } from "react";
import { computeLatencyBaseline, latencyHeatColor, lossHeatColor, pingTone } from "../monitor/monitorTone";
import type { PublicPingBucket, PublicPingLine } from "../monitor/types";

const PING_SLOT_COUNT = 30;
const PING_COMPACT_SLOT_COUNT = 24;
const MINUTE_MS = 60_000;
const BAR_HEIGHT_PX = 6;
const BAR_MIN_GAP_CSS = 0.75;
const BAR_RADIUS_PX = 1;
const DEFAULT_COLUMN_WIDTH_PX = 180;
const STRIP_COLUMN_GAP_PX = 12;
// 2 columns separated by 12px gap; at 30 slots with 1px gap (29px total gaps),
// per-slot width drops below 3px when each column is narrower than 30*3 + 29 = 119px.
const COMPACT_STRIP_THRESHOLD_PX = 119 * 2 + STRIP_COLUMN_GAP_PX;

export type PingTimeSlot = {
  minuteMs: number;
  timeLabel: string;
  bucket: PublicPingBucket | null;
};

function formatMinuteTime(ms: number): string {
  const date = new Date(ms);
  if (Number.isNaN(date.getTime())) return "--:--";
  const hh = date.getHours().toString().padStart(2, "0");
  const mm = date.getMinutes().toString().padStart(2, "0");
  return `${hh}:${mm}`;
}

function floorMinuteMs(iso: string | undefined): number | null {
  if (!iso) return null;
  const ms = Date.parse(iso);
  if (!Number.isFinite(ms)) return null;
  return Math.floor(ms / MINUTE_MS) * MINUTE_MS;
}

function formatLossPercent(loss: number): string {
  if (!Number.isFinite(loss) || loss <= 0) return "0%";
  if (loss >= 10) return `${Math.round(loss)}%`;
  const rounded = Math.round(loss * 10) / 10;
  return `${Number.isInteger(rounded) ? rounded.toFixed(0) : rounded.toFixed(1)}%`;
}

function latestBucketMinuteMs(buckets: PublicPingBucket[] | undefined): number | null {
  let latest: number | null = null;
  if (!buckets) return null;
  for (const bucket of buckets) {
    const m = floorMinuteMs(bucket.at);
    if (m !== null && (latest === null || m > latest)) {
      latest = m;
    }
  }
  return latest;
}

/**
 * Resolve the rightmost minute of a ping strip.
 * Mirrors Komari's boundary trimming: if the in-progress minute (floor(generatedAt))
 * has not landed any bucket yet, anchor to the last completed minute (genMin - 1m) so
 * active nodes do not show a permanent grey empty slot on the right edge while still
 * preserving genuine trailing gaps when a node stops reporting.
 */
function resolvePingAnchorMinute(
  latestBucketMin: number | null,
  generatedAt?: string,
): number {
  const genMin = floorMinuteMs(generatedAt);
  if (genMin === null) {
    return latestBucketMin ?? Math.floor(Date.now() / MINUTE_MS) * MINUTE_MS;
  }
  if (latestBucketMin !== null && latestBucketMin >= genMin) {
    return latestBucketMin;
  }
  return genMin - MINUTE_MS;
}

/**
 * Align ping buckets onto a fixed minute-by-minute timeline.
 * Rightmost slot is the latest completed minute (or current minute once data lands);
 * missing minutes are preserved as null slots rather than collapsed together.
 */
export function buildTimeAlignedSlots(
  buckets: PublicPingBucket[] | undefined,
  slotCount: number,
  generatedAt?: string,
  anchorOverride?: number,
): PingTimeSlot[] {
  const byMinute = new Map<number, PublicPingBucket>();
  let latestBucketMin: number | null = null;

  if (buckets) {
    for (const bucket of buckets) {
      const m = floorMinuteMs(bucket.at);
      if (m === null) continue;
      byMinute.set(m, bucket);
      if (latestBucketMin === null || m > latestBucketMin) {
        latestBucketMin = m;
      }
    }
  }

  const anchorMin = anchorOverride ?? resolvePingAnchorMinute(latestBucketMin, generatedAt);

  const slots: PingTimeSlot[] = new Array(slotCount);
  for (let i = 0; i < slotCount; i++) {
    const minuteMs = anchorMin - (slotCount - 1 - i) * MINUTE_MS;
    slots[i] = {
      minuteMs,
      timeLabel: formatMinuteTime(minuteMs),
      bucket: byMinute.get(minuteMs) ?? null,
    };
  }
  return slots;
}

function slotTooltipText(slot: PingTimeSlot): string {
  if (!slot.bucket) {
    return `${slot.timeLabel} 无数据`;
  }
  const { ms, loss } = slot.bucket;
  return `${slot.timeLabel} · ${ms >= 0 ? `${Math.round(ms)} ms` : "超时"} · 丢包 ${formatLossPercent(loss)}`;
}

function slotTooltipTitle(slot: PingTimeSlot, baseline: number | null): string {
  const main = slotTooltipText(slot);
  return baseline !== null ? `${main}\n基线 ${Math.round(baseline)} ms` : main;
}

function LatencyClockIcon() {
  return (
    <svg
      width="11"
      height="11"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2.1"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <circle cx="12" cy="12" r="9" />
      <path d="M12 7v5l3 2" />
    </svg>
  );
}

function LossUnplugIcon() {
  return (
    <svg
      width="11"
      height="11"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2.1"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d="M19 5 5 19" />
      <path d="M12 22v-3" />
      <path d="M9 8V2" />
      <path d="M15 8V2" />
      <path d="M18 11v-1a2 2 0 0 0-2-2H8a2 2 0 0 0-2 2v1a5 5 0 0 0 10 0" />
    </svg>
  );
}

type HoverTarget = {
  side: "latency" | "loss";
  rowIdx: number;
  slotIndex: number;
};

type PingBarLayout = {
  slotCount: number;
  columnWidth: number;
  dpr: number;
};

function currentDpr(): number {
  if (typeof window === "undefined") return 1;
  const dpr = window.devicePixelRatio;
  return Number.isFinite(dpr) && dpr > 0 ? dpr : 1;
}

function computePingBarLayout(stripWidth: number, columnWidth: number, dpr: number): PingBarLayout {
  if (stripWidth <= 0 || columnWidth <= 0) {
    return { slotCount: PING_SLOT_COUNT, columnWidth: DEFAULT_COLUMN_WIDTH_PX, dpr };
  }
  const slotCount =
    stripWidth < COMPACT_STRIP_THRESHOLD_PX ? PING_COMPACT_SLOT_COUNT : PING_SLOT_COUNT;
  return { slotCount, columnWidth: Math.max(slotCount * 2, columnWidth), dpr };
}

function useResponsivePingLayout(
  stripRef: React.RefObject<HTMLDivElement | null>,
  active = true,
): PingBarLayout {
  const [layout, setLayout] = useState<PingBarLayout>(() => ({
    slotCount: PING_SLOT_COUNT,
    columnWidth: DEFAULT_COLUMN_WIDTH_PX,
    dpr: currentDpr(),
  }));

  useLayoutEffect(() => {
    if (!active) return;
    const el = stripRef.current;
    if (!el) return;
    const sync = (stripWidth?: number) => {
      const sw = stripWidth && stripWidth > 0 ? stripWidth : el.getBoundingClientRect().width;
      if (sw <= 0) return;
      const colEl =
        el.querySelector<HTMLElement>(".monPingRow") ?? el.querySelector<HTMLElement>(".monPingBlock");
      const measuredCol = colEl ? colEl.getBoundingClientRect().width : 0;
      const colWidth = measuredCol > 0 ? measuredCol : (sw - STRIP_COLUMN_GAP_PX) / 2;
      const next = computePingBarLayout(sw, colWidth, currentDpr());
      setLayout((cur) =>
        cur.slotCount === next.slotCount &&
        Math.abs(cur.columnWidth - next.columnWidth) < 0.05 &&
        cur.dpr === next.dpr
          ? cur
          : next,
      );
    };
    sync();
    const observer =
      typeof ResizeObserver !== "undefined"
        ? new ResizeObserver((entries) => {
            const w = entries[0]?.contentRect.width;
            sync(typeof w === "number" && w > 0 ? w : undefined);
          })
        : null;
    observer?.observe(el);
    const onResize = () => sync();
    window.addEventListener("resize", onResize);
    return () => {
      observer?.disconnect();
      window.removeEventListener("resize", onResize);
    };
  }, [stripRef, active]);

  return layout;
}

function pingBarLevel(color: string): "ok" | "warn" | "error" {
  if (color === "var(--noc-accent)") return "ok";
  if (color === "var(--noc-warn)") return "warn";
  return "error";
}

/**
 * Render the 24/30 ping slots as device-pixel-snapped SVG rects inside an exact
 * integer-width 1:1 SVG viewport so every bar has strictly identical physical pixel
 * width, height, and corner radius with crisp edges across all DPRs.
 */
function PingBarRowSvg({
  slots,
  columnWidth,
  dpr,
  side,
  rowIdx,
  baseline,
  hover,
  onHover,
  ariaLabel,
}: {
  slots: PingTimeSlot[];
  columnWidth: number;
  dpr: number;
  side: "latency" | "loss";
  rowIdx: number;
  baseline: number | null;
  hover: HoverTarget | null;
  onHover: (target: HoverTarget) => void;
  ariaLabel?: string;
}) {
  const count = slots.length;
  const safeDpr = Number.isFinite(dpr) && dpr > 0 ? dpr : 1;
  // Exact integer CSS width gives SVG a 1:1 identity transform (zero scale drift across bars).
  const width = Math.max(count * 2, Math.floor(columnWidth));
  const spanPhys = Math.round(width * safeDpr);
  // Keep physical gap tight (~0.75-1.15 CSS px) without letting bars touch (>= 1 physical px).
  const minGapPhys = Math.max(1, BAR_MIN_GAP_CSS * safeDpr);
  const barWPhys = Math.max(2, Math.floor((spanPhys - (count - 1) * minGapPhys) / count));
  const barHPhys = Math.max(1, Math.round(BAR_HEIGHT_PX * safeDpr));
  const rxPhys = Math.round(BAR_RADIUS_PX * safeDpr);
  const stepPhys = count > 1 ? (spanPhys - barWPhys) / (count - 1) : 0;

  const barWidth = barWPhys / safeDpr;
  const barHeight = barHPhys / safeDpr;
  const rxCss = rxPhys / safeDpr;

  return (
    <svg
      className="monPingBars"
      width={width}
      height={BAR_HEIGHT_PX}
      viewBox={`0 0 ${width} ${BAR_HEIGHT_PX}`}
      role={ariaLabel ? "img" : undefined}
      aria-label={ariaLabel}
    >
      {slots.map((slot, idx) => {
        const isHovered = hover?.rowIdx === rowIdx && hover?.slotIndex === idx;
        const isDimmed = hover !== null && hover.rowIdx === rowIdx && !isHovered;
        const x = Math.round(idx * stepPhys) / safeDpr;
        if (!slot.bucket) {
          return (
            <rect
              key={slot.minuteMs}
              className="monPingBar"
              x={x}
              y={0}
              width={barWidth}
              height={barHeight}
              rx={rxCss}
              ry={rxCss}
              data-state="empty"
              data-hovered={isHovered ? "true" : "false"}
              data-dimmed={isDimmed ? "true" : "false"}
              onMouseEnter={() => onHover({ side, rowIdx, slotIndex: idx })}
            >
              <title>{slotTooltipTitle(slot, baseline)}</title>
            </rect>
          );
        }
        const failed = slot.bucket.ms < 0;
        const color = failed
          ? "var(--mon-latency-critical)"
          : side === "latency"
            ? latencyHeatColor(slot.bucket.ms, baseline, slot.bucket.loss)
            : lossHeatColor(slot.bucket.loss);
        return (
          <rect
            key={slot.minuteMs}
            className="monPingBar"
            x={x}
            y={0}
            width={barWidth}
            height={barHeight}
            rx={rxCss}
            ry={rxCss}
            data-state={failed ? "failed" : "ok"}
            data-hovered={isHovered ? "true" : "false"}
            data-dimmed={isDimmed ? "true" : "false"}
            data-tone={pingTone(color)}
            data-level={pingBarLevel(color)}
            onMouseEnter={() => onHover({ side, rowIdx, slotIndex: idx })}
          >
            <title>{slotTooltipTitle(slot, baseline)}</title>
          </rect>
        );
      })}
    </svg>
  );
}

/** Several probe tasks: one row per task, latency on the left and loss on the right (both labeled). */
function MultiPingStrip({
  lines,
  generatedAt,
}: {
  lines: PublicPingLine[];
  generatedAt?: string;
}) {
  const stripRef = useRef<HTMLDivElement | null>(null);
  const { slotCount, columnWidth, dpr } = useResponsivePingLayout(stripRef);
  const [hover, setHover] = useState<HoverTarget | null>(null);

  const rows = useMemo(() => {
    let cardLatestMin: number | null = null;
    for (const line of lines) {
      const m = latestBucketMinuteMs(line.buckets);
      if (m !== null && (cardLatestMin === null || m > cardLatestMin)) {
        cardLatestMin = m;
      }
    }
    const sharedAnchor = resolvePingAnchorMinute(cardLatestMin, generatedAt);
    return lines.map((line) => {
      const slots = buildTimeAlignedSlots(line.buckets, slotCount, generatedAt, sharedAnchor);
      const latest = line.buckets.length > 0 ? line.buckets[line.buckets.length - 1] : undefined;
      const baseline = computeLatencyBaseline(line.buckets);
      return { name: line.name, slots, latest, baseline };
    });
  }, [lines, slotCount, generatedAt]);

  return (
    <div
      ref={stripRef}
      className="monPingStrip monPingStripMulti"
      onMouseLeave={() => setHover(null)}
    >
      {(["latency", "loss"] as const).map((side) => (
        <div className="monPingColumn" key={side} aria-label={side === "latency" ? "延迟" : "丢包"}>
          {rows.map((row, rowIdx) => {
            const latest = row.latest;
            const failed = !latest || latest.ms < 0;
            const valueText =
              side === "latency"
                ? !latest
                  ? "—"
                  : failed
                    ? "超时"
                    : `${Math.round(latest.ms)}`
                : !latest
                  ? "—"
                  : formatLossPercent(Math.max(0, Math.min(100, latest.loss)));
            const valueColor = !latest
              ? undefined
              : side === "latency"
                ? failed
                  ? "var(--mon-latency-critical)"
                  : latencyHeatColor(latest.ms, row.baseline, latest.loss)
                : lossHeatColor(Math.max(0, Math.min(100, latest.loss)));
            const activeTipSlot =
              hover && hover.side === side && hover.rowIdx === rowIdx
                ? row.slots[hover.slotIndex]
                : null;
            return (
              <div className="monPingRow" key={`${row.name}-${rowIdx}`} title={row.name}>
                {activeTipSlot && hover && (
                  <div
                    className="monPingTooltip monTabular"
                    role="status"
                    style={{
                      left: `clamp(min(50%, 74px), ${((hover.slotIndex + 0.5) / slotCount) * 100}%, max(50%, calc(100% - 74px)))`,
                    }}
                  >
                    <span>{slotTooltipText(activeTipSlot)}</span>
                    {row.baseline !== null && (
                      <span className="monPingTooltipBaseline">
                        基线 {Math.round(row.baseline)} ms
                      </span>
                    )}
                  </div>
                )}
                <div className="monPingRowHead" data-side={side}>
                  <span className="monPingName" title={row.name}>
                    {row.name}
                  </span>
                  <strong
                    className="monPingValue monTabular"
                    data-empty={!latest ? "true" : "false"}
                    style={valueColor ? { color: valueColor } : undefined}
                  >
                    {valueText}
                    {side === "latency" && latest && !failed && <small>ms</small>}
                  </strong>
                </div>
                <PingBarRowSvg
                  slots={row.slots}
                  columnWidth={columnWidth}
                  dpr={dpr}
                  side={side}
                  rowIdx={rowIdx}
                  baseline={row.baseline}
                  hover={hover}
                  onHover={setHover}
                />
              </div>
            );
          })}
        </div>
      ))}
    </div>
  );
}

export const PingHealthStrip = memo(function PingHealthStrip({
  buckets,
  lines,
  showPing,
  generatedAt,
}: {
  buckets?: PublicPingBucket[];
  lines?: PublicPingLine[];
  showPing?: boolean;
  generatedAt?: string;
}) {
  const stripRef = useRef<HTMLDivElement | null>(null);
  const isSingleStrip = Boolean(showPing && !(lines && lines.length > 1));
  const { slotCount, columnWidth, dpr } = useResponsivePingLayout(stripRef, isSingleStrip);
  const [hover, setHover] = useState<HoverTarget | null>(null);

  const model = useMemo(() => {
    const slots = buildTimeAlignedSlots(buckets, slotCount, generatedAt);
    const hasData = Boolean(buckets && buckets.length > 0);
    const latest = hasData && buckets ? buckets[buckets.length - 1] : undefined;
    const latestLoss = latest ? Math.max(0, Math.min(100, latest.loss)) : 0;
    const baseline = computeLatencyBaseline(buckets);
    return {
      slots,
      hasData,
      baseline,
      latencyText: !latest ? "—" : latest.ms >= 0 ? `${Math.round(latest.ms)} ms` : "超时",
      latencyColor: !latest
        ? undefined
        : latest.ms >= 0
          ? latencyHeatColor(latest.ms, baseline, latestLoss)
          : "var(--mon-latency-critical)",
      lossText: !latest ? "—" : formatLossPercent(latestLoss),
      lossColor: !latest ? undefined : lossHeatColor(latestLoss),
    };
  }, [buckets, slotCount, generatedAt]);

  if (!showPing) {
    return null;
  }

  if (lines && lines.length > 1) {
    return <MultiPingStrip lines={lines} generatedAt={generatedAt} />;
  }

  const renderTooltip = (side: "latency" | "loss") => {
    if (!hover || hover.side !== side) return null;
    const slot = model.slots[hover.slotIndex];
    if (!slot) return null;
    const left = `clamp(min(50%, 74px), ${((hover.slotIndex + 0.5) / slotCount) * 100}%, max(50%, calc(100% - 74px)))`;
    return (
      <div className="monPingTooltip monTabular" role="status" style={{ left }}>
        <span>{slotTooltipText(slot)}</span>
        {model.baseline !== null && (
          <span className="monPingTooltipBaseline">
            基线 {Math.round(model.baseline)} ms
          </span>
        )}
      </div>
    );
  };

  return (
    <div ref={stripRef} className="monPingStrip" onMouseLeave={() => setHover(null)}>
      <div className="monPingBlock">
        {renderTooltip("latency")}
        <div className="monPingHead">
          <span className="monPingLabel">
            <LatencyClockIcon />
            <span>延迟</span>
          </span>
          <strong
            className="monPingValue monTabular"
            data-empty={!model.hasData ? "true" : "false"}
            style={model.latencyColor ? { color: model.latencyColor } : undefined}
          >
            {model.latencyText}
          </strong>
        </div>
        <PingBarRowSvg
          slots={model.slots}
          columnWidth={columnWidth}
          dpr={dpr}
          side="latency"
          rowIdx={0}
          baseline={model.baseline}
          hover={hover}
          onHover={setHover}
          ariaLabel={`最近 ${slotCount} 分钟延迟`}
        />
      </div>

      <div className="monPingBlock">
        {renderTooltip("loss")}
        <div className="monPingHead">
          <span className="monPingLabel">
            <LossUnplugIcon />
            <span>丢包</span>
          </span>
          <strong
            className="monPingValue monTabular"
            data-empty={!model.hasData ? "true" : "false"}
            style={model.lossColor ? { color: model.lossColor } : undefined}
          >
            {model.lossText}
          </strong>
        </div>
        <PingBarRowSvg
          slots={model.slots}
          columnWidth={columnWidth}
          dpr={dpr}
          side="loss"
          rowIdx={0}
          baseline={model.baseline}
          hover={hover}
          onHover={setHover}
          ariaLabel={`最近 ${slotCount} 分钟丢包`}
        />
      </div>
    </div>
  );
});
