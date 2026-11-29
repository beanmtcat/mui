import { arcStatusLabel, formatSpeedBps, type ResolvedTopologyArc } from "./types";

function escapeHtml(text: string): string {
  return text
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

/** Unified 3-line HTML tooltip for globe.gl arc hover */
export function buildArcHoverHtml(arc: ResolvedTopologyArc, showLatency: boolean): string {
  const title = `${arc.fromServer.name} → ${arc.toServer.name}`;
  const upText = `↑ 去程 ${formatSpeedBps(arc.effectiveUpBps)}`;
  const downHtml = arc.hasDirectional
    ? `<span class="topoArcRate is-down">↓ 回程 ${escapeHtml(formatSpeedBps(arc.effectiveDownBps))}</span>`
    : "";
  const statusText = arcStatusLabel(arc.status);
  const latHtml =
    showLatency && typeof arc.latencyMs === "number"
      ? `<span class="topoArcLat"> · ${Math.round(arc.latencyMs)} ms</span>`
      : "";

  return [
    `<div class="topoGlobeTip topoArcTipContent">`,
    `<div class="topoArcTipTitle">${escapeHtml(title)}</div>`,
    `<div class="topoArcTipRates monTabular"><span class="topoArcRate is-up">${escapeHtml(upText)}</span>${downHtml}</div>`,
    `<div class="topoArcTipStatus monTabular"><span class="topoArcState is-${arc.status}">${escapeHtml(statusText)}</span>${latHtml}</div>`,
    `</div>`,
  ].join("");
}

/** Unified 3-line React card for 2D hover tooltip and 3D/2D pinned arc channel cards */
export function ArcChannelCard({
  arc,
  showLatency,
  pinned = false,
  onClose,
}: {
  arc: ResolvedTopologyArc;
  showLatency: boolean;
  pinned?: boolean;
  onClose?: () => void;
}) {
  const title = `${arc.fromServer.name} → ${arc.toServer.name}`;
  const statusText = arcStatusLabel(arc.status);
  const latencyText =
    showLatency && typeof arc.latencyMs === "number" ? ` · ${Math.round(arc.latencyMs)} ms` : "";

  return (
    <div
      className={pinned ? "topoArcCard topoArcTipContent" : "topoArcTipContent"}
      role={pinned ? "dialog" : undefined}
      aria-label={pinned ? `通道详情 ${title}` : undefined}
      onPointerDown={pinned ? (ev) => ev.stopPropagation() : undefined}
      onClick={pinned ? (ev) => ev.stopPropagation() : undefined}
    >
      <div className="topoArcTipHead">
        <div className="topoArcTipTitle">{title}</div>
        {pinned && onClose && (
          <button
            type="button"
            className="topoArcCardClose"
            onClick={(ev) => {
              ev.stopPropagation();
              onClose();
            }}
            aria-label="关闭通道提示"
            title="关闭 (ESC)"
          >
            ×
          </button>
        )}
      </div>

      <div className="topoArcTipRates monTabular">
        <span className="topoArcRate is-up">↑ 去程 {formatSpeedBps(arc.effectiveUpBps)}</span>
        {arc.hasDirectional && (
          <span className="topoArcRate is-down">↓ 回程 {formatSpeedBps(arc.effectiveDownBps)}</span>
        )}
      </div>

      <div className="topoArcTipStatus monTabular">
        <span className={`topoArcState is-${arc.status}`}>{statusText}</span>
        {latencyText && <span className="topoArcLat">{latencyText}</span>}
      </div>
    </div>
  );
}
