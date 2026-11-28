import type { PublicServerItem } from "../monitor/publicCard";

export type TopologyArcStatus = "normal" | "degraded" | "down";

export type PublicTopologyArc = {
  id: string;
  from: string;
  to: string;
  status: TopologyArcStatus;
  flowBps: number;
  upBps?: number;
  downBps?: number;
  latencyMs?: number;
};

export type PublicTopologyResponse = {
  generatedAt: string;
  showLatency: boolean;
  arcs: PublicTopologyArc[];
};

export type ResolvedTopologyArc = PublicTopologyArc & {
  fromServer: PublicServerItem;
  toServer: PublicServerItem;
  startLat: number;
  startLng: number;
  endLat: number;
  endLng: number;
  intensity: number; // 0..1 logarithmic total flow weight (for rail thickness)
  hasDirectional: boolean;
  effectiveUpBps: number;
  effectiveDownBps: number;
  upIntensity: number; // 0..1 logarithmic weight for outbound (from -> to) lane
  downIntensity: number; // 0..1 logarithmic weight for return (to -> from) lane
  archScale: number; // parallel arch height multiplier for nearby endpoint bundles
};

export function formatSpeedParts(bps: number | undefined): { value: string; unit: string } {
  if (bps === undefined || !Number.isFinite(bps) || bps <= 0) {
    return { value: "0", unit: "B/s" };
  }
  const units = ["B/s", "KB/s", "MB/s", "GB/s"];
  let val = bps;
  let i = 0;
  while (val >= 1024 && i < units.length - 1) {
    val /= 1024;
    i += 1;
  }
  return { value: val.toFixed(i === 0 ? 0 : 1), unit: units[i] };
}

export function formatSpeedBps(bps: number | undefined): string {
  const parts = formatSpeedParts(bps);
  return `${parts.value} ${parts.unit}`;
}

export function arcStatusLabel(status: TopologyArcStatus): string {
  if (status === "down") return "故障";
  if (status === "degraded") return "波动";
  return "流畅";
}
