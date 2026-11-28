import { memo, type ReactNode } from "react";
import { formatSpeedParts } from "../topology/types";
import { KpiSparkline } from "./KpiSparkline";
import "../styles/noc-kpi.css";

export type NocKpiSlot = {
  label: string;
  value: ReactNode;
  tone?: "warn" | "muted" | "sub";
  title?: string;
};

/**
 * Shared first KPI row for the Cards and Topology views. Both pages render the same five cells
 * with the same widths, so switching views never shifts the strip; only the fifth slot's content
 * and the optional trailing controls differ.
 */
export const NocKpiStrip = memo(function NocKpiStrip({
  online,
  total,
  upBps,
  downBps,
  upHistory,
  downHistory,
  medianLatencyMs,
  slot,
  trailing,
}: {
  online: number;
  total: number;
  upBps: number;
  downBps: number;
  upHistory: number[];
  downHistory: number[];
  medianLatencyMs: number | null;
  slot: NocKpiSlot;
  trailing?: ReactNode;
}) {
  const up = formatSpeedParts(upBps);
  const down = formatSpeedParts(downBps);
  return (
    <div className="nocKpiStrip">
      <div className="nocKpiCells monTabular">
        <div className="nocKpiStripCell">
          <span className="nocKpiStripLabel">在线节点</span>
          <strong className="nocKpiStripValue">
            {online}
            <span className="nocKpiStripDenom">/{total}</span>
          </strong>
        </div>

        <div className="nocKpiStripCell is-wide">
          <div className="nocKpiStripMetric">
            <span className="nocKpiStripLabel">去程 ↑</span>
            <strong className="nocKpiStripValue is-up">
              {up.value}
              <span className="nocKpiStripUnit">{up.unit}</span>
            </strong>
          </div>
          <KpiSparkline values={upHistory} tone="up" />
        </div>

        <div className="nocKpiStripCell is-wide">
          <div className="nocKpiStripMetric">
            <span className="nocKpiStripLabel">回程 ↓</span>
            <strong className="nocKpiStripValue is-down">
              {down.value}
              <span className="nocKpiStripUnit">{down.unit}</span>
            </strong>
          </div>
          <KpiSparkline values={downHistory} tone="down" />
        </div>

        <div className="nocKpiStripCell is-extra">
          <span className="nocKpiStripLabel">延迟中位数</span>
          <strong className="nocKpiStripValue is-sub">
            {medianLatencyMs !== null ? (
              <>
                {Math.round(medianLatencyMs)}
                <span className="nocKpiStripUnit">ms</span>
              </>
            ) : (
              "—"
            )}
          </strong>
        </div>

        <div className="nocKpiStripCell is-extra" title={slot.title}>
          <span className="nocKpiStripLabel">{slot.label}</span>
          <strong className={`nocKpiStripValue${slot.tone ? ` is-${slot.tone}` : ""}`}>{slot.value}</strong>
        </div>
      </div>
      {trailing}
    </div>
  );
});
