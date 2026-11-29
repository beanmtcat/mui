import { memo, useMemo } from "react";
import { formatBytes } from "../monitor/format";
import { clamp, nocThresholdColor } from "../monitor/monitorTone";
import type { PublicServerItem } from "../monitor/publicCard";
import { medianLatestPingMs, summarizeCockpitResources } from "./cockpitMath";
import { NocKpiStrip, type NocKpiSlot } from "./NocKpiStrip";

export const StatusCockpit = memo(function StatusCockpit({
  servers,
  showTraffic,
  upHistory,
  downHistory,
}: {
  servers: PublicServerItem[];
  showTraffic: boolean;
  upHistory: number[];
  downHistory: number[];
}) {
  const summary = useMemo(
    () => summarizeCockpitResources(servers, showTraffic),
    [servers, showTraffic],
  );

  const medianLatencyMs = useMemo(() => medianLatestPingMs(servers), [servers]);
  const trafficSlot: NocKpiSlot =
    showTraffic && summary.hasTrafficTotals
      ? {
          label: "累计 出站/入站",
          tone: "sub",
          value: (
            <>
              {formatBytes(summary.totalUp)}
              <span className="nocKpiStripDenom"> / {formatBytes(summary.totalDown)}</span>
            </>
          ),
        }
      : {
          label: "离线节点",
          tone: summary.offlineNodes > 0 ? "warn" : "muted",
          value: summary.offlineNodes,
        };
  const cpuPct = clamp(summary.cpuPct, 0, 100);
  const ramPct = summary.ramTotal > 0 ? clamp((summary.ramUsed / summary.ramTotal) * 100, 0, 100) : 0;
  const diskPct =
    summary.diskTotal > 0 ? clamp((summary.diskUsed / summary.diskTotal) * 100, 0, 100) : 0;

  const cpuColor = nocThresholdColor(cpuPct);
  const ramColor = nocThresholdColor(ramPct);
  const diskColor = nocThresholdColor(diskPct);

  return (
    <section className="nocCardsKpi" aria-label="实时总览仪表条">
      <NocKpiStrip
        online={summary.onlineNodes}
        total={summary.totalNodes}
        upBps={summary.netUp}
        downBps={summary.netDown}
        upHistory={upHistory}
        downHistory={downHistory}
        medianLatencyMs={medianLatencyMs}
        slot={trafficSlot}
      />
      <div className="nocCardsKpiResBand">
        <div className="nocCardsKpiInner">
          {/* Row 2: Global resource averages (2px continuous thin bars + monospace readouts) */}
          <div className="nocCardsKpiRow2 monTabular">
            <div
              className="nocResItem"
              title={summary.cpuCores > 0 ? `${summary.cpuCores} 核在线均值` : "在线节点 CPU 均值"}
            >
              <span className="nocResLabel">CPU</span>
              <div className="nocResTrack" aria-hidden="true">
                <span
                  className="nocResFill"
                  style={{ width: `${cpuPct.toFixed(1)}%`, background: cpuColor }}
                />
              </div>
              <strong className="nocResVal">{cpuPct.toFixed(1)}%</strong>
            </div>

            <div
              className="nocResItem"
              title={
                summary.ramTotal > 0
                  ? `${formatBytes(summary.ramUsed)} / ${formatBytes(summary.ramTotal)}`
                  : "在线节点内存均值"
              }
            >
              <span className="nocResLabel">内存</span>
              <div className="nocResTrack" aria-hidden="true">
                <span
                  className="nocResFill"
                  style={{ width: `${ramPct.toFixed(1)}%`, background: ramColor }}
                />
              </div>
              <strong className="nocResVal">{ramPct.toFixed(0)}%</strong>
            </div>

            <div
              className="nocResItem"
              title={
                summary.diskTotal > 0
                  ? `${formatBytes(summary.diskUsed)} / ${formatBytes(summary.diskTotal)}`
                  : "在线节点磁盘均值"
              }
            >
              <span className="nocResLabel">磁盘</span>
              <div className="nocResTrack" aria-hidden="true">
                <span
                  className="nocResFill"
                  style={{ width: `${diskPct.toFixed(1)}%`, background: diskColor }}
                />
              </div>
              <strong className="nocResVal">{diskPct.toFixed(0)}%</strong>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
});
