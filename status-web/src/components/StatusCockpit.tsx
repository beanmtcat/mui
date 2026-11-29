import { memo, useMemo } from "react";
import { formatBytes } from "../monitor/format";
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
    </section>
  );
});
