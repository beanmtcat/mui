import type { PublicServerItem } from "../monitor/publicCard";
import { clamp } from "../monitor/monitorTone";

export type CockpitSummary = {
  totalNodes: number;
  onlineNodes: number;
  offlineNodes: number;
  netUp: number;
  netDown: number;
  totalUp: number;
  totalDown: number;
  hasTrafficTotals: boolean;
  hasOnlineSamples: boolean;
  cpuPct: number;
  cpuCores: number;
  ramUsed: number;
  ramTotal: number;
  diskUsed: number;
  diskTotal: number;
};

function finitePositive(n: number | undefined): number {
  return n !== undefined && Number.isFinite(n) && n > 0 ? n : 0;
}

export function summarizeCockpitResources(
  servers: PublicServerItem[],
  showTraffic: boolean,
): CockpitSummary {
  let onlineNodes = 0;
  let netUp = 0;
  let netDown = 0;
  let totalUp = 0;
  let totalDown = 0;
  let hasTrafficTotals = false;
  let cpuSum = 0;
  let cpuSamples = 0;
  let cpuCores = 0;
  let ramUsed = 0;
  let ramTotal = 0;
  let diskUsed = 0;
  let diskTotal = 0;

  for (const srv of servers) {
    const s = srv.sample;
    if (showTraffic && s && s.netTotalUp !== undefined && s.netTotalDown !== undefined) {
      totalUp += finitePositive(s.netTotalUp);
      totalDown += finitePositive(s.netTotalDown);
      hasTrafficTotals = true;
    }

    if (!srv.online) continue;
    onlineNodes += 1;
    cpuCores += finitePositive(srv.cpuCores);

    if (s) {
      netUp += finitePositive(s.netUp);
      netDown += finitePositive(s.netDown);
      cpuSum += clamp(s.cpu, 0, 100);
      cpuSamples += 1;
    }

    const rTotal = finitePositive(s?.ramTotal) || finitePositive(srv.memTotal);
    if (rTotal > 0) {
      ramTotal += rTotal;
      ramUsed += Math.min(rTotal, finitePositive(s?.ramUsed));
    }

    const dTotal = finitePositive(s?.diskTotal) || finitePositive(srv.diskTotal);
    if (dTotal > 0) {
      diskTotal += dTotal;
      diskUsed += Math.min(dTotal, finitePositive(s?.diskUsed));
    }
  }

  return {
    totalNodes: servers.length,
    onlineNodes,
    offlineNodes: Math.max(0, servers.length - onlineNodes),
    netUp,
    netDown,
    totalUp,
    totalDown,
    hasTrafficTotals,
    hasOnlineSamples: cpuSamples > 0,
    cpuPct: cpuSamples > 0 ? cpuSum / cpuSamples : 0,
    cpuCores,
    ramUsed,
    ramTotal,
    diskUsed,
    diskTotal,
  };
}

/**
 * Median of each online server's most recent successful ping (all probe lines), in ms.
 * Shared by the Cards and Topology KPI strips so both pages show the same number.
 */
export function medianLatestPingMs(servers: PublicServerItem[]): number | null {
  const values: number[] = [];
  const pushLatest = (buckets: { ms: number }[] | undefined) => {
    if (!buckets) return;
    for (let i = buckets.length - 1; i >= 0; i--) {
      const ms = buckets[i].ms;
      if (Number.isFinite(ms) && ms >= 0) {
        values.push(ms);
        return;
      }
    }
  };
  for (const srv of servers) {
    if (!srv.online) continue;
    if (srv.pingLines && srv.pingLines.length > 0) {
      for (const line of srv.pingLines) pushLatest(line.buckets);
    } else {
      pushLatest(srv.ping);
    }
  }
  if (values.length === 0) return null;
  values.sort((a, b) => a - b);
  const mid = values.length >> 1;
  return values.length % 2 === 1 ? values[mid] : (values[mid - 1] + values[mid]) / 2;
}
