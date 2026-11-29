import { memo, useLayoutEffect, useRef } from "react";
import { formatBytes } from "../monitor/format";

export type NocStatusResources = {
  cpuPct: number;
  cpuCores: number;
  ramPct: number;
  ramUsed: number;
  ramTotal: number;
  diskPct: number;
  diskUsed: number;
  diskTotal: number;
};

function resourceToneClass(pct: number): string {
  if (pct > 95) return " is-error";
  if (pct > 80) return " is-warn";
  return "";
}

function buildResourceTooltip(r: NocStatusResources): string {
  const cpuText =
    r.cpuCores > 0
      ? `CPU 平均 ${r.cpuPct.toFixed(1)}%（${r.cpuCores} 核在线）`
      : `CPU 平均 ${r.cpuPct.toFixed(1)}%`;
  const ramText =
    r.ramTotal > 0
      ? `内存 ${formatBytes(r.ramUsed)} / ${formatBytes(r.ramTotal)}`
      : `内存 ${r.ramPct.toFixed(0)}%`;
  const diskText =
    r.diskTotal > 0
      ? `磁盘 ${formatBytes(r.diskUsed)} / ${formatBytes(r.diskTotal)}`
      : `磁盘 ${r.diskPct.toFixed(0)}%`;
  return `${cpuText} · ${ramText} · ${diskText}`;
}

export const NocStatusBar = memo(function NocStatusBar({
  continentSummary,
  resources,
  dataLatencySec,
  isStale,
  lastUpdatedText,
}: {
  continentSummary: string;
  resources?: NocStatusResources;
  dataLatencySec: number;
  isStale: boolean;
  lastUpdatedText: string;
}) {
  const barRef = useRef<HTMLElement>(null);
  const hasResources = Boolean(resources);

  useLayoutEffect(() => {
    const bar = barRef.current;
    if (!bar) return;

    const syncOverflow = () => {
      if (window.innerWidth < 780) {
        bar.dataset.overflowStage = "0";
        return;
      }
      bar.dataset.overflowStage = "0";
      if (bar.scrollWidth > bar.clientWidth + 1) {
        bar.dataset.overflowStage = "1";
        if (bar.scrollWidth > bar.clientWidth + 1) {
          bar.dataset.overflowStage = "2";
        }
      }
    };

    syncOverflow();
    if (typeof ResizeObserver === "undefined") {
      window.addEventListener("resize", syncOverflow);
      return () => window.removeEventListener("resize", syncOverflow);
    }
    const observer = new ResizeObserver(syncOverflow);
    observer.observe(bar);
    return () => observer.disconnect();
  }, [continentSummary, hasResources, dataLatencySec, lastUpdatedText]);

  const resourcesTitle = resources ? buildResourceTooltip(resources) : undefined;

  return (
    <footer
      ref={barRef}
      className="nocStatusBar monTabular"
      data-overflow-stage="0"
      data-has-resources={hasResources ? "true" : "false"}
      aria-label="大屏遥测状态栏"
    >
      <div className="nocStatusBarLeft">
        <span className="nocStatusItem is-continents">{continentSummary}</span>
        {resources && (
          <span className="nocStatusItem is-resources" title={resourcesTitle}>
            <span>
              CPU{" "}
              <span className={`nocStatusResVal${resourceToneClass(resources.cpuPct)}`}>
                {resources.cpuPct.toFixed(1)}%
              </span>
              {" · 内存 "}
              <span className={`nocStatusResVal${resourceToneClass(resources.ramPct)}`}>
                {resources.ramPct.toFixed(0)}%
              </span>
              {" · 磁盘 "}
              <span className={`nocStatusResVal${resourceToneClass(resources.diskPct)}`}>
                {resources.diskPct.toFixed(0)}%
              </span>
            </span>
          </span>
        )}
        <span className={`nocStatusItem is-latency${isStale ? " is-stale" : ""}`}>
          数据延迟 {dataLatencySec.toFixed(1)}s
        </span>
        <span className="nocStatusItem is-updated">最后更新 {lastUpdatedText}</span>
      </div>
      <span className="nocStatusItem is-sanitized">公开脱敏视图</span>
    </footer>
  );
});
