import { memo } from "react";

export const NocStatusBar = memo(function NocStatusBar({
  continentSummary,
  dataLatencySec,
  isStale,
  lastUpdatedText,
}: {
  continentSummary: string;
  dataLatencySec: number;
  isStale: boolean;
  lastUpdatedText: string;
}) {
  return (
    <footer className="nocStatusBar monTabular" aria-label="大屏遥测状态栏">
      <div className="nocStatusBarLeft">
        <span className="nocStatusItem is-continents">{continentSummary}</span>
        <span className={`nocStatusItem is-latency${isStale ? " is-stale" : ""}`}>
          数据延迟 {dataLatencySec.toFixed(1)}s
        </span>
        <span className="nocStatusItem is-updated">最后更新 {lastUpdatedText}</span>
      </div>
      <span className="nocStatusItem is-sanitized">公开脱敏视图</span>
    </footer>
  );
});
