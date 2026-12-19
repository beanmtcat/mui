import { useCallback, useMemo, useState, type CSSProperties, type ReactNode, type RefObject } from "react";
import type { PublicStatusBackground } from "../monitor/publicCard";
import type { StatusTheme } from "../theme";
import { NocStatusBar, type NocStatusResources } from "./NocStatusBar";
import { NocTopBar } from "./NocTopBar";
import { StatusBackgroundLayer } from "./StatusBackgroundLayer";
import { SnowCanvas } from "../festive/SnowCanvas";
import { detectFestiveSeason, readFestiveDismissed, writeFestiveDismissed } from "../festive/season";

export function StatusShell({
  shellRef,
  title,
  description,
  theme,
  viewMode,
  isImmersive,
  hasAlert,
  nowMs,
  isStale,
  heartbeatFlash,
  topologyEnabled,
  continentSummary,
  resources,
  dataLatencySec,
  lastUpdatedText,
  onSwitchView,
  onToggleTheme,
  disconnected,
  hasData,
  background,
  children,
}: {
  shellRef: RefObject<HTMLDivElement | null>;
  title: string;
  description?: string;
  theme: StatusTheme;
  viewMode: "cards" | "topology";
  isImmersive: boolean;
  hasAlert: boolean;
  nowMs: number;
  isStale: boolean;
  heartbeatFlash: boolean;
  topologyEnabled: boolean;
  continentSummary: string;
  resources?: NocStatusResources;
  dataLatencySec: number;
  lastUpdatedText: string;
  onSwitchView: (next: "cards" | "topology") => void;
  onToggleTheme: () => void;
  disconnected: boolean;
  hasData: boolean;
  background?: PublicStatusBackground;
  children: ReactNode;
}) {
  const [bgActive, setBgActive] = useState(false);

  // Re-evaluated once per local day; nowMs ticks every second.
  const dayKey = new Date(nowMs).toDateString();
  const festiveSeason = useMemo(() => detectFestiveSeason(new Date(dayKey)), [dayKey]);
  const [festiveDismissed, setFestiveDismissed] = useState(() =>
    festiveSeason ? readFestiveDismissed(festiveSeason, new Date()) : false,
  );
  const festiveOn = Boolean(festiveSeason) && !festiveDismissed;
  const toggleFestive = useCallback(() => {
    if (!festiveSeason) return;
    setFestiveDismissed((prev) => {
      writeFestiveDismissed(festiveSeason, new Date(), !prev);
      return !prev;
    });
  }, [festiveSeason]);

  const isTopology = viewMode === "topology";
  const hasBgVersion = !isTopology && Boolean(background?.version?.trim());
  const isBgActive = hasBgVersion && bgActive;
  const rawOpacity = background?.cardOpacity ?? 100;
  const clampedOpacity = Math.min(
    100,
    Math.max(40, Math.round(Number.isFinite(rawOpacity) ? rawOpacity : 100)),
  );
  const rawBlur = background?.blur ?? 0;
  const clampedBlur = Math.min(
    20,
    Math.max(0, Math.round(Number.isFinite(rawBlur) ? rawBlur : 0)),
  );
  const isTranslucent = isBgActive && clampedOpacity < 100;
  const surfaceAlpha = Math.min(96, clampedOpacity + 8);
  const bgScale = clampedBlur > 0 ? (1 + clampedBlur * 0.006).toFixed(3) : "1";
  const cardBlur = clampedBlur > 0 ? clampedBlur : 12;

  const pageStyle: CSSProperties | undefined = isBgActive
    ? ({
        "--status-card-alpha": `${clampedOpacity}%`,
        "--status-surface-alpha": `${surfaceAlpha}%`,
        "--status-bg-blur": `${clampedBlur}px`,
        "--status-card-blur": `${cardBlur}px`,
        "--status-bg-scale": bgScale,
      } as CSSProperties)
    : undefined;

  return (
    <div
      className="statusPage monScope"
      data-view={viewMode}
      data-has-bg={isBgActive ? "true" : undefined}
      data-translucent={isTranslucent ? "true" : undefined}
      data-festive={festiveOn ? festiveSeason ?? undefined : undefined}
      style={pageStyle}
    >
      {!isTopology && <StatusBackgroundLayer background={background} onActiveChange={setBgActive} />}
      {festiveOn && (
        // Lighter snowfall over the topology so it doesn't fight the arcs.
        <SnowCanvas theme={theme} density={isTopology ? 0.5 : 1} opacity={isTopology ? 0.55 : 1} />
      )}

      <div ref={shellRef} className={`statusShell${isImmersive ? " is-immersive" : ""}`}>
        <NocTopBar
          title={title}
          description={description}
          hasAlert={hasAlert}
          nowMs={nowMs}
          isStale={isStale}
          heartbeatFlash={heartbeatFlash}
          topologyEnabled={topologyEnabled}
          activeView={viewMode}
          theme={theme}
          onSwitchView={onSwitchView}
          onToggleTheme={onToggleTheme}
          festiveAvailable={Boolean(festiveSeason)}
          festiveOn={festiveOn}
          onToggleFestive={toggleFestive}
        />

        <main className="nocMain">
          {disconnected && !isTopology && (
            <div className="statusBanner" role="alert">
              <strong>连接中断</strong>
              <span>
                {hasData
                  ? "暂时无法刷新最新状态，当前展示上一份数据。"
                  : "暂时无法连接状态服务，正在自动重试…"}
              </span>
            </div>
          )}
          {children}
        </main>

        <NocStatusBar
          continentSummary={continentSummary}
          resources={resources}
          dataLatencySec={dataLatencySec}
          isStale={isStale}
          lastUpdatedText={lastUpdatedText}
        />
      </div>
    </div>
  );
}
