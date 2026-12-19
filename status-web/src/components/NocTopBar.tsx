import { memo } from "react";
import type { StatusTheme } from "../theme";
import { ChristmasTreeIcon, SnowflakeIcon } from "../festive/FestiveIcons";
import { MoonIcon, SunIcon } from "./ThemeIcons";

function formatUtcClock(nowMs: number): string {
  return `UTC ${new Date(nowMs).toISOString().slice(11, 19)}`;
}

export const NocTopBar = memo(function NocTopBar({
  title,
  description,
  hasAlert,
  nowMs,
  isStale,
  heartbeatFlash,
  topologyEnabled,
  activeView,
  theme,
  onSwitchView,
  onToggleTheme,
  festiveAvailable = false,
  festiveOn = false,
  onToggleFestive,
}: {
  title: string;
  description?: string;
  hasAlert: boolean;
  nowMs: number;
  isStale: boolean;
  heartbeatFlash: boolean;
  topologyEnabled: boolean;
  activeView: "cards" | "topology";
  theme: StatusTheme;
  onSwitchView: (next: "cards" | "topology") => void;
  onToggleTheme: () => void;
  festiveAvailable?: boolean;
  festiveOn?: boolean;
  onToggleFestive?: () => void;
}) {
  const cleanDesc = description?.trim() || "";

  return (
    <header className="nocTopBar">
      <div className="nocTopBarLeft">
        <span
          className={`nocStatusDot${hasAlert ? " is-warn" : " is-ok"}`}
          title={hasAlert ? "存在离线节点或故障通道" : "全部节点在线"}
          aria-hidden="true"
        />
        {festiveOn && <ChristmasTreeIcon />}
        <h1 className="nocTopBarTitle">{title || "MUI 网络状态"}</h1>
        {cleanDesc && (
          <span className="nocTopBarDesc" title={cleanDesc}>
            {cleanDesc}
          </span>
        )}
        <span className="nocTopBarSub">GLOBAL NETWORK · LIVE</span>
      </div>

      <div className="nocTopBarRight">
        <span className="nocUtcClock monTabular">{formatUtcClock(nowMs)}</span>
        <span
          className={`nocHeartbeat monTabular${isStale ? " is-stale" : ""}${heartbeatFlash ? " is-flash" : ""}`}
          title={isStale ? "数据超过 15 秒未更新" : "每 5 秒自动轮询更新"}
        >
          <i className="nocHeartbeatDot" aria-hidden="true" />
          <span>{isStale ? "延迟" : "5s"}</span>
        </span>

        {topologyEnabled && (
          <div className="nocViewSwitch" role="tablist" aria-label="公开状态页视图切换">
            <button
              type="button"
              role="tab"
              aria-selected={activeView === "cards"}
              className={activeView === "cards" ? "is-active" : ""}
              onClick={() => onSwitchView("cards")}
            >
              状态卡片
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeView === "topology"}
              className={activeView === "topology" ? "is-active" : ""}
              onClick={() => onSwitchView("topology")}
            >
              流光拓扑
            </button>
          </div>
        )}

        {festiveAvailable && onToggleFestive && (
          <button
            type="button"
            className="nocIconBtn festiveToggle"
            onClick={onToggleFestive}
            aria-pressed={festiveOn}
            aria-label={festiveOn ? "关闭节日装饰" : "开启节日装饰"}
            title={festiveOn ? "关闭节日装饰" : "开启节日装饰"}
          >
            <SnowflakeIcon />
          </button>
        )}

        <button
          type="button"
          className="nocIconBtn"
          onClick={onToggleTheme}
          aria-label={theme === "dark" ? "切换为浅色外观" : "切换为深色外观"}
          title={theme === "dark" ? "切换为浅色外观" : "切换为深色外观"}
        >
          {theme === "dark" ? <SunIcon /> : <MoonIcon />}
        </button>
      </div>
    </header>
  );
});
