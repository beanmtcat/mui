import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { MoonIcon, SunIcon } from "../components/ThemeIcons";
import { usePublicTopology } from "../hooks/usePublicTopology";
import { countryFlag, formatBytes } from "../monitor/format";
import type { PublicServerItem } from "../monitor/publicCard";
import type { StatusTheme } from "../theme";
import { Flat2DMap } from "./Flat2DMap";
import { Globe3DCanvas, type GeoPoint, type TopologyMapHandle } from "./Globe3DCanvas";
import {
  buildLocationClusters,
  resolvePublicServerPlace,
  smallestArcCenterLon,
  summarizeOnlineContinents,
  type LocationCluster,
} from "./geo";
import {
  arcStatusLabel,
  formatSpeedBps,
  formatSpeedParts,
  type ResolvedTopologyArc,
  type TopologyArcStatus,
} from "./types";
import "../styles/topology.css";

type MapMode = "globe" | "flat";

type TickerEvent = {
  id: string;
  at: string;
  tone: "normal" | "degraded" | "down" | "info";
  text: string;
  metric?: string;
};

type TopologyBigScreenProps = {
  title: string;
  servers: PublicServerItem[];
  showTraffic: boolean;
  showLatencySetting: boolean;
  theme: StatusTheme;
  disconnected: boolean;
  statusGeneratedAt?: string;
  onToggleTheme: () => void;
  onOpenServerHistory: (serverId: string) => void;
  onSwitchToCards: () => void;
};

const MAX_SPARKLINE_POINTS = 60;
const STALE_THRESHOLD_SEC = 15;

function formatLocalClock(date = new Date()): string {
  return date.toTimeString().slice(0, 8);
}

function formatUtcClock(nowMs: number): string {
  return `UTC ${new Date(nowMs).toISOString().slice(11, 19)}`;
}

function formatCoord(lat: number, lng: number): string {
  const latStr = `${Math.abs(Math.round(lat))}°${lat >= 0 ? "N" : "S"}`;
  const lngStr = `${Math.abs(Math.round(lng))}°${lng >= 0 ? "E" : "W"}`;
  return `${lngStr} · ${latStr}`;
}

function KpiSparkline({ values, tone }: { values: number[]; tone: "up" | "down" }) {
  if (values.length < 2) return null;
  const width = 110;
  const height = 22;
  const padY = 2.5;
  let min = values[0];
  let max = values[0];
  for (let i = 1; i < values.length; i++) {
    if (values[i] < min) min = values[i];
    if (values[i] > max) max = values[i];
  }
  const span = max - min;
  const usableH = height - padY * 2;
  const stepX = width / (values.length - 1);
  let d = "";
  for (let i = 0; i < values.length; i++) {
    const x = i * stepX;
    const norm = span > 0 ? (values[i] - min) / span : 0.5;
    const y = height - padY - norm * usableH;
    d += `${i === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`;
  }
  return (
    <svg
      className={`topoSparkline is-${tone}`}
      width={width}
      height={height}
      viewBox={`0 0 ${width} ${height}`}
      aria-hidden="true"
    >
      <path d={d} fill="none" strokeWidth="1.2" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

export default function TopologyBigScreen({
  title,
  servers,
  showTraffic,
  showLatencySetting,
  theme,
  disconnected,
  statusGeneratedAt,
  onToggleTheme,
  onOpenServerHistory,
  onSwitchToCards,
}: TopologyBigScreenProps) {
  const { topology, lastFetchedAt, fetchSeq } = usePublicTopology(true);
  const stageRef = useRef<HTMLElement | null>(null);
  const mapRef = useRef<TopologyMapHandle | null>(null);

  const [mode, setMode] = useState<MapMode>("globe");
  const [webglFallback, setWebglFallback] = useState(false);
  const [autoSpin, setAutoSpin] = useState(true);
  const [activeOnly, setActiveOnly] = useState(false);
  const [immersive, setImmersive] = useState(false);
  const [selectedServerId, setSelectedServerId] = useState("");
  const [povCoord, setPovCoord] = useState<GeoPoint>({ lat: 24, lng: 120 });
  const [ticker, setTicker] = useState<TickerEvent[]>([]);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [heartbeatFlash, setHeartbeatFlash] = useState(false);
  const [upHistory, setUpHistory] = useState<number[]>([]);
  const [downHistory, setDownHistory] = useState<number[]>([]);

  const prevArcStatusesRef = useRef<Map<string, TopologyArcStatus>>(new Map());
  const tickerBootedRef = useRef(false);

  const serverMap = useMemo(() => new Map(servers.map((s) => [s.id, s])), [servers]);

  const places = useMemo(() => {
    const map = new Map<string, ReturnType<typeof resolvePublicServerPlace>>();
    for (const s of servers) {
      map.set(s.id, resolvePublicServerPlace(s));
    }
    return map;
  }, [servers]);

  const clusters = useMemo(() => buildLocationClusters(servers, places), [servers, places]);

  const defaultCenter = useMemo<GeoPoint>(() => {
    if (clusters.length === 0) return { lat: 24, lng: 120 };
    const lons = clusters.map((c) => c.lon);
    const lats = clusters.map((c) => c.lat);
    const lng = smallestArcCenterLon(lons);
    const lat = Math.max(-45, Math.min(55, lats.reduce((a, b) => a + b, 0) / lats.length));
    return { lat, lng };
  }, [clusters]);

  const allResolvedArcs = useMemo<ResolvedTopologyArc[]>(() => {
    const rawArcs = topology?.arcs ?? [];
    let maxFlow = 1e5;
    let maxDir = 1e5;
    for (const a of rawArcs) {
      if (a.flowBps > maxFlow) maxFlow = a.flowBps;
      const hasDir = typeof a.upBps === "number" && typeof a.downBps === "number";
      const u = hasDir ? Math.max(0, a.upBps!) : Math.max(0, a.flowBps);
      const d = hasDir ? Math.max(0, a.downBps!) : 0;
      if (u > maxDir) maxDir = u;
      if (d > maxDir) maxDir = d;
    }
    const logMax = Math.log10(1 + maxFlow / 1e4);
    const logMaxDir = Math.log10(1 + maxDir / 1e4);

    const resolved: ResolvedTopologyArc[] = [];
    for (const arc of rawArcs) {
      const fromServer = serverMap.get(arc.from);
      const toServer = serverMap.get(arc.to);
      const fromPlace = places.get(arc.from);
      const toPlace = places.get(arc.to);
      if (!fromServer || !toServer || !fromPlace || !toPlace) continue;
      if (fromPlace.point[0] === toPlace.point[0] && fromPlace.point[1] === toPlace.point[1]) continue;

      const hasDirectional = typeof arc.upBps === "number" && typeof arc.downBps === "number";
      const effectiveUpBps = hasDirectional ? Math.max(0, arc.upBps!) : Math.max(0, arc.flowBps);
      const effectiveDownBps = hasDirectional ? Math.max(0, arc.downBps!) : 0;

      const intensity =
        arc.flowBps > 0 && logMax > 0
          ? Math.min(1, Math.max(0.08, Math.log10(1 + arc.flowBps / 1e4) / logMax))
          : 0;
      const upIntensity =
        effectiveUpBps > 0 && logMaxDir > 0
          ? Math.min(1, Math.max(0.08, Math.log10(1 + effectiveUpBps / 1e4) / logMaxDir))
          : 0;
      const downIntensity =
        effectiveDownBps > 0 && logMaxDir > 0
          ? Math.min(1, Math.max(0.08, Math.log10(1 + effectiveDownBps / 1e4) / logMaxDir))
          : 0;

      resolved.push({
        ...arc,
        fromServer,
        toServer,
        startLng: fromPlace.point[0],
        startLat: fromPlace.point[1],
        endLng: toPlace.point[0],
        endLat: toPlace.point[1],
        intensity,
        hasDirectional,
        effectiveUpBps,
        effectiveDownBps,
        upIntensity,
        downIntensity,
      });
    }
    return resolved;
  }, [topology, serverMap, places]);

  const visibleArcs = useMemo(
    () => (activeOnly ? allResolvedArcs.filter((a) => a.flowBps > 0 && a.status !== "down") : allResolvedArcs),
    [allResolvedArcs, activeOnly],
  );

  const effectiveShowLatency = Boolean(topology ? topology.showLatency : showLatencySetting);

  // Record in-memory 60-point directional sparkline history + flash 300ms heartbeat dot on every poll
  useEffect(() => {
    if (fetchSeq === 0 || !topology) return;
    let sumUp = 0;
    let sumDown = 0;
    for (const arc of topology.arcs) {
      if (arc.status === "down") continue;
      const hasDir = typeof arc.upBps === "number" && typeof arc.downBps === "number";
      if (hasDir) {
        sumUp += Math.max(0, arc.upBps!);
        sumDown += Math.max(0, arc.downBps!);
      } else {
        sumUp += Math.max(0, arc.flowBps);
      }
    }
    setUpHistory((prev) => [...prev.slice(-(MAX_SPARKLINE_POINTS - 1)), sumUp]);
    setDownHistory((prev) => [...prev.slice(-(MAX_SPARKLINE_POINTS - 1)), sumDown]);
    setNowMs(Date.now());
    setHeartbeatFlash(true);
    const timer = window.setTimeout(() => setHeartbeatFlash(false), 300);
    return () => window.clearTimeout(timer);
  }, [fetchSeq, topology]);

  // 1s clock tick for UTC time & live data latency readout
  useEffect(() => {
    const id = window.setInterval(() => {
      if (document.visibilityState === "visible") {
        setNowMs(Date.now());
      }
    }, 1000);
    return () => window.clearInterval(id);
  }, []);

  // Build live sanitized telemetry feed
  useEffect(() => {
    if (allResolvedArcs.length === 0) return;
    const nowStr = formatLocalClock();

    if (!tickerBootedRef.current) {
      tickerBootedRef.current = true;
      const initial: TickerEvent[] = [];
      const abnormal = allResolvedArcs.filter((a) => a.status !== "normal");
      for (const a of abnormal.slice(0, 2)) {
        const metric =
          a.status === "down"
            ? "中断"
            : effectiveShowLatency && typeof a.latencyMs === "number"
              ? `${Math.round(a.latencyMs)} ms`
              : "波动";
        initial.push({
          id: `init-${a.id}`,
          at: nowStr,
          tone: a.status,
          text: `${a.fromServer.name} → ${a.toServer.name}`,
          metric,
        });
      }
      const busiest = [...allResolvedArcs]
        .filter((a) => a.status === "normal")
        .sort((x, y) => y.flowBps - x.flowBps);
      for (const a of busiest.slice(0, Math.max(1, 3 - initial.length))) {
        initial.push({
          id: `init-top-${a.id}`,
          at: nowStr,
          tone: "normal",
          text: `${a.fromServer.name} → ${a.toServer.name}`,
          metric: formatSpeedBps(a.flowBps),
        });
      }
      if (initial.length > 0) setTicker(initial);
      const snap = new Map<string, TopologyArcStatus>();
      for (const a of allResolvedArcs) snap.set(a.id, a.status);
      prevArcStatusesRef.current = snap;
      return;
    }

    const prev = prevArcStatusesRef.current;
    const updates: TickerEvent[] = [];
    for (const a of allResolvedArcs) {
      const oldStatus = prev.get(a.id);
      if (oldStatus && oldStatus !== a.status) {
        const metric =
          a.status === "down"
            ? "中断"
            : effectiveShowLatency && typeof a.latencyMs === "number"
              ? `${Math.round(a.latencyMs)} ms`
              : a.status === "degraded"
                ? "波动"
                : "流畅";
        updates.push({
          id: `${a.id}-${Date.now()}-${a.status}`,
          at: nowStr,
          tone: a.status,
          text: `${a.fromServer.name} → ${a.toServer.name}`,
          metric,
        });
      }
    }
    const nextSnap = new Map<string, TopologyArcStatus>();
    for (const a of allResolvedArcs) nextSnap.set(a.id, a.status);
    prevArcStatusesRef.current = nextSnap;

    if (updates.length > 0) {
      setTicker((cur) => [...updates, ...cur].slice(0, 6));
    }
  }, [allResolvedArcs, effectiveShowLatency]);

  useEffect(() => {
    if (selectedServerId && !serverMap.has(selectedServerId)) {
      setSelectedServerId("");
    }
  }, [selectedServerId, serverMap]);

  const selectedServer = selectedServerId ? serverMap.get(selectedServerId) : undefined;

  const selectedSiblings = useMemo(() => {
    if (!selectedServer) return [];
    const place = places.get(selectedServer.id);
    if (!place) return [selectedServer];
    const key = `${place.point[0].toFixed(2)},${place.point[1].toFixed(2)}`;
    const cluster = clusters.find((c) => c.key === key);
    return cluster ? cluster.items : [selectedServer];
  }, [selectedServer, places, clusters]);

  const selectedArcs = useMemo(
    () =>
      selectedServer
        ? allResolvedArcs.filter((a) => a.from === selectedServer.id || a.to === selectedServer.id)
        : [],
    [allResolvedArcs, selectedServer],
  );

  const stats = useMemo(() => {
    let online = 0;
    let nicUp = 0;
    let nicDown = 0;
    for (const s of servers) {
      if (s.online) online += 1;
      if (s.sample) {
        nicUp += Math.max(0, s.sample.netUp);
        nicDown += Math.max(0, s.sample.netDown);
      }
    }
    let arcUp = 0;
    let arcDown = 0;
    let activeArcs = 0;
    let downArcs = 0;
    for (const a of allResolvedArcs) {
      if (a.status === "down") {
        downArcs += 1;
      } else {
        activeArcs += 1;
        arcUp += a.effectiveUpBps;
        arcDown += a.effectiveDownBps;
      }
    }
    const totalUp = allResolvedArcs.length > 0 ? arcUp : nicUp;
    const totalDown = allResolvedArcs.length > 0 ? arcDown : nicDown;
    const hasFault = online < servers.length || downArcs > 0;
    return { online, total: servers.length, activeArcs, downArcs, totalUp, totalDown, hasFault };
  }, [servers, allResolvedArcs]);

  const continentSummary = useMemo(() => {
    const list = summarizeOnlineContinents(servers);
    if (list.length === 0) return "暂无在线节点";
    return list.map((item) => `${item.name} ${item.count}`).join(" · ");
  }, [servers]);

  const generatedTimestampMs = useMemo(() => {
    const raw = topology?.generatedAt || statusGeneratedAt;
    if (!raw) return null;
    const parsed = Date.parse(raw);
    return Number.isFinite(parsed) ? parsed : null;
  }, [topology?.generatedAt, statusGeneratedAt]);

  const dataLatencySec = useMemo(() => {
    if (generatedTimestampMs !== null) {
      return Math.max(0, (nowMs - generatedTimestampMs) / 1000);
    }
    if (lastFetchedAt !== null) {
      return Math.max(0, (nowMs - lastFetchedAt) / 1000);
    }
    return 0;
  }, [generatedTimestampMs, lastFetchedAt, nowMs]);

  const isDataStale = disconnected || dataLatencySec > STALE_THRESHOLD_SEC;
  const lastUpdatedText = useMemo(() => {
    const ts = generatedTimestampMs ?? lastFetchedAt ?? nowMs;
    return formatLocalClock(new Date(ts));
  }, [generatedTimestampMs, lastFetchedAt, nowMs]);

  const upParts = formatSpeedParts(stats.totalUp);
  const downParts = formatSpeedParts(stats.totalDown);
  const utcClockText = formatUtcClock(nowMs);
  const localClockText = formatLocalClock(new Date(nowMs));

  const fitServerAndPeers = useCallback(
    (serverId: string) => {
      const seen = new Set<string>();
      const pts: GeoPoint[] = [];
      const addServerPoint = (id: string) => {
        if (seen.has(id)) return;
        seen.add(id);
        const p = places.get(id);
        if (p) pts.push({ lat: p.point[1], lng: p.point[0] });
      };
      addServerPoint(serverId);
      for (const a of allResolvedArcs) {
        if (a.from === serverId) addServerPoint(a.to);
        if (a.to === serverId) addServerPoint(a.from);
      }
      if (pts.length > 0) {
        mapRef.current?.fitPoints(pts);
      }
    },
    [places, allResolvedArcs],
  );

  const handleSelectServer = useCallback(
    (id: string) => {
      setSelectedServerId(id);
      fitServerAndPeers(id);
    },
    [fitServerAndPeers],
  );

  const handleSelectCluster = useCallback(
    (cluster: LocationCluster) => {
      const first = cluster.items[0];
      if (!first) return;
      setSelectedServerId(first.id);
      fitServerAndPeers(first.id);
    },
    [fitServerAndPeers],
  );

  const handleClearSelection = useCallback(() => {
    setSelectedServerId("");
  }, []);

  const handlePovChange = useCallback((lat: number, lng: number) => {
    setPovCoord((prev) =>
      Math.round(prev.lat) === Math.round(lat) && Math.round(prev.lng) === Math.round(lng)
        ? prev
        : { lat, lng },
    );
  }, []);

  const handleWebGLUnavailable = useCallback(() => {
    setWebglFallback(true);
    setMode("flat");
  }, []);

  const setFullscreenMode = useCallback((on: boolean) => {
    setImmersive(on);
    const el = stageRef.current;
    if (on && el?.requestFullscreen) {
      el.requestFullscreen().catch(() => {});
    } else if (!on && document.fullscreenElement) {
      document.exitFullscreen().catch(() => {});
    }
  }, []);

  useEffect(() => {
    if (!selectedServerId) return;
    const raf = window.requestAnimationFrame(() => fitServerAndPeers(selectedServerId));
    return () => window.cancelAnimationFrame(raf);
  }, [mode, selectedServerId, fitServerAndPeers]);

  useEffect(() => {
    const onFsChange = () => {
      if (!document.fullscreenElement) {
        setImmersive(false);
      }
    };
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key !== "Escape") return;
      if (immersive) {
        setFullscreenMode(false);
      } else if (selectedServerId) {
        setSelectedServerId("");
      }
    };
    document.addEventListener("fullscreenchange", onFsChange);
    window.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("fullscreenchange", onFsChange);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [immersive, selectedServerId, setFullscreenMode]);

  const effectiveMode: MapMode = webglFallback ? "flat" : mode;

  return (
    <section
      ref={stageRef}
      className={`topoStage${immersive ? " is-immersive" : ""}`}
      aria-label="实时网络拓扑大屏"
    >
      {/* Band 1: 44px HUD Top Bar */}
      <header className="topoHudBar">
        <div className="topoHudLeft">
          <span
            className={`topoHudStatusDot${stats.hasFault ? " is-warn" : " is-ok"}`}
            title={stats.hasFault ? "存在离线节点或故障通道" : "全部节点在线"}
            aria-hidden="true"
          />
          <h1 className="topoHudTitle">{title || "MUI 网络状态"}</h1>
          <span className="topoHudSub">GLOBAL NETWORK · LIVE</span>
        </div>

        <div className="topoHudRight">
          <span className="topoUtcClock monTabular">{utcClockText}</span>
          <span
            className={`topoHeartbeat monTabular${isDataStale ? " is-stale" : ""}${heartbeatFlash ? " is-flash" : ""}`}
            title={isDataStale ? "拓扑数据超过 15 秒未更新" : "每 5 秒自动轮询更新"}
          >
            <i className="topoHeartbeatDot" aria-hidden="true" />
            {isDataStale ? "延迟" : "5s"}
          </span>

          <div className="topoViewSwitch" role="tablist" aria-label="公开状态页视图切换">
            <button
              type="button"
              role="tab"
              aria-selected={false}
              onClick={() => {
                if (immersive) setFullscreenMode(false);
                onSwitchToCards();
              }}
            >
              状态卡片
            </button>
            <button type="button" role="tab" aria-selected={true} className="is-active">
              流光拓扑
            </button>
          </div>

          <button
            type="button"
            className="topoIconBtn"
            onClick={onToggleTheme}
            aria-label={theme === "dark" ? "切换为浅色外观" : "切换为深色外观"}
            title={theme === "dark" ? "切换为浅色外观" : "切换为深色外观"}
          >
            {theme === "dark" ? <SunIcon /> : <MoonIcon />}
          </button>
        </div>
      </header>

      {/* Band 2: Borderless KPI Meter Strip + Right-Aligned Text Controls */}
      <div className="topoKpiStrip">
        <div className="topoKpiCells monTabular">
          <div className="topoKpiCell">
            <span className="topoKpiLabel">在线节点</span>
            <strong className="topoKpiValue">
              {stats.online}
              <span className="topoKpiDenom">/{stats.total}</span>
            </strong>
          </div>

          <div className="topoKpiCell">
            <span className="topoKpiLabel">活跃通道</span>
            <strong className="topoKpiValue">{stats.activeArcs}</strong>
          </div>

          <div className="topoKpiCell is-wide">
            <div className="topoKpiMetricCol">
              <span className="topoKpiLabel">去程 ↑</span>
              <strong className="topoKpiValue is-up">
                {upParts.value}
                <span className="topoKpiUnit">{upParts.unit}</span>
              </strong>
            </div>
            <KpiSparkline values={upHistory} tone="up" />
          </div>

          <div className="topoKpiCell is-wide">
            <div className="topoKpiMetricCol">
              <span className="topoKpiLabel">回程 ↓</span>
              <strong className="topoKpiValue is-down">
                {downParts.value}
                <span className="topoKpiUnit">{downParts.unit}</span>
              </strong>
            </div>
            <KpiSparkline values={downHistory} tone="down" />
          </div>
        </div>

        <div className="topoTextControls" role="toolbar" aria-label="地图视图控制">
          {!webglFallback && (
            <>
              <button
                type="button"
                className={`topoTextBtn${effectiveMode === "globe" ? " is-active" : ""}`}
                aria-pressed={effectiveMode === "globe"}
                onClick={() => setMode("globe")}
              >
                3D 地球
              </button>
              <button
                type="button"
                className={`topoTextBtn${effectiveMode === "flat" ? " is-active" : ""}`}
                aria-pressed={effectiveMode === "flat"}
                onClick={() => setMode("flat")}
              >
                2D 平面
              </button>
            </>
          )}

          {effectiveMode === "globe" && (
            <button
              type="button"
              className={`topoTextBtn${autoSpin ? " is-active" : ""}`}
              aria-pressed={autoSpin}
              onClick={() => setAutoSpin((v) => !v)}
              title="空闲时自动缓慢旋转"
            >
              巡航
            </button>
          )}

          <button
            type="button"
            className={`topoTextBtn${activeOnly ? " is-active" : ""}`}
            aria-pressed={activeOnly}
            onClick={() => setActiveOnly((v) => !v)}
            title="仅显示有实时吞吐的活跃通道"
          >
            仅活跃
          </button>

          <button
            type="button"
            className={`topoTextBtn${immersive ? " is-active" : ""}`}
            onClick={() => setFullscreenMode(!immersive)}
            title={immersive ? "退出全屏大屏 (ESC)" : "全屏大屏展示"}
          >
            {immersive ? "退出全屏" : "全屏大屏"}
          </button>
        </div>
      </div>

      {/* Band 3: Main Full-Bleed Map Stage */}
      <div className="topoViewport">
        <span className="topoCorner is-tl" aria-hidden="true" />
        <span className="topoCorner is-tr" aria-hidden="true" />
        <span className="topoCorner is-bl" aria-hidden="true" />
        <span className="topoCorner is-br" aria-hidden="true" />

        {clusters.length === 0 ? (
          <div className="topoEmptyNotice">
            <p>暂无已定位的公开服务器。</p>
            <span>为公开服务器填写国家/地区或城市后即可在此展示实时光纤粒子流拓扑。</span>
            <button type="button" className="topoMiniBtn is-accent" onClick={onSwitchToCards}>
              返回状态卡片
            </button>
          </div>
        ) : effectiveMode === "globe" ? (
          <Globe3DCanvas
            ref={mapRef}
            clusters={clusters}
            arcs={visibleArcs}
            selectedServerId={selectedServerId}
            showLatency={effectiveShowLatency}
            autoSpin={autoSpin}
            theme={theme}
            defaultCenter={defaultCenter}
            onSelectCluster={handleSelectCluster}
            onSelectServer={handleSelectServer}
            onClearSelection={handleClearSelection}
            onPovChange={handlePovChange}
            onWebGLUnavailable={handleWebGLUnavailable}
          />
        ) : (
          <Flat2DMap
            ref={mapRef}
            clusters={clusters}
            arcs={visibleArcs}
            selectedServerId={selectedServerId}
            showLatency={effectiveShowLatency}
            theme={theme}
            onSelectCluster={handleSelectCluster}
            onSelectServer={handleSelectServer}
            onClearSelection={handleClearSelection}
          />
        )}

        {/* Top-Left Single-Row Translucent Legend */}
        <div className="topoLegendTop">
          <div className="topoLegendRow" title="粒子密度对应各方向实时吞吐，底轨宽随总吞吐变化">
            <span className="topoLegendItem">
              <i className="topoLegendDot is-normal" />
              流畅
            </span>
            <span className="topoLegendItem">
              <i className="topoLegendDot is-degraded" />
              波动
            </span>
            <span className="topoLegendItem">
              <i className="topoLegendDot is-down" />
              故障
            </span>
            <span className="topoLegendDirNote">
              · <em className="is-up">青</em> 去程 · <em className="is-down">绿</em> 回程
            </span>
          </div>
        </div>

        {/* Bottom-Left Translucent Telemetry Ticker */}
        {ticker.length > 0 && (
          <div className="topoTickerCard" aria-label="实时通道动态">
            <div className="topoTickerHead">
              <span className="topoTickerTitle">
                <span className="topoLiveDot is-cyan" />
                实时通道动态
              </span>
              <span className="topoTickerClock monTabular">{localClockText}</span>
            </div>
            <ul className="topoTickerList">
              {ticker.slice(0, 4).map((ev) => (
                <li key={ev.id} className="topoTickerItem">
                  <span className={`topoTickerDot is-${ev.tone}`} />
                  <span className="topoTickerText">{ev.text}</span>
                  {ev.metric && (
                    <span className={`topoTickerMetric is-${ev.tone} monTabular`}>{ev.metric}</span>
                  )}
                  <span className="topoTickerTime monTabular">{ev.at}</span>
                </li>
              ))}
            </ul>
          </div>
        )}

        {/* Bottom-Right Selected Server Detail Card + Translucent Zoom Bar */}
        <div className="topoRightDock">
          {selectedServer && (
            <aside className="topoDetailCard" aria-label="节点实时脱敏详情">
              <div className="topoDetailHead">
                <div className="topoDetailTitleWrap">
                  <span
                    className={`topoDetailDot${selectedServer.online ? " is-online" : " is-offline"}`}
                  />
                  <div className="topoDetailHeadText">
                    <h3>
                      {countryFlag(selectedServer.country)} {selectedServer.name}
                    </h3>
                    <p>
                      {[selectedServer.city, selectedServer.region, selectedServer.country]
                        .filter(Boolean)
                        .slice(0, 2)
                        .join(" · ") || "公开节点"}
                      {" · "}
                      {selectedServer.online ? "在线运行" : "离线"}
                      {selectedServer.publicNote ? ` · ${selectedServer.publicNote}` : ""}
                    </p>
                  </div>
                </div>
                <button
                  type="button"
                  className="topoMiniBtn"
                  onClick={handleClearSelection}
                  aria-label="关闭节点详情"
                >
                  关闭
                </button>
              </div>

              {selectedSiblings.length > 1 && (
                <div className="topoSiblingTabs" role="tablist" aria-label="同地区公开服务器">
                  {selectedSiblings.map((sib) => (
                    <button
                      key={sib.id}
                      type="button"
                      role="tab"
                      aria-selected={sib.id === selectedServer.id}
                      className={sib.id === selectedServer.id ? "is-active" : ""}
                      onClick={() => handleSelectServer(sib.id)}
                    >
                      {sib.name}
                    </button>
                  ))}
                </div>
              )}

              <div className="topoDetailGrid monTabular">
                <div className="topoMetricBox">
                  <span>实时上行</span>
                  <strong className="is-up">{formatSpeedBps(selectedServer.sample?.netUp)}</strong>
                </div>
                <div className="topoMetricBox">
                  <span>实时下行</span>
                  <strong className="is-down">{formatSpeedBps(selectedServer.sample?.netDown)}</strong>
                </div>
                <div className="topoMetricBox">
                  <div className="topoBarHead">
                    <span>CPU</span>
                    <span className="monTabular">
                      {selectedServer.sample ? `${Math.round(selectedServer.sample.cpu)}%` : "—"}
                    </span>
                  </div>
                  <div className="topoBarTrack">
                    <div
                      className="topoBarFill is-cpu"
                      style={{
                        width: `${Math.min(100, Math.max(0, selectedServer.sample?.cpu ?? 0))}%`,
                      }}
                    />
                  </div>
                </div>
                <div className="topoMetricBox">
                  <div className="topoBarHead">
                    <span>内存</span>
                    <span className="monTabular">
                      {selectedServer.sample && selectedServer.sample.ramTotal > 0
                        ? `${Math.round((selectedServer.sample.ramUsed / selectedServer.sample.ramTotal) * 100)}%`
                        : "—"}
                    </span>
                  </div>
                  <div className="topoBarTrack">
                    <div
                      className="topoBarFill is-ram"
                      style={{
                        width: `${
                          selectedServer.sample && selectedServer.sample.ramTotal > 0
                            ? Math.min(
                                100,
                                (selectedServer.sample.ramUsed / selectedServer.sample.ramTotal) * 100,
                              )
                            : 0
                        }%`,
                      }}
                    />
                  </div>
                </div>
              </div>

              {showTraffic && selectedServer.cycleTraffic && selectedServer.cycleTraffic.limit > 0 && (
                <div className="topoQuotaBox monTabular">
                  <div className="topoBarHead">
                    <span>本周期流量</span>
                    <span className="monTabular">
                      {formatBytes(selectedServer.cycleTraffic.used)} /{" "}
                      {formatBytes(selectedServer.cycleTraffic.limit)}
                    </span>
                  </div>
                  <div className="topoBarTrack">
                    <div
                      className="topoBarFill is-quota"
                      style={{
                        width: `${Math.min(
                          100,
                          (selectedServer.cycleTraffic.used / selectedServer.cycleTraffic.limit) * 100,
                        )}%`,
                      }}
                    />
                  </div>
                </div>
              )}

              {selectedArcs.length > 0 && (
                <div className="topoArcList">
                  <div className="topoArcListHead">
                    <span className="monTabular">关联逻辑通道 ({selectedArcs.length})</span>
                    <span>点击聚焦对端</span>
                  </div>
                  <div className="topoArcListBody">
                    {selectedArcs.map((arc) => {
                      const isOut = arc.from === selectedServer.id;
                      const peer = isOut ? arc.toServer : arc.fromServer;
                      return (
                        <button
                          key={arc.id}
                          type="button"
                          className="topoArcItem"
                          onClick={() => handleSelectServer(peer.id)}
                        >
                          <span className="topoArcPeer">
                            {isOut ? "→" : "←"} {countryFlag(peer.country)} {peer.name}
                          </span>
                          <span className={`topoArcMeta is-${arc.status} monTabular`}>
                            {effectiveShowLatency && typeof arc.latencyMs === "number"
                              ? `${Math.round(arc.latencyMs)} ms · `
                              : ""}
                            {arc.status === "down"
                              ? arcStatusLabel(arc.status)
                              : formatSpeedBps(arc.flowBps)}
                          </span>
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}

              <div className="topoDetailFoot">
                <button
                  type="button"
                  className="topoMiniBtn is-accent"
                  onClick={() => {
                    if (immersive) setFullscreenMode(false);
                    onOpenServerHistory(selectedServer.id);
                  }}
                >
                  查看历史曲线
                </button>
              </div>
            </aside>
          )}

          <div className="topoZoomBar" role="group" aria-label="缩放与重置">
            {effectiveMode === "globe" && (
              <>
                <span className="topoCoordReadout monTabular" title="当前地球中心视角">
                  {formatCoord(povCoord.lat, povCoord.lng)}
                </span>
                <span className="topoZoomSep" />
              </>
            )}
            <button
              type="button"
              onClick={() => mapRef.current?.zoomIn()}
              aria-label="放大"
              title="放大"
            >
              +
            </button>
            <button
              type="button"
              onClick={() => mapRef.current?.zoomOut()}
              aria-label="缩小"
              title="缩小"
            >
              −
            </button>
            <button
              type="button"
              className="topoZoomReset"
              onClick={() => {
                mapRef.current?.resetView();
                setSelectedServerId("");
              }}
              title="重置视角"
            >
              重置
            </button>
          </div>
        </div>
      </div>

      {/* Band 4: 28px Bottom Telemetry Status Bar */}
      <footer className="topoStatusBar monTabular" aria-label="大屏遥测状态栏">
        <div className="topoStatusBarLeft">
          <span className="topoStatusItem is-continents">{continentSummary}</span>
          <span className={`topoStatusItem is-latency${isDataStale ? " is-stale" : ""}`}>
            数据延迟 {dataLatencySec.toFixed(1)}s
          </span>
          <span className="topoStatusItem is-updated">最后更新 {lastUpdatedText}</span>
        </div>
        <span className="topoStatusItem is-sanitized">公开脱敏视图</span>
      </footer>
    </section>
  );
}
