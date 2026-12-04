import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { medianLatestPingMs } from "../components/cockpitMath";
import { NocKpiStrip } from "../components/NocKpiStrip";
import { countryFlag, formatBytes, formatRegionCode } from "../monitor/format";
import type { PublicServerItem } from "../monitor/publicCard";
import type { StatusTheme } from "../theme";
import { ArcChannelCard } from "./arcCard";
import { Flat2DMap } from "./Flat2DMap";
import { Globe3DCanvas, type GeoPoint, type TopologyMapHandle } from "./Globe3DCanvas";
import {
  buildLocationClusters,
  resolvePublicServerPlace,
  smallestArcCenterLon,
  type LocationCluster,
} from "./geo";
import { computeArcArchScales } from "./palette";
import {
  arcStatusLabel,
  formatSpeedBps,
  type PublicTopologyResponse,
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
  servers: PublicServerItem[];
  topology: PublicTopologyResponse | null;
  showTraffic: boolean;
  showLatencySetting: boolean;
  theme: StatusTheme;
  nowMs: number;
  upHistory: number[];
  downHistory: number[];
  isFullscreen: boolean;
  onToggleFullscreen: () => void;
  onOpenServerHistory: (serverId: string) => void;
  onSwitchToCards: () => void;
};

function formatLocalClock(date = new Date()): string {
  return date.toTimeString().slice(0, 8);
}

function formatCoord(lat: number, lng: number): string {
  const latStr = `${Math.abs(Math.round(lat))}°${lat >= 0 ? "N" : "S"}`;
  const lngStr = `${Math.abs(Math.round(lng))}°${lng >= 0 ? "E" : "W"}`;
  return `${lngStr} · ${latStr}`;
}

export default function TopologyBigScreen({
  servers,
  topology,
  showTraffic,
  showLatencySetting,
  theme,
  nowMs,
  upHistory,
  downHistory,
  isFullscreen,
  onToggleFullscreen,
  onOpenServerHistory,
  onSwitchToCards,
}: TopologyBigScreenProps) {
  const mapRef = useRef<TopologyMapHandle | null>(null);

  const [mode, setMode] = useState<MapMode>("globe");
  const [webglFallback, setWebglFallback] = useState(false);
  const [autoSpin, setAutoSpin] = useState(true);
  const [activeOnly, setActiveOnly] = useState(false);
  const [selectedServerId, setSelectedServerId] = useState("");
  const [pinnedArcId, setPinnedArcId] = useState("");
  const [povCoord, setPovCoord] = useState<GeoPoint>({ lat: 24, lng: 120 });
  const [ticker, setTicker] = useState<TickerEvent[]>([]);
  const [isMobile, setIsMobile] = useState(
    () => typeof window !== "undefined" && window.matchMedia("(max-width: 779px)").matches,
  );
  const [legendOpen, setLegendOpen] = useState(false);
  const [drawerDetent, setDrawerDetent] = useState<"half" | "full">("half");
  const [arcsExpanded, setArcsExpanded] = useState(false);
  const [drawerCanScrollDown, setDrawerCanScrollDown] = useState(false);
  const [drawerDragY, setDrawerDragY] = useState(0);
  const [drawerDragging, setDrawerDragging] = useState(false);

  const legendWrapRef = useRef<HTMLDivElement | null>(null);
  const drawerBodyRef = useRef<HTMLDivElement | null>(null);
  const drawerDragRef = useRef<{ pointerId: number; startY: number; moved: boolean } | null>(null);
  const isMobileRef = useRef(isMobile);
  isMobileRef.current = isMobile;
  const drawerDetentRef = useRef(drawerDetent);
  drawerDetentRef.current = drawerDetent;
  const prevArcStatusesRef = useRef<Map<string, TopologyArcStatus>>(new Map());
  const tickerBootedRef = useRef(false);

  useEffect(() => {
    if (typeof window === "undefined") return;
    const mq = window.matchMedia("(max-width: 779px)");
    const sync = () => {
      setIsMobile(mq.matches);
      if (!mq.matches) setLegendOpen(false);
    };
    sync();
    mq.addEventListener("change", sync);
    return () => mq.removeEventListener("change", sync);
  }, []);

  useEffect(() => {
    if (!legendOpen) return;
    const onPointerDown = (ev: PointerEvent) => {
      if (legendWrapRef.current && !legendWrapRef.current.contains(ev.target as Node)) {
        setLegendOpen(false);
      }
    };
    document.addEventListener("pointerdown", onPointerDown, true);
    return () => document.removeEventListener("pointerdown", onPointerDown, true);
  }, [legendOpen]);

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
        archScale: 1,
      });
    }

    // Spread bundled arcs whose endpoints lie within 3° by throughput rank: [1, 1.18, 0.82, 1.32, ...]
    const archScales = computeArcArchScales(resolved);
    for (let i = 0; i < resolved.length; i++) {
      resolved[i].archScale = archScales[i];
    }

    return resolved;
  }, [topology, serverMap, places]);

  const visibleArcs = useMemo(
    () => (activeOnly ? allResolvedArcs.filter((a) => a.flowBps > 0 && a.status !== "down") : allResolvedArcs),
    [allResolvedArcs, activeOnly],
  );

  const effectiveShowLatency = Boolean(topology ? topology.showLatency : showLatencySetting);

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

  useEffect(() => {
    if (pinnedArcId && !visibleArcs.some((a) => a.id === pinnedArcId)) {
      setPinnedArcId("");
    }
  }, [pinnedArcId, visibleArcs]);

  const selectedServer = selectedServerId ? serverMap.get(selectedServerId) : undefined;
  const pinnedArc = useMemo(
    () => (pinnedArcId ? visibleArcs.find((a) => a.id === pinnedArcId) ?? null : null),
    [visibleArcs, pinnedArcId],
  );
  const mobileDrawerOpen = isMobile && Boolean(pinnedArc || selectedServer);
  const mobileDrawerRatio = !mobileDrawerOpen
    ? 0
    : drawerDetent === "full"
      ? 0.9
      : pinnedArc
        ? 0.24
        : 0.6;

  const syncDrawerScrollFade = useCallback(() => {
    const el = drawerBodyRef.current;
    if (!el) {
      setDrawerCanScrollDown(false);
      return;
    }
    const moreBelow = el.scrollHeight - el.scrollTop - el.clientHeight > 2;
    setDrawerCanScrollDown((prev) => (prev === moreBelow ? prev : moreBelow));
  }, []);

  useEffect(() => {
    if (!mobileDrawerOpen) {
      setDrawerCanScrollDown(false);
      return;
    }
    const raf = window.requestAnimationFrame(syncDrawerScrollFade);
    const timer = window.setTimeout(syncDrawerScrollFade, 220);
    const el = drawerBodyRef.current;
    if (!el || typeof ResizeObserver === "undefined") {
      return () => {
        window.cancelAnimationFrame(raf);
        window.clearTimeout(timer);
      };
    }
    const observer = new ResizeObserver(syncDrawerScrollFade);
    observer.observe(el);
    return () => {
      window.cancelAnimationFrame(raf);
      window.clearTimeout(timer);
      observer.disconnect();
    };
  }, [mobileDrawerOpen, drawerDetent, selectedServerId, pinnedArcId, arcsExpanded, syncDrawerScrollFade]);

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
      if (s.online && s.sample) {
        nicUp += Math.max(0, s.sample.netUp);
        nicDown += Math.max(0, s.sample.netDown);
      }
    }
    let activeArcs = 0;
    let downArcs = 0;
    for (const a of allResolvedArcs) {
      if (a.status === "down") downArcs += 1;
      else activeArcs += 1;
    }
    // KPI up/down use NIC totals: the same source as the shared sparklines and the Cards view.
    return { online, total: servers.length, activeArcs, downArcs, nicUp, nicDown };
  }, [servers, allResolvedArcs]);

  const medianLatencyMs = useMemo(() => medianLatestPingMs(servers), [servers]);
  const localClockText = formatLocalClock(new Date(nowMs));

  const fitServerAndPeers = useCallback(
    (serverId: string, drawerOpen = isMobileRef.current, drawerRatio?: number) => {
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
        const ratio = drawerRatio ?? (drawerDetentRef.current === "full" ? 0.9 : 0.6);
        mapRef.current?.fitPoints(pts, { drawerOpen, drawerRatio: drawerOpen ? ratio : 0 });
      }
    },
    [places, allResolvedArcs],
  );

  const handleSelectServer = useCallback(
    (id: string) => {
      setLegendOpen(false);
      setDrawerDragY(0);
      setDrawerDetent("half");
      setArcsExpanded(false);
      setPinnedArcId("");
      setSelectedServerId(id);
      fitServerAndPeers(id, isMobileRef.current, 0.6);
    },
    [fitServerAndPeers],
  );

  const handleSelectCluster = useCallback(
    (cluster: LocationCluster) => {
      const first = cluster.items[0];
      if (!first) return;
      setLegendOpen(false);
      setDrawerDragY(0);
      setDrawerDetent("half");
      setArcsExpanded(false);
      setPinnedArcId("");
      setSelectedServerId(first.id);
      fitServerAndPeers(first.id, isMobileRef.current, 0.6);
    },
    [fitServerAndPeers],
  );

  const handlePinArc = useCallback((arcId: string) => {
    setLegendOpen(false);
    setDrawerDragY(0);
    setDrawerDetent("half");
    setPinnedArcId(arcId);
  }, []);

  const handleClearPinnedArc = useCallback(() => {
    setDrawerDragY(0);
    setDrawerDetent("half");
    setPinnedArcId("");
  }, []);

  const handleClearSelection = useCallback(() => {
    setLegendOpen(false);
    setDrawerDragY(0);
    setDrawerDetent("half");
    setArcsExpanded(false);
    setSelectedServerId("");
    setPinnedArcId("");
  }, []);

  const handleCloseMobileDrawer = useCallback(() => {
    setDrawerDragY(0);
    setDrawerDragging(false);
    setDrawerDetent("half");
    setArcsExpanded(false);
    if (pinnedArcId) {
      setPinnedArcId("");
    } else {
      setSelectedServerId("");
    }
  }, [pinnedArcId]);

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

  useEffect(() => {
    if (!selectedServerId) return;
    const ratio = drawerDetent === "full" ? 0.9 : 0.6;
    const raf = window.requestAnimationFrame(() => fitServerAndPeers(selectedServerId, isMobile, ratio));
    return () => window.cancelAnimationFrame(raf);
  }, [mode, selectedServerId, isMobile, drawerDetent, fitServerAndPeers]);

  // Esc clears legend popover, pinned arc card, or active server selection (fullscreen Esc handled in StatusApp)
  useEffect(() => {
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key !== "Escape" || isFullscreen) return;
      if (legendOpen) {
        setLegendOpen(false);
      } else if (pinnedArcId) {
        setPinnedArcId("");
      } else if (selectedServerId) {
        setSelectedServerId("");
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [isFullscreen, legendOpen, pinnedArcId, selectedServerId]);

  const effectiveMode: MapMode = webglFallback ? "flat" : mode;

  const renderMobileServerDetailBody = (srv: PublicServerItem) => {
    const flag = countryFlag(srv.country);
    const cpuPct = Math.min(100, Math.max(0, srv.sample?.cpu ?? 0));
    const ramPct =
      srv.sample && srv.sample.ramTotal > 0
        ? Math.min(100, (srv.sample.ramUsed / srv.sample.ramTotal) * 100)
        : 0;
    const shownArcs = arcsExpanded ? selectedArcs : selectedArcs.slice(0, 3);
    const hiddenArcCount = Math.max(0, selectedArcs.length - shownArcs.length);
    const subtitleParts = [
      srv.city || srv.region || srv.country || "公开节点",
      srv.online ? "在线运行" : "离线",
      srv.publicNote || "",
    ].filter(Boolean);

    return (
      <>
        <div className="topoMobHead">
          <div className="topoMobHeadLine1">
            <span className={`topoDetailDot${srv.online ? " is-online" : " is-offline"}`} />
            {flag && (
              <span className={`topoMobFlag${srv.online ? "" : " is-offline"}`} aria-hidden="true">
                {flag}
              </span>
            )}
            <h3 title={srv.name}>{srv.name}</h3>
            <span className="monRegionCode monTabular">
              {formatRegionCode(srv.country, srv.region, srv.city)}
            </span>
          </div>
          <p className="topoMobHeadSub" title={subtitleParts.join(" · ")}>
            {subtitleParts.join(" · ")}
          </p>
        </div>

        {selectedSiblings.length > 1 && (
          <div className="topoSiblingTabs" role="tablist" aria-label="同地区公开服务器">
            {selectedSiblings.map((sib) => (
              <button
                key={sib.id}
                type="button"
                role="tab"
                aria-selected={sib.id === srv.id}
                className={sib.id === srv.id ? "is-active" : ""}
                onClick={() => handleSelectServer(sib.id)}
              >
                {sib.name}
              </button>
            ))}
          </div>
        )}

        <div className="topoMobMetricGrid monTabular">
          <div className="topoMobMetricCell is-rate">
            <span className="topoMobMetricLabel">上传 ↑</span>
            <strong className="topoMobMetricVal is-up">{formatSpeedBps(srv.sample?.netUp)}</strong>
          </div>
          <div className="topoMobMetricCell is-rate">
            <span className="topoMobMetricLabel">下载 ↓</span>
            <strong className="topoMobMetricVal is-down">{formatSpeedBps(srv.sample?.netDown)}</strong>
          </div>
          <div className="topoMobMetricCell">
            <div className="topoMobMetricTop">
              <span className="topoMobMetricLabel">CPU</span>
              <strong className="topoMobMetricVal">{srv.sample ? `${Math.round(cpuPct)}%` : "—"}</strong>
            </div>
            <div className="topoBarTrack">
              <div className="topoBarFill" style={{ width: `${cpuPct}%` }} />
            </div>
          </div>
          <div className="topoMobMetricCell">
            <div className="topoMobMetricTop">
              <span className="topoMobMetricLabel">内存</span>
              <strong className="topoMobMetricVal">
                {srv.sample && srv.sample.ramTotal > 0 ? `${Math.round(ramPct)}%` : "—"}
              </strong>
            </div>
            <div className="topoBarTrack">
              <div className="topoBarFill" style={{ width: `${ramPct}%` }} />
            </div>
          </div>
        </div>

        {showTraffic && srv.cycleTraffic && srv.cycleTraffic.limit > 0 && (
          <div className="topoMobQuotaRow monTabular">
            <span className="topoMobQuotaLabel">本周期流量</span>
            <div className="topoBarTrack" aria-hidden="true">
              <div
                className="topoBarFill"
                style={{
                  width: `${Math.min(100, (srv.cycleTraffic.used / srv.cycleTraffic.limit) * 100)}%`,
                }}
              />
            </div>
            <span className="topoMobQuotaVal">
              {formatBytes(srv.cycleTraffic.used)} / {formatBytes(srv.cycleTraffic.limit)}
            </span>
          </div>
        )}

        {selectedArcs.length > 0 && (
          <div className="topoMobArcList">
            <div className="topoArcListHead">
              <span className="monTabular">关联逻辑通道 ({selectedArcs.length})</span>
              <span>点击聚焦对端</span>
            </div>
            <div className="topoMobArcListBody">
              {shownArcs.map((arc) => {
                const isOut = arc.from === srv.id;
                const peer = isOut ? arc.toServer : arc.fromServer;
                return (
                  <button
                    key={arc.id}
                    type="button"
                    className="topoArcItem"
                    onClick={() => handleSelectServer(peer.id)}
                  >
                    <span className="topoArcPeer">
                      {isOut ? "→" : "←"}{" "}
                      <span className="topoArcPeerCode monTabular">
                        {formatRegionCode(peer.country, peer.region, peer.city)}
                      </span>{" "}
                      {peer.name}
                    </span>
                    <span className={`topoArcMeta is-${arc.status} monTabular`}>
                      {effectiveShowLatency && typeof arc.latencyMs === "number"
                        ? `${Math.round(arc.latencyMs)} ms · `
                        : ""}
                      {arc.status === "down" ? arcStatusLabel(arc.status) : formatSpeedBps(arc.flowBps)}
                    </span>
                  </button>
                );
              })}
              {hiddenArcCount > 0 && (
                <button
                  type="button"
                  className="topoMobArcMoreBtn"
                  onClick={() => setArcsExpanded(true)}
                >
                  +{hiddenArcCount} 条
                </button>
              )}
            </div>
          </div>
        )}
      </>
    );
  };

  const renderServerDetailContent = (srv: PublicServerItem, showInlineClose: boolean) => (
    <>
      <div className="topoDetailHead">
        <div className="topoDetailTitleWrap">
          <span className={`topoDetailDot${srv.online ? " is-online" : " is-offline"}`} />
          <div className="topoDetailHeadText">
            <div className="topoDetailNameRow">
              <h3>{srv.name}</h3>
              <span className="monRegionCode monTabular">
                {formatRegionCode(srv.country, srv.region, srv.city)}
              </span>
            </div>
            <p>
              {[srv.city, srv.region, srv.country].filter(Boolean).slice(0, 2).join(" · ") || "公开节点"}
              {" · "}
              {srv.online ? "在线运行" : "离线"}
              {srv.publicNote ? ` · ${srv.publicNote}` : ""}
            </p>
          </div>
        </div>
        {showInlineClose && (
          <button
            type="button"
            className="topoMiniBtn"
            onClick={handleClearSelection}
            aria-label="关闭节点详情"
          >
            关闭
          </button>
        )}
      </div>

      {selectedSiblings.length > 1 && (
        <div className="topoSiblingTabs" role="tablist" aria-label="同地区公开服务器">
          {selectedSiblings.map((sib) => (
            <button
              key={sib.id}
              type="button"
              role="tab"
              aria-selected={sib.id === srv.id}
              className={sib.id === srv.id ? "is-active" : ""}
              onClick={() => handleSelectServer(sib.id)}
            >
              {sib.name}
            </button>
          ))}
        </div>
      )}

      <div className="topoDetailGrid monTabular">
        <div className="topoMetricBox">
          <span>上传 ↑</span>
          <strong className="is-up">{formatSpeedBps(srv.sample?.netUp)}</strong>
        </div>
        <div className="topoMetricBox">
          <span>下载 ↓</span>
          <strong className="is-down">{formatSpeedBps(srv.sample?.netDown)}</strong>
        </div>
        <div className="topoMetricBox">
          <div className="topoBarHead">
            <span>CPU</span>
            <span className="monTabular">{srv.sample ? `${Math.round(srv.sample.cpu)}%` : "—"}</span>
          </div>
          <div className="topoBarTrack">
            <div
              className="topoBarFill"
              style={{
                width: `${Math.min(100, Math.max(0, srv.sample?.cpu ?? 0))}%`,
              }}
            />
          </div>
        </div>
        <div className="topoMetricBox">
          <div className="topoBarHead">
            <span>内存</span>
            <span className="monTabular">
              {srv.sample && srv.sample.ramTotal > 0
                ? `${Math.round((srv.sample.ramUsed / srv.sample.ramTotal) * 100)}%`
                : "—"}
            </span>
          </div>
          <div className="topoBarTrack">
            <div
              className="topoBarFill"
              style={{
                width: `${
                  srv.sample && srv.sample.ramTotal > 0
                    ? Math.min(100, (srv.sample.ramUsed / srv.sample.ramTotal) * 100)
                    : 0
                }%`,
              }}
            />
          </div>
        </div>
      </div>

      {showTraffic && srv.cycleTraffic && srv.cycleTraffic.limit > 0 && (
        <div className="topoQuotaBox monTabular">
          <div className="topoBarHead">
            <span>本周期流量</span>
            <span className="monTabular">
              {formatBytes(srv.cycleTraffic.used)} / {formatBytes(srv.cycleTraffic.limit)}
            </span>
          </div>
          <div className="topoBarTrack">
            <div
              className="topoBarFill"
              style={{
                width: `${Math.min(100, (srv.cycleTraffic.used / srv.cycleTraffic.limit) * 100)}%`,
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
              const isOut = arc.from === srv.id;
              const peer = isOut ? arc.toServer : arc.fromServer;
              return (
                <button
                  key={arc.id}
                  type="button"
                  className="topoArcItem"
                  onClick={() => handleSelectServer(peer.id)}
                >
                  <span className="topoArcPeer">
                    {isOut ? "→" : "←"}{" "}
                    <span className="topoArcPeerCode monTabular">
                      {formatRegionCode(peer.country, peer.region, peer.city)}
                    </span>{" "}
                    {peer.name}
                  </span>
                  <span className={`topoArcMeta is-${arc.status} monTabular`}>
                    {effectiveShowLatency && typeof arc.latencyMs === "number"
                      ? `${Math.round(arc.latencyMs)} ms · `
                      : ""}
                    {arc.status === "down" ? arcStatusLabel(arc.status) : formatSpeedBps(arc.flowBps)}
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
          onClick={() => onOpenServerHistory(srv.id)}
        >
          查看历史曲线
        </button>
      </div>
    </>
  );

  return (
    <section className="topoStage" aria-label="实时网络拓扑大屏">
      {/* Shared KPI strip: identical cells and widths to the Cards view */}
      <NocKpiStrip
        online={stats.online}
        total={stats.total}
        upBps={stats.nicUp}
        downBps={stats.nicDown}
        upHistory={upHistory}
        downHistory={downHistory}
        medianLatencyMs={medianLatencyMs}
        slot={{
          label: "故障通道",
          tone: stats.downArcs > 0 ? "warn" : "muted",
          title: `${stats.activeArcs} 条活跃通道 · ${stats.downArcs} 条故障`,
          value: (
            <>
              {stats.downArcs}
              <span className="nocKpiStripDenom">/{stats.activeArcs + stats.downArcs}</span>
            </>
          ),
        }}
      />

      {/* Main Full-Bleed Map Stage */}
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
            pinnedArcId={pinnedArcId}
            showLatency={effectiveShowLatency}
            autoSpin={autoSpin}
            theme={theme}
            defaultCenter={defaultCenter}
            suppressFloatingPinCard={isMobile}
            mobileDrawerRatio={mobileDrawerRatio}
            onSelectCluster={handleSelectCluster}
            onPinArc={handlePinArc}
            onClearPinnedArc={handleClearPinnedArc}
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
            pinnedArcId={pinnedArcId}
            showLatency={effectiveShowLatency}
            theme={theme}
            suppressFloatingPinCard={isMobile}
            onSelectCluster={handleSelectCluster}
            onPinArc={handlePinArc}
            onClearPinnedArc={handleClearPinnedArc}
            onClearSelection={handleClearSelection}
          />
        )}

        {/* Mobile Compact Top-Left Legend Button + Popover (< 780px) */}
        {isMobile && (
          <div ref={legendWrapRef} className="topoMobileLegendWrap">
            <button
              type="button"
              className={`topoLegendToggleBtn${legendOpen ? " is-active" : ""}`}
              aria-label="查看图例"
              aria-expanded={legendOpen}
              title="图例"
              onClick={() => setLegendOpen((v) => !v)}
            >
              <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                <circle cx="3.2" cy="4.2" r="1.4" fill="currentColor" />
                <path d="M6.4 4.2H13.2" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" />
                <circle cx="3.2" cy="8" r="1.4" fill="currentColor" />
                <path d="M6.4 8H13.2" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" />
                <circle cx="3.2" cy="11.8" r="1.4" fill="currentColor" />
                <path d="M6.4 11.8H13.2" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" />
              </svg>
            </button>

            {legendOpen && (
              <div className="topoLegendPopover" role="dialog" aria-label="拓扑图例">
                <div className="topoLegendPopoverRow">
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
                </div>
                <div className="topoLegendDirNote">
                  <span className="topoLegendDirItem">
                    <em className="is-up" aria-hidden="true">↑</em>去程
                  </span>
                  <span className="topoLegendDirItem">
                    <em className="is-down" aria-hidden="true">↓</em>回程
                  </span>
                </div>
                <div className="topoLegendPopoverNote">
                  粒子密度对应各方向实时吞吐，底轨宽度随总吞吐变化
                </div>
              </div>
            )}
          </div>
        )}

        {/* Mobile Compact Top-Right Toolbar (< 780px): 3D|2D + 3 icon-only 32x32 buttons */}
        {isMobile && (
          <div className="topoMobileControls" role="toolbar" aria-label="地图视图控制">
            {!webglFallback && (
              <>
                <div className="topoMobileSeg" role="group" aria-label="地图模式">
                  <button
                    type="button"
                    className={`topoMobileSegBtn${effectiveMode === "globe" ? " is-active" : ""}`}
                    aria-pressed={effectiveMode === "globe"}
                    onClick={() => setMode("globe")}
                  >
                    3D
                  </button>
                  <button
                    type="button"
                    className={`topoMobileSegBtn${effectiveMode === "flat" ? " is-active" : ""}`}
                    aria-pressed={effectiveMode === "flat"}
                    onClick={() => setMode("flat")}
                  >
                    2D
                  </button>
                </div>
                <span className="topoMobileSep" aria-hidden="true" />
              </>
            )}

            <button
              type="button"
              className={`topoMobileIconBtn${effectiveMode === "globe" && autoSpin ? " is-active" : ""}`}
              disabled={effectiveMode !== "globe"}
              aria-pressed={effectiveMode === "globe" && autoSpin}
              aria-label={autoSpin ? "关闭巡航旋转" : "开启巡航旋转"}
              title="巡航"
              onClick={() => setAutoSpin((v) => !v)}
            >
              <svg width="15" height="15" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                <path
                  d="M13 8a5 5 0 1 1-1.46-3.54"
                  stroke="currentColor"
                  strokeWidth="1.45"
                  strokeLinecap="round"
                />
                <path
                  d="M11.6 2.3v2.5h-2.5"
                  stroke="currentColor"
                  strokeWidth="1.45"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
              </svg>
            </button>

            <button
              type="button"
              className={`topoMobileIconBtn${activeOnly ? " is-active" : ""}`}
              aria-pressed={activeOnly}
              aria-label={activeOnly ? "显示全部通道" : "仅显示活跃通道"}
              title="仅活跃"
              onClick={() => setActiveOnly((v) => !v)}
            >
              <svg width="15" height="15" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                <path
                  d="M9.2 1.8 3.6 9h4.1l-.9 5.2L12.4 7H8.3l.9-5.2Z"
                  stroke="currentColor"
                  strokeWidth="1.4"
                  strokeLinejoin="round"
                />
              </svg>
            </button>

            <button
              type="button"
              className={`topoMobileIconBtn${isFullscreen ? " is-active" : ""}`}
              aria-pressed={isFullscreen}
              aria-label={isFullscreen ? "退出全屏" : "全屏大屏"}
              title={isFullscreen ? "退出全屏" : "全屏"}
              onClick={onToggleFullscreen}
            >
              {isFullscreen ? (
                <svg width="15" height="15" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                  <path
                    d="M6 2.5V6H2.5M10 2.5V6h3.5M6 13.5V10H2.5M10 13.5V10h3.5"
                    stroke="currentColor"
                    strokeWidth="1.45"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                  />
                </svg>
              ) : (
                <svg width="15" height="15" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                  <path
                    d="M2.5 6V2.5H6M13.5 6V2.5H10M2.5 10v3.5H6M13.5 10v3.5H10"
                    stroke="currentColor"
                    strokeWidth="1.45"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                  />
                </svg>
              )}
            </button>
          </div>
        )}

        {/* Top-Right floating view controls (kept out of the KPI strip so it matches the Cards view) */}
        <div className="topoTextControls is-floating" role="toolbar" aria-label="地图视图控制">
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
            className={`topoTextBtn${isFullscreen ? " is-active" : ""}`}
            onClick={onToggleFullscreen}
            title={isFullscreen ? "退出全屏大屏 (ESC)" : "全屏大屏展示"}
          >
            {isFullscreen ? "退出全屏" : "全屏大屏"}
          </button>
        </div>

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
            <span className="topoLegendDivider" aria-hidden="true" />
            <span className="topoLegendDirNote">
              <span className="topoLegendDirItem">
                <em className="is-up" aria-hidden="true">↑</em>去程
              </span>
              <span className="topoLegendDirItem">
                <em className="is-down" aria-hidden="true">↓</em>回程
              </span>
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

        {/* Bottom-Right Selected Server Detail Card (Desktop) + Translucent Zoom Bar */}
        <div className={`topoRightDock${mobileDrawerOpen ? " is-drawer-open" : ""}`}>
          {!isMobile && selectedServer && (
            <aside className="topoDetailCard" aria-label="节点实时脱敏详情">
              {renderServerDetailContent(selectedServer, true)}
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
                setPinnedArcId("");
              }}
              title="重置视角"
            >
              重置
            </button>
          </div>
        </div>

        {/* Mobile Bottom Drawer (< 780px): 2-stop detent (60% half / 90% full) for node detail & pinned arc */}
        {mobileDrawerOpen && (
          <aside
            className={`topoMobileDrawer${drawerDetent === "full" ? " is-full" : " is-half"}${pinnedArc ? " is-arc" : " is-server"}${drawerDragging ? " is-dragging" : ""}`}
            data-detent={drawerDetent}
            style={drawerDragY !== 0 ? { transform: `translateY(${drawerDragY}px)` } : undefined}
            aria-label={pinnedArc ? "通道详情" : "节点实时脱敏详情"}
            onTouchStart={(ev) => ev.stopPropagation()}
            onTouchMove={(ev) => ev.stopPropagation()}
            onPointerDown={(ev) => ev.stopPropagation()}
          >
            <div
              className="topoDrawerBar"
              role="button"
              tabIndex={0}
              aria-label={drawerDetent === "full" ? "收起至半开高度" : "展开至全屏高度"}
              onKeyDown={(ev) => {
                if (ev.key === "Enter" || ev.key === " ") {
                  ev.preventDefault();
                  setDrawerDetent((d) => (d === "half" ? "full" : "half"));
                }
              }}
              onPointerDown={(ev) => {
                if ((ev.target as Element | null)?.closest?.(".topoDrawerClose")) return;
                drawerDragRef.current = { pointerId: ev.pointerId, startY: ev.clientY, moved: false };
                setDrawerDragging(true);
                try {
                  ev.currentTarget.setPointerCapture(ev.pointerId);
                } catch {
                  // ignore
                }
              }}
              onPointerMove={(ev) => {
                const drag = drawerDragRef.current;
                if (!drag || drag.pointerId !== ev.pointerId) return;
                const dy = ev.clientY - drag.startY;
                if (Math.abs(dy) > 5) drag.moved = true;
                if (dy > 0) {
                  setDrawerDragY(dy);
                } else if (drawerDetent === "half") {
                  setDrawerDragY(Math.max(-48, dy * 0.45));
                } else {
                  setDrawerDragY(0);
                }
              }}
              onPointerUp={(ev) => {
                const drag = drawerDragRef.current;
                if (!drag || drag.pointerId !== ev.pointerId) return;
                const dy = ev.clientY - drag.startY;
                const wasTap = !drag.moved;
                drawerDragRef.current = null;
                setDrawerDragging(false);
                setDrawerDragY(0);
                if (ev.currentTarget.hasPointerCapture(ev.pointerId)) {
                  try {
                    ev.currentTarget.releasePointerCapture(ev.pointerId);
                  } catch {
                    // ignore
                  }
                }
                if (wasTap) {
                  setDrawerDetent((d) => (d === "half" ? "full" : "half"));
                } else if (dy <= -36) {
                  setDrawerDetent("full");
                } else if (dy >= 42) {
                  if (drawerDetent === "full") {
                    setDrawerDetent("half");
                  } else {
                    handleCloseMobileDrawer();
                  }
                }
              }}
              onPointerCancel={() => {
                drawerDragRef.current = null;
                setDrawerDragging(false);
                setDrawerDragY(0);
              }}
            >
              <span className="topoDrawerHandle" aria-hidden="true" />
              <button
                type="button"
                className="topoDrawerClose"
                onClick={(ev) => {
                  ev.stopPropagation();
                  handleCloseMobileDrawer();
                }}
                aria-label="关闭详情抽屉"
                title="关闭"
              >
                ×
              </button>
            </div>

            <div className="topoDrawerBodyWrap">
              <div ref={drawerBodyRef} className="topoDrawerBody" onScroll={syncDrawerScrollFade}>
                {pinnedArc ? (
                  <div className="topoDrawerArcWrap">
                    <ArcChannelCard arc={pinnedArc} showLatency={effectiveShowLatency} />
                  </div>
                ) : (
                  selectedServer && renderMobileServerDetailBody(selectedServer)
                )}
              </div>
              {drawerCanScrollDown && <div className="topoDrawerFade" aria-hidden="true" />}
            </div>

            {!pinnedArc && selectedServer && (
              <div className="topoDrawerFooter">
                <button
                  type="button"
                  className="topoDrawerHistoryBtn"
                  onClick={() => onOpenServerHistory(selectedServer.id)}
                >
                  查看历史曲线
                </button>
              </div>
            )}
          </aside>
        )}
      </div>
    </section>
  );
}
