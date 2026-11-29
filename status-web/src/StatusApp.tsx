import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { summarizeCockpitResources } from "./components/cockpitMath";
import type { NocStatusResources } from "./components/NocStatusBar";
import { StatusCockpit } from "./components/StatusCockpit";
import { StatusDetailModal } from "./components/StatusDetailModal";
import { StatusFilters, type GroupFilterOption, type RegionFilterOption } from "./components/StatusFilters";
import { StatusShell } from "./components/StatusShell";
import { MoonIcon, SunIcon } from "./components/ThemeIcons";
import { usePublicHistory } from "./hooks/usePublicHistory";
import { usePublicStatus } from "./hooks/usePublicStatus";
import { usePublicTopology } from "./hooks/usePublicTopology";
import { UNGROUPED_FILTER, UNGROUPED_LABEL } from "./monitor/format";
import { MonitorServerCard } from "./monitor/MonitorServerCard";
import { clamp } from "./monitor/monitorTone";
import { toPublicCardViewModel } from "./monitor/publicCard";
import type { MonitorRange } from "./monitor/types";
import { applyStatusTheme, readInitialStatusTheme, type StatusTheme } from "./theme";
import { summarizeOnlineContinents } from "./topology/geo";

const TopologyBigScreen = lazy(() => import("./topology/TopologyBigScreen"));

const zhCollator = new Intl.Collator("zh-Hans-CN", { numeric: true, sensitivity: "base" });
const MAX_SPARKLINE_POINTS = 60;
const STALE_THRESHOLD_SEC = 15;

function formatLocalClock(date = new Date()): string {
  return date.toTimeString().slice(0, 8);
}

export function StatusApp() {
  const [theme, setTheme] = useState<StatusTheme>(() => readInitialStatusTheme());

  const [groupFilter, setGroupFilter] = useState("");
  const [countryFilter, setCountryFilter] = useState("");
  const [search, setSearch] = useState("");
  const [selectedId, setSelectedId] = useState("");
  const [range, setRange] = useState<MonitorRange>("24h");
  const [activeView, setActiveView] = useState<"cards" | "topology">("cards");
  const [immersive, setImmersive] = useState(false);

  const [nowMs, setNowMs] = useState(() => Date.now());
  const [heartbeatFlash, setHeartbeatFlash] = useState(false);
  const [upHistory, setUpHistory] = useState<number[]>([]);
  const [downHistory, setDownHistory] = useState<number[]>([]);

  const shellRef = useRef<HTMLDivElement | null>(null);
  const userPickedViewRef = useRef(false);
  const initializedDefaultViewRef = useRef(false);

  const handleDisabled = useCallback(() => {
    setSelectedId("");
    setActiveView("cards");
    userPickedViewRef.current = false;
    initializedDefaultViewRef.current = false;
  }, []);

  const {
    pageState,
    data,
    disconnected,
    lastFetchedAt: statusLastFetchedAt,
    fetchSeq: statusFetchSeq,
  } = usePublicStatus(handleDisabled);

  const topologyEnabled = Boolean(data?.showTopology);
  const {
    topology,
    lastFetchedAt: topoLastFetchedAt,
    fetchSeq: topoFetchSeq,
  } = usePublicTopology(topologyEnabled);

  useEffect(() => {
    if (!data) return;
    if (!data.showTopology) {
      if (activeView === "topology") setActiveView("cards");
      return;
    }
    if (!initializedDefaultViewRef.current) {
      initializedDefaultViewRef.current = true;
      if (!userPickedViewRef.current && data.topologyDefaultView) {
        setActiveView("topology");
      }
    }
  }, [data, activeView]);

  const setFullscreenMode = useCallback((on: boolean) => {
    setImmersive(on);
    const el = shellRef.current;
    if (on && el?.requestFullscreen) {
      el.requestFullscreen().catch(() => {});
    } else if (!on && document.fullscreenElement) {
      document.exitFullscreen().catch(() => {});
    }
  }, []);

  useEffect(() => {
    const onFsChange = () => {
      if (!document.fullscreenElement) {
        setImmersive(false);
      }
    };
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === "Escape" && immersive) {
        setFullscreenMode(false);
      }
    };
    document.addEventListener("fullscreenchange", onFsChange);
    window.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("fullscreenchange", onFsChange);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [immersive, setFullscreenMode]);

  const handleSwitchView = useCallback(
    (next: "cards" | "topology") => {
      if (next === "cards" && immersive) {
        setFullscreenMode(false);
      }
      userPickedViewRef.current = true;
      setActiveView(next);
    },
    [immersive, setFullscreenMode],
  );

  const toggleTheme = useCallback(() => {
    setTheme((prev) => {
      const next: StatusTheme = prev === "dark" ? "light" : "dark";
      applyStatusTheme(next);
      return next;
    });
  }, []);

  const servers = useMemo(() => data?.servers ?? [], [data]);

  // Shared 60-point in-memory sparkline history (persists seamlessly across Cards <-> Topology switches)
  useEffect(() => {
    if (statusFetchSeq === 0 || !data) return;
    let sumUp = 0;
    let sumDown = 0;
    for (const s of data.servers) {
      if (!s.online || !s.sample) continue;
      sumUp += Math.max(0, s.sample.netUp);
      sumDown += Math.max(0, s.sample.netDown);
    }
    setUpHistory((prev) => [...prev.slice(-(MAX_SPARKLINE_POINTS - 1)), sumUp]);
    setDownHistory((prev) => [...prev.slice(-(MAX_SPARKLINE_POINTS - 1)), sumDown]);
  }, [statusFetchSeq, data]);

  // Shared 300ms heartbeat flash whenever fresh status or topology data arrives
  const combinedFetchSeq = statusFetchSeq + topoFetchSeq;
  useEffect(() => {
    if (combinedFetchSeq === 0) return;
    setNowMs(Date.now());
    setHeartbeatFlash(true);
    const timer = window.setTimeout(() => setHeartbeatFlash(false), 300);
    return () => window.clearTimeout(timer);
  }, [combinedFetchSeq]);

  // Shared 1s UTC clock & latency readout ticker
  useEffect(() => {
    const id = window.setInterval(() => {
      if (document.visibilityState === "visible") {
        setNowMs(Date.now());
      }
    }, 1000);
    return () => window.clearInterval(id);
  }, []);

  const selectedServer = useMemo(
    () => (selectedId ? servers.find((s) => s.id === selectedId) : undefined),
    [selectedId, servers],
  );

  const { records, pings, loadingDetail } = usePublicHistory(
    selectedServer ? selectedServer.id : "",
    pageState,
    range,
    data?.showPing,
  );

  const groupOptions = useMemo<GroupFilterOption[]>(() => {
    const named = new Set<string>();
    let hasUngrouped = false;
    for (const s of servers) {
      const g = s.group?.trim() || "";
      if (!g || g === UNGROUPED_LABEL) {
        hasUngrouped = true;
      } else {
        named.add(g);
      }
    }
    const opts = [...named]
      .sort((a, b) => zhCollator.compare(a, b))
      .map((g) => ({ value: g, label: g }));
    if (hasUngrouped) {
      opts.push({ value: UNGROUPED_FILTER, label: UNGROUPED_LABEL });
    }
    return opts;
  }, [servers]);

  useEffect(() => {
    if (!groupFilter) return;
    if (!groupOptions.some((o) => o.value === groupFilter)) {
      setGroupFilter("");
    }
  }, [groupFilter, groupOptions]);

  const groupFilteredServers = useMemo(() => {
    if (!groupFilter) return servers;
    return servers.filter((s) => {
      const g = s.group?.trim() || "";
      return groupFilter === UNGROUPED_FILTER ? !g || g === UNGROUPED_LABEL : g === groupFilter;
    });
  }, [servers, groupFilter]);

  const regionOptions = useMemo<RegionFilterOption[]>(() => {
    const counts = new Map<string, number>();
    for (const s of groupFilteredServers) {
      const code = (s.country || "").trim().toUpperCase();
      if (!code) continue;
      counts.set(code, (counts.get(code) ?? 0) + 1);
    }
    return [...counts.entries()]
      .sort((a, b) => (b[1] !== a[1] ? b[1] - a[1] : a[0].localeCompare(b[0])))
      .map(([code, count]) => ({ code, count }));
  }, [groupFilteredServers]);

  useEffect(() => {
    if (!countryFilter) return;
    if (!regionOptions.some((r) => r.code === countryFilter)) {
      setCountryFilter("");
    }
  }, [countryFilter, regionOptions]);

  const filteredServers = useMemo(() => {
    const q = search.trim().toLowerCase();
    return groupFilteredServers.filter((s) => {
      if (countryFilter) {
        const code = (s.country || "").trim().toUpperCase();
        if (code !== countryFilter) return false;
      }
      if (!q) return true;
      const haystack = [s.name, s.group, s.country, s.region, s.city, s.os, s.publicNote]
        .filter(Boolean)
        .join(" ")
        .toLowerCase();
      return haystack.includes(q);
    });
  }, [groupFilteredServers, countryFilter, search]);

  const showingTopology = pageState !== "disabled" && topologyEnabled && activeView === "topology";

  useEffect(() => {
    const nextView = showingTopology ? "topology" : "cards";
    document.documentElement.dataset.view = nextView;
    if (showingTopology && window.scrollY > 0) {
      window.scrollTo(0, 0);
    }
    return () => {
      document.documentElement.dataset.view = "cards";
    };
  }, [showingTopology]);

  // Shared top bar & bottom status bar telemetry
  const hasAlert = useMemo(() => {
    if (disconnected) return true;
    if (servers.some((s) => !s.online)) return true;
    if (topology?.arcs.some((a) => a.status === "down")) return true;
    return false;
  }, [disconnected, servers, topology]);

  const continentSummary = useMemo(() => {
    const list = summarizeOnlineContinents(servers);
    if (list.length === 0) return "暂无在线节点";
    return list.map((item) => `${item.name} ${item.count}`).join(" · ");
  }, [servers]);

  const statusResources = useMemo<NocStatusResources | undefined>(() => {
    const summary = summarizeCockpitResources(servers, false);
    if (!summary.hasOnlineSamples) return undefined;
    return {
      cpuPct: clamp(summary.cpuPct, 0, 100),
      cpuCores: summary.cpuCores,
      ramPct: summary.ramTotal > 0 ? clamp((summary.ramUsed / summary.ramTotal) * 100, 0, 100) : 0,
      ramUsed: summary.ramUsed,
      ramTotal: summary.ramTotal,
      diskPct: summary.diskTotal > 0 ? clamp((summary.diskUsed / summary.diskTotal) * 100, 0, 100) : 0,
      diskUsed: summary.diskUsed,
      diskTotal: summary.diskTotal,
    };
  }, [servers]);

  const generatedTimestampMs = useMemo(() => {
    const raw = showingTopology
      ? topology?.generatedAt || data?.generatedAt
      : data?.generatedAt || topology?.generatedAt;
    if (!raw) return null;
    const parsed = Date.parse(raw);
    return Number.isFinite(parsed) ? parsed : null;
  }, [showingTopology, topology?.generatedAt, data?.generatedAt]);

  const latestFetchMs = useMemo(() => {
    const primary = showingTopology ? topoLastFetchedAt : statusLastFetchedAt;
    return primary ?? statusLastFetchedAt ?? topoLastFetchedAt;
  }, [showingTopology, topoLastFetchedAt, statusLastFetchedAt]);

  const dataLatencySec = useMemo(() => {
    if (generatedTimestampMs !== null) {
      return Math.max(0, (nowMs - generatedTimestampMs) / 1000);
    }
    if (latestFetchMs !== null) {
      return Math.max(0, (nowMs - latestFetchMs) / 1000);
    }
    return 0;
  }, [generatedTimestampMs, latestFetchMs, nowMs]);

  const isDataStale = disconnected || dataLatencySec > STALE_THRESHOLD_SEC;

  const lastUpdatedText = useMemo(() => {
    const ts = generatedTimestampMs ?? latestFetchMs ?? nowMs;
    return formatLocalClock(new Date(ts));
  }, [generatedTimestampMs, latestFetchMs, nowMs]);

  if (pageState === "disabled") {
    return (
      <div className="statusPage monScope" data-view="cards">
        <div className="statusCentered">
          <div className="statusThemeFloat">
            <button
              type="button"
              className="nocIconBtn"
              onClick={toggleTheme}
              aria-label={theme === "dark" ? "切换为浅色外观" : "切换为深色外观"}
              title={theme === "dark" ? "浅色外观" : "深色外观"}
            >
              {theme === "dark" ? <SunIcon /> : <MoonIcon />}
            </button>
          </div>
          <section className="statusDisabledCard" role="status">
            <h1>状态页未开启</h1>
          </section>
        </div>
      </div>
    );
  }

  return (
    <StatusShell
      shellRef={shellRef}
      title={data?.title || "MUI 网络状态"}
      description={data?.description}
      theme={theme}
      viewMode={showingTopology ? "topology" : "cards"}
      isImmersive={immersive}
      hasAlert={hasAlert}
      nowMs={nowMs}
      isStale={isDataStale}
      heartbeatFlash={heartbeatFlash}
      topologyEnabled={topologyEnabled}
      continentSummary={continentSummary}
      resources={statusResources}
      dataLatencySec={dataLatencySec}
      lastUpdatedText={lastUpdatedText}
      onSwitchView={handleSwitchView}
      onToggleTheme={toggleTheme}
      disconnected={disconnected}
      hasData={Boolean(data)}
      background={data?.background}
    >
      {pageState === "loading" && !data ? (
        <section className="statusEmpty">正在加载状态数据…</section>
      ) : !data ? null : (
        <>
          {showingTopology ? (
            <Suspense fallback={<section className="statusEmpty">正在加载流光拓扑大屏…</section>}>
              <TopologyBigScreen
                servers={servers}
                topology={topology}
                showTraffic={data.showTraffic}
                showLatencySetting={Boolean(data.topologyShowLatency)}
                theme={theme}
                nowMs={nowMs}
                upHistory={upHistory}
                downHistory={downHistory}
                isFullscreen={immersive}
                onToggleFullscreen={() => setFullscreenMode(!immersive)}
                onOpenServerHistory={(id) => {
                  if (immersive) setFullscreenMode(false);
                  setSelectedId(id);
                }}
                onSwitchToCards={() => handleSwitchView("cards")}
              />
            </Suspense>
          ) : (
            <>
              <StatusCockpit
                servers={servers}
                showTraffic={data.showTraffic}
                upHistory={upHistory}
                downHistory={downHistory}
              />

              {servers.length > 0 && (
                <div className="nocFilterBand">
                  <div className="nocFilterInner">
                    <StatusFilters
                      groupOptions={groupOptions}
                      groupFilter={groupFilter}
                      onGroupChange={setGroupFilter}
                      regionOptions={regionOptions}
                      countryFilter={countryFilter}
                      onCountryChange={setCountryFilter}
                      search={search}
                      onSearchChange={setSearch}
                    />
                  </div>
                </div>
              )}

              <div className="nocCardsContainer">
                {servers.length === 0 ? (
                  <p className="statusEmpty">暂无公开展示的服务器。</p>
                ) : filteredServers.length === 0 ? (
                  <p className="statusEmpty">没有符合筛选条件的服务器。</p>
                ) : (
                  <div className="monitorGridFrame">
                    <section className="monitorGrid" aria-label="服务器实时状态列表">
                      {filteredServers.map((srv) => (
                        <MonitorServerCard
                          key={srv.id}
                          card={toPublicCardViewModel(srv, data.showTraffic, data.showPing)}
                          generatedAt={data.generatedAt}
                          active={selectedServer?.id === srv.id}
                          onSelect={setSelectedId}
                        />
                      ))}
                    </section>
                  </div>
                )}
              </div>
            </>
          )}

          {selectedServer && (
            <StatusDetailModal
              server={selectedServer}
              range={range}
              onRangeChange={setRange}
              onClose={() => setSelectedId("")}
              loadingDetail={loadingDetail}
              records={records}
              showPing={data.showPing}
              pings={pings}
            />
          )}
        </>
      )}
    </StatusShell>
  );
}
