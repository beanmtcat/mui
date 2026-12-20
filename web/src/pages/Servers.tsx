import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  api,
  bytes,
  canHostNodes,
  mutation,
  type HealthBatchScanResponse,
  type HealthBatchSkippedItem,
  type HealthBatchStatus,
  type InstallGuide,
  type Server,
} from "../api";
import { useApp } from "../app/context";
import { setError } from "../app/feedback";
import { ServerOrderModal } from "../components/ServerOrderSorter";
import FleetSoftwareView from "../components/FleetSoftwareView";
import { buildHealthTooltip, HEALTH_GRADE_META, healthStaleDays } from "../forms/ServerHealthTab";
import {
  canMarkServerFault,
  countryFlag,
  cycleTrafficTone,
  formatBillingCycle,
  formatServerExpiry,
  groupAndSortServers,
  manualFirewall,
  matchesServerGroupFilter,
  rolesText,
  serverFaultActive,
  serverFilterValues,
  serverGroupFilterOptions,
  supportsGitHubUpgrade,
  trafficLimitTypeShortLabels,
} from "../app/helpers";
import { ActionMenu, Empty, HelpTip, parseSort, SortHeader, sortRows, Status, TableWrap, useSelection } from "../app/ui";
import { useUrlParam } from "../app/url";

export default function Servers() {
  const { openModal, servers, healthSummaries, healthBatch, reloadHealth, nodes, forwards, operations, agentReleases, coreReleases, upgradingAgentIDs, updatingAgentIDs, serverWarnings, trafficLimitThreshold, ensureTrafficLimitThreshold, goTo, act, copy, runBatch, setConfirmation, setAgentDownloads, setOfflineServer, openServer, showInstall, deleteServer, matches, protect } = useApp();
  useEffect(() => {
    ensureTrafficLimitThreshold();
  }, [ensureTrafficLimitThreshold]);
  const [q, setQ] = useUrlParam("q"), [groupFilter, setGroupFilter] = useUrlParam("group"),
    [country, setCountry] = useUrlParam("country"), [provider, setProvider] = useUrlParam("provider"),
    [region, setRegion] = useUrlParam("region"), [city, setCity] = useUrlParam("city"), [status, setStatus] = useUrlParam("status"), [healthFilter, setHealthFilter] = useUrlParam("health"), [sortValue, setSort] = useUrlParam("sort"), [view, setView] = useUrlParam("view");
  const isSoftwareView = view === "software";
  const [orderModalOpen, setOrderModalOpen] = useState(false);
  const [batchScanStarting, setBatchScanStarting] = useState(false);
  const [trackedBatch, setTrackedBatch] = useState<{
    batchId: string;
    initialSkipped: HealthBatchSkippedItem[];
    completed?: HealthBatchStatus;
  } | null>(null);
  const sort = parseSort(sortValue, setSort, "");
  const filters = [
    ["服务商", "provider", provider, setProvider],
    ["地区", "region", region, setRegion], ["城市", "city", city, setCity],
  ] as const;
  const groupOptions = useMemo(() => serverGroupFilterOptions(servers), [servers]);
  const hasNamedGroups = useMemo(
    () =>
      servers.some((s) => {
        const g = s.group?.trim();
        return !!g && g !== "未分组";
      }),
    [servers],
  );
  const serverEffectiveHealthGrade = useCallback((s: Server) => {
    const hs = healthSummaries[s.id];
    const fallbackGrade = s.managementMode === "offline" || s.managementMode === "external" ? "unsupported" : "unscanned";
    return hs?.grade || fallbackGrade;
  }, [healthSummaries]);
  const activeExtraFilterCount = [groupFilter, provider, region, city].filter(Boolean).length;
  const [moreFiltersOpen, setMoreFiltersOpen] = useState(() => activeExtraFilterCount > 0);
  const prevExtraFilterCountRef = useRef(activeExtraFilterCount);
  useEffect(() => {
    if (prevExtraFilterCountRef.current === 0 && activeExtraFilterCount > 0) {
      setMoreFiltersOpen(true);
    }
    prevExtraFilterCountRef.current = activeExtraFilterCount;
  }, [activeExtraFilterCount]);
  const filtered = !!(q || groupFilter || country || provider || region || city || status || healthFilter);
  const groupedServers = useMemo(() => {
    const base = servers.filter((s) =>
      matches(q, s.name, rolesText(s.roles), s.group, s.ipv4, s.ipv6, s.outboundIps?.map((entry) => entry.ip).join(" "), s.domain, s.internalAddress, s.provider, s.tags, s.notes) &&
      matchesServerGroupFilter(s, groupFilter) &&
      (!country || s.country?.trim() === country) && (!provider || s.provider?.trim() === provider) &&
      (!region || s.region?.trim() === region) && (!city || s.city?.trim() === city) && (!status || s.status === status) &&
      (!healthFilter || serverEffectiveHealthGrade(s) === healthFilter),
    );
    const sortGetters: Record<string, (s: Server) => string | number> = {
      name: (s) => s.name,
      country: (s) => s.country,
      address: (s) => s.domain || s.ipv4 || s.ipv6 || "",
      status: (s) => s.status,
      traffic: (s) => s.cycleTraffic ? s.cycleTraffic.rx + s.cycleTraffic.tx : (s.networkRx || 0) + (s.networkTx || 0),
      nodes: (s) => nodes.filter((n) => n.serverId === s.id).length,
      forwards: (s) => forwards.filter((f) => f.serverId === s.id && !f.deleting).length,
    };
    return groupAndSortServers(base, sort.key ? (rows) => sortRows(rows, sort, sortGetters) : undefined);
  }, [servers, nodes, forwards, q, groupFilter, country, provider, region, city, status, healthFilter, serverEffectiveHealthGrade, sort.key, sort.descending, matches]);
  const visibleServers = useMemo(() => groupedServers.flatMap((g) => g.items), [groupedServers]);
  const confirmRenew = useCallback((s: Server) => {
    const cycleText = formatBillingCycle(s);
    setConfirmation({
      title: "续期服务器",
      message: `确认将「${s.name}」的到期日顺延一个周期${cycleText ? `（${cycleText}）` : ""}吗？`,
      confirmLabel: "确认续期",
      onConfirm: () => {
        void act(() => mutation<Server>(`/api/servers/${encodeURIComponent(s.id)}/renew`, "POST"), "服务器已续期一个周期");
      },
    });
  }, [act, setConfirmation]);
  const selection = useSelection(visibleServers.map((s) => s.id));
  const picked = servers.filter((s) => selection.has(s.id));
  const upgrading = (s: Server) => operations.some((o) => o.serverId === s.id && ["agent.upgrade", "core.upgrade"].includes(o.kind) && ["queued", "running", "activating"].includes(o.status));
  const gitHubReady = (s: Server) => !agentReleases.releaseVersion || supportsGitHubUpgrade(s.agentVersion || "");
  const agentUpgradable = (s: Server) => s.status !== "revoked" && s.agentSelfUpdate && gitHubReady(s) && !!agentReleases[s.arch] && s.agentBuild !== agentReleases[s.arch] && !upgrading(s);
  const coreUpgradable = (s: Server) => s.status !== "revoked" && s.coreSelfUpdate && gitHubReady(s) && !!s.coreBuild && !!coreReleases[s.arch] && s.coreBuild !== coreReleases[s.arch] && !upgrading(s);
  const batchUpgrade = (title: string, eligible: Server[], path: string, warning: string) => setConfirmation({
    title,
    message: `已选 ${picked.length} 台，其中 ${eligible.length} 台可升级：${eligible.map((s) => s.name).join("、")}。${picked.length > eligible.length ? "其余服务器已是最新、离线或暂不支持，会被跳过。" : ""}${warning}`,
    confirmLabel: "开始升级",
    onConfirm: () => { selection.clear(); void runBatch(title, eligible, (s) => s.name, (s) => mutation("/api/servers/" + s.id + path, "POST")); },
  });
  const batchDelete = () => setConfirmation({
    title: "批量删除服务器",
    message: `确定删除这 ${picked.length} 台服务器？\n${picked.map((s) => s.name).join("、")}\n离线且仍有节点、转发或规则的服务器不会在这里删除，请逐台确认强制删除。此操作无法撤销。`,
    confirmLabel: "删除",
    onConfirm: () => { selection.clear(); void runBatch("批量删除服务器", picked, (s) => s.name, (s) => mutation("/api/servers/" + s.id, "DELETE")); },
  });

  // Poll health overview every 3s while a batch health scan is active.
  useEffect(() => {
    const trackingRunning = !!trackedBatch && !trackedBatch.completed;
    if (!healthBatch && !trackingRunning) return;
    const timer = setInterval(() => {
      void reloadHealth();
    }, 3000);
    return () => clearInterval(timer);
  }, [healthBatch, trackedBatch, reloadHealth]);

  // When a tracked batch finishes (no longer returned as active by GET /api/health),
  // fetch its final status once so the completion summary displays exact done/failed/skipped counts.
  useEffect(() => {
    if (!trackedBatch || trackedBatch.completed) return;
    if (healthBatch && healthBatch.batchId === trackedBatch.batchId) return;
    let cancelled = false;
    api<HealthBatchStatus>(`/api/health/scan/${encodeURIComponent(trackedBatch.batchId)}`)
      .then((st) => {
        if (cancelled) return;
        if (st.running === 0 && st.waiting === 0) {
          setTrackedBatch((prev) => (prev && prev.batchId === st.batchId ? { ...prev, completed: st } : prev));
        }
      })
      .catch(() => {
        // Ignore transient poll errors; next tick will retry if still tracked.
      });
    return () => { cancelled = true; };
  }, [healthBatch, trackedBatch]);

  const startBatchHealthScan = async () => {
    if (picked.length === 0 || batchScanStarting) return;
    setBatchScanStarting(true);
    try {
      const ids = picked.map((s) => s.id);
      const res = await mutation<HealthBatchScanResponse>("/api/health/scan", "POST", { serverIds: ids });
      selection.clear();
      if (res.queued.length === 0) {
        setTrackedBatch({
          batchId: res.batchId,
          initialSkipped: res.skipped || [],
          completed: { batchId: res.batchId, total: 0, done: 0, failed: 0, skipped: 0, running: 0, waiting: 0 },
        });
      } else {
        setTrackedBatch({
          batchId: res.batchId,
          initialSkipped: res.skipped || [],
        });
      }
      void reloadHealth();
    } catch (e) {
      setError((e as Error).message.replace(/^\/api\/[^\s:]+:\s*/, ""));
    } finally {
      setBatchScanStarting(false);
    }
  };

  const runningBatchSkipped = useMemo(() => {
    const initial = healthBatch && trackedBatch && trackedBatch.batchId === healthBatch.batchId ? trackedBatch.initialSkipped : [];
    const live = healthBatch?.skippedItems || [];
    const seen = new Set<string>();
    const out: HealthBatchSkippedItem[] = [];
    for (const item of [...initial, ...live]) {
      if (!seen.has(item.serverId)) {
        seen.add(item.serverId);
        out.push(item);
      }
    }
    return out;
  }, [healthBatch, trackedBatch]);

  const mergedBatchSkipped = useMemo(() => {
    if (!trackedBatch) return [];
    const seen = new Set<string>();
    const out: HealthBatchSkippedItem[] = [];
    for (const item of [...trackedBatch.initialSkipped, ...(trackedBatch.completed?.skippedItems || [])]) {
      if (!seen.has(item.serverId)) {
        seen.add(item.serverId);
        out.push(item);
      }
    }
    return out;
  }, [trackedBatch]);

  const completedBatchFailed = trackedBatch?.completed?.failedItems || [];
  return protect(
          <section className="panel">
            <div className="panelHead serverPanelHead">
              <p className="serverPanelDesc">
                {isSoftwareView ? "汇总各服务器最近一次体检报告中的软件版本分布" : "管理服务器档案、Agent 与 UFW 状态"}
              </p>
              <div className="headerActions">
                {!isSoftwareView && servers.length > 1 && (
                  <button type="button" className="ghost" onClick={() => setOrderModalOpen(true)}>卡片排序</button>
                )}
                <button className="ghost" onClick={() => setAgentDownloads({ arch: "amd64" })}>下载 Agent</button>
                <button className="primary" onClick={() => openServer()}>新建服务器</button>
              </div>
            </div>
            <div className="panelTabBar">
              <div className="settingsTabs panelTabs" role="tablist" aria-label="服务器页面视图">
                <button
                  type="button"
                  role="tab"
                  id="servers-tab-list"
                  aria-selected={!isSoftwareView}
                  aria-controls="servers-panel-list"
                  className={!isSoftwareView ? "active" : ""}
                  onClick={() => setView("")}
                >
                  <span>服务器列表</span>
                  <span className="panelTabCount">{servers.length}</span>
                </button>
                <button
                  type="button"
                  role="tab"
                  id="servers-tab-software"
                  aria-selected={isSoftwareView}
                  aria-controls="servers-panel-software"
                  className={isSoftwareView ? "active" : ""}
                  onClick={() => setView("software")}
                >
                  <span>软件版本</span>
                </button>
              </div>
            </div>
            {isSoftwareView ? (
              <div id="servers-panel-software" role="tabpanel" aria-labelledby="servers-tab-software">
                <FleetSoftwareView
                  onOpenServerHealth={(serverId) => openModal({ kind: "serverIDS", serverId, tab: "health" })}
                />
              </div>
            ) : (
            <div id="servers-panel-list" role="tabpanel" aria-labelledby="servers-tab-list">
            <div className="serverFilterBar">
              <div className="filters serverFilterPrimary">
                <input
                  type="search"
                  className="serverFilterSearch"
                  value={q}
                  onChange={(e) => setQ(e.target.value)}
                  placeholder="搜索名称、地址、服务商或备注"
                  aria-label="搜索服务器"
                />
                <div className="serverFilterControls">
                  <select aria-label="按国家代码筛选服务器" value={country} onChange={(e) => setCountry(e.target.value)}>
                    <option value="">全部国家代码</option>
                    {serverFilterValues(servers, "country").map((item) => <option key={item} value={item}>{item}</option>)}
                  </select>
                  <select aria-label="按状态筛选服务器" value={status} onChange={(e) => setStatus(e.target.value)}>
                    <option value="">全部状态</option>
                    <option value="online">在线</option>
                    <option value="offline">离线</option>
                    <option value="pending">等待接入</option>
                    <option value="revoked">已吊销</option>
                  </select>
                  <select aria-label="按体检等级筛选服务器" value={healthFilter} onChange={(e) => setHealthFilter(e.target.value)}>
                    <option value="">全部体检等级</option>
                    <option value="critical">危险</option>
                    <option value="high">需处理</option>
                    <option value="medium">注意</option>
                    <option value="good">良好</option>
                    <option value="incomplete">检查不完整</option>
                    <option value="unscanned">未体检</option>
                    <option value="unsupported">不支持</option>
                  </select>
                  <button
                    type="button"
                    className={"ghost serverMoreFiltersBtn" + (moreFiltersOpen || activeExtraFilterCount > 0 ? " isActive" : "")}
                    aria-expanded={moreFiltersOpen}
                    aria-controls="server-more-filters"
                    onClick={() => setMoreFiltersOpen((open) => !open)}
                  >
                    {activeExtraFilterCount > 0 ? `更多筛选 · ${activeExtraFilterCount}` : "更多筛选"}
                  </button>
                </div>
                {filtered && (
                  <div className="serverFilterMeta">
                    <button
                      type="button"
                      className="ghost serverFilterClearBtn"
                      onClick={() => { setQ(""); setGroupFilter(""); setCountry(""); setProvider(""); setRegion(""); setCity(""); setStatus(""); setHealthFilter(""); }}
                    >
                      清空筛选
                    </button>
                    <span className="hint" role="status">{q && `已定位：${q} · `}显示 {visibleServers.length} / {servers.length} 台</span>
                  </div>
                )}
              </div>
              {moreFiltersOpen && (
                <div id="server-more-filters" className="filters serverFilterExtra">
                  {(hasNamedGroups || !!groupFilter) && (
                    <select aria-label="按分组筛选服务器" value={groupFilter} onChange={(e) => setGroupFilter(e.target.value)}>
                      <option value="">全部分组</option>
                      {groupOptions.map((opt) => <option key={opt.value} value={opt.value}>{opt.label}</option>)}
                    </select>
                  )}
                  {filters.map(([label, field, value, set]) => (
                    <select key={field} aria-label={`按${label}筛选服务器`} value={value} onChange={(e) => set(e.target.value)}>
                      <option value="">全部{label}</option>
                      {serverFilterValues(servers, field).map((item) => <option key={item} value={item}>{item}</option>)}
                    </select>
                  ))}
                </div>
              )}
            </div>
            {healthBatch && (() => {
              const completed = healthBatch.done + healthBatch.failed + (healthBatch.skipped || 0);
              const runningFailed = healthBatch.failedItems || [];
              return (
                <div className="healthBatchBanner isRunning" role="status">
                  <div className="healthBatchHead">
                    <strong>体检中 {completed} / {healthBatch.total}</strong>
                    <span className="hint">
                      执行中 {healthBatch.running} · 等待中 {healthBatch.waiting} · 成功 {healthBatch.done}
                      {healthBatch.failed > 0 ? ` · 失败 ${healthBatch.failed}` : ""}
                      {(healthBatch.skipped || 0) > 0 ? ` · 队列跳过 ${healthBatch.skipped}` : ""}
                    </span>
                  </div>
                  <progress className="healthBatchProgress" max={Math.max(1, healthBatch.total)} value={completed} />
                  {runningFailed.length > 0 && (
                    <div className="healthBatchSkippedWrap">
                      <span className="hint">已失败 {runningFailed.length} 台：</span>
                      <ul className="healthBatchSkippedList">
                        {runningFailed.map((item) => (
                          <li key={`fail-${item.serverId}`}>
                            <span className="bad">失败</span> · <strong>{item.serverName || item.serverId}</strong>：{item.reason || "执行失败"}
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                  {runningBatchSkipped.length > 0 && (
                    <div className="healthBatchSkippedWrap">
                      <span className="hint">已跳过 {runningBatchSkipped.length} 台：</span>
                      <ul className="healthBatchSkippedList">
                        {runningBatchSkipped.map((item) => (
                          <li key={`skip-${item.serverId}`}>
                            <strong>{item.serverName || item.serverId}</strong>：{item.reason}
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>
              );
            })()}
            {!healthBatch && trackedBatch?.completed && (
              <div className="healthBatchBanner isDone" role="status">
                <div className="healthBatchHead">
                  <strong>
                    批量体检完成：成功 {trackedBatch.completed.done} 台、失败 {trackedBatch.completed.failed} 台、跳过 {mergedBatchSkipped.length} 台
                  </strong>
                  <button
                    type="button"
                    className="textButton"
                    aria-label="关闭批量体检结果"
                    onClick={() => setTrackedBatch(null)}
                  >
                    关闭
                  </button>
                </div>
                {(completedBatchFailed.length > 0 || mergedBatchSkipped.length > 0) && (
                  <ul className="healthBatchSkippedList">
                    {completedBatchFailed.map((item) => (
                      <li key={`fail-${item.serverId}`}>
                        <span className="bad">失败</span> · <strong>{item.serverName || item.serverId}</strong>：{item.reason || "执行失败"}
                      </li>
                    ))}
                    {mergedBatchSkipped.map((item) => (
                      <li key={`skip-${item.serverId}`}>
                        <span className="hint">跳过</span> · <strong>{item.serverName || item.serverId}</strong>：{item.reason}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            )}
            {selection.selected.length > 0 && <div className="batchBar" role="toolbar" aria-label="批量操作">
              <strong>已选 {selection.selected.length} 台</strong>
              <button disabled={batchScanStarting} onClick={() => void startBatchHealthScan()}>
                {batchScanStarting ? "提交体检中…" : "体检选中的服务器"}
              </button>
              <button disabled={!picked.some(agentUpgradable)} onClick={() => batchUpgrade("批量升级 Agent", picked.filter(agentUpgradable), "/agent/upgrade", "节点服务继续运行。")}>升级 Agent</button>
              <button disabled={!picked.some(coreUpgradable)} onClick={() => batchUpgrade("批量升级 sing-box", picked.filter(coreUpgradable), "/core/upgrade", "\n升级时核心会重启，这些服务器上所有节点的连接将中断数秒。")}>升级 sing-box</button>
              <button className="dangerText" onClick={batchDelete}>删除</button>
              <button className="textButton" onClick={selection.clear}>取消选择</button>
            </div>}
            <TableWrap>
              <table className="serverListTable">
                <thead>
                  <tr>
                    <th className="selectCell">
                      <label className="selectAllLabel">
                        <input type="checkbox" aria-label="选择全部服务器" checked={selection.all} onChange={selection.toggleAll} />
                        <span className="selectAllText">全选</span>
                      </label>
                    </th>
                    <SortHeader sort={sort} id="name" label="服务器" />
                    <SortHeader sort={sort} id="country" label="国家 / 服务商 / 地区" />
                    <SortHeader sort={sort} id="address" label="公网地址" />
                    <SortHeader sort={sort} id="status" label="Agent" />
                    <th>UFW</th>
                    <th>体检</th>
                    <SortHeader sort={sort} id="traffic" label="本周期 / 累计流量" title="当前流量周期用量（有限额时展示进度条）及 Agent 采样累计网卡收发量。" />
                    <SortHeader sort={sort} id="nodes" label="节点" />
                    <SortHeader sort={sort} id="forwards" label="转发" title="包含停用和链路自动生成的转发规则；不包含正在删除的规则。" />
                    <th>操作</th>
                  </tr>
                </thead>
                <tbody>
                  {groupedServers.map(({ group, items }) => (
                    <Fragment key={group}>
                      {hasNamedGroups && (
                        <tr className="serverGroupRow">
                          <td colSpan={11}>
                            <div className="serverGroupBar">
                              <strong>{group}</strong>
                              <span>{items.length} 台</span>
                            </div>
                          </td>
                        </tr>
                      )}
                      {items.map((s) => {
                        const expiry = formatServerExpiry(s.expiresAt);
                        const ct = s.cycleTraffic;
                        const cycleLimit = ct?.limit ?? s.trafficLimit ?? 0;
                        const cycleUsed = ct?.used ?? 0;
                        const cycleRx = ct?.rx ?? 0;
                        const cycleTx = ct?.tx ?? 0;
                        const cycleType = ct?.type ?? s.trafficLimitType ?? "sum";
                        const cyclePctRaw = cycleLimit > 0 ? (cycleUsed / cycleLimit) * 100 : 0;
                        const cycleTone = cycleTrafficTone(cycleUsed, cycleLimit, trafficLimitThreshold);
                        const noNicTraffic = s.managementMode === "offline" || s.managementMode === "external";
                        const protState = s.trafficProtectionState;
                        const protActive = !!s.trafficProtectionEnabled && !!protState?.active;
                        const billingHelp = expiry ? `到期：${expiry.fullText}${s.autoRenew && s.billingCycle ? "（自动续期）" : ""}` : "";
                        const mutedHelp = s.alertMuted ? "告警：已静音离线与资源高占用告警" : "";
                        const hasServerNodes = nodes.some((n) => n.serverId === s.id && !n.deleting);
                        const faultEligible = canMarkServerFault(s, hasServerNodes);
                        const faultActive = serverFaultActive(s);
                        const faultHelp = faultActive
                          ? [
                              s.faultMark?.note ? `备注：${s.faultMark.note}` : "已手动标记故障",
                              s.faultMark?.until ? `到期：${new Date(s.faultMark.until).toLocaleString()}` : "不到期",
                            ].join("\n")
                          : "";
                        const osLine = `${s.managementMode === "external" ? "卖家节点" : s.managementMode === "offline" ? "离线管理" : s.os || "待接入"}${s.arch ? ` · ${s.arch}` : ""}`;
                        const locLine = [s.provider, s.region, s.city].filter(Boolean).join(" · ");
                        const addrText = s.domain || s.ipv4 || s.ipv6 || "";
                        const agentLine = s.managementMode === "external" ? "连接信息由卖家提供" : s.managementMode === "offline" ? (!s.offlineExportedAt || s.offlineExportedRevision !== s.revision ? "配置待导出" : `已导出 v${s.offlineExportedRevision}`) : `Agent ${s.agentVersion || "未接入"} · sing-box ${s.coreBuild ? `已安装 ${s.coreVersion || "版本待上报"}` : "未安装"}`;
                        return (
                    <tr key={s.id}>
                      <td className="selectCell"><label className="selectRowLabel"><input type="checkbox" aria-label={`选择 ${s.name}`} checked={selection.has(s.id)} onChange={() => selection.toggle(s.id)} /></label></td>
                      <td>
                        <span className="serverNameLine">
                          <strong title={s.name}>{s.name}</strong>
                          {faultActive && (
                            <span className="pill bad" title={faultHelp}>
                              故障
                            </span>
                          )}
                          {s.reapplyPending && s.managementMode !== "offline" && s.managementMode !== "external" && s.status !== "revoked" && (
                            <span
                              className="pill warn"
                              title={!manualFirewall(s) && s.firewallConflict
                                ? "重新接入后配置尚未恢复：请先处理防火墙冲突或切换为手动管理防火墙"
                                : !manualFirewall(s) && s.ufwStatus !== "active"
                                ? "重新接入后配置尚未恢复：请先初始化 UFW（完成后会自动下发全部节点与转发配置）"
                                : "重新接入后配置待恢复：等待 Agent 上报后自动下发，也可在菜单中点击「重新下发配置」"}
                            >
                              待恢复配置
                            </span>
                          )}
                          {(s.idsSummary?.suspiciousPortCount || 0) > 0 && (
                            <button
                              type="button"
                              className="pill bad idsPillButton"
                              title="点击查看可疑监听端口并处理"
                              onClick={() => openModal({ kind: "serverIDS", serverId: s.id })}
                            >
                              {s.idsSummary!.suspiciousPortCount} 个可疑端口
                            </button>
                          )}
                          {expiry && expiry.tone !== "neutral" && (
                            <span className={`pill ${expiry.tone}`} title={expiry.fullText}>
                              {expiry.remainText}
                            </span>
                          )}
                          {serverWarnings(s).length > 0 && <HelpTip label={`${s.name} 的 ${serverWarnings(s).length} 项提醒`} text={serverWarnings(s).join("\n")} warning />}
                        </span>
                        <small title={osLine}>{osLine}</small>
                        {(s.idsSummary?.sshFails24h || 0) > 0 && (
                          <button
                            type="button"
                            className="serverIdsLine"
                            title="点击查看近 24 小时 SSH 登录失败统计与主机安全事件"
                            onClick={() => openModal({ kind: "serverIDS", serverId: s.id })}
                          >
                            SSH 失败 {s.idsSummary!.sshFails24h} 次 · {s.idsSummary!.sshUniqueIps24h} IP (24h)
                          </button>
                        )}
                      </td>
                      <td>
                        <span className="serverCountry">{countryFlag(s.country) && <span className="serverFlag" aria-hidden="true">{countryFlag(s.country)}</span>}{s.country}</span>
                        <small title={locLine || undefined}>{locLine || "—"}</small>
                      </td>
                      <td className="mono serverAddressCol">
                        <span className="serverAddressCell">
                          <span className="serverAddress" title={addrText || undefined}>{addrText || "—"}</span>
                          {(!!s.outboundIps?.length || s.autoSyncPublicIp || s.internalAddress || s.domain && (s.ipv4 || s.ipv6)) && <HelpTip label={`${s.name} 的地址`} text={[s.domain && `域名：${s.domain}`, s.ipv4 && `IPv4：${s.ipv4}`, s.ipv6 && `IPv6：${s.ipv6}`, s.internalAddress && `内网：${s.internalAddress}`, s.autoSyncPublicIp && "公网 IP 自动同步", ...(s.outboundIps || []).map((entry) => entry.interface + " · " + entry.ip)].filter(Boolean).join("\n")} />}
                        </span>
                      </td>
                      <td>
                        <span className="serverAgentLine"><Status value={s.managementMode !== "offline" && s.managementMode !== "external" && s.status === "online" ? upgradingAgentIDs.has(s.id) ? "upgrading" : updatingAgentIDs.has(s.id) ? "updating" : s.status : s.status} /><HelpTip label={`${s.name} 的管理状态`} text={s.managementMode === "external"
                          ? ["外部节点由卖家运行；面板不安装 Agent、不修改防火墙，也无法确认服务状态或统计其流量。", billingHelp, mutedHelp].filter(Boolean).join("\n")
                          : s.managementMode === "offline"
                          ? [s.offlineExportedAt ? `已导出版本 ${s.offlineExportedRevision}` : "尚未导出配置", (!s.offlineExportedAt || s.offlineExportedRevision !== s.revision) && `配置待导出 · 版本 ${s.revision || 1}`, "实时连通性未知", billingHelp, mutedHelp].filter(Boolean).join("\n")
                          : [
                            `Agent：${s.agentVersion || "未接入"}`,
                            upgradingAgentIDs.has(s.id) ? "Agent 升级中，等待新版上报" :
                              s.agentSelfUpdate && agentReleases[s.arch] ? s.agentBuild === agentReleases[s.arch] ? "Agent 已是当前构建" : "Agent 有可用升级" :
                                !s.agentSelfUpdate && s.agentVersion ? "需先人工升级 Agent 一次" : "",
                            updatingAgentIDs.has(s.id) && "配置更新中，等待 Agent 应用",
                            s.agentVersion && (s.releaseKeyPinned ? "升级需发布签名" : "升级未启用签名校验"),
                            `类型：${rolesText(s.roles)}`,
                            `sing-box 安装：${s.coreBuild ? s.coreVersion || "版本待上报" : "未安装"}`,
                            s.coreBuild && "这里显示已安装的二进制版本，不代表 sing-box 服务正在运行；无启用节点时 Agent 0.6.22 会停用服务。",
                            s.coreSelfUpdate && s.coreBuild && coreReleases[s.arch] ? s.coreBuild === coreReleases[s.arch] ? "核心已是当前构建" : "核心有可用升级" : !s.coreSelfUpdate && s.agentVersion ? "升级 Agent 后可一键升级核心" : "",
                            operations.some((o) => o.serverId === s.id && ["agent.upgrade", "core.upgrade"].includes(o.kind) && ["queued", "running", "activating"].includes(o.status)) && "程序升级进行中，详情见操作记录",
                            billingHelp,
                            mutedHelp,
                          ].filter(Boolean).join("\n")} /></span>
                        <small className="mono" title={agentLine}>{agentLine}</small>
                      </td>
                      <td>
                        <button type="button" className="serverListLink" title={`查看「${s.name}」的防火墙`} aria-label={`查看「${s.name}」的防火墙`} onClick={() => {
                          goTo("firewall", s.id);
                        }}>
                          <Status value={manualFirewall(s) ? "manual" : s.firewallConflict ? "conflict" : s.ufwStatus} />
                        </button>
                      </td>
                      <td>
                        {(() => {
                          const hs = healthSummaries[s.id];
                          const fallbackGrade = s.managementMode === "offline" || s.managementMode === "external" ? "unsupported" : "unscanned";
                          const grade = hs?.grade || fallbackGrade;
                          const meta = hs?.staleAfterReenroll
                            ? { label: "重接入待体检", cls: "pill warn" }
                            : (HEALTH_GRADE_META[grade] || HEALTH_GRADE_META.unscanned);
                          const staleDays = hs?.staleAfterReenroll ? 0 : healthStaleDays(hs?.scannedAt);
                          return (
                            <div className="serverHealthCell">
                              <button
                                type="button"
                                className={`${meta.cls} idsPillButton`}
                                title={buildHealthTooltip(hs)}
                                onClick={() => openModal({ kind: "serverIDS", serverId: s.id, tab: "health" })}
                              >
                                {hs?.activeScan ? "体检中…" : meta.label}
                              </button>
                              {staleDays > 0 && !hs?.activeScan && (
                                <small className="serverHealthStale">{staleDays} 天前</small>
                              )}
                            </div>
                          );
                        })()}
                      </td>
                      <td
                        className="serverTraffic"
                        title={[
                          ct && `本周期：${ct.startAt.slice(0, 10)} 至 ${ct.resetAt.slice(0, 10)}（↑ ${bytes(cycleTx)} · ↓ ${bytes(cycleRx)}）`,
                          !noNicTraffic && `整机累计：↓ ${bytes(s.networkRx || 0)} · ↑ ${bytes(s.networkTx || 0)}`,
                          s.trafficProtectionEnabled && (protActive
                            ? `入口超额保护：已触发（触发用量 ${bytes(protState?.triggeredUsed || 0)}，影响首跳链路 ${protState?.affectedRouteIds?.length || 0} 条${protState?.triggeredAt ? `，时间 ${protState.triggeredAt.slice(0, 16).replace("T", " ")}` : ""}）`
                            : `入口超额保护：已开启（阈值 ${s.trafficProtectionThreshold || 95}%）`),
                        ].filter(Boolean).join("\n") || undefined}
                      >
                        {noNicTraffic && cycleLimit <= 0 ? (
                          "—"
                        ) : cycleLimit > 0 ? (
                          <>
                            <span className={cycleTone === "danger" || protActive ? "dangerText" : cycleTone === "warning" ? "warnText" : ""}>
                              {bytes(cycleUsed)} / {bytes(cycleLimit)} ({cyclePctRaw.toFixed(0)}%)
                            </span>
                            {protActive ? (
                              <small className="dangerText">
                                超额保护已触发 · 暂停 {protState?.affectedRouteIds?.length || 0} 条首跳链路
                              </small>
                            ) : s.trafficProtectionEnabled ? (
                              <small>
                                保护阈值 {s.trafficProtectionThreshold || 95}% · {noNicTraffic ? trafficLimitTypeShortLabels[cycleType] : `↓ ${bytes(s.networkRx || 0)} · ↑ ${bytes(s.networkTx || 0)}`}
                              </small>
                            ) : (
                              <small>
                                {noNicTraffic
                                  ? trafficLimitTypeShortLabels[cycleType]
                                  : `↓ ${bytes(s.networkRx || 0)} · ↑ ${bytes(s.networkTx || 0)}`}
                              </small>
                            )}
                          </>
                        ) : ct ? (
                          <>
                            <span>本周期 {bytes(cycleRx + cycleTx)}</span>
                            <small>↓ {bytes(s.networkRx || 0)} · ↑ {bytes(s.networkTx || 0)}</small>
                          </>
                        ) : (
                          <>
                            <span>↓ {bytes(s.networkRx || 0)}</span>
                            <small>↑ {bytes(s.networkTx || 0)}</small>
                          </>
                        )}
                      </td>
                      <td className="mono"><button type="button" className="serverListLink" title={`查看「${s.name}」的节点`} aria-label={`查看「${s.name}」的节点`} onClick={() => {
                        goTo("nodes", s.id, {});
                      }}>{nodes.filter((n) => n.serverId === s.id).length}</button></td>
                      <td className="mono"><button type="button" className="serverListLink" title={`查看「${s.name}」的转发`} aria-label={`查看「${s.name}」的转发`} onClick={() => {
                        goTo("forwards", s.id, {});
                      }}>{forwards.filter((f) => f.serverId === s.id && !f.deleting).length}</button></td>
                      <td>
                        <div className="actions">
                          <button onClick={() => openServer(s)}>编辑</button>
                          {s.managementMode === "offline" && <button onClick={() => setOfflineServer(s)}>离线配置</button>}
                          <ActionMenu>
                          <button type="button" onClick={() => openModal({ kind: "relay", to: s.id })}>作为中转</button>
                          <button type="button" onClick={() => openModal({ kind: "serverIDS", serverId: s.id })}>主机安全</button>
                          {(faultEligible || faultActive) && (
                            faultActive ? (
                              <button
                                type="button"
                                onClick={() => void act(() => mutation("/api/servers/" + s.id + "/fault", "DELETE"), "已解除服务器故障标记")}
                              >
                                解除故障
                              </button>
                            ) : (
                              <button type="button" onClick={() => openModal({ kind: "serverFault", serverId: s.id })}>
                                标记故障…
                              </button>
                            )
                          )}
                          {!!s.billingCycle && (
                            <button
                              disabled={!s.expiresAt || s.status === "revoked"}
                              title={!s.expiresAt ? "请先在服务器设置中填写到期日" : s.status === "revoked" ? "凭据已吊销，无法续期" : undefined}
                              onClick={() => confirmRenew(s)}
                            >
                              续期一个周期
                            </button>
                          )}
                          {s.managementMode !== "offline" && s.managementMode !== "external" && <>
                          {nodes.some((n) => n.serverId === s.id && !n.deleting) && (
                            <button
                              type="button"
                              onClick={() => openModal({ kind: "serverMigrate", serverId: s.id })}
                            >
                              迁移全部节点…
                            </button>
                          )}
                          <button
                            disabled={s.status === "revoked" || !s.agentSelfUpdate || !!agentReleases.releaseVersion && !supportsGitHubUpgrade(s.agentVersion || "") || !agentReleases[s.arch] || s.agentBuild === agentReleases[s.arch] || operations.some((o) => o.serverId === s.id && ["agent.upgrade", "core.upgrade"].includes(o.kind) && ["queued", "running", "activating"].includes(o.status))}
                            title={s.status === "revoked" ? "凭据已吊销，请重新接入后升级" : !s.agentSelfUpdate ? "当前 Agent 不支持自更新；请先手动安装新版一次"
                              : agentReleases.releaseVersion && !supportsGitHubUpgrade(s.agentVersion || "") ? "当前 Agent 不支持 GitHub 直下升级，请先用新版接入命令重装一次"
                              : !agentReleases[s.arch] ? agentReleases[s.arch + "Error"] || "该架构的 Agent 发布文件不可用"
                              : s.agentBuild === agentReleases[s.arch] ? "已是当前发布构建"
                              : operations.some((o) => o.serverId === s.id && ["agent.upgrade", "core.upgrade"].includes(o.kind) && ["queued", "running", "activating"].includes(o.status)) ? "已有升级任务在进行，详情见操作记录"
                              : agentReleases.releaseVersion ? "从 GitHub Release 下载并校验新版本，节点服务继续运行" : "下载并校验新版本，节点服务继续运行"}
                            onClick={() => act(() => mutation("/api/servers/" + s.id + "/agent/upgrade", "POST"), "Agent 升级已排队；重启上报新构建后才会显示成功")}
                          >
                            一键升级 Agent
                          </button>
                          <button
                            disabled={s.status === "revoked" || !s.coreSelfUpdate || !!agentReleases.releaseVersion && !supportsGitHubUpgrade(s.agentVersion || "") || !coreReleases[s.arch] || s.coreBuild === coreReleases[s.arch] || operations.some((o) => o.serverId === s.id && ["agent.upgrade", "core.upgrade"].includes(o.kind) && ["queued", "running", "activating"].includes(o.status))}
                            title={s.status === "revoked" ? "凭据已吊销，请重新接入后安装或升级" : !s.coreSelfUpdate ? "请先将 Agent 升级到支持 sing-box 自更新的版本" : agentReleases.releaseVersion && !supportsGitHubUpgrade(s.agentVersion || "") ? "当前 Agent 不支持 GitHub 直下升级，请先用新版接入命令重装一次" : !coreReleases[s.arch] ? coreReleases[s.arch + "Error"] || "该架构的 sing-box 发布文件不可用" : s.coreBuild ? "先验证新核心和现有配置，再重启核心；该服务器的节点连接将短暂中断，失败会恢复旧版本" : "下载并验证 sing-box，然后安装到该服务器"}
                            onClick={() => {
                              const run = () => { void act(() => mutation("/api/servers/" + s.id + "/core/upgrade", "POST"), s.coreBuild ? "sing-box 升级已排队" : "sing-box 安装已排队"); };
                              if (!s.coreBuild) return run();
                              setConfirmation({
                                title: "升级 sing-box",
                                message: `升级「${s.name}」的 sing-box？\n升级时核心会重启，这台服务器上所有节点的连接将中断数秒。新核心无法启动时会自动恢复旧版本。`,
                                confirmLabel: "升级",
                                onConfirm: run,
                              });
                            }}
                          >
                            {s.coreBuild ? "一键升级 sing-box" : canHostNodes(s) ? "安装 sing-box" : "安装 sing-box 并设为落地"}
                          </button>
                          <button
                            title={s.status === "pending" ? undefined : "生成接入命令。在目标机执行后会视为重新接入：全部节点、转发与防火墙配置将重新下发，原有体检忽略会暂停，需重新体检后逐项复核。"}
                            onClick={() =>
                              act(async () => {
                                const v = await mutation<InstallGuide>(
                                  "/api/servers/" + s.id + "/enrollment",
                                  "POST",
                                );
                                showInstall(v, s.name, "online", s.arch, s.status !== "pending");
                              }, "首次接入 / 手动修复命令已生成")
                            }
                          >
                            首次接入 / 手动修复
                          </button>
                          <button
                            disabled={s.status !== "online" || (!manualFirewall(s) && (s.ufwStatus !== "active" || !!s.firewallConflict))}
                            title={s.status === "revoked"
                              ? "凭据已吊销，请先重新接入"
                              : s.status !== "online"
                              ? "服务器不在线，上线后可重新下发配置"
                              : !manualFirewall(s) && !!s.firewallConflict
                              ? "检测到防火墙冲突，请先处理冲突或切换为手动管理防火墙"
                              : !manualFirewall(s) && s.ufwStatus !== "active"
                              ? "UFW 尚未启用；请先初始化 UFW（完成后会自动下发配置）"
                              : "重新向 Agent 下发该服务器的全部节点、转发与防火墙配置"}
                            onClick={() => void act(() => mutation("/api/servers/" + s.id + "/apply", "POST"), "已排队重新下发配置")}
                          >
                            重新下发配置
                          </button>
                          <button
                            disabled={manualFirewall(s) || s.ufwStatus === "active" || s.status !== "online"}
                            title={manualFirewall(s) ? "手动管理模式不操作 UFW" : s.ufwStatus === "active" ? "UFW 已启用" : s.status !== "online" ? "服务器不在线" : ""}
                            onClick={() =>
                              setConfirmation({
                                title: "初始化 UFW",
                                message: `在「${s.name}」上启用 UFW？\n启用后默认拒绝 SSH 以外的所有入站连接：这台机器上的其他对外服务会立刻无法访问，直到为它们添加允许规则。\nSSH 端口会先被放行；如果 2 分钟内 Agent 无法向面板确认，UFW 会自动关闭。`,
                                confirmLabel: "启用 UFW",
                                onConfirm: () => {
                                  void act(() => mutation("/api/servers/" + s.id + "/ufw/init", "POST"), "UFW 初始化已排队");
                                },
                              })
                            }
                          >
                            初始化 UFW
                          </button>
                          <button
                            onClick={() => {
                              setConfirmation({
                                title: "吊销 Agent 凭据",
                                message: `吊销「${s.name}」的 Agent 凭据？面板会立即拒绝旧凭据；Agent 0.6.21 起会停止请求。已在服务器上运行的节点和转发不会被远程停用，需要停机时请复制卸载命令并在目标服务器执行。重新接入需生成新命令。`,
                                confirmLabel: "吊销凭据",
                                onConfirm: () => {
                                  void act(
                                    () =>
                                      mutation(
                                        "/api/servers/" + s.id + "/revoke",
                                        "POST",
                                      ),
                                    "Agent 凭据已吊销",
                                  );
                                },
                              });
                            }}
                          >
                            吊销 Agent
                          </button>
                          <button onClick={() => void copy(`(
set -eu
mui_uninstall=$(mktemp)
trap 'rm -f "$mui_uninstall"' EXIT HUP INT TERM
curl -fsSL '${window.location.origin}/download/uninstall.sh' -o "$mui_uninstall"
if [ "$(id -u)" -eq 0 ]; then sh "$mui_uninstall"; else sudo sh "$mui_uninstall"; fi
)`)} title="复制后在目标服务器运行；停止并删除 MUI Agent、转发和 sing-box 服务，不改动 UFW 规则">
                            复制卸载命令
                          </button>
                          </>}
                          <button
                            className="dangerText"
                            onClick={() => deleteServer(s)}
                          >
                            删除
                          </button>
                          </ActionMenu>
                        </div>
                      </td>
                    </tr>
                        );
                      })}
                    </Fragment>
                  ))}
                </tbody>
              </table>
              {!visibleServers.length && <Empty text={servers.length ? "没有符合筛选条件的服务器" : "还没有服务器，点击右上角添加"} />}
            </TableWrap>
            </div>
            )}
            {orderModalOpen && <ServerOrderModal onClose={() => setOrderModalOpen(false)} />}
          </section>,
  );
}
