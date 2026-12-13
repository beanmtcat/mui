import { lazy, Suspense, useCallback, useMemo, useState } from "react";
import { bytes } from "../api";
import { ATTENTION_NAMES_PREVIEW_LIMIT, type Notice } from "../app/attention";
import { useApp } from "../app/context";
import { buildDashboardSeries, type DashboardPeriod } from "../app/helpers";
import { Empty, kindLabel, Status, TableWrap } from "../app/ui";

const TrafficChart = lazy(() => import("../components/TrafficChart"));

const DASH_PERIODS: { id: DashboardPeriod; label: string }[] = [
  { id: "today", label: "今日" },
  { id: "week", label: "近一周" },
  { id: "month", label: "近一月" },
];

type StatCard =
  | { label: string; value: string; note: string; hint?: string; kind: "ratio"; pct: number; tone: string }
  | { label: string; value: string; note: string; hint?: string; kind: "split"; upPct: number; hasTraffic: boolean };

// Shown until the first server, node and subscription exist. Dismissing it is
// a preference of this browser, not something the panel needs to remember.
function Onboarding() {
  const { servers, nodes, subs, goTo, openServer, openNode, openSubscription } = useApp();
  const [hidden, setHidden] = useState(() => { try { return localStorage.getItem("mui-onboarding-hidden") === "1"; } catch { return false; } });
  const steps = [
    { done: servers.length > 0, title: "添加服务器", detail: "录入服务器，并在目标机运行接入命令", action: () => { goTo("servers"); openServer(); } },
    { done: servers.some((s) => s.status === "online" || s.managementMode === "external" || s.managementMode === "offline"), title: "等待服务器上线", detail: "在线 Agent 接入后这里会自动更新", action: () => goTo("servers") },
    { done: nodes.length > 0, title: "创建节点", detail: "在落地或中转服务器上建节点", action: () => { goTo("nodes"); openNode(); } },
    { done: subs.length > 0, title: "创建订阅", detail: "把节点或链路分发给客户端", action: () => { goTo("subscriptions"); openSubscription(); } },
  ];
  if (hidden || steps.every((step) => step.done)) return null;
  const next = steps.find((step) => !step.done);
  return <section className="panel onboarding">
    <div className="panelHead">
      <div><h2>开始使用</h2><p>按顺序完成下面几步，就能得到第一条可用的订阅</p></div>
      <button className="textButton" onClick={() => { try { localStorage.setItem("mui-onboarding-hidden", "1"); } catch { /* A session-only dismissal is fine. */ } setHidden(true); }}>不再显示</button>
    </div>
    <ol className="onboardingSteps">
      {steps.map((step) => <li key={step.title} className={step.done ? "done" : step === next ? "current" : ""}>
        <div><strong>{step.title}</strong><small>{step.detail}</small></div>
        {step === next && <button className="primary" onClick={step.action}>去完成</button>}
      </li>)}
    </ol>
  </section>;
}

export default function Dashboard() {
  const { servers, nodes, subs, customers, operations, summary, dashPeriod, setDashPeriod, dashLoading, dashSeries, ranking, attention, unreadAttention, readItems, markRead, markUnread, liveSubs, failedNodes, split, activeNodes, onlineServers, agentServers, goTo, serverName, protect } = useApp();
  const periodLabel = DASH_PERIODS.find((p) => p.id === dashPeriod)?.label ?? "今日";
  const total = useCallback((v: { uplink: number; downlink: number }) => v.uplink + v.downlink, []);
  const topNodes = useMemo(() => [...ranking.nodes].sort((x, y) => total(y) - total(x)).slice(0, 5), [ranking, total]);
  const topNodeNames = useMemo(() => {
    const map = new Map<string, { name: string; nodeCount: number; uplink: number; downlink: number }>();
    for (const u of ranking.nodes) {
      const node = nodes.find((item) => item.id === u.id);
      const name = (node?.name || "").trim() || "已删除的节点";
      const existing = map.get(name);
      if (existing) {
        existing.uplink += u.uplink;
        existing.downlink += u.downlink;
        existing.nodeCount += 1;
      } else {
        map.set(name, { name, nodeCount: 1, uplink: u.uplink, downlink: u.downlink });
      }
    }
    return [...map.values()].sort((x, y) => total(y) - total(x)).slice(0, 5);
  }, [ranking, nodes, total]);
  const serverTrafficMap = useMemo(() => {
    const map = new Map<string, { uplink: number; downlink: number }>();
    for (const u of ranking.servers || []) {
      map.set(u.id, { uplink: u.uplink, downlink: u.downlink });
    }
    return map;
  }, [ranking]);
  const periodUsageByServer = useCallback((id: string): { uplink: number; downlink: number; source: "nic" | "nodes" } => {
    const nic = serverTrafficMap.get(id);
    if (nic) return { ...nic, source: "nic" };
    let uplink = 0;
    let downlink = 0;
    for (const u of ranking.nodes) {
      if (nodes.find((n) => n.id === u.id)?.serverId === id) {
        uplink += u.uplink;
        downlink += u.downlink;
      }
    }
    return { uplink, downlink, source: "nodes" };
  }, [serverTrafficMap, ranking, nodes]);
  const topServers = useMemo(() =>
    servers
      .map((sv) => {
        const usage = periodUsageByServer(sv.id);
        return { sv, usage, sum: total(usage) };
      })
      .sort((a, b) => b.sum - a.sum)
      .slice(0, 8),
  [servers, periodUsageByServer, total]);
  const chartView = useMemo(() => buildDashboardSeries(dashSeries, dashPeriod), [dashSeries, dashPeriod]);
  const chartMeta = useMemo(() => {
    if (dashPeriod === "today") {
      return {
        subtitle: "今日（0 点至今），按小时汇总",
        emptyText: "今日流量为 0",
        detailsLabel: "查看逐小时数据",
      };
    }
    const prefix = dashPeriod === "week" ? "近一周（7 天）" : "近一月（30 天）";
    const byDay = chartView.granularity === "day";
    return {
      subtitle: `${prefix}，${byDay ? "按天汇总" : "按小时汇总"}`,
      emptyText: `${periodLabel}流量为 0`,
      detailsLabel: byDay ? "查看逐日数据" : "查看逐小时数据",
    };
  }, [dashPeriod, chartView.granularity, periodLabel]);
  const [showRead, setShowRead] = useState(false);
  const [expandedNames, setExpandedNames] = useState<Record<string, boolean>>({});
  const renderAttentionBody = (item: Notice) => {
    const names = item.names;
    if (!names || names.length === 0) return <div className="grow">{item.text}</div>;
    const expanded = !!expandedNames[item.key];
    const visible = expanded ? names : names.slice(0, ATTENTION_NAMES_PREVIEW_LIMIT);
    const hiddenCount = names.length - visible.length;
    return (
      <div className="grow">
        <div>{item.text}</div>
        <div className="attentionNames">
          {visible.map((name, idx) => (
            <span className="attentionNameTag" key={`${name}-${idx}`}>{name}</span>
          ))}
          {names.length > ATTENTION_NAMES_PREVIEW_LIMIT && (
            <button
              type="button"
              className="attentionNamesToggle"
              aria-expanded={expanded}
              onClick={() => setExpandedNames((prev) => ({ ...prev, [item.key]: !prev[item.key] }))}
            >
              {expanded ? "收起" : `+${hiddenCount}`}
            </button>
          )}
        </div>
      </div>
    );
  };
  const totalUplink = useMemo(() => nodes.reduce((sum, n) => sum + n.uplink, 0), [nodes]);
  const totalDownlink = useMemo(() => nodes.reduce((sum, n) => sum + n.downlink, 0), [nodes]);
  const totalTraffic = totalUplink + totalDownlink;
  const ratio = (num: number, den: number) => (den > 0 ? Math.min(100, Math.round((num / den) * 100)) : 0);
  const statCards = useMemo<StatCard[]>(() => [
    {
      label: "在线服务器",
      value: `${onlineServers.length} / ${agentServers.length}`,
      note: agentServers.length === onlineServers.length ? "全部在线" : `${agentServers.length - onlineServers.length} 台离线或未接入`,
      kind: "ratio" as const,
      pct: ratio(onlineServers.length, agentServers.length),
      tone: agentServers.length > 0 && onlineServers.length < agentServers.length ? "warn" : "good",
    },
    {
      label: "运行中节点",
      value: `${activeNodes.length} / ${nodes.length}`,
      note: failedNodes.length ? `${failedNodes.length} 个应用失败` : `${nodes.filter((n) => !n.enabled).length} 个已停用`,
      kind: "ratio" as const,
      pct: ratio(activeNodes.length, nodes.length),
      tone: failedNodes.length > 0 ? "bad" : "good",
    },
    {
      label: "有效订阅",
      value: `${liveSubs.length} / ${subs.length}`,
      note: `${customers.length} 个客户`,
      kind: "ratio" as const,
      pct: ratio(liveSubs.length, subs.length),
      tone: "accent",
    },
    {
      label: "今日流量",
      value: bytes(summary.today.uplink + summary.today.downlink),
      note: split(summary.today),
      kind: "split" as const,
      upPct: ratio(summary.today.uplink, summary.today.uplink + summary.today.downlink),
      hasTraffic: summary.today.uplink + summary.today.downlink > 0,
    },
    {
      label: "近一个月流量",
      hint: "近 30 天（含今日）累计流量",
      value: bytes(summary.month.uplink + summary.month.downlink),
      note: split(summary.month),
      kind: "split" as const,
      upPct: ratio(summary.month.uplink, summary.month.uplink + summary.month.downlink),
      hasTraffic: summary.month.uplink + summary.month.downlink > 0,
    },
    {
      label: "累计流量",
      value: bytes(totalTraffic),
      note: totalTraffic > 0 ? split({ uplink: totalUplink, downlink: totalDownlink }) : "全部节点",
      kind: "split" as const,
      upPct: ratio(totalUplink, totalTraffic),
      hasTraffic: totalTraffic > 0,
    },
  ], [onlineServers, agentServers, activeNodes, nodes, failedNodes, liveSubs, subs, customers, summary, split, totalTraffic, totalUplink, totalDownlink]);
  const maxNodeTraffic = topNodes.length ? Math.max(total(topNodes[0]), 1) : 1;
  const maxNodeNameTraffic = topNodeNames.length ? Math.max(total(topNodeNames[0]), 1) : 1;
  const attentionSection = (unreadAttention.length > 0 || showRead) ? (
    <section className="panel">
      <div className="panelHead">
        <h2>需要关注</h2>
        <div className="attentionTools">
          {unreadAttention.length > 0 && <span className="hint">{unreadAttention.length} 项未读</span>}
          {unreadAttention.length > 1 && <button className="textButton" onClick={() => markRead(unreadAttention.map((item) => item.key))}>全部已读</button>}
          {readItems.length > 0 && <button className="textButton" aria-expanded={showRead} onClick={() => setShowRead(!showRead)}>{showRead ? "隐藏已读" : `已读 ${readItems.length} 项`}</button>}
        </div>
      </div>
      {unreadAttention.length ? (
        unreadAttention.slice(0, 12).map((item) => (
          <div className="listRow attention" key={item.key}>
            <span className={"status " + (item.tone === "info" ? "idle" : item.tone)} aria-label={item.tone === "bad" ? "严重" : item.tone === "warn" ? "警告" : "提示"} />
            {renderAttentionBody(item)}
            <button className="textButton" onClick={() => goTo(item.tab, item.server ?? "", item.q ? { q: item.q } : {})}>查看</button>
            <button className="textButton" onClick={() => markRead([item.key])}>已读</button>
          </div>
        ))
      ) : (
        <div className="listRow attention"><span className="status good" /><div className="grow">{attention.length ? "没有未读事项。" : "一切正常，没有需要处理的事项。"}</div></div>
      )}
      {unreadAttention.length > 12 && <div className="listRow attention"><div className="grow hint">另有 {unreadAttention.length - 12} 项未显示</div></div>}
      {showRead && readItems.map((item) => (
        <div className="listRow attention attentionRead" key={item.key}>
          <span className="status idle" aria-label="已读" />
          {renderAttentionBody(item)}
          <button className="textButton" onClick={() => goTo(item.tab, item.server ?? "", item.q ? { q: item.q } : {})}>查看</button>
          <button className="textButton" onClick={() => markUnread(item.key)}>标为未读</button>
        </div>
      ))}
    </section>
  ) : (
    <section className="panel attentionCompact">
      <div className="listRow attention">
        <span className="status good">正常</span>
        <div className="grow">{attention.length ? "没有未读事项。" : "一切正常，没有需要处理的事项。"}</div>
        {readItems.length > 0 && <button className="textButton" aria-expanded={showRead} onClick={() => setShowRead(true)}>已读 {readItems.length} 项</button>}
      </div>
    </section>
  );
  return protect(<>
    <Onboarding />
    {unreadAttention.length > 0 && attentionSection}
    <div className="dashKpiStrip">
      {statCards.map((c) => (
        <div className="dashKpiCell" key={c.label} title={c.hint}>
          <span className="dashKpiLabel">{c.label}</span>
          <strong className="dashKpiValue">{c.value}</strong>
          {c.kind === "ratio" ? (
            <div className="statBar" aria-hidden="true">
              <div className={`statBarFill ${c.tone}`} style={{ width: `${c.pct}%` }} />
            </div>
          ) : (
            <div className="statBar split" aria-hidden="true">
              {c.hasTraffic && <>
                <div className="statBarFill up" style={{ width: `${c.upPct}%` }} />
                <div className="statBarFill down" style={{ width: `${100 - c.upPct}%` }} />
              </>}
            </div>
          )}
          <small className="dashKpiNote" title={c.note}>{c.note}</small>
        </div>
      ))}
    </div>
            {unreadAttention.length === 0 && attentionSection}
            <div className="dashPeriodBar">
              <h2>流量统计</h2>
              <div className="dashPanelTools">
                {dashLoading && <span className="hint">加载中…</span>}
                <div className="dashSegTabs" role="group" aria-label="统计时间范围">
                  {DASH_PERIODS.map((p) => (
                    <button
                      key={p.id}
                      type="button"
                      aria-pressed={dashPeriod === p.id}
                      className={dashPeriod === p.id ? "active" : ""}
                      onClick={() => setDashPeriod(p.id)}
                    >
                      {p.label}
                    </button>
                  ))}
                </div>
              </div>
            </div>
            <section className="panel">
              <div className="panelHead">
                <h2>全部节点流量</h2>
              </div>
              {chartView.points.length ? (
                <Suspense fallback={<div className="trafficChart"><Empty text="正在加载图表…" /></div>}>
                  <TrafficChart
                    points={chartView.points}
                    granularity={chartView.granularity}
                    subtitle={chartMeta.subtitle}
                    emptyText={chartMeta.emptyText}
                    detailsLabel={chartMeta.detailsLabel}
                  />
                </Suspense>
              ) : (
                <div className="trafficChart"><Empty text="暂无流量样本" /></div>
              )}
            </section>
            <div className="twoCol">
              <section className="panel">
                <div className="panelHead">
                  <h2>{periodLabel}节点流量排行</h2>
                  <button className="textButton" onClick={() => goTo("nodes", "")}>全部节点 →</button>
                </div>
                {topNodes.length ? (
                  <table className="dashRankTable"><tbody>
                    {topNodes.map((u, index) => {
                      const node = nodes.find((n) => n.id === u.id);
                      const pct = Math.max(4, Math.round((total(u) / maxNodeTraffic) * 100));
                      return (
                        <tr key={u.id}>
                          <td className="rank"><span className={"rankBadge" + (index < 3 ? " top" : "")}>{index + 1}</span></td>
                          <td className="dashRankMain">
                            <strong className="dashRankName">{node?.name || "已删除的节点"}</strong>
                            <small className="dashRankSub">{node ? serverName(node.serverId) : "—"}</small>
                            <div className="rankBar" aria-hidden="true"><div className="rankBarFill" style={{ width: `${pct}%` }} /></div>
                          </td>
                          <td className="num"><span className="dashRankTotal">{bytes(total(u))}</span><small className="dashRankSplit">{split(u)}</small></td>
                        </tr>
                      );
                    })}
                  </tbody></table>
                ) : <Empty text={`${periodLabel}还没有流量`} />}
              </section>
              <section className="panel">
                <div className="panelHead">
                  <h2>{periodLabel}节点名称流量排行</h2>
                  <button className="textButton" onClick={() => goTo("nodes", "")}>全部节点 →</button>
                </div>
                {topNodeNames.length ? (
                  <table className="dashRankTable"><tbody>
                    {topNodeNames.map((u, index) => {
                      const pct = Math.max(4, Math.round((total(u) / maxNodeNameTraffic) * 100));
                      return (
                        <tr key={u.name}>
                          <td className="rank"><span className={"rankBadge" + (index < 3 ? " top" : "")}>{index + 1}</span></td>
                          <td className="dashRankMain">
                            <strong className="dashRankName">{u.name}</strong>
                            <small className="dashRankSub">{u.nodeCount} 个节点</small>
                            <div className="rankBar" aria-hidden="true"><div className="rankBarFill" style={{ width: `${pct}%` }} /></div>
                          </td>
                          <td className="num"><span className="dashRankTotal">{bytes(total(u))}</span><small className="dashRankSplit">{split(u)}</small></td>
                        </tr>
                      );
                    })}
                  </tbody></table>
                ) : (
                  <Empty text={`${periodLabel}还没有流量`} />
                )}
              </section>
            </div>
            <div className="twoCol">
              <section className="panel">
                <div className="panelHead">
                  <h2>服务器</h2>
                  <button className="textButton" onClick={() => goTo("servers")}>查看全部 →</button>
                </div>
                {servers.length ? (
                  <TableWrap>
                    <table className="dashServerTable">
                      <thead><tr><th>服务器</th><th>状态</th><th>节点</th><th className="num">{periodLabel}流量</th></tr></thead>
                      <tbody>
                        {topServers.map(({ sv, usage, sum }) => {
                          const isNodeFallback = usage.source === "nodes" && sum > 0;
                          return (
                            <tr key={sv.id}>
                              <td><button type="button" className="textButton rowLink" onClick={() => goTo("servers", "", { q: sv.name })}><strong>{sv.name}</strong></button><small className="mono">{sv.country} · {sv.domain || sv.ipv4 || sv.ipv6}</small></td>
                              <td><Status value={sv.status} /></td>
                              <td className="mono">{nodes.filter((n) => n.serverId === sv.id && n.enabled && n.status === "active").length} / {nodes.filter((n) => n.serverId === sv.id).length}</td>
                              <td
                                className="num"
                                title={isNodeFallback ? "该服务器本周期无整机网卡流量记录，显示的是节点流量合计" : undefined}
                              >
                                {bytes(sum)}
                                {sum > 0 && (
                                  <small>{isNodeFallback ? `节点合计 · ${split(usage)}` : split(usage)}</small>
                                )}
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </TableWrap>
                ) : (
                  <Empty text="暂无服务器" />
                )}
              </section>
              <section className="panel">
                <div className="panelHead">
                  <h2>最近任务</h2>
                  <button className="textButton" onClick={() => goTo("operations")}>查看全部 →</button>
                </div>
                {operations.length ? (
                  operations.slice(0, 7).map((o) => (
                    <div className="listRow" key={o.id}>
                      <div className="grow">
                        <strong>{kindLabel(o.kind)}</strong>
                        <small>
                          {serverName(o.serverId)} ·{" "}
                          {new Date(o.createdAt).toLocaleString()}
                        </small>
                      </div>
                      <Status value={o.status} />
                    </div>
                  ))
                ) : (
                  <Empty text="暂无任务记录" />
                )}
              </section>
            </div>
  </>);
}
