import { canHostNodes, type Certificate, type Node, type Operation, type Server, type Subscription } from "../api.ts";
import type { Tab } from "./helpers.ts";

// `key` names the problem, not its wording: "expires in 12 days" must stay read
// tomorrow. The tone is part of it, so a problem that gets worse comes back.
export type Notice = {
  key: string;
  tone: "bad" | "warn" | "info";
  text: string;
  names?: string[];
  tab: Tab;
  server?: string;
  q?: string;
};
export type AttentionItem = Notice;

export const ATTENTION_NAMES_PREVIEW_LIMIT = 8;

function isManualFirewall(server?: Partial<Server>): boolean {
  return server?.firewallMode === "manual";
}

function isGitHubUpgradeSupported(version: string): boolean {
  const match = /^(\d+)\.(\d+)\.(\d+)/.exec(version);
  if (!match) return false;
  const [major, minor, patch] = match.slice(1).map(Number);
  return major > 0 || minor > 6 || (minor === 6 && patch >= 19);
}

// Issues needing attention; ordinary traffic sampling states are not alerts.
export function getServerWarnings(s: Server): string[] {
  const out: string[] = [];
  if (s.detectedIpv4 && s.ipv4 && s.detectedIpv4 !== s.ipv4)
    out.push(`Agent 检测到 IPv4 ${s.detectedIpv4}，与填写的不同`);
  if (s.detectedIpv6 && s.ipv6 && s.detectedIpv6 !== s.ipv6)
    out.push(`Agent 检测到 IPv6 ${s.detectedIpv6}，与填写的不同`);
  if (Math.abs(s.clockSkewSeconds || 0) > 60)
    out.push(`系统时间与面板相差 ${s.clockSkewSeconds} 秒，请检查时间同步`);
  if (s.firewallConflict && !isManualFirewall(s))
    out.push(`${s.firewallConflict} 正在管理防火墙，面板已停止写入 UFW`);
  if (s.status === "online" && s.statsStatus === "unavailable")
    out.push("节点流量采样不可用，请检查 Agent 和 sing-box");
  if ((s.idsSummary?.suspiciousPortCount || 0) > 0)
    out.push(`发现 ${s.idsSummary!.suspiciousPortCount} 个可疑监听端口，请在主机安全中核查`);
  if (s.reapplyPending && s.managementMode !== "offline" && s.managementMode !== "external" && s.status !== "revoked") {
    if (!isManualFirewall(s) && s.firewallConflict)
      out.push("重新接入后配置尚未下发；请先处理防火墙冲突或切换为手动管理防火墙");
    else if (!isManualFirewall(s) && s.ufwStatus !== "active")
      out.push("重新接入后配置尚未下发；请先初始化 UFW（完成后会自动恢复配置）或切换为手动管理防火墙");
    else
      out.push("重新接入后配置待恢复，等待 Agent 上报并自动下发（也可点击「重新下发配置」）");
  }
  return out;
}

export type BuildAttentionInput = {
  servers: Server[];
  nodes: Node[];
  failedNodes: Node[];
  operations: Operation[];
  certificates: Certificate[];
  liveSubs: Subscription[];
  pendingNodes: (sub: Subscription) => string[];
  pendingSummary: (sub: Subscription) => string;
  serverName: (id: string) => string;
  kindLabel: (kind: string) => string;
  agentReleases: Record<string, string>;
  coreReleases: Record<string, string>;
  nowMs?: number;
};

// Everything that wants the administrator's attention, worst first.
export function buildAttentionList({
  servers,
  nodes,
  failedNodes,
  operations,
  certificates,
  liveSubs,
  pendingNodes,
  pendingSummary,
  serverName,
  kindLabel,
  agentReleases,
  coreReleases,
  nowMs = Date.now(),
}: BuildAttentionInput): Notice[] {
  const list: Notice[] = [];
  for (const sv of servers) {
    if (sv.managementMode === "offline" && (!sv.offlineExportedAt || sv.offlineExportedRevision !== sv.revision))
      list.push({ key: `export:${sv.id}`, tone: "info", tab: "servers", q: sv.name, text: `服务器 ${sv.name} 的离线配置待导出并在目标机应用` });
    else if (sv.status === "offline")
      list.push({ key: `offline:${sv.id}`, tone: "bad", tab: "servers", q: sv.name, text: `服务器 ${sv.name} 离线，最后上报于 ${sv.lastSeen ? new Date(sv.lastSeen).toLocaleString() : "未知时间"}` });
    else if (sv.status === "pending")
      list.push({ key: `pending:${sv.id}`, tone: "info", tab: "servers", q: sv.name, text: `服务器 ${sv.name} 尚未接入 Agent` });
    else {
      if (!isManualFirewall(sv) && sv.ufwStatus && sv.ufwStatus !== "active" && !sv.firewallConflict)
        list.push({ key: `ufw:${sv.id}`, tone: "warn", tab: "servers", q: sv.name, text: `服务器 ${sv.name} 的 UFW 未启用，请初始化 UFW 或选择手动管理防火墙` });
      if (sv.statsStatus === "unavailable")
        list.push({ key: `stats:${sv.id}`, tone: "warn", tab: "servers", q: sv.name, text: `服务器 ${sv.name} 的流量统计不可用` });
    }
    for (const warning of getServerWarnings(sv))
      list.push({ key: `warning:${sv.id}:${warning.replace(/[\d.:a-f-]+/gi, "")}`, tone: "warn", tab: "servers", q: sv.name, text: `${sv.name}：${warning}` });
  }
  for (const n of failedNodes)
    list.push({ key: `node:${n.id}`, tone: "bad", tab: "nodes", server: n.serverId, q: n.name, text: `节点 ${n.name}（${serverName(n.serverId)}）应用失败${n.error ? "：" + n.error : ""}` });
  for (const sv of servers) {
    const latest = operations.find((o) => o.serverId === sv.id);
    if (latest?.status === "failed" && !failedNodes.some((n) => n.serverId === sv.id))
      list.push({ key: `task:${latest.id}`, tone: "bad", tab: "operations", server: sv.id, text: `${sv.name} 最近一次任务失败（${kindLabel(latest.kind)}）${latest.error ? "：" + latest.error : ""}` });
  }
  for (const c of certificates) {
    // Expiry comes from the server (daysUntilExpiry / expiringSoon).
    const days = c.daysUntilExpiry;
    if (c.expiringSoon === true || (days !== undefined && days < 30)) {
      const text = days === undefined
        ? `证书 ${c.domain} 即将到期（30 天内）`
        : days < 0 ? `证书 ${c.domain} 已过期` : `证书 ${c.domain} 将在 ${days} 天后到期`;
      list.push({ key: `certificate:${c.id}`, tone: days !== undefined && days < 7 ? "bad" : "warn", tab: "certificates", q: c.domain, text });
    }
  }
  for (const sub of liveSubs) {
    const waiting = pendingNodes(sub);
    if (waiting.length)
      list.push({ key: `sub-pending:${sub.id}`, tone: "warn", tab: "subscriptions", q: sub.name, text: `订阅 ${sub.name} 有 ${waiting.length} 项尚未生效：${pendingSummary(sub)}` });
    const days = sub.expiresAt ? Math.floor((new Date(sub.expiresAt).getTime() - nowMs) / 86400000) : Infinity;
    if (days < 7)
      list.push({ key: `sub-expiry:${sub.id}`, tone: "info", tab: "subscriptions", q: sub.name, text: `订阅 ${sub.name} 将在 ${days < 1 ? "今天" : days + " 天后"}到期` });
  }
  const gitHubReady = (sv: Server) => !agentReleases.releaseVersion || isGitHubUpgradeSupported(sv.agentVersion || "");
  const agentUpgradable = servers.filter((sv) =>
    sv.status === "online" && sv.agentSelfUpdate && gitHubReady(sv) &&
    !!agentReleases[sv.arch] && sv.agentBuild !== agentReleases[sv.arch],
  );
  if (agentUpgradable.length)
    list.push({
      key: `agent-upgrades:${agentUpgradable.map((sv) => sv.id).join()}`,
      tone: "info",
      tab: "servers",
      text: `${agentUpgradable.length} 台服务器有可用的 Agent 升级`,
      names: agentUpgradable.map((sv) => sv.name),
    });
  // Only prompt sing-box upgrades on servers that actually use sing-box:
  // exit servers or node-hosting transit servers with sing-box installed.
  const nodeServerIDs = new Set(nodes.filter((n) => !n.deleting).map((n) => n.serverId));
  const coreUpgradable = servers.filter((sv) =>
    sv.status === "online" && sv.coreSelfUpdate && gitHubReady(sv) &&
    !!sv.coreBuild && !!coreReleases[sv.arch] && sv.coreBuild !== coreReleases[sv.arch] &&
    canHostNodes(sv) && (sv.roles.includes("exit") || nodeServerIDs.has(sv.id)),
  );
  if (coreUpgradable.length)
    list.push({
      key: `core-upgrades:${coreUpgradable.map((sv) => sv.id).join()}`,
      tone: "info",
      tab: "servers",
      text: `${coreUpgradable.length} 台服务器有可用的 sing-box 升级`,
      names: coreUpgradable.map((sv) => sv.name),
    });
  const toneOrder = { bad: 0, warn: 1, info: 2 };
  list.sort((x, y) => toneOrder[x.tone] - toneOrder[y.tone]);
  for (const item of list) item.key = `${item.tone}:${item.key}`;
  return list;
}
