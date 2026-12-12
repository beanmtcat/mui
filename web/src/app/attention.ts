import { useCallback, useEffect, useMemo, useState } from "react";
import type { Certificate, Node, Operation, Server, Subscription } from "../api";
import {
  ATTENTION_NAMES_PREVIEW_LIMIT,
  buildAttentionList,
  getServerWarnings,
  type AttentionItem,
  type Notice,
} from "./attentionHelpers";
import { kindLabel } from "./ui";

export { ATTENTION_NAMES_PREVIEW_LIMIT, buildAttentionList, getServerWarnings };
export type { AttentionItem, Notice };

export function useAttention({
  servers,
  nodes,
  failedNodes,
  operations,
  certificates,
  liveSubs,
  pendingNodes,
  pendingSummary,
  serverName,
  agentReleases,
  coreReleases,
  refreshTick,
}: {
  servers: Server[];
  nodes: Node[];
  failedNodes: Node[];
  operations: Operation[];
  certificates: Certificate[];
  liveSubs: Subscription[];
  pendingNodes: (sub: Subscription) => string[];
  pendingSummary: (sub: Subscription) => string;
  serverName: (id: string) => string;
  agentReleases: Record<string, string>;
  coreReleases: Record<string, string>;
  refreshTick: number;
}) {
  const serverWarnings = useCallback((s: Server) => getServerWarnings(s), []);

  // Everything that wants the administrator's attention, worst first.
  const attention: Notice[] = useMemo(
    () =>
      buildAttentionList({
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
      }),
    [servers, nodes, failedNodes, operations, certificates, liveSubs, pendingNodes, pendingSummary, serverName, agentReleases, coreReleases],
  );

  // Read marks live in this browser. Only problems still present keep theirs,
  // so one that clears up and later returns is announced again.
  const [readAttention, setReadAttention] = useState<string[]>(() => {
    try {
      const stored: unknown = JSON.parse(localStorage.getItem("mui-attention-read") || "[]");
      return Array.isArray(stored) ? stored.filter((key): key is string => typeof key === "string") : [];
    } catch {
      return [];
    }
  });
  const saveRead = useCallback((update: (keys: string[]) => string[]) => setReadAttention((current) => {
    const next = update(current);
    try { localStorage.setItem("mui-attention-read", JSON.stringify(next)); } catch { /* Marks then last until reload. */ }
    return next;
  }), []);
  const markRead = useCallback((keys: string[]) => saveRead((current) => [...new Set([...current, ...keys])]), [saveRead]);
  const markUnread = useCallback((key: string) => saveRead((current) => current.filter((item) => item !== key)), [saveRead]);
  useEffect(() => {
    // Lists are empty until the first full refresh; that says nothing yet.
    if (!refreshTick) return;
    const present = new Set(attention.map((item) => item.key));
    if (readAttention.some((key) => !present.has(key))) saveRead((current) => current.filter((key) => present.has(key)));
  }, [attention, refreshTick, readAttention, saveRead]);
  const unreadAttention = useMemo(() => attention.filter((item) => !readAttention.includes(item.key)), [attention, readAttention]);
  const readItems = useMemo(() => attention.filter((item) => readAttention.includes(item.key)), [attention, readAttention]);

  return { serverWarnings, attention, unreadAttention, readItems, markRead, markUnread };
}
