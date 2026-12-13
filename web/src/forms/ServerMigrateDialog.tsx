import { useEffect, useMemo, useRef, useState } from "react";
import {
  api,
  canMigrateTargetServer,
  mutation,
  type NodeMigrateRequest,
  type ServerBatchMigratePreview,
} from "../api";
import { useApp } from "../app/context";
import { setError } from "../app/feedback";
import { Field, SubmitButton, useBusy } from "../app/ui";
import { Dialog } from "./Dialog";

type RowOverride = {
  port: string;
  snellPort: string;
  certificateId: string;
  tlsName: string;
};

function buildOverridesMap(
  rows: Record<string, RowOverride>,
  nodesById: Map<string, { protocol: string; shadowTlsHost?: string }>,
): Record<string, NodeMigrateRequest> {
  const out: Record<string, NodeMigrateRequest> = {};
  for (const [nodeId, row] of Object.entries(rows)) {
    const meta = nodesById.get(nodeId);
    const req: NodeMigrateRequest = {};
    const port = Number(row.port);
    if (Number.isInteger(port) && port > 0) req.port = port;
    if (meta?.protocol === "snell" && meta.shadowTlsHost) {
      const sp = Number(row.snellPort);
      if (Number.isInteger(sp) && sp > 0) req.snellPort = sp;
    }
    if (meta?.protocol === "anytls") {
      req.certificateId = row.certificateId;
      req.tlsName = row.tlsName.trim();
    }
    out[nodeId] = req;
  }
  return out;
}

export default function ServerMigrateDialog({ serverId }: { serverId: string }) {
  const { servers, nodes, certificates, act, closeModal } = useApp();
  const sourceServer = servers.find((s) => s.id === serverId);
  const sourceNodes = useMemo(
    () => nodes.filter((n) => n.serverId === serverId && !n.deleting),
    [nodes, serverId],
  );
  const nodesById = useMemo(() => new Map(sourceNodes.map((n) => [n.id, n])), [sourceNodes]);
  const eligibleTargets = useMemo(
    () => servers.filter((s) => canMigrateTargetServer(s, serverId)),
    [servers, serverId],
  );

  const { busy, run } = useBusy();
  const [targetServerId, setTargetServerId] = useState("");
  const [rowOverrides, setRowOverrides] = useState<Record<string, RowOverride>>({});
  const [preview, setPreview] = useState<ServerBatchMigratePreview | null>(null);
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState("");
  const [initializedTarget, setInitializedTarget] = useState("");
  const reqSeq = useRef(0);

  const targetServer = servers.find((s) => s.id === targetServerId);

  // Initial batch preview when target changes; adopt suggested ports/certs and re-verify.
  useEffect(() => {
    if (!sourceServer || !targetServerId) {
      setPreview(null);
      setLoadError("");
      setRowOverrides({});
      setInitializedTarget("");
      return;
    }
    const seq = ++reqSeq.current;
    setLoading(true);
    setLoadError("");
    void (async () => {
      try {
        const initial = await api<ServerBatchMigratePreview>(
          `/api/servers/${sourceServer.id}/nodes/migrate/preview?targetServerId=${encodeURIComponent(targetServerId)}`,
        );
        if (seq !== reqSeq.current) return;

        const nextRows: Record<string, RowOverride> = {};
        let adopted = false;
        for (const np of initial.nodes) {
          const orig = nodesById.get(np.nodeId);
          const isSnellWithTLS = np.protocol === "snell" && !!orig?.shadowTlsHost;
          const isAnyTLS = np.protocol === "anytls";
          const portVal = np.suggested.port || orig?.port || 0;
          const snellVal = isSnellWithTLS ? (np.suggested.snellPort || orig?.snellPort || 0) : 0;
          const certVal = isAnyTLS ? (np.suggested.certificateId || "") : "";
          const tlsVal = isAnyTLS ? (np.suggested.tlsName || orig?.tlsName || "") : "";
          nextRows[np.nodeId] = {
            port: portVal ? String(portVal) : "",
            snellPort: snellVal ? String(snellVal) : "",
            certificateId: certVal,
            tlsName: tlsVal,
          };
          if (!np.suggested.portReusable && portVal > 0 && portVal !== orig?.port) adopted = true;
          if (isSnellWithTLS && np.suggested.snellPortReusable === false && snellVal > 0 && snellVal !== orig?.snellPort) adopted = true;
          if (isAnyTLS && certVal && certVal !== orig?.certificateId) adopted = true;
        }
        setRowOverrides(nextRows);

        if (adopted) {
          const overridesJSON = JSON.stringify(buildOverridesMap(nextRows, nodesById));
          const second = await api<ServerBatchMigratePreview>(
            `/api/servers/${sourceServer.id}/nodes/migrate/preview?targetServerId=${encodeURIComponent(targetServerId)}&overrides=${encodeURIComponent(overridesJSON)}`,
          );
          if (seq !== reqSeq.current) return;
          setPreview(second);
        } else {
          setPreview(initial);
        }
        setInitializedTarget(targetServerId);
      } catch (e) {
        if (seq !== reqSeq.current) return;
        setPreview(null);
        setLoadError((e as Error).message);
      } finally {
        if (seq === reqSeq.current) setLoading(false);
      }
    })();
  }, [sourceServer?.id, targetServerId]);

  const overridesKey = useMemo(() => JSON.stringify(rowOverrides), [rowOverrides]);

  // Re-run batch preview whenever any row's port/cert override is edited by the user.
  useEffect(() => {
    if (!sourceServer || !targetServerId || initializedTarget !== targetServerId) return;
    const timer = window.setTimeout(() => {
      const seq = ++reqSeq.current;
      setLoading(true);
      setLoadError("");
      void (async () => {
        try {
          const overridesJSON = JSON.stringify(buildOverridesMap(rowOverrides, nodesById));
          const res = await api<ServerBatchMigratePreview>(
            `/api/servers/${sourceServer.id}/nodes/migrate/preview?targetServerId=${encodeURIComponent(targetServerId)}&overrides=${encodeURIComponent(overridesJSON)}`,
          );
          if (seq !== reqSeq.current) return;
          setPreview(res);
        } catch (e) {
          if (seq !== reqSeq.current) return;
          setLoadError((e as Error).message);
        } finally {
          if (seq === reqSeq.current) setLoading(false);
        }
      })();
    }, 200);
    return () => window.clearTimeout(timer);
  }, [overridesKey]);

  if (!sourceServer) {
    return (
      <Dialog title="批量迁移节点" value={null} initial={null} busy={false}>
        <form onSubmit={(e) => { e.preventDefault(); closeModal(); }}>
          <p className="hint">服务器不存在。</p>
          <div className="dialogActions">
            <button type="button" onClick={closeModal}>关闭</button>
          </div>
        </form>
      </Dialog>
    );
  }

  const updateRow = (nodeId: string, patch: Partial<RowOverride>) => {
    setRowOverrides((prev) => ({
      ...prev,
      [nodeId]: {
        ...(prev[nodeId] || { port: "", snellPort: "", certificateId: "", tlsName: "" }),
        ...patch,
      },
    }));
  };

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!targetServerId || !preview?.canMigrate) return;
    const overrides = buildOverridesMap(rowOverrides, nodesById);
    setError("");
    void run(async () => {
      const ok = await act(
        () => mutation(`/api/servers/${sourceServer.id}/nodes/migrate`, "POST", { targetServerId, overrides }),
        `已启动 ${preview.nodes.length} 个节点的批量迁移：目标服务器就绪前，原服务器将继续提供服务`,
      );
      if (ok) closeModal();
    });
  };

  const readyCount = preview ? preview.nodes.filter((n) => n.canMigrate).length : 0;
  const totalCount = preview ? preview.nodes.length : sourceNodes.length;

  return (
    <Dialog title={`迁移全部节点 · ${sourceServer.name}`} value={null} initial={null} busy={busy} wide>
      <form onSubmit={submit} className="migrateForm">
        <div className="migrateSourceBar">
          <div>
            <span className="migrateMetaLabel">迁出服务器</span>
            <strong>{sourceServer.name}</strong>
          </div>
          <div>
            <span className="migrateMetaLabel">待迁移节点</span>
            <span className="mono">{sourceNodes.length} 个</span>
          </div>
        </div>

        <Field label="目标服务器 *">
          <select
            required
            value={targetServerId}
            onChange={(e) => setTargetServerId(e.target.value)}
            disabled={busy}
          >
            <option value="">选择可承载节点的在线服务器</option>
            {eligibleTargets.map((s) => (
              <option key={s.id} value={s.id}>
                {s.name}
                {s.country ? ` (${s.country})` : ""}
                {s.ipv4 ? ` · ${s.ipv4}` : ""}
              </option>
            ))}
          </select>
        </Field>

        {eligibleTargets.length === 0 && (
          <div className="migrateAlert isWarn" role="status">
            <strong>没有可用的目标服务器</strong>
            <p>目标服务器需为在线管理模式、状态在线、已安装 sing-box 且具备中转或落地角色。</p>
          </div>
        )}

        {targetServerId && loadError && (
          <div className="migrateAlert isDanger" role="alert">
            <strong>预检失败</strong>
            <p>{loadError}</p>
          </div>
        )}

        {targetServerId && loading && !preview && (
          <p className="hint" role="status">正在逐个预检 {sourceNodes.length} 个节点…</p>
        )}

        {preview && (
          <>
            {preview.blockers.length > 0 && (
              <div className="migrateAlert isDanger" role="alert">
                <strong>无法执行批量迁移</strong>
                <ul>
                  {preview.blockers.map((b, i) => <li key={i}>{b}</li>)}
                </ul>
              </div>
            )}

            {preview.warnings.length > 0 && (
              <div className="migrateAlert isWarn" role="status">
                <strong>未随节点迁移的服务器资源（需另行处理）</strong>
                <ul>
                  {preview.warnings.map((w, i) => <li key={i}>{w}</li>)}
                </ul>
              </div>
            )}

            <div className="migrateSection">
              <div className="migrateBatchHead">
                <h3>节点预检清单</h3>
                <span className={"hint mono " + (readyCount === totalCount && totalCount > 0 ? "migrateGoodText" : "migrateWarnText")}>
                  {loading ? "重新校验中…" : `已通过 ${readyCount} / ${totalCount}`}
                </span>
              </div>

              <div className="migrateBatchTableWrap">
                <table className="migrateBatchTable">
                  <thead>
                    <tr>
                      <th>节点</th>
                      <th>目标端口 / 证书</th>
                      <th>预检结果</th>
                    </tr>
                  </thead>
                  <tbody>
                    {preview.nodes.map((np) => {
                      const orig = nodesById.get(np.nodeId);
                      const row = rowOverrides[np.nodeId] || { port: String(np.suggested.port || ""), snellPort: "", certificateId: "", tlsName: "" };
                      const isSnellWithTLS = np.protocol === "snell" && !!orig?.shadowTlsHost;
                      const isAnyTLS = np.protocol === "anytls";
                      const impactBits: string[] = [];
                      if (np.impact.routes.length > 0) impactBits.push(`${np.impact.routes.length} 链路`);
                      if (np.impact.subscriptions.length > 0) impactBits.push(`${np.impact.subscriptions.length} 订阅`);
                      if (np.impact.agentProxies.length > 0) impactBits.push(`${np.impact.agentProxies.length} 代理`);
                      return (
                        <tr key={np.nodeId} className={np.canMigrate ? "" : "isBlocked"}>
                          <td data-label="节点">
                            <strong>{np.nodeName}</strong>
                            <div className="migrateRowMeta">
                              <span className="chip">{np.protocol.toUpperCase()}</span>
                              {orig && <span className="mono hint">原 :{orig.port}</span>}
                              {impactBits.length > 0 && <span className="hint">{impactBits.join(" · ")}</span>}
                            </div>
                          </td>
                          <td data-label="目标端口 / 证书">
                            <div className="migrateInlineFields">
                              <label className="migrateMiniField">
                                <span>端口</span>
                                <input
                                  type="number"
                                  min={1}
                                  max={65535}
                                  value={row.port}
                                  aria-label={`${np.nodeName} 目标端口`}
                                  onChange={(e) => updateRow(np.nodeId, { port: e.target.value })}
                                />
                              </label>
                              {isSnellWithTLS && (
                                <label className="migrateMiniField">
                                  <span>Snell 内层</span>
                                  <input
                                    type="number"
                                    min={1}
                                    max={65535}
                                    value={row.snellPort}
                                    aria-label={`${np.nodeName} Snell 内层端口`}
                                    onChange={(e) => updateRow(np.nodeId, { snellPort: e.target.value })}
                                  />
                                </label>
                              )}
                              {isAnyTLS && (
                                <>
                                  <label className="migrateMiniField isWide">
                                    <span>证书</span>
                                    <select
                                      value={row.certificateId}
                                      aria-label={`${np.nodeName} TLS 证书`}
                                      onChange={(e) => {
                                        const c = certificates.find((item) => item.id === e.target.value);
                                        updateRow(np.nodeId, { certificateId: e.target.value, tlsName: row.tlsName || c?.domain || "" });
                                      }}
                                    >
                                      <option value="">选择证书</option>
                                      {certificates.map((c) => (
                                        <option key={c.id} value={c.id}>{c.name || c.domain}</option>
                                      ))}
                                    </select>
                                  </label>
                                  <label className="migrateMiniField isWide">
                                    <span>SNI</span>
                                    <input
                                      value={row.tlsName}
                                      aria-label={`${np.nodeName} TLS 域名`}
                                      onChange={(e) => updateRow(np.nodeId, { tlsName: e.target.value })}
                                    />
                                  </label>
                                </>
                              )}
                            </div>
                          </td>
                          <td data-label="预检结果">
                            {np.canMigrate ? (
                              <span className="migrateStatusTag isOk">通过</span>
                            ) : (
                              <div className="migrateCellIssues isDanger">
                                {np.blockers.map((b, i) => <div key={i}>{b}</div>)}
                              </div>
                            )}
                            {np.warnings.length > 0 && (
                              <div className="migrateCellIssues isWarn">
                                {np.warnings.map((w, i) => <div key={i}>{w}</div>)}
                              </div>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
              <p className="hint migrateDualNote">
                全部节点通过预检后才会执行；迁移期间原服务器继续服务，目标服务器生效后自动撤下旧实例。
              </p>
            </div>
          </>
        )}

        <div className="dialogActions">
          <button type="button" className="ghost" onClick={closeModal} disabled={busy}>取消</button>
          <SubmitButton
            busy={busy}
            disabled={!targetServerId || loading || !preview?.canMigrate}
            label={targetServer ? `迁移全部 ${totalCount} 个节点到 ${targetServer.name}` : "确认批量迁移"}
          />
        </div>
      </form>
    </Dialog>
  );
}
