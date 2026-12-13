import { useEffect, useMemo, useRef, useState } from "react";
import {
  api,
  canMigrateTargetServer,
  mutation,
  type NodeMigratePreview,
  type NodeMigrateRequest,
} from "../api";
import { useApp } from "../app/context";
import { setError } from "../app/feedback";
import { Advanced, Field, SubmitButton, useBusy } from "../app/ui";
import { Dialog } from "./Dialog";

type MigrateFields = {
  port: string;
  snellPort: string;
  listen: string;
  publishAddress: string;
  certificateId: string;
  tlsName: string;
};

function buildPreviewQuery(targetServerId: string, fields: MigrateFields | null, isSnellWithTLS: boolean, isAnyTLS: boolean): string {
  const q = new URLSearchParams({ targetServerId });
  if (!fields) return q.toString();
  const port = Number(fields.port);
  if (Number.isInteger(port) && port > 0) q.set("port", String(port));
  if (isSnellWithTLS) {
    const sp = Number(fields.snellPort);
    if (Number.isInteger(sp) && sp > 0) q.set("snellPort", String(sp));
  }
  if (fields.listen.trim() !== "") q.set("listen", fields.listen.trim());
  if (fields.publishAddress.trim() !== "") q.set("publishAddress", fields.publishAddress.trim());
  if (isAnyTLS) {
    q.set("certificateId", fields.certificateId);
    q.set("tlsName", fields.tlsName.trim());
  }
  return q.toString();
}

export default function NodeMigrateDialog({ nodeId }: { nodeId: string }) {
  const { servers, nodes, certificates, serverName, act, closeModal } = useApp();
  const node = nodes.find((n) => n.id === nodeId);
  const { busy, run } = useBusy();

  const eligibleTargets = useMemo(
    () => (node ? servers.filter((s) => canMigrateTargetServer(s, node.serverId)) : []),
    [servers, node],
  );

  const [targetServerId, setTargetServerId] = useState("");
  const [fields, setFields] = useState<MigrateFields>({
    port: node ? String(node.port) : "",
    snellPort: node?.snellPort ? String(node.snellPort) : "",
    listen: "0.0.0.0",
    publishAddress: "",
    certificateId: node?.certificateId || "",
    tlsName: node?.tlsName || "",
  });
  const [preview, setPreview] = useState<NodeMigratePreview | null>(null);
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState("");
  const [autoNotes, setAutoNotes] = useState<string[]>([]);
  const [initializedTarget, setInitializedTarget] = useState("");
  const reqSeq = useRef(0);

  const isSnellWithTLS = !!node && node.protocol === "snell" && !!node.shadowTlsHost;
  const isAnyTLS = !!node && node.protocol === "anytls";
  const targetServer = servers.find((s) => s.id === targetServerId);

  // When target changes: fetch clean initial preview, adopt any suggested port/cert, and re-preview if adopted.
  useEffect(() => {
    if (!node || !targetServerId) {
      setPreview(null);
      setLoadError("");
      setAutoNotes([]);
      setInitializedTarget("");
      return;
    }
    const seq = ++reqSeq.current;
    setLoading(true);
    setLoadError("");
    setAutoNotes([]);
    void (async () => {
      try {
        const initial = await api<NodeMigratePreview>(
          `/api/nodes/${node.id}/migrate/preview?${buildPreviewQuery(targetServerId, null, isSnellWithTLS, isAnyTLS)}`,
        );
        if (seq !== reqSeq.current) return;

        const notes: string[] = [];
        const nextFields: MigrateFields = {
          port: String(initial.suggested.port || node.port),
          snellPort: isSnellWithTLS ? String(initial.suggested.snellPort || node.snellPort || "") : "",
          listen: initial.suggested.listen || "0.0.0.0",
          publishAddress: initial.suggested.publishAddress || "",
          certificateId: isAnyTLS ? (initial.suggested.certificateId || "") : "",
          tlsName: isAnyTLS ? (initial.suggested.tlsName || node.tlsName || "") : "",
        };

        let adopted = false;
        if (!initial.suggested.portReusable && initial.suggested.port > 0 && initial.suggested.port !== node.port) {
          notes.push(`原端口 :${node.port} 在目标服务器不可用，已填入建议空闲端口 :${initial.suggested.port}（可自行修改）`);
          adopted = true;
        }
        if (isSnellWithTLS && initial.suggested.snellPortReusable === false && initial.suggested.snellPort && initial.suggested.snellPort !== node.snellPort) {
          notes.push(`原 Snell 内层端口 :${node.snellPort} 不可用，已填入建议端口 :${initial.suggested.snellPort}（可自行修改）`);
          adopted = true;
        }
        if (isAnyTLS && initial.suggested.certificateId && initial.suggested.certificateId !== node.certificateId) {
          const matched = certificates.find((c) => c.id === initial.suggested.certificateId);
          notes.push(`已为目标服务器自动匹配证书「${matched?.name || matched?.domain || initial.suggested.certificateId}」（可自行修改）`);
          adopted = true;
        }

        setFields(nextFields);
        setAutoNotes(notes);

        if (adopted) {
          const second = await api<NodeMigratePreview>(
            `/api/nodes/${node.id}/migrate/preview?${buildPreviewQuery(targetServerId, nextFields, isSnellWithTLS, isAnyTLS)}`,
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
  }, [node?.id, targetServerId]);

  // Re-run preview whenever the user edits any override field after initial load.
  useEffect(() => {
    if (!node || !targetServerId || initializedTarget !== targetServerId) return;
    const timer = window.setTimeout(() => {
      const seq = ++reqSeq.current;
      setLoading(true);
      setLoadError("");
      void (async () => {
        try {
          const res = await api<NodeMigratePreview>(
            `/api/nodes/${node.id}/migrate/preview?${buildPreviewQuery(targetServerId, fields, isSnellWithTLS, isAnyTLS)}`,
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
    }, 180);
    return () => window.clearTimeout(timer);
  }, [fields.port, fields.snellPort, fields.listen, fields.publishAddress, fields.certificateId, fields.tlsName]);

  if (!node) {
    return (
      <Dialog title="迁移节点" value={null} initial={null} busy={false}>
        <form onSubmit={(e) => { e.preventDefault(); closeModal(); }}>
          <p className="hint">节点不存在或已删除。</p>
          <div className="dialogActions">
            <button type="button" onClick={closeModal}>关闭</button>
          </div>
        </form>
      </Dialog>
    );
  }

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!targetServerId || !preview?.canMigrate) return;
    const payload: NodeMigrateRequest = { targetServerId };
    const portNum = Number(fields.port);
    if (Number.isInteger(portNum) && portNum > 0) payload.port = portNum;
    if (isSnellWithTLS) {
      const spNum = Number(fields.snellPort);
      if (Number.isInteger(spNum) && spNum > 0) payload.snellPort = spNum;
    }
    if (fields.listen.trim() && fields.listen.trim() !== "0.0.0.0") payload.listen = fields.listen.trim();
    if (fields.publishAddress.trim()) payload.publishAddress = fields.publishAddress.trim();
    if (isAnyTLS) {
      payload.certificateId = fields.certificateId;
      payload.tlsName = fields.tlsName.trim();
    }
    setError("");
    void run(async () => {
      const ok = await act(
        () => mutation(`/api/nodes/${node.id}/migrate`, "POST", payload),
        `节点「${node.name}」迁移已启动：目标服务器就绪前，原服务器将继续提供服务`,
      );
      if (ok) closeModal();
    });
  };

  const hasImpact = !!preview && (
    preview.impact.routes.length > 0 ||
    preview.impact.subscriptions.length > 0 ||
    preview.impact.agentProxies.length > 0 ||
    preview.impact.upstreamUsers.length > 0
  );

  return (
    <Dialog title={`迁移节点 · ${node.name}`} value={null} initial={null} busy={busy}>
      <form onSubmit={submit} className="migrateForm">
        <div className="migrateSourceBar">
          <div>
            <span className="migrateMetaLabel">当前服务器</span>
            <strong>{serverName(node.serverId)}</strong>
          </div>
          <div>
            <span className="migrateMetaLabel">协议与端口</span>
            <span className="mono">
              {node.protocol.toUpperCase()} :{node.port}
              {isSnellWithTLS && node.snellPort ? `（内层 :${node.snellPort}）` : ""}
            </span>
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
          <p className="hint" role="status">正在进行迁移预检…</p>
        )}

        {preview && (
          <>
            {preview.blockers.length > 0 && (
              <div className="migrateAlert isDanger" role="alert">
                <strong>无法迁移（{preview.blockers.length} 项阻止原因）</strong>
                <ul>
                  {preview.blockers.map((b, i) => <li key={i}>{b}</li>)}
                </ul>
              </div>
            )}

            {(autoNotes.length > 0 || preview.warnings.length > 0) && (
              <div className="migrateAlert isWarn" role="status">
                <strong>注意事项</strong>
                <ul>
                  {autoNotes.map((n, i) => <li key={`auto-${i}`}>{n}</li>)}
                  {preview.warnings.map((w, i) => <li key={`warn-${i}`}>{w}</li>)}
                </ul>
              </div>
            )}

            <div className="migrateSection">
              <h3>目标参数确认</h3>
              <div className="formGrid">
                <Field label={`目标端口 *（原 :${node.port}）`}>
                  <input
                    required
                    type="number"
                    min={1}
                    max={65535}
                    value={fields.port}
                    onChange={(e) => setFields((prev) => ({ ...prev, port: e.target.value }))}
                  />
                  <span className="hint">
                    {Number(fields.port) === node.port
                      ? preview.suggested.portReusable ? "沿用原端口" : "原端口在目标服务器被占用，请修改"
                      : `已修改（原 :${node.port}）`}
                  </span>
                </Field>

                {isSnellWithTLS && (
                  <Field label={`Snell 内层端口 *（原 :${node.snellPort || "自动"}）`}>
                    <input
                      required
                      type="number"
                      min={1}
                      max={65535}
                      value={fields.snellPort}
                      onChange={(e) => setFields((prev) => ({ ...prev, snellPort: e.target.value }))}
                    />
                  </Field>
                )}

                {isAnyTLS && (
                  <>
                    <Field label="TLS 证书 *">
                      <select
                        required
                        value={fields.certificateId}
                        onChange={(e) => {
                          const certId = e.target.value;
                          const c = certificates.find((item) => item.id === certId);
                          setFields((prev) => ({
                            ...prev,
                            certificateId: certId,
                            tlsName: prev.tlsName || c?.domain || "",
                          }));
                        }}
                      >
                        <option value="">选择覆盖目标服务器的证书</option>
                        {certificates.map((c) => (
                          <option key={c.id} value={c.id}>
                            {c.name || c.domain}（{c.domain}）
                          </option>
                        ))}
                      </select>
                    </Field>
                    <Field label="TLS 域名（SNI）*">
                      <input
                        required
                        value={fields.tlsName}
                        onChange={(e) => setFields((prev) => ({ ...prev, tlsName: e.target.value }))}
                      />
                    </Field>
                  </>
                )}
              </div>

              <Advanced title="高级地址覆盖（默认自动重置）">
                <div className="formGrid">
                  <Field label="监听地址">
                    <input
                      value={fields.listen}
                      placeholder="0.0.0.0"
                      onChange={(e) => setFields((prev) => ({ ...prev, listen: e.target.value }))}
                    />
                    <span className="hint">默认重置为 0.0.0.0</span>
                  </Field>
                  <Field label="自定义发布地址">
                    <input
                      value={fields.publishAddress}
                      placeholder="留空使用目标服务器地址"
                      onChange={(e) => setFields((prev) => ({ ...prev, publishAddress: e.target.value }))}
                    />
                    <span className="hint">默认清空，改用目标服务器域名或公网 IP</span>
                  </Field>
                </div>
              </Advanced>
            </div>

            <div className="migrateSection">
              <h3>影响范围</h3>
              <div className="migrateImpactBox">
                {!hasImpact ? (
                  <p className="hint">没有关联的链路、直连订阅或 Agent 代理受影响；节点 ID、密码与历史流量将完整保留。</p>
                ) : (
                  <ul>
                    {preview.impact.routes.length > 0 && (
                      <li>
                        <strong>{preview.impact.routes.length} 条链路</strong>会在新服务器部署成功后改为连接新服务器：{preview.impact.routes.join("、")}
                      </li>
                    )}
                    {preview.impact.subscriptions.length > 0 && (
                      <li>
                        <strong>{preview.impact.subscriptions.length} 个订阅</strong>直连使用此节点，客户端需要刷新订阅：{preview.impact.subscriptions.join("、")}
                      </li>
                    )}
                    {preview.impact.agentProxies.length > 0 && (
                      <li>
                        <strong>{preview.impact.agentProxies.length} 台服务器</strong>的 Agent 代理会切换：{preview.impact.agentProxies.join("、")}
                      </li>
                    )}
                    {preview.impact.upstreamUsers.length > 0 && (
                      <li>
                        <strong>{preview.impact.upstreamUsers.length} 个节点</strong>将其用作 SOCKS5 出口：{preview.impact.upstreamUsers.join("、")}
                      </li>
                    )}
                  </ul>
                )}
                <p className="hint migrateDualNote">
                  迁移采用双活切换：新服务器配置生效前，原服务器将继续提供服务；生效后自动撤下原服务器上的旧实例。
                </p>
              </div>
            </div>
          </>
        )}

        <div className="dialogActions">
          <button type="button" className="ghost" onClick={closeModal} disabled={busy}>取消</button>
          <SubmitButton
            busy={busy}
            disabled={!targetServerId || loading || !preview?.canMigrate}
            label={targetServer ? `迁移到 ${targetServer.name}` : "确认迁移"}
          />
        </div>
      </form>
    </Dialog>
  );
}
