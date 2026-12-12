import { useCallback, useEffect, useState } from "react";
import { api, mutation, type IDSEvent, type IDSListenPort, type ServerIDSDetail } from "../api";
import { useApp } from "../app/context";
import { useBusy } from "../app/ui";
import { Dialog } from "./Dialog";
import ServerHealthTab from "./ServerHealthTab";

function eventBadge(ev: IDSEvent): { label: string; cls: string } {
  switch (ev.kind) {
    case "ssh_compromise":
      return { label: "疑似暴破成功", cls: "pill bad" };
    case "suspicious_port":
      return { label: "可疑端口", cls: "pill warn" };
    case "ssh_bruteforce":
      return { label: "暴力破解", cls: "pill warn" };
    default:
      return { label: "SSH 登录", cls: "pill" };
  }
}

function formatPortLabel(p: IDSListenPort): string {
  const proc = p.process ? ` · ${p.process}${p.pid ? ` (PID ${p.pid})` : ""}` : "";
  return `${p.proto}/${p.port} (${p.address || "*"})${proc}`;
}

export default function ServerIDSDialog({ serverId, initialTab = "ids" }: { serverId: string; initialTab?: "ids" | "health" }) {
  const { act, servers } = useApp();
  const server = servers.find((s) => s.id === serverId);
  const [activeTab, setActiveTab] = useState<"ids" | "health">(initialTab);
  const [detail, setDetail] = useState<ServerIDSDetail | null>(null);
  const [loadError, setLoadError] = useState("");
  const [healthBusy, setHealthBusy] = useState(false);
  const { busy, run } = useBusy();

  useEffect(() => {
    setActiveTab(initialTab);
  }, [initialTab, serverId]);

  const load = useCallback(() => {
    setLoadError("");
    api<ServerIDSDetail>(`/api/servers/${serverId}/ids`)
      .then((data) => setDetail(data))
      .catch((e: Error) => setLoadError(e.message));
  }, [serverId]);

  useEffect(() => {
    if (activeTab === "ids" && !detail && !loadError) {
      load();
    }
  }, [activeTab, detail, loadError, load]);

  const allowPort = (p: IDSListenPort) => {
    void run(async () => {
      await act(async () => {
        const next = await mutation<ServerIDSDetail>(
          `/api/servers/${serverId}/ids/allowed-ports`,
          "POST",
          { proto: p.proto || "tcp", port: p.port, note: p.process || "" },
        );
        setDetail(next);
      }, `已将 ${p.proto || "tcp"}/${p.port} 标记为正常`);
    });
  };

  const removeAllowedPort = (proto: string, port: number) => {
    void run(async () => {
      await act(async () => {
        const qs = new URLSearchParams({ proto, port: String(port) });
        const next = await mutation<ServerIDSDetail>(
          `/api/servers/${serverId}/ids/allowed-ports?${qs.toString()}`,
          "DELETE",
        );
        setDetail(next);
      }, `已取消 ${proto}/${port} 的正常端口标记`);
    });
  };

  return (
    <Dialog
      title={server ? `主机安全 · ${server.name}` : "主机安全"}
      value={null}
      initial={null}
      busy={busy || healthBusy}
      wide
      modalClassName="hostSecurityModal"
    >
      <div className="idsDialogBody">
        <div className="healthTabs" role="tablist" aria-label="主机安全标签页">
          <button
            type="button"
            role="tab"
            id="host-sec-tab-ids"
            aria-selected={activeTab === "ids"}
            aria-controls="host-sec-panel-ids"
            className={activeTab === "ids" ? "active" : ""}
            onClick={() => setActiveTab("ids")}
          >
            入侵告警
          </button>
          <button
            type="button"
            role="tab"
            id="host-sec-tab-health"
            aria-selected={activeTab === "health"}
            aria-controls="host-sec-panel-health"
            className={activeTab === "health" ? "active" : ""}
            onClick={() => setActiveTab("health")}
          >
            安全体检
          </button>
        </div>

        {activeTab === "health" ? (
          <div id="host-sec-panel-health" role="tabpanel" aria-labelledby="host-sec-tab-health">
            <ServerHealthTab
              serverId={serverId}
              onSwitchToIDS={() => setActiveTab("ids")}
              onBusyChange={setHealthBusy}
            />
          </div>
        ) : (
        <div id="host-sec-panel-ids" role="tabpanel" aria-labelledby="host-sec-tab-ids" className="idsTabPanel">
        {loadError ? (
          <div role="alert">
            <p className="bad">{loadError}</p>
            <button type="button" className="ghost" onClick={load}>重试</button>
          </div>
        ) : !detail ? (
          <p className="hint" role="status">正在读取主机安全数据…</p>
        ) : (
          <>
            <div className="idsSummaryRow">
              <div className="idsStatCard">
                <small>近 24 小时 SSH 失败</small>
                <strong>{detail.sshFails24h} 次</strong>
              </div>
              <div className="idsStatCard">
                <small>近 24 小时来源 IP</small>
                <strong>{detail.sshUniqueIps24h} 个</strong>
              </div>
              <div className="idsStatCard">
                <small>可疑监听端口</small>
                <strong className={detail.suspiciousPorts.length > 0 ? "dangerText" : ""}>
                  {detail.suspiciousPorts.length} 个
                </strong>
              </div>
              <div className="idsStatCard">
                <small>日志来源</small>
                <strong className="mono">{detail.logSource || "待上报"}</strong>
              </div>
            </div>

            {detail.lastReportedAt && (
              <p className="hint" style={{ marginTop: 0 }}>
                最近上报：{new Date(detail.lastReportedAt).toLocaleString()} · 只告警不封禁，不修改防火墙
              </p>
            )}

            <section className="idsSection">
              <h3>新增可疑监听端口</h3>
              {detail.suspiciousPorts.length === 0 ? (
                <p className="hint" style={{ marginTop: 0 }}>当前没有未确认的可疑监听端口。</p>
              ) : (
                <ul className="idsPortList">
                  {detail.suspiciousPorts.map((p) => (
                    <li key={`${p.proto}:${p.port}`}>
                      <span className="mono">{formatPortLabel(p)}</span>
                      <button type="button" className="ghost" disabled={busy} onClick={() => allowPort(p)}>
                        标记为正常
                      </button>
                    </li>
                  ))}
                </ul>
              )}
            </section>

            <section className="idsSection">
              <h3>首次扫描基线端口（仅展示，不重复告警）</h3>
              {detail.baselinePorts.length === 0 ? (
                <p className="hint" style={{ marginTop: 0 }}>无基线非托管对外 TCP 监听端口（或尚未完成首次基线扫描）。</p>
              ) : (
                <ul className="idsPortList">
                  {detail.baselinePorts.map((p) => (
                    <li key={`base:${p.proto}:${p.port}`}>
                      <span className="mono">{formatPortLabel(p)}</span>
                    </li>
                  ))}
                </ul>
              )}
            </section>

            {detail.allowedPorts.length > 0 && (
              <section className="idsSection">
                <h3>已标记为正常的端口</h3>
                <ul className="idsPortList">
                  {detail.allowedPorts.map((p) => (
                    <li key={`allow:${p.proto}:${p.port}`}>
                      <span className="mono">
                        {p.proto}/{p.port}
                        {p.note ? ` · ${p.note}` : ""}
                      </span>
                      <button type="button" className="textButton" disabled={busy} onClick={() => removeAllowedPort(p.proto, p.port)}>
                        取消标记
                      </button>
                    </li>
                  ))}
                </ul>
              </section>
            )}

            {detail.topFailIps.length > 0 && (
              <section className="idsSection">
                <h3>近 24 小时 SSH 失败 Top 来源 IP</h3>
                <div className="idsIpGrid">
                  {detail.topFailIps.map((item) => (
                    <span className="idsIpChip mono" key={item.ip}>
                      {item.ip} <em>{item.count} 次</em>
                    </span>
                  ))}
                </div>
              </section>
            )}

            <section className="idsSection">
              <h3>近期安全事件</h3>
              {detail.events.length === 0 ? (
                <p className="hint" style={{ marginTop: 0 }}>暂无安全事件记录。</p>
              ) : (
                <ul className="idsEventList">
                  {detail.events.slice(0, 30).map((ev) => {
                    const badge = eventBadge(ev);
                    return (
                      <li key={ev.id}>
                        <div className="idsEventHead">
                          <span className={badge.cls}>{badge.label}</span>
                          {ev.ip && <code className="mono">{ev.ip}</code>}
                          <small>{new Date(ev.at).toLocaleString()}</small>
                        </div>
                        <p>{ev.detail}</p>
                      </li>
                    );
                  })}
                </ul>
              )}
            </section>
          </>
        )}
        </div>
        )}
      </div>
    </Dialog>
  );
}
