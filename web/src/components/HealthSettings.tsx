import { useCallback, useEffect, useState, type FormEvent } from "react";
import {
  api,
  mutation,
  type HealthDockerHubStatus,
  type HealthRiskyPort,
  type HealthSettingsResponse,
  type HealthTrivyStatus,
  type HealthVersionDataStatus,
} from "../api";
import { useApp } from "../app/context";
import { useBusy } from "../app/ui";

const MAX_RISKY_PORTS = 64;
const MAX_PORT_NAME_RUNES = 32;

const FALLBACK_DEFAULT_PORTS: HealthRiskyPort[] = [
  { port: 2375, name: "Docker API（未加密）" },
  { port: 2376, name: "Docker API (TLS)" },
  { port: 2379, name: "etcd" },
  { port: 3306, name: "MySQL" },
  { port: 5432, name: "PostgreSQL" },
  { port: 6379, name: "Redis" },
  { port: 9200, name: "Elasticsearch" },
  { port: 10250, name: "Kubelet" },
  { port: 11211, name: "Memcached" },
  { port: 27017, name: "MongoDB" },
];

function formatDateTimeShort(iso?: string): string {
  if (!iso) return "";
  const ms = Date.parse(iso);
  if (!Number.isFinite(ms)) return "";
  return new Date(ms).toLocaleString();
}

function formatRetryDuration(seconds: number): string {
  const sec = Math.max(1, Math.ceil(seconds));
  if (sec >= 60) {
    return `${Math.ceil(sec / 60)} 分钟`;
  }
  return `${sec} 秒`;
}

export default function HealthSettingsCard() {
  const { refreshTick, act } = useApp();
  const { busy, run } = useBusy();
  const [loaded, setLoaded] = useState(false);
  const [refreshIndex, setRefreshIndex] = useState(true);
  const [fetchVersionData, setFetchVersionData] = useState(true);
  const [imageScanEnabled, setImageScanEnabled] = useState(true);
  const [trivyStatus, setTrivyStatus] = useState<HealthTrivyStatus | null>(null);
  const [dockerHubStatus, setDockerHubStatus] = useState<HealthDockerHubStatus | null>(null);
  const [dockerHubUsername, setDockerHubUsername] = useState("");
  const [dockerHubPassword, setDockerHubPassword] = useState("");
  const [versionData, setVersionData] = useState<HealthVersionDataStatus | null>(null);
  const [refreshingVD, setRefreshingVD] = useState(false);
  const [vdNotice, setVdNotice] = useState("");
  const [riskyPorts, setRiskyPorts] = useState<HealthRiskyPort[]>(FALLBACK_DEFAULT_PORTS);
  const [defaultPorts, setDefaultPorts] = useState<HealthRiskyPort[]>(FALLBACK_DEFAULT_PORTS);
  const [newPort, setNewPort] = useState("");
  const [newName, setNewName] = useState("");
  const [formError, setFormError] = useState("");
  const [formNotice, setFormNotice] = useState("");

  const applyResponse = useCallback((res: HealthSettingsResponse) => {
    setRefreshIndex(res.refreshIndex !== false);
    setFetchVersionData(res.fetchVersionData !== false);
    setImageScanEnabled(res.imageScanEnabled !== false);
    setRiskyPorts(Array.isArray(res.riskyPorts) ? res.riskyPorts : FALLBACK_DEFAULT_PORTS);
    if (Array.isArray(res.defaultRiskyPorts) && res.defaultRiskyPorts.length > 0) {
      setDefaultPorts(res.defaultRiskyPorts);
    }
    if (res.versionData) {
      setVersionData(res.versionData);
    }
    if (res.trivy) {
      setTrivyStatus(res.trivy);
    }
    if (res.dockerHub) {
      setDockerHubStatus(res.dockerHub);
      setDockerHubUsername(res.dockerHub.username || "");
    }
    setLoaded(true);
  }, []);

  useEffect(() => {
    api<HealthSettingsResponse>("/api/settings/health")
      .then(applyResponse)
      .catch((e) => setFormError((e as Error).message.replace(/^\/api\/[^\s:]+:\s*/, "")));
  }, [refreshTick, applyResponse]);

  // Poll settings while a background version-data refresh is in flight.
  useEffect(() => {
    if (!versionData?.refreshing) return;
    const timer = setInterval(() => {
      api<HealthSettingsResponse>("/api/settings/health")
        .then((res) => {
          if (res.versionData) {
            setVersionData(res.versionData);
            if (!res.versionData.refreshing) {
              setVdNotice("版本数据刷新完成");
            }
          }
        })
        .catch(() => {});
    }, 2000);
    return () => clearInterval(timer);
  }, [versionData?.refreshing]);

  const triggerVersionDataRefresh = async () => {
    setFormError("");
    setVdNotice("");
    setRefreshingVD(true);
    try {
      const st = await mutation<HealthVersionDataStatus>("/api/settings/health/version-data/refresh", "POST");
      setVersionData(st);
      if (st.started) {
        setVdNotice("已在后台开始刷新版本数据…");
      } else if (st.refreshing) {
        setVdNotice("版本数据正在后台刷新中…");
      } else if (st.cooldownSeconds && st.cooldownSeconds > 0) {
        setVdNotice(`刚刚已刷新，请约 ${st.cooldownSeconds} 秒后再试（当前展示最新缓存状态）`);
      }
    } catch (err) {
      setFormError((err as Error).message.replace(/^\/api\/[^\s:]+:\s*/, ""));
    } finally {
      setRefreshingVD(false);
    }
  };

  const addPort = () => {
    setFormError("");
    setFormNotice("");
    if (riskyPorts.length >= MAX_RISKY_PORTS) {
      setFormError(`高危服务端口清单最多 ${MAX_RISKY_PORTS} 条`);
      return;
    }
    const portNum = Number(newPort.trim());
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      setFormError("端口号必须为 1–65535 的整数");
      return;
    }
    if (riskyPorts.some((item) => item.port === portNum)) {
      setFormError(`端口 ${portNum} 已在清单中`);
      return;
    }
    const cleanName = newName.trim().replace(/\s+/g, " ");
    const nameLen = [...cleanName].length;
    if (nameLen === 0 || nameLen > MAX_PORT_NAME_RUNES) {
      setFormError(`服务名称需为 1–${MAX_PORT_NAME_RUNES} 个字符`);
      return;
    }
    const next = [...riskyPorts, { port: portNum, name: cleanName }].sort((a, b) => a.port - b.port);
    setRiskyPorts(next);
    setNewPort("");
    setNewName("");
  };

  const removePort = (port: number) => {
    setFormError("");
    setFormNotice("");
    setRiskyPorts((prev) => prev.filter((item) => item.port !== port));
  };

  const resetDefaults = () => {
    setFormError("");
    setFormNotice("");
    setRiskyPorts(defaultPorts.map((p) => ({ ...p })));
  };

  const clearDockerHubCreds = () => {
    setFormError("");
    setFormNotice("");
    void run(async () => {
      try {
        const res = await mutation<HealthSettingsResponse>("/api/settings/health", "PUT", {
          clearDockerHub: true,
        });
        applyResponse(res);
        setDockerHubUsername("");
        setDockerHubPassword("");
        setFormNotice("已清除 Docker Hub 凭据");
        await act(async () => {}, "已清除 Docker Hub 凭据");
      } catch (err) {
        const msg = (err as Error).message.replace(/^\/api\/[^\s:]+:\s*/, "");
        setFormError(msg);
      }
    });
  };

  const onSave = (e: FormEvent) => {
    e.preventDefault();
    setFormError("");
    setFormNotice("");
    void run(async () => {
      try {
        const payload: Record<string, unknown> = {
          refreshIndex,
          fetchVersionData,
          imageScanEnabled,
          riskyPorts,
        };
        const trimmedUser = dockerHubUsername.trim();
        const savedUser = dockerHubStatus?.username || "";
        if (dockerHubPassword !== "" || (trimmedUser !== "" && trimmedUser !== savedUser)) {
          payload.dockerHubUsername = trimmedUser;
          if (dockerHubPassword !== "") {
            payload.dockerHubPassword = dockerHubPassword;
          }
        }
        const res = await mutation<HealthSettingsResponse>("/api/settings/health", "PUT", payload);
        applyResponse(res);
        setDockerHubPassword("");
        setFormNotice("安全体检设置已保存");
        await act(async () => {}, "安全体检设置已保存");
      } catch (err) {
        const msg = (err as Error).message.replace(/^\/api\/[^\s:]+:\s*/, "");
        setFormError(msg);
      }
    });
  };

  const vdBusy = refreshingVD || !!versionData?.refreshing;
  const savedOnlineEnabled = versionData ? versionData.enabled : fetchVersionData;

  return (
    <div className="telegramSettingsCard healthSettingsCard">
      <h2>安全体检</h2>
      <p>
        配置服务器安全体检的软件源刷新策略、在线版本数据获取以及高危服务暴露面清单。所有体检任务均保持只读，不修改宿主机配置。
      </p>

      {formError && (
        <div className="healthErrorBanner" role="alert">
          {formError}
        </div>
      )}
      {formNotice && (
        <div className="healthSuccessBanner" role="status">
          {formNotice}
        </div>
      )}

      <form className="telegramSettingsForm" onSubmit={onSave}>
        <div className="healthSettingSection">
          <label className="check telegramMasterSwitch">
            <input
              type="checkbox"
              checked={refreshIndex}
              onChange={(e) => {
                setRefreshIndex(e.target.checked);
                setFormNotice("");
              }}
            />
            <span>体检时刷新软件源（默认开启）</span>
          </label>
          <p className="hint healthSettingHint">
            开启后，Agent 会在独立缓存目录按 24 小时节流执行 <code>apt-get update</code> / <code>apk update</code> 以获取最新安全更新列表；关闭后跳过联网刷新，仅基于服务器现有索引做模拟升级，并在 <code>patch.index</code> 中注明。
          </p>
        </div>

        <div className="healthSettingSection">
          <div className="healthPortSectionHead">
            <label className="check telegramMasterSwitch">
              <input
                type="checkbox"
                checked={fetchVersionData}
                onChange={(e) => {
                  setFetchVersionData(e.target.checked);
                  setFormNotice("");
                }}
              />
              <span>在线获取版本数据（默认开启）</span>
            </label>
            <button
              type="button"
              className="ghost healthActionBtn"
              disabled={!loaded || busy || vdBusy || !savedOnlineEnabled}
              title={!savedOnlineEnabled ? "请先开启并保存「在线获取版本数据」" : undefined}
              onClick={() => void triggerVersionDataRefresh()}
            >
              {vdBusy ? "刷新中…" : "立即刷新"}
            </button>
          </div>
          <p className="hint healthSettingHint">
            开启后，面板在下发体检任务时按 24 小时节流在后台拉取 <code>endoflife.date</code> 与 GitHub（sing-box）公开版本数据，判定时只读本地缓存不联网；关闭后不再发起任何外部请求，仅使用已有缓存与面板内置数据
            {versionData?.builtinGeneratedAt ? `（内置数据日期：${versionData.builtinGeneratedAt}）` : ""}。
          </p>
          {vdNotice && (
            <div className="healthVersionNotice" role="status">{vdNotice}</div>
          )}
          {versionData && versionData.products && versionData.products.length > 0 && (
            <div className="healthVdTableWrap">
              <table className="healthVdTable">
                <thead>
                  <tr>
                    <th>产品</th>
                    <th>数据来源</th>
                    <th>最后成功更新</th>
                    <th>最近错误</th>
                  </tr>
                </thead>
                <tbody>
                  {versionData.products.map((item) => (
                    <tr key={item.product}>
                      <td>
                        <strong>{item.label}</strong>
                        <code className="mono hint healthVdSlug">{item.product}</code>
                      </td>
                      <td>
                        {item.source === "cache" ? (
                          <span className="pill good healthMiniPill">在线缓存</span>
                        ) : item.source === "builtin" ? (
                          <span className="pill neutral healthMiniPill">内置数据</span>
                        ) : (
                          <span className="pill warn healthMiniPill">无数据</span>
                        )}
                      </td>
                      <td className="mono hint healthVdTime">
                        {item.fetchedAt
                          ? formatDateTimeShort(item.fetchedAt)
                          : item.source === "builtin"
                            ? `内置（${versionData.builtinGeneratedAt || "未知"}）`
                            : "尚未更新"}
                      </td>
                      <td className="healthVdErr">
                        {item.error || (item.retryAfterSeconds && item.retryAfterSeconds > 0) ? (
                          <div className="healthVdErrCell">
                            {item.error && (
                              <div>
                                <span className="bad">{item.error}</span>
                                {item.errorAt && (
                                  <span className="mono hint healthSwSub">（{formatDateTimeShort(item.errorAt)}）</span>
                                )}
                              </div>
                            )}
                            {item.retryAfterSeconds && item.retryAfterSeconds > 0 ? (
                              <span className="hint healthVdBackoff">
                                最近失败，{formatRetryDuration(item.retryAfterSeconds)}后重试
                              </span>
                            ) : null}
                          </div>
                        ) : (
                          <span className="hint">—</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="healthSettingSection">
          <div className="healthPortSectionHead">
            <label className="check telegramMasterSwitch">
              <input
                type="checkbox"
                checked={imageScanEnabled}
                disabled={!trivyStatus?.configured}
                onChange={(e) => {
                  setImageScanEnabled(e.target.checked);
                  setFormNotice("");
                }}
              />
              <span>镜像漏洞扫描（默认开启）</span>
            </label>
            <span className={trivyStatus?.configured ? "pill good healthMiniPill" : "pill neutral healthMiniPill"}>
              mui-trivy：{trivyStatus?.configured ? "已配置" : "未配置"}
            </span>
          </div>
          <p className="hint healthSettingHint">
            {trivyStatus?.configured
              ? "开启后，面板会在后台使用独立隔离的 mui-trivy 服务扫描公开镜像（docker.io、ghcr.io 等白名单仓库）的 OS 与应用依赖漏洞；关闭后相关检查项判为不适用，不再入队扫描。"
              : "面板未配置 MUI_TRIVY_URL，镜像漏洞扫描未启用。部署 mui-trivy 并配置环境变量后即可生效。"}
          </p>

          {trivyStatus?.configured && (
            <div className="healthTrivyStatusBar">
              <span>
                Trivy 版本：<code className="mono">{trivyStatus.trivyVersion || "未知"}</code>
              </span>
              <span>
                漏洞库更新：
                <code className="mono">
                  {trivyStatus.dbUpdatedAt ? formatDateTimeShort(trivyStatus.dbUpdatedAt) : "未知"}
                </code>
                {trivyStatus.dbStale && (
                  <span className="pill warn healthMiniPill healthInlinePill">可能已过期</span>
                )}
              </span>
              <span>
                队列状态：扫描中 <strong className="mono">{trivyStatus.running}</strong> · 排队中{" "}
                <strong className="mono">{trivyStatus.queued}</strong>
              </span>
            </div>
          )}

          <div className="healthDockerHubBox">
            <div className="healthPortSectionHead">
              <div>
                <strong>Docker Hub 凭据（可选）</strong>
                <small className="hint">
                  {dockerHubStatus?.configured
                    ? `当前状态：已设置（用户：${dockerHubStatus.username}）`
                    : "当前状态：未设置（匿名拉取，受 Docker Hub 频次限制）"}
                </small>
              </div>
              {dockerHubStatus?.configured && (
                <button
                  type="button"
                  className="ghost healthActionBtn"
                  disabled={busy || !loaded}
                  onClick={clearDockerHubCreds}
                >
                  清除凭据
                </button>
              )}
            </div>
            <p className="hint healthSettingHint">
              建议使用 Docker Hub 只读访问令牌（Read-only Access Token），而不是账号密码。凭据经面板密钥加密保存，且仅在扫描 <code>docker.io</code> 镜像时使用，绝不发送给其他镜像仓库。
            </p>
            <div className="healthDockerHubInputs">
              <input
                type="text"
                autoComplete="off"
                placeholder="Docker Hub 用户名"
                aria-label="Docker Hub 用户名"
                value={dockerHubUsername}
                onChange={(e) => {
                  setDockerHubUsername(e.target.value);
                  setFormNotice("");
                }}
              />
              <input
                type="password"
                autoComplete="new-password"
                placeholder={dockerHubStatus?.configured ? "留空保持已保存的密码/令牌不变" : "只读访问令牌或密码"}
                aria-label="Docker Hub 密码或只读访问令牌"
                value={dockerHubPassword}
                onChange={(e) => {
                  setDockerHubPassword(e.target.value);
                  setFormNotice("");
                }}
              />
            </div>
          </div>
        </div>

        <div className="healthSettingSection">
          <div className="healthPortSectionHead">
            <div>
              <strong>高危服务端口清单</strong>
              <small className="hint">共 {riskyPorts.length} / {MAX_RISKY_PORTS} 条 · 修改后将在下次体检时生效</small>
            </div>
            <button type="button" className="ghost healthActionBtn" disabled={busy || !loaded} onClick={resetDefaults}>
              恢复默认
            </button>
          </div>
          <p className="hint healthSettingHint">
            当以下端口监听在非回环地址且防火墙允许任意来源访问时，<code>net.risky_service</code> 判定为「高」；端口 <code>2375</code>（未加密 Docker API）保留「严重」级别与专项风险提示。
          </p>

          <div className="healthPortAddRow">
            <input
              type="number"
              min={1}
              max={65535}
              inputMode="numeric"
              placeholder="端口 (1–65535)"
              aria-label="新增高危服务端口"
              value={newPort}
              onChange={(e) => setNewPort(e.target.value)}
            />
            <input
              type="text"
              maxLength={MAX_PORT_NAME_RUNES}
              placeholder="服务名称（如 ClickHouse）"
              aria-label="新增高危服务名称"
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  e.preventDefault();
                  addPort();
                }
              }}
            />
            <button type="button" className="ghost" disabled={busy || riskyPorts.length >= MAX_RISKY_PORTS} onClick={addPort}>
              添加
            </button>
          </div>

          {riskyPorts.length === 0 ? (
            <p className="hint">当前清单为空，体检时不会标记高危服务端口。</p>
          ) : (
            <ul className="healthPortList">
              {riskyPorts.map((item) => (
                <li key={item.port} className="healthPortRow">
                  <div className="healthPortMain">
                    <code className="mono healthPortNum">{item.port}</code>
                    <span className="healthPortName">{item.name}</span>
                    {item.port === 2375 && <span className="pill bad healthMiniPill">严重</span>}
                  </div>
                  <button
                    type="button"
                    className="textButton dangerText"
                    disabled={busy}
                    aria-label={`删除端口 ${item.port}`}
                    onClick={() => removePort(item.port)}
                  >
                    删除
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="healthSettingActions">
          <button type="submit" className="primary" disabled={busy || !loaded}>
            {busy ? "保存中…" : "保存设置"}
          </button>
        </div>
      </form>
    </div>
  );
}
