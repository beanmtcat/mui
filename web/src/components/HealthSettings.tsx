import { useEffect, useState, type FormEvent } from "react";
import { api, mutation, type HealthRiskyPort, type HealthSettingsResponse } from "../api";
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

export default function HealthSettingsCard() {
  const { refreshTick, act } = useApp();
  const { busy, run } = useBusy();
  const [loaded, setLoaded] = useState(false);
  const [refreshIndex, setRefreshIndex] = useState(true);
  const [riskyPorts, setRiskyPorts] = useState<HealthRiskyPort[]>(FALLBACK_DEFAULT_PORTS);
  const [defaultPorts, setDefaultPorts] = useState<HealthRiskyPort[]>(FALLBACK_DEFAULT_PORTS);
  const [newPort, setNewPort] = useState("");
  const [newName, setNewName] = useState("");
  const [formError, setFormError] = useState("");
  const [formNotice, setFormNotice] = useState("");

  useEffect(() => {
    api<HealthSettingsResponse>("/api/settings/health")
      .then((res) => {
        setRefreshIndex(res.refreshIndex !== false);
        setRiskyPorts(Array.isArray(res.riskyPorts) ? res.riskyPorts : FALLBACK_DEFAULT_PORTS);
        if (Array.isArray(res.defaultRiskyPorts) && res.defaultRiskyPorts.length > 0) {
          setDefaultPorts(res.defaultRiskyPorts);
        }
        setLoaded(true);
      })
      .catch((e) => setFormError((e as Error).message.replace(/^\/api\/[^\s:]+:\s*/, "")));
  }, [refreshTick]);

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

  const onSave = (e: FormEvent) => {
    e.preventDefault();
    setFormError("");
    setFormNotice("");
    void run(async () => {
      try {
        const res = await mutation<HealthSettingsResponse>("/api/settings/health", "PUT", {
          refreshIndex,
          riskyPorts,
        });
        setRefreshIndex(res.refreshIndex !== false);
        setRiskyPorts(Array.isArray(res.riskyPorts) ? res.riskyPorts : []);
        if (Array.isArray(res.defaultRiskyPorts) && res.defaultRiskyPorts.length > 0) {
          setDefaultPorts(res.defaultRiskyPorts);
        }
        setFormNotice("安全体检设置已保存");
        await act(async () => {}, "安全体检设置已保存");
      } catch (err) {
        const msg = (err as Error).message.replace(/^\/api\/[^\s:]+:\s*/, "");
        setFormError(msg);
      }
    });
  };

  return (
    <div className="telegramSettingsCard healthSettingsCard">
      <h2>安全体检</h2>
      <p>
        配置服务器安全体检的软件源刷新策略与高危服务暴露面清单。所有体检任务均保持只读，不修改宿主机配置。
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
