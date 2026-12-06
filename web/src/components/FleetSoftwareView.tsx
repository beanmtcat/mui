import { useCallback, useEffect, useMemo, useState } from "react";
import {
  api,
  type HealthFleetSoftwareItem,
  type HealthFleetSoftwareResponse,
  type HealthFleetSoftwareVersion,
} from "../api";
import { useApp } from "../app/context";
import { Empty } from "../app/ui";

export default function FleetSoftwareView({
  onOpenServerHealth,
}: {
  onOpenServerHealth: (serverId: string) => void;
}) {
  const { refreshTick } = useApp();
  const [data, setData] = useState<HealthFleetSoftwareResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [query, setQuery] = useState("");
  const [onlyIssues, setOnlyIssues] = useState(false);
  const [selected, setSelected] = useState<{ software: string; version: string } | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const res = await api<HealthFleetSoftwareResponse>("/api/health/software");
      setData(res);
    } catch (e) {
      setError((e as Error).message.replace(/^\/api\/[^\s:]+:\s*/, ""));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load, refreshTick]);

  const versionHasIssue = (v: HealthFleetSoftwareVersion) =>
    !!(v.hasSecurityUpdate || v.eol || v.patchBehind);

  const visibleItems = useMemo(() => {
    const list = data?.items || [];
    const q = query.trim().toLowerCase();
    return list
      .map((item): HealthFleetSoftwareItem | null => {
        const filteredVersions = item.versions.filter((v) => {
          if (onlyIssues && !versionHasIssue(v)) return false;
          if (!q) return true;
          if (item.name.toLowerCase().includes(q)) return true;
          if (v.version.toLowerCase().includes(q)) return true;
          return v.servers.some((s) => s.serverName.toLowerCase().includes(q));
        });
        if (filteredVersions.length === 0) return null;
        return { ...item, versions: filteredVersions };
      })
      .filter((x): x is HealthFleetSoftwareItem => x !== null);
  }, [data, query, onlyIssues]);

  const toggleSelect = (software: string, version: string) => {
    setSelected((prev) =>
      prev && prev.software === software && prev.version === version ? null : { software, version },
    );
  };

  if (loading && !data) {
    return (
      <div className="fleetSwWrap">
        <p className="hint" role="status">正在汇总各服务器软件版本…</p>
      </div>
    );
  }

  if (error && !data) {
    return (
      <div className="fleetSwWrap">
        <div className="healthErrorBanner" role="alert">
          <span>{error}</span>
          <button type="button" className="ghost healthActionBtn" onClick={() => void load()}>重试</button>
        </div>
      </div>
    );
  }

  return (
    <div className="fleetSwWrap">
      <div className="filters fleetSwFilters">
        <input
          type="search"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="搜索软件名、版本号或服务器名"
          aria-label="搜索软件版本"
        />
        <label className="check fleetSwIssueToggle">
          <input
            type="checkbox"
            checked={onlyIssues}
            onChange={(e) => setOnlyIssues(e.target.checked)}
          />
          <span>仅看有安全更新 / 已停止 / 落后版本</span>
        </label>
        <div className="fleetSwMeta">
          <span className="hint">
            已统计 {data?.scannedServers ?? 0} / {data?.totalSupported ?? 0} 台支持体检的服务器
          </span>
          <button type="button" className="ghost healthActionBtn" disabled={loading} onClick={() => void load()}>
            {loading ? "刷新中…" : "刷新"}
          </button>
        </div>
      </div>

      {data?.versionDataStale && (
        <p className="healthVersionStaleNote fleetSwStaleNote" role="note">
          版本数据可能过期（最后更新：{data.versionDataUpdatedAt || "未知"}）
        </p>
      )}

      {error && (
        <div className="healthErrorBanner fleetSwErr" role="alert">{error}</div>
      )}

      {!data || data.scannedServers === 0 ? (
        <Empty text="尚无服务器完成安全体检，请先在「服务器列表」发起体检后再查看跨机软件版本汇总。" />
      ) : visibleItems.length === 0 ? (
        <Empty text={query || onlyIssues ? "没有符合筛选条件的软件版本" : "最近一次体检报告中暂无可汇总的软件版本"} />
      ) : (
        <div className="fleetSwList">
          {visibleItems.map((item) => {
            const activeVer =
              selected && selected.software === item.name
                ? item.versions.find((v) => v.version === selected.version) || null
                : null;
            return (
              <section className="fleetSwRow" key={item.name}>
                <div className="fleetSwRowMain">
                  <div className="fleetSwSoftwareCol">
                    <strong className="fleetSwName">{item.name}</strong>
                    <span className="hint fleetSwTotal">{item.totalServers} 台</span>
                  </div>
                  <div className="fleetSwVersionsCol">
                    {item.versions.map((v) => {
                      const isSelected = activeVer?.version === v.version;
                      return (
                        <button
                          key={v.version}
                          type="button"
                          aria-expanded={isSelected}
                          className={`fleetSwChip${isSelected ? " isActive" : ""}${v.eol ? " isEol" : v.hasSecurityUpdate ? " isSec" : v.patchBehind ? " isBehind" : ""}`}
                          onClick={() => toggleSelect(item.name, v.version)}
                        >
                          <code className="mono fleetSwChipVer">{v.version}</code>
                          <span className="fleetSwChipCount">× {v.count} 台</span>
                          {v.hasSecurityUpdate && (
                            <span className="pill orange healthMiniPill">有安全更新</span>
                          )}
                          {v.eol && (
                            <span className="pill bad healthMiniPill">已停止</span>
                          )}
                          {v.patchBehind && !v.eol && (
                            <span className="pill warn healthMiniPill">落后于同大版本最新版本</span>
                          )}
                        </button>
                      );
                    })}
                  </div>
                </div>
                {activeVer && (
                  <div className="fleetSwServersPanel" role="region" aria-label={`${item.name} ${activeVer.version} 服务器列表`}>
                    <div className="fleetSwServersHead">
                      <span className="hint">
                        运行 <code className="mono">{item.name} {activeVer.version}</code> 的服务器（共 {activeVer.count} 台，点击打开安全体检）：
                      </span>
                      <button
                        type="button"
                        className="textButton"
                        onClick={() => setSelected(null)}
                      >
                        收起
                      </button>
                    </div>
                    <div className="fleetSwServerChips">
                      {activeVer.servers.map((srv) => (
                        <button
                          key={srv.serverId}
                          type="button"
                          className="ghost fleetSwServerBtn"
                          onClick={() => onOpenServerHealth(srv.serverId)}
                        >
                          {srv.serverName}
                        </button>
                      ))}
                    </div>
                  </div>
                )}
              </section>
            );
          })}
        </div>
      )}
    </div>
  );
}
