// Public status page server card — unified NOC telemetry aesthetic.

import { memo, type CSSProperties } from "react";
import { IpStackBadges } from "../components/IpStackBadges";
import { OsLogo } from "../components/OsLogo";
import { PingHealthStrip } from "../components/PingHealthStrip";
import {
  countryFlag,
  cycleTrafficTone,
  formatBytes,
  formatServerExpiry,
  trafficLimitTypeShortLabels,
} from "./format";
import {
  clamp,
  formatByteRate,
  nocThresholdColor,
  resolveExpireVisual,
} from "./monitorTone";
import type { MonitorCardViewModel } from "./types";

function usagePercent(used: number, total: number) {
  if (total <= 0) return 0;
  return clamp((used / total) * 100, 0, 100);
}

function visualCharLength(text: string): number {
  let total = 0;
  for (const ch of text) {
    total += ch.charCodeAt(0) > 0x7f ? 1.65 : 1;
  }
  return total;
}

function formatCardLocation(
  locationText: string,
  city?: string,
  country?: string,
): { display: string; full: string } {
  const full = (locationText || country || "").trim();
  if (!full) return { display: "—", full: "" };
  const cityOnly =
    (city || "").trim() ||
    (full.includes(" · ") ? full.split(" · ").slice(1).join(" · ").trim() : "");
  if (cityOnly && (full.length > 18 || visualCharLength(full) > 20)) {
    return { display: cityOnly, full };
  }
  return { display: full, full };
}

function MetricBar({
  label,
  valueText,
  unit,
  detailText,
  pct,
}: {
  label: string;
  valueText: string;
  unit?: string;
  detailText?: string;
  pct: number;
}) {
  const clamped = clamp(pct, 0, 100);
  const color = nocThresholdColor(clamped);
  const fillPct = clamped > 0 ? Math.max(clamped, 1.5) : 0;

  return (
    <div
      className="monMetricItem"
      title={
        detailText
          ? `${label} ${valueText}${unit ?? ""} · ${detailText}`
          : `${label} ${valueText}${unit ?? ""}`
      }
    >
      <div className="monMetricHead">
        <span className="monMetricLabel">{label}</span>
        <span className="monMetricValue monTabular">
          <strong>{valueText}</strong>
          {unit && <small>{unit}</small>}
        </span>
      </div>
      <div className="monGaugeTrack" aria-hidden="true">
        <span
          className="monGaugeFill"
          style={{ width: `${fillPct.toFixed(1)}%`, background: color } as CSSProperties}
        />
      </div>
    </div>
  );
}

export const MonitorServerCard = memo(function MonitorServerCard({
  card,
  generatedAt,
  active,
  onSelect,
}: {
  card: MonitorCardViewModel;
  generatedAt?: string;
  active: boolean;
  onSelect: (id: string) => void;
}) {
  const { online, supported, sample } = card;
  const showTraffic = card.showTraffic !== false;

  const cpuPct = sample ? clamp(sample.cpu, 0, 100) : 0;
  const ramPct = sample ? usagePercent(sample.ramUsed, sample.ramTotal) : 0;
  const diskPct = sample ? usagePercent(sample.diskUsed, sample.diskTotal) : 0;
  const loadBaseline = card.cpuCores && card.cpuCores > 0 ? card.cpuCores : 4;
  const loadPct = sample ? clamp((sample.load1 / loadBaseline) * 100, 0, 100) : 0;

  const expiry = formatServerExpiry(card.expiresAt);
  const expireVisual = resolveExpireVisual(card.expiresAt);

  const ct = showTraffic ? card.cycleTraffic : undefined;
  const cycleLimit = ct?.limit ?? 0;
  const cycleUsed = ct?.used ?? 0;
  const cycleType = ct?.type ?? "sum";
  const cyclePctRaw = cycleLimit > 0 ? (cycleUsed / cycleLimit) * 100 : 0;
  const cycleFillPct = cycleLimit > 0 ? clamp(cyclePctRaw, 0, 100) : 0;
  const cycleTone = cycleTrafficTone(cycleUsed, cycleLimit);
  const cycleBarColor = cycleLimit > 0 ? nocThresholdColor(cyclePctRaw) : "var(--noc-track)";
  const cycleRemain = cycleLimit > 0 ? Math.max(0, cycleLimit - cycleUsed) : 0;
  const cycleTypeLabel = trafficLimitTypeShortLabels[cycleType] || "上行+下行";
  const cycleRangeTitle = ct
    ? [
        `本周期（${cycleTypeLabel}）：${ct.startAt.slice(0, 10)} 至 ${ct.resetAt.slice(0, 10)}`,
        cycleLimit > 0
          ? `已用 ${cyclePctRaw.toFixed(0)}%，剩 ${formatBytes(cycleRemain)}`
          : "不限流量",
      ].join(" · ")
    : undefined;

  const latestPing = card.ping && card.ping.length > 0 ? card.ping[card.ping.length - 1] : undefined;
  const hasAlert =
    online &&
    (cpuPct > 80 ||
      ramPct > 80 ||
      diskPct > 80 ||
      loadPct > 80 ||
      cyclePctRaw > 80 ||
      (latestPing !== undefined && (latestPing.ms < 0 || latestPing.ms > 150 || latestPing.loss > 5)));

  const statusTone = !online ? "offline" : hasAlert ? "warn" : "ok";

  const expireBadge = expireVisual
    ? expireVisual.badgeText.replace(/^剩 (\d+) 天$/, "余 $1天")
    : "";
  const shortExpireDate = expiry
    ? expiry.dateStr.replace(/^\d{2}(\d{2}-\d{2}-\d{2})$/, "$1")
    : "";
  const uptimeSeconds = online && sample ? sample.uptime : 0;
  const uptimeText =
    uptimeSeconds >= 86_400
      ? `${Math.floor(uptimeSeconds / 86_400)}天`
      : uptimeSeconds >= 3_600
        ? `${Math.floor(uptimeSeconds / 3_600)}小时`
        : uptimeSeconds > 0
          ? `${Math.max(1, Math.floor(uptimeSeconds / 60))}分钟`
          : "";

  const upRate = formatByteRate(sample?.netUp);
  const downRate = formatByteRate(sample?.netDown);
  const flag = countryFlag(card.country);
  const location = formatCardLocation(card.locationText, card.city, card.country);
  const regionMetaText =
    online && uptimeText ? `${card.regionCode} · ${uptimeText}` : card.regionCode;
  const regionMetaTitle = [
    location.full,
    online && uptimeText ? `持续在线 ${uptimeText}` : "",
  ]
    .filter(Boolean)
    .join(" · ");
  const subtitleTitle = [
    card.ipv4 ? "V4" : "",
    card.ipv6 ? "V6" : "",
    card.group || "",
    card.publicNote || "",
  ]
    .filter(Boolean)
    .join(" · ");
  const hideNoteForLongGroup = Boolean(card.group && visualCharLength(card.group) > 24);

  return (
    <article
      className={`monitorCard${active ? " active" : ""}${!online ? " offline" : ""}`}
      onClick={() => onSelect(active ? "" : card.id)}
      tabIndex={0}
      onKeyDown={(e) => {
        if (e.target !== e.currentTarget) return;
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          onSelect(active ? "" : card.id);
        }
      }}
    >
      {/* Card Header */}
      <div className="monitorCardHead">
        <div className="monHeadTop">
          <div className="monTitleRow">
            <span
              className={`monStatusDot is-${statusTone}`}
              title={!online ? "离线" : hasAlert ? "告警/高负载" : "在线"}
              aria-hidden="true"
            />
            {flag && (
              <span className="monitorFlag" aria-hidden="true">
                {flag}
              </span>
            )}
            <strong className="monServerName" title={card.name}>
              {card.name}
            </strong>
          </div>

          <div className="monitorBadges">
            <span className="monRegionCode monTabular" title={regionMetaTitle || undefined}>
              {regionMetaText}
            </span>
            <OsLogo value={card.os} size={15} />
          </div>
        </div>

        <div className="monSubtitleRow" title={subtitleTitle || undefined}>
          <IpStackBadges ipv4={card.ipv4} ipv6={card.ipv6} />
          {card.group && <span className="monLineTag">{card.group}</span>}
          {card.publicNote && !hideNoteForLongGroup && (
            <span className="monLineTag">{card.publicNote}</span>
          )}
        </div>
      </div>

      {!supported ? (
        <div className="monitorUpgradeNotice">
          <p>{card.unsupportedMessage || "暂未启用实时主机监控。"}</p>
          {expiry && expireVisual && (
            <small className="monTabular" style={{ color: expireVisual.color }}>
              {expiry.fullText}
            </small>
          )}
        </div>
      ) : !sample ? (
        <div className="monitorUpgradeNotice">
          <p>{online ? "等待首次采样上报…" : "服务器当前离线，暂无内存实时样本"}</p>
          {expiry && expireVisual && (
            <small className="monTabular" style={{ color: expireVisual.color }}>
              {expiry.fullText}
            </small>
          )}
        </div>
      ) : (
        <div className="monCardStack">
          {/* 4 Unified Continuous 3px Metric Bars */}
          <div className="monMetricGrid">
            <MetricBar
              label="CPU"
              valueText={cpuPct.toFixed(1)}
              unit="%"
              detailText={card.cpuCores ? `${card.cpuCores} 核` : `进程 ${sample.process}`}
              pct={cpuPct}
            />
            <MetricBar
              label="内存"
              valueText={ramPct.toFixed(0)}
              unit="%"
              detailText={`${formatBytes(sample.ramUsed)} / ${formatBytes(sample.ramTotal)}`}
              pct={ramPct}
            />
            <MetricBar
              label="磁盘"
              valueText={diskPct.toFixed(0)}
              unit="%"
              detailText={`${formatBytes(sample.diskUsed)} / ${formatBytes(sample.diskTotal)}`}
              pct={diskPct}
            />
            <MetricBar
              label="负载"
              valueText={sample.load1.toFixed(2)}
              detailText={`${sample.load5.toFixed(2)} / ${sample.load15.toFixed(2)}`}
              pct={loadPct}
            />
          </div>

          {/* Network Section: ↑ 去程 cyan / ↓ 回程 green + 2-column secondary key/value pairs */}
          <div className="monNetSection">
            <div className="monNetRates monTabular">
              <div
                className="monNetRateItem"
                title={`实时去程上行 ${upRate.value} ${upRate.unit}`}
              >
                <span className="monNetDir is-up">↑ 去程</span>
                <strong className="monNetSpeed is-up">
                  {upRate.value}
                  <small>{upRate.unit}</small>
                </strong>
              </div>
              <div
                className="monNetRateItem"
                title={`实时回程下行 ${downRate.value} ${downRate.unit}`}
              >
                <span className="monNetDir is-down">↓ 回程</span>
                <strong className="monNetSpeed is-down">
                  {downRate.value}
                  <small>{downRate.unit}</small>
                </strong>
              </div>
            </div>

            <div className="monMetaPairs monTabular">
              {showTraffic && (
                <>
                  <div
                    className="monMetaPair"
                    title={`出站累计 ${formatBytes(sample.netTotalUp)}`}
                  >
                    <span className="monMetaKey">累计出站</span>
                    <span className="monMetaVal">{formatBytes(sample.netTotalUp)}</span>
                  </div>
                  <div
                    className="monMetaPair"
                    title={`入站累计 ${formatBytes(sample.netTotalDown)}`}
                  >
                    <span className="monMetaKey">累计入站</span>
                    <span className="monMetaVal">{formatBytes(sample.netTotalDown)}</span>
                  </div>
                </>
              )}
              <div className="monMetaPair" title={expiry ? expiry.fullText : "未设置到期时间"}>
                <span className="monMetaKey">到期</span>
                <span
                  className="monMetaVal is-expiry"
                  style={expireVisual ? { color: expireVisual.color } : undefined}
                >
                  {expireVisual ? (
                    <>
                      <span className="monExpireRemain">{expireBadge}</span>
                      {shortExpireDate && (
                        <span className="monExpireDate">· {shortExpireDate}</span>
                      )}
                    </>
                  ) : (
                    "长期"
                  )}
                </span>
              </div>
              <div className="monMetaPair" title={location.full || undefined}>
                <span className="monMetaKey">位置</span>
                <span className="monMetaVal">{location.display}</span>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Traffic Quota Row: 3px continuous thin bar + right monospace readout */}
      {showTraffic && ct && (
        <div
          className="monTraffic"
          data-tone={cycleTone || "normal"}
          title={cycleRangeTitle}
        >
          <span className="monTrafficLabel">流量</span>
          <div className="monQuotaTrack" aria-hidden="true">
            <span
              className="monQuotaFill"
              style={{
                width: `${cycleLimit > 0 ? Math.max(cycleFillPct, cycleUsed > 0 ? 1.5 : 0) : 0}%`,
                background: cycleBarColor,
              }}
            />
          </div>
          <span
            className={`monTrafficValue monTabular${cycleTone === "danger" ? " is-danger" : cycleTone === "warning" ? " is-warning" : ""}`}
          >
            {formatBytes(cycleUsed)} / {cycleLimit > 0 ? formatBytes(cycleLimit) : "不限"}
          </span>
        </div>
      )}

      <PingHealthStrip
        buckets={card.ping}
        lines={card.pingLines}
        showPing={card.showPing}
        generatedAt={generatedAt}
      />
    </article>
  );
});
