import { memo, useState } from "react";
import { bytes } from "../api";

export type TrafficPoint = { at: string; uplink: number; downlink: number };

function trafficTime(at: string, granularity: "hour" | "day") {
  if (granularity === "day") {
    return new Date(at).toLocaleDateString("zh-CN", { month: "numeric", day: "numeric" });
  }
  return new Date(at).toLocaleString("zh-CN", {
    month: "numeric", day: "numeric", hour: "2-digit", minute: "2-digit",
  });
}

function trafficAxisBytes(value: number) {
  return value < 1024 && value % 1 !== 0 ? `${value.toFixed(1)} B` : bytes(value);
}

type TrafficChartProps = {
  points: TrafficPoint[];
  subtitle?: string;
  emptyText?: string;
  detailsLabel?: string;
  granularity?: "hour" | "day";
};

// Hand-drawn SVG line chart (no chart library). Memoized: re-renders only when
// the point list identity changes.
function TrafficChart({
  points,
  subtitle = "近 24 小时，按小时汇总",
  emptyText = "近 24 小时流量为 0",
  detailsLabel = "查看逐小时数据",
  granularity = "hour",
}: TrafficChartProps) {
  const [hoverIndex, setHoverIndex] = useState<number | null>(null);
  const width = 720;
  const height = 200;
  const peak = Math.max(0, ...points.flatMap((p) => [p.uplink, p.downlink]));
  const magnitude = peak > 0 ? 10 ** Math.floor(Math.log10(peak)) : 1;
  const ceiling = peak > 0
    ? ([1, 2, 5, 10].find((step) => step * magnitude >= peak) || 10) * magnitude
    : 1;
  const x = (index: number) =>
    points.length <= 1 ? width / 2 : 6 + (index / (points.length - 1)) * (width - 12);
  const y = (value: number) => height - 6 - (value / ceiling) * (height - 12);
  const path = (key: "uplink" | "downlink") =>
    points.map((point, index) => `${index ? "L" : "M"}${x(index).toFixed(1)},${y(point[key]).toFixed(1)}`).join(" ");
  const selectedIndex = hoverIndex === null ? points.length - 1 : Math.min(hoverIndex, points.length - 1);
  const selected = points[selectedIndex];
  const last = points.length - 1;
  const ticks = last <= 0
    ? [0]
    : Array.from(new Set([
        0,
        Math.round(last * 0.25),
        Math.round(last * 0.5),
        Math.round(last * 0.75),
        last,
      ])).filter((index) => index >= 0 && index < points.length);

  return (
    <div className="trafficChart">
      <div className="trafficChartHead">
        <p className="hint">{subtitle}</p>
        <div className="trafficLegend"><span className="up">上行</span><span className="down">下行</span></div>
      </div>
      <div className="trafficPlotRow">
        <div className="trafficYAxis">
          <span>{peak ? trafficAxisBytes(ceiling) : ""}</span>
          <span>{peak > 1 ? trafficAxisBytes(ceiling / 2) : ""}</span>
          <span>0 B</span>
        </div>
        <div className="trafficPlot">
          <svg
            viewBox={`0 0 ${width} ${height}`}
            preserveAspectRatio="none"
            role="img"
            aria-label={`${subtitle}节点流量折线图，上行和下行分别显示`}
            onMouseMove={(event) => {
              const bounds = event.currentTarget.getBoundingClientRect();
              const ratio = (event.clientX - bounds.left) / bounds.width;
              setHoverIndex(Math.max(0, Math.min(points.length - 1, Math.round(ratio * (points.length - 1)))));
            }}
            onMouseLeave={() => setHoverIndex(null)}
          >
            {[6, height / 2, height - 6].map((at) => <line key={at} className="trafficGridLine" x1="0" x2={width} y1={at} y2={at} />)}
            {points.length > 1 ? (
              <>
                <path className="trafficLine up" d={path("uplink")} />
                <path className="trafficLine down" d={path("downlink")} />
              </>
            ) : selected ? (
              <>
                <circle className="trafficDot up" cx={x(0)} cy={y(selected.uplink)} r="5" />
                <circle className="trafficDot down" cx={x(0)} cy={y(selected.downlink)} r="5" />
              </>
            ) : null}
            {hoverIndex !== null && selected && (
              <>
                <line className="trafficCursor" x1={x(selectedIndex)} x2={x(selectedIndex)} y1="6" y2={height - 6} />
                <circle className="trafficDot up" cx={x(selectedIndex)} cy={y(selected.uplink)} r="5" />
                <circle className="trafficDot down" cx={x(selectedIndex)} cy={y(selected.downlink)} r="5" />
              </>
            )}
          </svg>
          {peak === 0 && <div className="trafficZero">{emptyText}</div>}
        </div>
      </div>
      <div className="trafficXAxis">
        {ticks.map((index, position) => <span className={ticks.length >= 5 && (position === 1 || position === 3) ? "optional" : ""} key={index}>{trafficTime(points[index].at, granularity)}</span>)}
      </div>
      {selected && (
        <div className="trafficReadout">
          <strong>{trafficTime(selected.at, granularity)}</strong>
          <span>↑ {bytes(selected.uplink)}</span>
          <span>↓ {bytes(selected.downlink)}</span>
        </div>
      )}
      <details className="trafficDetails">
        <summary>{detailsLabel}</summary>
        <div className="trafficDetailTable">
          {[...points].reverse().map((point) => (
            <div key={point.at}><time dateTime={point.at}>{trafficTime(point.at, granularity)}</time><span>↑ {bytes(point.uplink)}</span><span>↓ {bytes(point.downlink)}</span></div>
          ))}
        </div>
      </details>
    </div>
  );
}

export default memo(TrafficChart);
