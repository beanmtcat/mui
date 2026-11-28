import { memo } from "react";

export const KpiSparkline = memo(function KpiSparkline({
  values,
  tone,
}: {
  values: number[];
  tone: "up" | "down";
}) {
  if (values.length < 2) return null;
  const width = 110;
  const height = 22;
  const padY = 2.5;
  let min = values[0];
  let max = values[0];
  for (let i = 1; i < values.length; i++) {
    if (values[i] < min) min = values[i];
    if (values[i] > max) max = values[i];
  }
  const span = max - min;
  const usableH = height - padY * 2;
  const stepX = width / (values.length - 1);
  let d = "";
  for (let i = 0; i < values.length; i++) {
    const x = i * stepX;
    const norm = span > 0 ? (values[i] - min) / span : 0.5;
    const y = height - padY - norm * usableH;
    d += `${i === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`;
  }
  return (
    <svg
      className={`nocSparkline is-${tone}`}
      width={width}
      height={height}
      viewBox={`0 0 ${width} ${height}`}
      aria-hidden="true"
    >
      <path d={d} fill="none" strokeWidth="1.2" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
});
