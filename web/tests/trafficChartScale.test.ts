import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildMonotoneCubicSegments,
  computeTrafficSummary,
  computeTrafficXTicks,
  computeTrafficYScale,
  formatTrafficTooltipTime,
  isTrafficBucketOngoing,
  niceStep,
  segmentsToAreaPath,
  segmentsToLinePath,
  type TrafficChartPoint,
} from "../src/components/trafficChartScale.ts";

const KiB = 1024;
const MiB = 1024 * 1024;
const GiB = 1024 * 1024 * 1024;

test("niceStep chooses from 1, 2, 2.5, 5 × 10^n", () => {
  assert.equal(niceStep(0.8), 1);
  assert.equal(niceStep(1), 1);
  assert.equal(niceStep(1.1), 2);
  assert.equal(niceStep(2), 2);
  assert.equal(niceStep(2.1), 2.5);
  assert.equal(niceStep(2.5), 2.5);
  assert.equal(niceStep(2.6), 5);
  assert.equal(niceStep(5), 5);
  assert.equal(niceStep(5.1), 10);
  assert.equal(niceStep(230), 250);
  assert.equal(niceStep(200), 200);
});

test("computeTrafficYScale: 920 MiB yields 0/250/500/750/1000 MB", () => {
  const scale = computeTrafficYScale(920 * MiB);
  assert.equal(scale.isEmpty, false);
  assert.equal(scale.unit, "MB");
  assert.equal(scale.stepInUnit, 250);
  assert.equal(scale.ceilingBytes, 1000 * MiB);
  assert.deepEqual(
    scale.ticks.map((t) => t.label),
    ["0", "250 MB", "500 MB", "750 MB", "1000 MB"],
  );
  assert.ok(920 * MiB <= scale.ceilingBytes * 0.92 + 1e-6);
});

test("computeTrafficYScale: 950 MiB exceeds 92% of 1000 MB and adds one more step", () => {
  const scale = computeTrafficYScale(950 * MiB);
  assert.equal(scale.unit, "MB");
  assert.equal(scale.stepInUnit, 250);
  assert.equal(scale.ceilingBytes, 1250 * MiB);
  assert.deepEqual(
    scale.ticks.map((t) => t.label),
    ["0", "250 MB", "500 MB", "750 MB", "1000 MB", "1250 MB"],
  );
  assert.ok(950 * MiB <= scale.ceilingBytes * 0.92);
});

test("computeTrafficYScale: peak 0 yields empty scale with only 0 line", () => {
  const scale = computeTrafficYScale(0);
  assert.equal(scale.isEmpty, true);
  assert.deepEqual(scale.ticks, [{ valueBytes: 0, label: "0" }]);
  assert.equal(scale.ceilingBytes, 1);
});

test("computeTrafficYScale: 3.2 GiB yields 0/1/2/3/4 GB", () => {
  const scale = computeTrafficYScale(3.2 * GiB);
  assert.equal(scale.isEmpty, false);
  assert.equal(scale.unit, "GB");
  assert.equal(scale.stepInUnit, 1);
  assert.equal(scale.ceilingBytes, 4 * GiB);
  assert.deepEqual(
    scale.ticks.map((t) => t.label),
    ["0", "1 GB", "2 GB", "3 GB", "4 GB"],
  );
  assert.ok(3.2 * GiB <= scale.ceilingBytes * 0.92);
});

test("computeTrafficYScale: 800 B adds headroom so peak <= 92% of ceiling", () => {
  const scale = computeTrafficYScale(800);
  assert.equal(scale.isEmpty, false);
  assert.equal(scale.unit, "B");
  assert.equal(scale.stepInUnit, 200);
  assert.equal(scale.ceilingBytes, 1000);
  assert.deepEqual(
    scale.ticks.map((t) => t.label),
    ["0", "200 B", "400 B", "600 B", "800 B", "1000 B"],
  );
  assert.ok(800 <= scale.ceilingBytes * 0.92);
});

test("computeTrafficYScale: tiny byte counts stay whole integers and large TB values scale cleanly", () => {
  const tiny = computeTrafficYScale(2);
  assert.equal(tiny.unit, "B");
  assert.equal(tiny.stepInUnit, 1);
  assert.ok(2 <= tiny.ceilingBytes * 0.92);

  const kb = computeTrafficYScale(15 * KiB);
  assert.equal(kb.unit, "KB");
  assert.ok(15 * KiB <= kb.ceilingBytes * 0.92);

  const tb = computeTrafficYScale(2.3 * 1024 * GiB);
  assert.equal(tb.unit, "TB");
  assert.ok(2.3 * 1024 * GiB <= tb.ceilingBytes * 0.92);
});

test("buildMonotoneCubicSegments: 2 points uses a straight line", () => {
  const segs = buildMonotoneCubicSegments([
    { x: 10, y: 180 },
    { x: 210, y: 40 },
  ]);
  assert.equal(segs.length, 1);
  assert.equal(segs[0].linear, true);
  assert.equal(segmentsToLinePath(segs), "M10.00,180.00 L210.00,40.00");
  assert.equal(segmentsToAreaPath(segs, 200), "M10.00,180.00 L210.00,40.00 L210.00,200.00 L10.00,200.00 Z");
});

test("buildMonotoneCubicSegments: control points never overshoot adjacent y range or dip below baseline", () => {
  // SVG y coordinates (larger y = lower value; baseline = 200, top = 12).
  // Include sharp spikes, flat zeros, rapid drops, and staircases.
  const samples = [
    [200, 200, 20, 200, 200],
    [200, 195, 190, 20, 18, 18, 200, 200, 60, 195, 12, 200],
    [200, 100, 100, 100, 30, 30, 199, 200],
    [12, 200, 12, 200, 12, 200],
    [200, 199, 150, 40, 35, 34, 34, 180, 200],
  ];

  for (const ys of samples) {
    const pts = ys.map((y, i) => ({ x: 56 + i * 40, y }));
    const segs = buildMonotoneCubicSegments(pts);
    assert.equal(segs.length, pts.length - 1);

    for (const seg of segs) {
      const minY = Math.min(seg.p0.y, seg.p1.y);
      const maxY = Math.max(seg.p0.y, seg.p1.y);
      assert.ok(
        seg.c1.y >= minY - 1e-9 && seg.c1.y <= maxY + 1e-9,
        `c1.y=${seg.c1.y} outside [${minY}, ${maxY}]`,
      );
      assert.ok(
        seg.c2.y >= minY - 1e-9 && seg.c2.y <= maxY + 1e-9,
        `c2.y=${seg.c2.y} outside [${minY}, ${maxY}]`,
      );
      // Sample the Bezier curve itself at 20 points to verify no overshoot anywhere along the curve.
      for (let k = 0; k <= 20; k++) {
        const t = k / 20;
        const u = 1 - t;
        const yt =
          u * u * u * seg.p0.y +
          3 * u * u * t * seg.c1.y +
          3 * u * t * t * seg.c2.y +
          t * t * t * seg.p1.y;
        assert.ok(
          yt >= minY - 1e-6 && yt <= maxY + 1e-6,
          `curve y(t=${t})=${yt} outside [${minY}, ${maxY}]`,
        );
        assert.ok(yt <= 200 + 1e-6, `curve dipped below baseline 200: ${yt}`);
      }
    }
  }
});

test("computeTrafficXTicks: hour granularity snaps to whole hours, formats 00:00 and date boundary as M/D, respects 64px spacing", () => {
  // 24 hours crossing midnight: 12/12 20:00 .. 12/13 19:00
  const points: TrafficChartPoint[] = Array.from({ length: 24 }, (_, i) => {
    const d = new Date(2026, 11, 12, 20 + i, 0, 0, 0);
    return { at: d.toISOString(), uplink: 100, downlink: 200 };
  });

  // Wide desktop plot (~1000px): step should be 2h
  const wideTicks = computeTrafficXTicks(points, "hour", 1000, 56, 64);
  assert.ok(wideTicks.length >= 6);
  for (let i = 1; i < wideTicks.length; i++) {
    assert.ok(wideTicks[i].x - wideTicks[i - 1].x >= 64 - 1e-6);
  }
  // 00:00 tick is labeled "12/13", other ticks are "HH:00"
  assert.equal(wideTicks.find((t) => t.index === 4)?.label, "12/13");
  assert.equal(wideTicks.find((t) => t.index === 0)?.label, "20:00");
  assert.equal(wideTicks.find((t) => t.index === 2)?.label, "22:00");
  assert.equal(wideTicks.find((t) => t.index === 6)?.label, "02:00");
  // No date repetition on other ticks of 12/13
  assert.equal(wideTicks.filter((t) => t.label.includes("/")).length, 1);

  // Narrow mobile plot (260px): step widens to 6h, still >= 64px apart
  const narrowTicks = computeTrafficXTicks(points, "hour", 260, 56, 64);
  assert.ok(narrowTicks.length >= 3);
  for (let i = 1; i < narrowTicks.length; i++) {
    assert.ok(narrowTicks[i].x - narrowTicks[i - 1].x >= 64 - 1e-6);
  }
  assert.ok(narrowTicks.some((t) => t.label === "12/13"));
});

test("computeTrafficXTicks: crossed day without 00:00 still labels first tick of new day as M/D", () => {
  const points: TrafficChartPoint[] = [
    { at: new Date(2026, 11, 12, 22, 0, 0, 0).toISOString(), uplink: 1, downlink: 1 },
    { at: new Date(2026, 11, 12, 23, 0, 0, 0).toISOString(), uplink: 1, downlink: 1 },
    { at: new Date(2026, 11, 13, 1, 0, 0, 0).toISOString(), uplink: 1, downlink: 1 },
    { at: new Date(2026, 11, 13, 2, 0, 0, 0).toISOString(), uplink: 1, downlink: 1 },
  ];
  const ticks = computeTrafficXTicks(points, "hour", 400, 56, 64);
  assert.deepEqual(
    ticks.map((t) => t.label),
    ["22:00", "23:00", "12/13", "02:00"],
  );
});

test("computeTrafficXTicks: day granularity selects 1/2/3/7 day steps with M/D labels", () => {
  const week: TrafficChartPoint[] = Array.from({ length: 7 }, (_, i) => ({
    at: new Date(2026, 11, 7 + i, 0, 0, 0, 0).toISOString(),
    uplink: 1,
    downlink: 1,
  }));
  const weekWide = computeTrafficXTicks(week, "day", 900, 56, 64);
  assert.equal(weekWide.length, 7);
  assert.equal(weekWide[0].label, "12/7");
  assert.equal(weekWide[6].label, "12/13");

  const month: TrafficChartPoint[] = Array.from({ length: 30 }, (_, i) => ({
    at: new Date(2026, 10, 14 + i, 0, 0, 0, 0).toISOString(),
    uplink: 1,
    downlink: 1,
  }));
  const monthMobile = computeTrafficXTicks(month, "day", 260, 56, 64);
  for (let i = 1; i < monthMobile.length; i++) {
    assert.ok(monthMobile[i].x - monthMobile[i - 1].x >= 64 - 1e-6);
  }
  assert.equal(monthMobile[monthMobile.length - 1].index, 29);
});

test("isTrafficBucketOngoing detects unfinished hour and unfinished today", () => {
  const now = new Date(2026, 11, 13, 15, 30, 0, 0).getTime();
  const currentHour = new Date(2026, 11, 13, 15, 0, 0, 0).toISOString();
  const prevHour = new Date(2026, 11, 13, 14, 0, 0, 0).toISOString();
  assert.equal(isTrafficBucketOngoing(currentHour, "hour", now), true);
  assert.equal(isTrafficBucketOngoing(prevHour, "hour", now), false);

  const today = new Date(2026, 11, 13, 0, 0, 0, 0).toISOString();
  const yesterday = new Date(2026, 11, 12, 0, 0, 0, 0).toISOString();
  assert.equal(isTrafficBucketOngoing(today, "day", now), true);
  assert.equal(isTrafficBucketOngoing(yesterday, "day", now), false);
});

test("formatTrafficTooltipTime and computeTrafficSummary", () => {
  const h15 = new Date(2026, 11, 13, 15, 0, 0, 0).toISOString();
  assert.equal(formatTrafficTooltipTime(h15, "hour"), "12/13 15:00–16:00");
  assert.equal(formatTrafficTooltipTime(h15, "day"), "12/13");

  const h23 = new Date(2026, 11, 13, 23, 0, 0, 0).toISOString();
  assert.equal(formatTrafficTooltipTime(h23, "hour"), "12/13 23:00–24:00");

  const summary = computeTrafficSummary([
    { at: h15, uplink: 100, downlink: 400 },
    { at: h23, uplink: 500, downlink: 250 },
  ]);
  assert.deepEqual(summary, { totalUp: 600, totalDown: 650, peak: 500 });
});
