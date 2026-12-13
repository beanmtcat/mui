import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildMonotoneCubicSegments,
  computeTimeXTicks,
  computeYScale,
  detectDataGaps,
  downsampleToBuckets,
  estimateSamplingIntervalMs,
  formatMsValue,
} from "../src/components/chartCore.ts";

const KiB = 1024;
const MiB = 1024 * 1024;
const GiB = 1024 * 1024 * 1024;
const HOUR = 3_600_000;
const DAY = 86_400_000;

test("computeYScale: bytesPerSec uses 1024-base units with /s suffix and >=8% headroom", () => {
  const s1 = computeYScale(900 * KiB, "bytesPerSec");
  assert.deepEqual(
    s1.ticks.map((t) => t.label),
    ["0", "250 KB/s", "500 KB/s", "750 KB/s", "1000 KB/s"],
  );
  assert.ok(900 * KiB <= s1.ceiling * 0.92);

  const s2 = computeYScale(1.1 * MiB, "bytesPerSec");
  assert.equal(s2.unit, "MB");
  assert.deepEqual(
    s2.ticks.map((t) => t.label),
    ["0", "0.5 MB/s", "1 MB/s", "1.5 MB/s"],
  );
  assert.ok(1.1 * MiB <= s2.ceiling * 0.92);
});

test("computeYScale: percent is fixed 0/25/50/75/100%", () => {
  for (const peak of [0, 12.5, 98.4, 100]) {
    const s = computeYScale(peak, "percent");
    assert.equal(s.ceiling, 100);
    assert.equal(s.isEmpty, false);
    assert.deepEqual(
      s.ticks.map((t) => t.label),
      ["0%", "25%", "50%", "75%", "100%"],
    );
  }
});

test("computeYScale: count uses decimal nice integer steps only and >=8% headroom", () => {
  const s47 = computeYScale(47, "count");
  assert.ok(s47.ticks.every((t) => Number.isInteger(t.value)));
  assert.ok(47 <= s47.ceiling * 0.92);
  assert.deepEqual(
    s47.ticks.map((t) => t.label),
    ["0", "20", "40", "60"],
  );

  const s40 = computeYScale(40, "count");
  assert.deepEqual(
    s40.ticks.map((t) => t.label),
    ["0", "10", "20", "30", "40", "50"],
  );
  assert.ok(40 <= s40.ceiling * 0.92);

  // Peak 10 must never pick fractional step 2.5
  const s10 = computeYScale(10, "count");
  assert.ok(s10.ticks.every((t) => Number.isInteger(t.value)));
  assert.ok(10 <= s10.ceiling * 0.92);

  const s3 = computeYScale(3, "count");
  assert.ok(s3.ticks.every((t) => Number.isInteger(t.value)));
  assert.ok(3 <= s3.ceiling * 0.92);
});

test("computeYScale: ms formats <1000 as ms and >=1000 as s", () => {
  const s180 = computeYScale(180, "ms");
  assert.deepEqual(
    s180.ticks.map((t) => t.label),
    ["0", "50 ms", "100 ms", "150 ms", "200 ms"],
  );
  assert.ok(180 <= s180.ceiling * 0.92);

  const s1200 = computeYScale(1200, "ms");
  assert.deepEqual(
    s1200.ticks.map((t) => t.label),
    ["0", "500 ms", "1 s", "1.5 s"],
  );
  assert.ok(1200 <= s1200.ceiling * 0.92);

  assert.equal(formatMsValue(42.4), "42 ms");
  assert.equal(formatMsValue(3.4), "3.4 ms");
  assert.equal(formatMsValue(1250), "1.25 s");
});

test("computeYScale: fixedCeiling 1.9 GB sets exact ceiling with clean interior ticks and formatted top label", () => {
  const ramTotal = 1.9 * GiB;
  const s = computeYScale(1.2 * GiB, "bytes", ramTotal);
  assert.equal(s.isEmpty, false);
  assert.equal(s.ceiling, ramTotal);
  assert.deepEqual(
    s.ticks.map((t) => t.label),
    ["0", "0.5 GB", "1 GB", "1.5 GB", "1.9 GB"],
  );
  assert.equal(s.ticks[s.ticks.length - 1].value, ramTotal);

  // When fixedCeiling is very close to a nice tick (e.g. 1.55 GB), drop colliding interior tick
  const close = computeYScale(1.1 * GiB, "bytes", 1.55 * GiB);
  assert.deepEqual(
    close.ticks.map((t) => t.label),
    ["0", "0.5 GB", "1 GB", "1.6 GB"],
  );
});

test("downsampleToBuckets: returns raw points when points <= floor(width/2) and buckets when above", () => {
  const start = new Date(2026, 11, 13, 0, 0, 0, 0).getTime();

  // Small series (50 points) in 300px (maxBuckets = 150) -> untouched, min = max = mean
  const small = Array.from({ length: 50 }, (_, i) => ({
    at: new Date(start + i * 60_000).toISOString(),
    v: i === 10 ? null : i * 2,
  }));
  const smallOut = downsampleToBuckets(small, (p) => p.v, 300);
  assert.equal(smallOut.length, 50);
  assert.equal(smallOut[10], null);
  assert.equal(smallOut[5]?.mean, 10);
  assert.equal(smallOut[5]?.min, 10);
  assert.equal(smallOut[5]?.max, 10);

  // Large 24h series (1441 points) in 372px -> floor(372/2) = 186 buckets
  const big = Array.from({ length: 1441 }, (_, i) => ({
    at: new Date(start + i * 60_000).toISOString(),
    // Leave a full null hole between minutes 300..360 (covers multiple buckets)
    v: i >= 300 && i <= 360 ? null : 10 + (i % 7) * 5,
  }));
  const buckets = downsampleToBuckets(big, (p) => p.v, 372);
  assert.equal(buckets.length, 186);

  // Check first bucket stats match raw points in [0, 24h / 186)
  const b0 = buckets[0];
  assert.ok(b0 !== null);
  assert.ok(b0.min <= b0.mean && b0.mean <= b0.max);
  assert.ok(b0.max > b0.min);
  assert.ok(b0.count >= 7);

  // Buckets strictly inside the null hole must be null
  const nullBucketIndices = buckets
    .map((b, idx) => (b === null ? idx : -1))
    .filter((idx) => idx >= 0);
  assert.ok(nullBucketIndices.length >= 6, `expected >=6 null buckets, got ${nullBucketIndices.length}`);
});

test("computeTimeXTicks: 1h / 6h / 24h / 7d / 30d align cleanly with >=64px spacing", () => {
  const end = new Date(2026, 11, 13, 21, 35, 0, 0).getTime();

  // 1h in 480px -> 10-min or 15-min ticks, all on whole 10/15 minutes
  const t1h = computeTimeXTicks(end - HOUR, end, 480, 48, 64);
  assert.ok(t1h.length >= 3);
  for (const tick of t1h) {
    const d = new Date(tick.t);
    assert.equal(d.getSeconds(), 0);
    assert.ok(d.getMinutes() % 10 === 0 || d.getMinutes() % 15 === 0, `unexpected 1h tick: ${tick.label}`);
  }
  for (let i = 1; i < t1h.length; i++) {
    assert.ok(t1h[i].x - t1h[i - 1].x >= 64 - 1e-6);
  }

  // 6h in 480px -> whole hours
  const t6h = computeTimeXTicks(end - 6 * HOUR, end, 480, 48, 64);
  assert.ok(t6h.length >= 3);
  for (const tick of t6h) {
    assert.equal(new Date(tick.t).getMinutes(), 0);
  }
  for (let i = 1; i < t6h.length; i++) {
    assert.ok(t6h[i].x - t6h[i - 1].x >= 64 - 1e-6);
  }

  // 24h in 800px (crossing midnight) -> whole hours, 00:00 formatted as "12/13"
  const t24h = computeTimeXTicks(end - 24 * HOUR, end, 800, 48, 64);
  assert.ok(t24h.length >= 6);
  assert.ok(t24h.some((t) => t.label === "12/13"));
  assert.equal(t24h.filter((t) => t.label.includes("/")).length, 1);
  for (let i = 1; i < t24h.length; i++) {
    assert.ok(t24h[i].x - t24h[i - 1].x >= 64 - 1e-6);
  }

  // 7d in 500px -> daily M/D labels
  const t7d = computeTimeXTicks(end - 7 * DAY, end, 500, 48, 64);
  assert.ok(t7d.length >= 6);
  assert.ok(t7d.every((t) => /^\d+\/\d+$/.test(t.label)));
  for (let i = 1; i < t7d.length; i++) {
    assert.ok(t7d[i].x - t7d[i - 1].x >= 64 - 1e-6);
  }

  // 30d in 500px -> every 5/7 days, M/D labels
  const t30d = computeTimeXTicks(end - 30 * DAY, end, 500, 48, 64);
  assert.ok(t30d.length >= 4 && t30d.length <= 10);
  assert.ok(t30d.every((t) => /^\d+\/\d+$/.test(t.label)));
  for (let i = 1; i < t30d.length; i++) {
    assert.ok(t30d[i].x - t30d[i - 1].x >= 64 - 1e-6);
  }
});

test("detectDataGaps finds timestamp gaps and null runs > 3 intervals while skipping explicit loss points", () => {
  const t0 = new Date(2026, 11, 13, 10, 0, 0, 0).getTime();
  // 1-minute samples, a 10-minute timestamp jump between idx 3 and 4, and an explicit 5-min packet-loss run later
  const times = [
    t0,
    t0 + 60_000,
    t0 + 120_000,
    t0 + 180_000,
    t0 + 780_000, // +10 min gap -> should be flagged
    t0 + 840_000,
    t0 + 900_000,
    t0 + 960_000,
    t0 + 1_020_000,
    t0 + 1_080_000,
    t0 + 1_140_000,
  ];
  const hasData = [true, true, true, true, true, false, false, false, false, true, true];
  const isLoss = [false, false, false, false, false, true, true, true, true, false, false];

  const interval = estimateSamplingIntervalMs(times);
  assert.equal(interval, 60_000);

  // With explicit loss flags, only the 10-min timestamp jump is a "no data" gap
  const gapsWithLoss = detectDataGaps(times, hasData, isLoss, interval);
  assert.equal(gapsWithLoss.length, 1);
  assert.equal(gapsWithLoss[0].startMs, t0 + 180_000);
  assert.equal(gapsWithLoss[0].endMs, t0 + 780_000);

  // Without loss flags, both the timestamp jump and the 5-min null run are flagged
  const gapsAll = detectDataGaps(times, hasData, null, interval);
  assert.equal(gapsAll.length, 2);
});

test("buildMonotoneCubicSegments from chartCore keeps control points bounded", () => {
  const segs = buildMonotoneCubicSegments([
    { x: 0, y: 180 },
    { x: 40, y: 180 },
    { x: 80, y: 20 },
    { x: 120, y: 180 },
  ]);
  assert.equal(segs.length, 3);
  for (const s of segs) {
    const lo = Math.min(s.p0.y, s.p1.y);
    const hi = Math.max(s.p0.y, s.p1.y);
    assert.ok(s.c1.y >= lo - 1e-9 && s.c1.y <= hi + 1e-9);
    assert.ok(s.c2.y >= lo - 1e-9 && s.c2.y <= hi + 1e-9);
  }
});
