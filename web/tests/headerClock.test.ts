import assert from "node:assert/strict";
import { test } from "node:test";
import { formatUtcClock } from "../src/components/headerClockFormat.ts";

test("formatUtcClock formats timestamps as UTC HH:MM:SS", () => {
  assert.equal(formatUtcClock(0), "UTC 00:00:00");
  assert.equal(formatUtcClock(Date.UTC(2026, 11, 12, 9, 5, 7)), "UTC 09:05:07");
  assert.equal(formatUtcClock(Date.UTC(2026, 11, 12, 23, 59, 59, 999)), "UTC 23:59:59");
});
