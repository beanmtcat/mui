import assert from "node:assert/strict";
import { test } from "node:test";
import {
  IMAGE_SCAN_POLL_MAX_MS,
  formatImageRescanningNote,
  formatImageScanDBStatus,
  formatImageScanStatusBadge,
  formatImageScanStatusLine,
  isImageScanPollTimedOut,
  vulnerabilityAdvisoryURL,
} from "../src/forms/healthImageHelpers.ts";

test("vulnerabilityAdvisoryURL builds NVD links for valid CVE IDs only", () => {
  assert.equal(vulnerabilityAdvisoryURL("CVE-2025-0838"), "https://nvd.nist.gov/vuln/detail/CVE-2025-0838");
  assert.equal(vulnerabilityAdvisoryURL("CVE-2026-109518"), "https://nvd.nist.gov/vuln/detail/CVE-2026-109518");
  assert.equal(vulnerabilityAdvisoryURL("  CVE-2024-12345  "), "https://nvd.nist.gov/vuln/detail/CVE-2024-12345");
  // Reject malformed, lowercase, or injection strings.
  assert.equal(vulnerabilityAdvisoryURL("cve-2025-0838"), null);
  assert.equal(vulnerabilityAdvisoryURL("CVE-25-0838"), null);
  assert.equal(vulnerabilityAdvisoryURL("CVE-2025-0838/../../evil"), null);
  assert.equal(vulnerabilityAdvisoryURL("CVE-2025-0838?foo=1"), null);
  assert.equal(vulnerabilityAdvisoryURL("javascript:alert(1)"), null);
});

test("vulnerabilityAdvisoryURL builds GitHub Advisory links for valid GHSA IDs only", () => {
  assert.equal(
    vulnerabilityAdvisoryURL("GHSA-69fq-xp46-6x23"),
    "https://github.com/advisories/GHSA-69fq-xp46-6x23",
  );
  assert.equal(vulnerabilityAdvisoryURL("GHSA-1234-abcd-ef90"), "https://github.com/advisories/GHSA-1234-abcd-ef90");
  assert.equal(vulnerabilityAdvisoryURL("GHSA-69FQ-XP46-6X23"), null);
  assert.equal(vulnerabilityAdvisoryURL("GHSA-short-1234"), null);
  assert.equal(vulnerabilityAdvisoryURL("DSA-5820-1"), null);
  assert.equal(vulnerabilityAdvisoryURL("RUSTSEC-2025-0001"), null);
  assert.equal(vulnerabilityAdvisoryURL(""), null);
});

test("formatImageScanStatusLine formats scanning, unsupported, failed, and done summaries", () => {
  assert.equal(
    formatImageScanStatusLine({ image: "postgres:15.3", status: "queued" }),
    "postgres:15.3 · 扫描中",
  );
  assert.equal(
    formatImageScanStatusLine({ image: "postgres:15.3", status: "running" }),
    "postgres:15.3 · 扫描中",
  );
  assert.equal(
    formatImageScanStatusLine({
      image: "my-local:dev",
      status: "unsupported",
      error: "本地构建或未推送镜像，无 RepoDigests",
    }),
    "my-local:dev · 未扫描（本地构建或未推送镜像，无 RepoDigests）",
  );
  assert.equal(
    formatImageScanStatusLine({
      image: "nginx:1.26.2",
      status: "failed",
      error: "镜像仓库拉取频率受限",
    }),
    "nginx:1.26.2 · 扫描失败（镜像仓库拉取频率受限）",
  );
  assert.equal(
    formatImageScanStatusLine({
      image: "postgres:15.3",
      status: "done",
      result: {
        criticalFixable: 0,
        highFixable: 3,
        criticalUnfixed: 1,
        highUnfixed: 2,
        medium: 4,
        low: 5,
        total: 15,
      },
    }),
    "postgres:15.3 · 有修复版本：严重 0 · 高危 3",
  );
});

test("formatImageScanStatusBadge reflects severity and scan state", () => {
  assert.equal(formatImageScanStatusBadge({ status: "running" }).label, "扫描中");
  assert.equal(formatImageScanStatusBadge({ status: "unsupported" }).label, "未扫描");
  assert.equal(formatImageScanStatusBadge({ status: "failed" }).label, "扫描失败");
  assert.equal(
    formatImageScanStatusBadge({
      status: "done",
      result: { criticalFixable: 2, highFixable: 1, criticalUnfixed: 0, highUnfixed: 0, medium: 0, low: 0, total: 3 },
    }).label,
    "严重 2",
  );
  assert.equal(
    formatImageScanStatusBadge({
      status: "done",
      result: { criticalFixable: 0, highFixable: 4, criticalUnfixed: 0, highUnfixed: 0, medium: 0, low: 0, total: 4 },
    }).label,
    "高危 4",
  );
  assert.equal(
    formatImageScanStatusBadge({
      status: "done",
      result: { criticalFixable: 0, highFixable: 0, criticalUnfixed: 2, highUnfixed: 3, medium: 1, low: 1, total: 7 },
    }).label,
    "无高危可修复",
  );
});

test("formatImageScanDBStatus handles known, stale, and unknown timestamps", () => {
  assert.deepEqual(formatImageScanDBStatus(undefined, false), { text: "漏洞库时间未知", stale: false });
  assert.deepEqual(formatImageScanDBStatus("not-a-date", true), { text: "漏洞库时间未知", stale: false });
  assert.deepEqual(
    formatImageScanDBStatus("2026-12-12T07:06:32Z", false, () => "2026-12-12 15:06"),
    { text: "漏洞库更新于 2026-12-12 15:06", stale: false },
  );
  assert.deepEqual(
    formatImageScanDBStatus("2026-12-01T07:06:32Z", true, () => "2026-12-01 15:06"),
    { text: "漏洞库更新于 2026-12-01 15:06", stale: true },
  );
});

test("notQueued status displays expected badge and status text", () => {
  assert.equal(formatImageScanStatusBadge({ status: "notQueued" }).label, "未入队");
  assert.equal(
    formatImageScanStatusLine({ image: "nginx:1.26.2", status: "notQueued" }),
    "nginx:1.26.2 · 尚未加入扫描队列，下次体检时扫描",
  );
  assert.equal(
    formatImageScanStatusLine({
      image: "nginx:1.26.2",
      status: "notQueued",
      error: "尚未加入扫描队列，下次体检时扫描",
    }),
    "nginx:1.26.2 · 尚未加入扫描队列，下次体检时扫描",
  );
});

test("formatImageRescanningNote formats retained result notice during rescan", () => {
  assert.equal(formatImageRescanningNote({ rescanning: false }), null);
  assert.equal(
    formatImageRescanningNote(
      { rescanning: true, previousFinishedAt: "2026-12-10T08:30:00Z" },
      () => "2026-12-10 16:30",
    ),
    "正在重新扫描（显示 2026-12-10 16:30 的结果）",
  );
  assert.equal(
    formatImageRescanningNote({ rescanning: true }),
    "正在重新扫描（显示上次扫描的结果）",
  );
});

test("isImageScanPollTimedOut enforces the 20-minute continuous polling cap", () => {
  const start = 1_700_000_000_000;
  assert.equal(isImageScanPollTimedOut(0, start), false);
  assert.equal(isImageScanPollTimedOut(start, start + IMAGE_SCAN_POLL_MAX_MS - 1), false);
  assert.equal(isImageScanPollTimedOut(start, start + IMAGE_SCAN_POLL_MAX_MS), true);
  assert.equal(isImageScanPollTimedOut(start, start + IMAGE_SCAN_POLL_MAX_MS + 10_000), true);
});
