import assert from "node:assert/strict";
import { test } from "node:test";
import {
  IMAGE_SCAN_POLL_MAX_MS,
  formatImageRescanningNote,
  formatImageScanDBStatus,
  formatImageScanStatusBadge,
  formatImageScanStatusLine,
  formatImageUnsupportedSummary,
  formatImageVulnExposureBadge,
  formatImageVulnFooterParts,
  imageUnsupportedKindLabel,
  imageUnsupportedRowsToTable,
  isImageScanPollTimedOut,
  shouldShowImageVulnTable,
  sortImageVulnRows,
  truncateImageRef,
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

test("sortImageVulnRows orders by exposure, criticalFixable, highFixable, container without mutating input", () => {
  const input = [
    { container: "z-none", image: "img:1", exposure: "none", criticalFixable: 5, highFixable: 1, criticalUnfixable: 0, highUnfixable: 0, medium: 0, low: 0 },
    { container: "a-none", image: "img:1", exposure: "none", criticalFixable: 5, highFixable: 1, criticalUnfixable: 0, highUnfixable: 0, medium: 0, low: 0 },
    { container: "host-1", image: "img:2", exposure: "host", criticalFixable: 1, highFixable: 0, criticalUnfixable: 0, highUnfixable: 0, medium: 0, low: 0 },
    { container: "unc-1", image: "img:3", exposure: "uncertain", criticalFixable: 1, highFixable: 0, criticalUnfixable: 0, highUnfixable: 0, medium: 0, low: 0 },
    { container: "qbit", image: "img:4", exposure: "proxy", criticalFixable: 1, highFixable: 0, criticalUnfixable: 0, highUnfixable: 0, medium: 0, low: 0 },
    { container: "pub-b", image: "img:5", exposure: "published", criticalFixable: 1, highFixable: 2, criticalUnfixable: 0, highUnfixable: 0, medium: 0, low: 0 },
    { container: "pub-a", image: "img:6", exposure: "published", criticalFixable: 2, highFixable: 0, criticalUnfixable: 0, highUnfixable: 0, medium: 0, low: 0 },
  ];
  const sorted = sortImageVulnRows(input);
  assert.deepEqual(
    sorted.map((r) => r.container),
    ["pub-a", "pub-b", "qbit", "unc-1", "host-1", "a-none", "z-none"],
  );
  assert.equal(input[0].container, "z-none");
});

test("formatImageVulnExposureBadge maps all exposure kinds to expected label and color pill", () => {
  assert.deepEqual(formatImageVulnExposureBadge("published"), { label: "绕过 UFW", cls: "pill bad healthMiniPill" });
  assert.deepEqual(formatImageVulnExposureBadge("proxy"), { label: "UFW 放行", cls: "pill orange healthMiniPill" });
  assert.deepEqual(formatImageVulnExposureBadge("uncertain"), { label: "无法确认", cls: "pill neutral healthMiniPill" });
  assert.deepEqual(formatImageVulnExposureBadge("host"), { label: "宿主机网络", cls: "pill orange healthMiniPill" });
  assert.equal(formatImageVulnExposureBadge("none"), null);
  assert.equal(formatImageVulnExposureBadge(""), null);
});

test("truncateImageRef keeps short refs intact and abbreviates @sha256: digests or long refs", () => {
  assert.equal(truncateImageRef("nginx:1.26.2"), "nginx:1.26.2");
  const exact48 = "a".repeat(48);
  assert.equal(truncateImageRef(exact48), exact48);

  const trivyPinned = "aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36";
  assert.equal(truncateImageRef(trivyPinned), "aquasec/trivy:0.77.0@sha256:6c905f…");

  const longPrefixPinned = "registry.example.com/very-long-org/subproject/service:2026.12.12@sha256:abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890";
  const truncLongPinned = truncateImageRef(longPrefixPinned);
  assert.ok(truncLongPinned.length <= 48, `got len=${truncLongPinned.length}: ${truncLongPinned}`);
  assert.ok(truncLongPinned.endsWith("@sha256:abcdef…"), truncLongPinned);

  const longNoDigest = "registry.example.com/organization/namespace/service-name:v1.23.45-alpine";
  const truncNoDigest = truncateImageRef(longNoDigest);
  assert.ok(truncNoDigest.length <= 48, `got len=${truncNoDigest.length}: ${truncNoDigest}`);
  assert.ok(truncNoDigest.includes("…"), truncNoDigest);
  assert.ok(truncNoDigest.endsWith("-alpine"), truncNoDigest);
});

test("formatImageVulnFooterParts emits only non-empty summary items", () => {
  assert.deepEqual(formatImageVulnFooterParts({ shownCount: 10 }), []);
  assert.deepEqual(
    formatImageVulnFooterParts({ shownCount: 64, totalCount: 80, cleanCount: 3, pending: ["a", "b"] }),
    ["另有 3 个镜像无可修复的严重 / 高危漏洞", "扫描中：a、b", "仅显示前 64 个"],
  );
  assert.deepEqual(
    formatImageVulnFooterParts({ shownCount: 10, totalCount: 10, cleanCount: 0, pending: [] }),
    [],
  );
});

test("shouldShowImageVulnTable falls back to actual when rows are absent or empty", () => {
  assert.equal(shouldShowImageVulnTable({}), false);
  assert.equal(shouldShowImageVulnTable({ imageVulnRows: [] }), false);
  assert.equal(
    shouldShowImageVulnTable({
      imageVulnRows: [
        { container: "qbit", image: "qbit:5", exposure: "proxy", criticalFixable: 1, highFixable: 0, criticalUnfixable: 0, highUnfixable: 0, medium: 0, low: 0 },
      ],
    }),
    true,
  );
});

test("imageUnsupportedKindLabel maps all 7 kinds and falls back to 其他", () => {
  assert.equal(imageUnsupportedKindLabel("local_build"), "本地构建");
  assert.equal(imageUnsupportedKindLabel("unknown_source"), "来源未知");
  assert.equal(imageUnsupportedKindLabel("retagged"), "重打标签");
  assert.equal(imageUnsupportedKindLabel("no_repo_digest"), "未推送");
  assert.equal(imageUnsupportedKindLabel("registry_not_allowed"), "仓库不在范围");
  assert.equal(imageUnsupportedKindLabel("platform"), "平台信息缺失");
  assert.equal(imageUnsupportedKindLabel("invalid_ref"), "引用无效");
  assert.equal(imageUnsupportedKindLabel("something_else"), "其他");
});

test("formatImageUnsupportedSummary counts, orders descending, handles unknown kind and truncation", () => {
  const rows = [
    { container: "emby", image: "amilys/embyserver", kind: "unknown_source", reason: "r" },
    { container: "ip", image: "ip:latest", kind: "unknown_source", reason: "r" },
    ...Array.from({ length: 10 }, (_, i) => ({
      container: `local-${i}`,
      image: `local-${i}:latest`,
      kind: "local_build",
      reason: "本地构建",
    })),
  ];
  assert.equal(
    formatImageUnsupportedSummary(rows),
    "另有 12 个镜像不支持远程扫描（本地构建 10、来源未知 2）",
  );
  assert.equal(
    formatImageUnsupportedSummary(
      [{ container: "x", image: "x:1", kind: "future_kind", reason: "r" }],
    ),
    "另有 1 个镜像不支持远程扫描（其他 1）",
  );
  assert.equal(
    formatImageUnsupportedSummary(rows, 80),
    "另有 80 个镜像不支持远程扫描（本地构建 10、来源未知 2、仅显示前 12 项）",
  );
  assert.equal(formatImageUnsupportedSummary([]), "");
});

test("imageUnsupportedRowsToTable reuses generic table structure with truncated image and title", () => {
  const longImg = "aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36";
  const tbl = imageUnsupportedRowsToTable(
    [{ container: "c1", image: longImg, kind: "local_build", reason: "本地构建镜像" }],
    70,
  );
  assert.deepEqual(
    tbl.columns.map((c) => c.label),
    ["容器", "镜像", "类型", "原因"],
  );
  assert.equal(tbl.rows.length, 1);
  assert.equal(tbl.rows[0][0].text, "c1");
  assert.equal(tbl.rows[0][1].text, "aquasec/trivy:0.77.0@sha256:6c905f…");
  assert.equal(tbl.rows[0][1].title, longImg);
  assert.equal(tbl.rows[0][2].text, "本地构建");
  assert.equal(tbl.rows[0][2].tone, "muted");
  assert.equal(tbl.rowsTotal, 70);
});

test("isImageScanPollTimedOut enforces the 20-minute continuous polling cap", () => {
  const start = 1_700_000_000_000;
  assert.equal(isImageScanPollTimedOut(0, start), false);
  assert.equal(isImageScanPollTimedOut(start, start + IMAGE_SCAN_POLL_MAX_MS - 1), false);
  assert.equal(isImageScanPollTimedOut(start, start + IMAGE_SCAN_POLL_MAX_MS), true);
  assert.equal(isImageScanPollTimedOut(start, start + IMAGE_SCAN_POLL_MAX_MS + 10_000), true);
});
