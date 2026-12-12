import assert from "node:assert/strict";
import { test } from "node:test";
import {
  HEALTH_TABLE_COLLAPSE_LIMIT,
  computeTableCollapse,
  formatTableTruncationNote,
  normalizeTableColumnKind,
  normalizeTableTone,
  shouldShowResultTable,
  tableBadgeClass,
  tableTextToneClass,
} from "../src/forms/healthTableHelpers.ts";

test("normalizeTableColumnKind and normalizeTableTone map known values and fall back safely", () => {
  assert.equal(normalizeTableColumnKind("text"), "text");
  assert.equal(normalizeTableColumnKind("mono"), "mono");
  assert.equal(normalizeTableColumnKind("num"), "num");
  assert.equal(normalizeTableColumnKind("badge"), "badge");
  assert.equal(normalizeTableColumnKind("unknown_future_kind"), "text");
  assert.equal(normalizeTableColumnKind(undefined), "text");

  assert.equal(normalizeTableTone("danger"), "danger");
  assert.equal(normalizeTableTone("warn"), "warn");
  assert.equal(normalizeTableTone("muted"), "muted");
  assert.equal(normalizeTableTone("ok"), "ok");
  assert.equal(normalizeTableTone("unexpected_tone"), "");
  assert.equal(normalizeTableTone(undefined), "");

  assert.equal(tableBadgeClass("danger"), "pill bad healthMiniPill");
  assert.equal(tableBadgeClass("warn"), "pill orange healthMiniPill");
  assert.equal(tableBadgeClass("ok"), "pill good healthMiniPill");
  assert.equal(tableBadgeClass("muted"), "pill neutral healthMiniPill");
  assert.equal(tableBadgeClass("unknown"), "pill neutral healthMiniPill");

  assert.equal(tableTextToneClass("danger"), "healthTableToneDanger");
  assert.equal(tableTextToneClass("warn"), "healthTableToneWarn");
  assert.equal(tableTextToneClass("muted"), "hint");
  assert.equal(tableTextToneClass("ok"), "healthTableToneOk");
  assert.equal(tableTextToneClass("unknown"), "");
});

test("computeTableCollapse handles 10 rows vs 11 rows", () => {
  assert.equal(HEALTH_TABLE_COLLAPSE_LIMIT, 10);
  assert.deepEqual(computeTableCollapse(10, false), {
    canCollapse: false,
    visibleCount: 10,
    hiddenCount: 0,
  });
  assert.deepEqual(computeTableCollapse(11, false), {
    canCollapse: true,
    visibleCount: 10,
    hiddenCount: 1,
  });
  assert.deepEqual(computeTableCollapse(11, true), {
    canCollapse: true,
    visibleCount: 11,
    hiddenCount: 1,
  });
});

test("formatTableTruncationNote returns truncation hint only when rowsTotal exceeds shownCount", () => {
  assert.equal(formatTableTruncationNote(10, undefined), null);
  assert.equal(formatTableTruncationNote(10, 10), null);
  assert.equal(formatTableTruncationNote(64, 80), "仅显示前 64 项");
});

test("shouldShowResultTable respects ImageVulnTable precedence and falls back when empty", () => {
  const sampleTable = {
    columns: [{ label: "容器" }],
    rows: [[{ text: "minio" }]],
  };
  assert.equal(shouldShowResultTable({}), false);
  assert.equal(shouldShowResultTable({ table: { columns: [{ label: "容器" }], rows: [] } }), false);
  assert.equal(shouldShowResultTable({ table: sampleTable }), true);
  assert.equal(
    shouldShowResultTable({
      table: sampleTable,
      imageVulnRows: [
        { container: "qbit", image: "qbit:5", exposure: "proxy", criticalFixable: 1, highFixable: 0, criticalUnfixable: 0, highUnfixable: 0, medium: 0, low: 0 },
      ],
    }),
    false,
  );
});
