import assert from "node:assert/strict";
import { test } from "node:test";
import {
  formatRebootVerdictMeta,
  groupRebootReadinessItems,
  rebootItemDotClass,
} from "../src/forms/healthRebootHelpers.ts";

test("formatRebootVerdictMeta maps all verdicts to expected labels and badge tones", () => {
  const safe = formatRebootVerdictMeta({
    verdict: "safe",
    items: [{ id: "boot.target_kernel", group: "boot", status: "pass", title: "目标内核", detail: "ok" }],
  });
  assert.equal(safe.label, "可以安全重启");
  assert.equal(safe.tone, "good");
  assert.equal(safe.badgeClass, "pill good");

  const caution = formatRebootVerdictMeta({
    verdict: "caution",
    items: [
      { id: "boot.grub_menu", group: "boot", status: "warn", title: "GRUB", detail: "hidden" },
      { id: "service.docker_restart", group: "service", status: "warn", title: "Docker", detail: "on-failure" },
      { id: "access.sshd_syntax", group: "access", status: "pass", title: "sshd", detail: "ok" },
    ],
  });
  assert.equal(caution.label, "可以重启，留意 2 项");
  assert.equal(caution.tone, "warn");
  assert.equal(caution.badgeClass, "pill warn");

  const blocked = formatRebootVerdictMeta({
    verdict: "blocked",
    items: [
      { id: "access.sshd_syntax", group: "access", status: "fail", title: "sshd", detail: "err" },
      { id: "boot.grub_cfg", group: "boot", status: "fail", title: "grub", detail: "missing" },
      { id: "boot.grub_menu", group: "boot", status: "warn", title: "menu", detail: "hidden" },
    ],
  });
  assert.equal(blocked.label, "重启前需处理 2 项");
  assert.equal(blocked.tone, "bad");
  assert.equal(blocked.badgeClass, "pill bad");

  const unknown = formatRebootVerdictMeta({ verdict: "unknown", summary: "升级 Agent 到 0.6.42" });
  assert.equal(unknown.label, "无法判断");
  assert.equal(unknown.tone, "neutral");
  assert.equal(unknown.badgeClass, "pill neutral");

  const missing = formatRebootVerdictMeta(undefined);
  assert.equal(missing.label, "无法判断");
  assert.equal(missing.tone, "neutral");
});

test("groupRebootReadinessItems separates attention items ordered fail->warn->unknown from passed items", () => {
  const groups = groupRebootReadinessItems([
    { id: "boot.grub_cfg", group: "boot", status: "unknown", title: "引导配置", detail: "missing" },
    { id: "boot.grub_menu", group: "boot", status: "warn", title: "GRUB 菜单", detail: "hidden" },
    { id: "boot.target_kernel", group: "boot", status: "fail", title: "目标内核", detail: "no initrd" },
    { id: "boot.fstab", group: "boot", status: "pass", title: "fstab", detail: "ok" },
    { id: "access.ssh_autostart", group: "access", status: "pass", title: "SSH", detail: "ssh.socket" },
    { id: "service.panel_host", group: "service", status: "warn", title: "面板所在主机", detail: "panel" },
  ]);
  assert.deepEqual(
    groups.map((g) => g.label),
    ["引导", "远程访问", "业务恢复"],
  );
  assert.deepEqual(
    groups[0].attention.map((it) => it.status),
    ["fail", "warn", "unknown"],
  );
  assert.equal(groups[0].passed.length, 1);
  assert.equal(groups[1].attention.length, 0);
  assert.equal(groups[1].passed.length, 1);
  assert.equal(groups[2].attention.length, 1);
  assert.equal(rebootItemDotClass("fail"), "healthRebootDot is-fail");
  assert.equal(rebootItemDotClass("warn"), "healthRebootDot is-warn");
  assert.equal(rebootItemDotClass("pass"), "healthRebootDot is-pass");
  assert.equal(rebootItemDotClass("unknown"), "healthRebootDot is-unknown");
});
