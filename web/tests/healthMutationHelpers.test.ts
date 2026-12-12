import assert from "node:assert/strict";
import { test } from "node:test";
import { api, ApiError } from "../src/api.ts";
import type { ServerHealthReport } from "../src/api.ts";
import {
  runConfirmHealthBaseline,
  runRemoveHealthIgnore,
  runSubmitHealthIgnore,
} from "../src/forms/healthMutationHelpers.ts";

function makeRecorder() {
  const state = {
    report: null as ServerHealthReport | null,
    notice: "",
    loadError: "",
    modalError: "",
    modalClosed: false,
    reloadReportCount: 0,
    reloadOverviewCount: 0,
  };
  return {
    state,
    cb: {
      setReport: (r: ServerHealthReport) => { state.report = r; },
      setNotice: (m: string) => { state.notice = m; },
      setLoadError: (m: string) => { state.loadError = m; },
      setModalError: (m: string) => { state.modalError = m; },
      closeModal: () => { state.modalClosed = true; },
      reloadReport: () => { state.reloadReportCount++; },
      reloadOverview: () => { state.reloadOverviewCount++; },
    },
  };
}

test("api() preserves HTTP status code on ApiError for 409 responses", async () => {
  const origFetch = globalThis.fetch;
  globalThis.fetch = (async () =>
    new Response(JSON.stringify({ error: "状态已改变，请重新确认" }), {
      status: 409,
      headers: { "Content-Type": "application/json" },
    })) as typeof fetch;
  try {
    await assert.rejects(
      () => api("/api/servers/srv-1/health/ignores", { method: "POST" }),
      (err: unknown) => {
        assert.ok(err instanceof ApiError);
        assert.equal(err.status, 409);
        assert.equal(err.detail, "状态已改变，请重新确认");
        return true;
      },
    );
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("POST ignore 409 triggers reload, closes stale modal, and works regardless of error wording", async () => {
  for (const msg of [
    "该检查项的忽略状态已被其他操作修改，请刷新页面后重新确认",
    "arbitrary conflict copy without expected keywords",
  ]) {
    const rec = makeRecorder();
    const ok = await runSubmitHealthIgnore(
      async () => {
        throw new ApiError(409, "/api/servers/srv-1/health/ignores", msg);
      },
      {
        serverId: "srv-1",
        check: { id: "ssh.password_auth", title: "SSH 密码认证" },
        reason: "temp",
        days: 7,
        reportVersion: "rv1",
        ignoreVersion: "r0:none",
      },
      rec.cb,
    );
    assert.equal(ok, false);
    assert.equal(rec.state.modalClosed, true, "stale ignore modal must close on 409");
    assert.equal(rec.state.loadError, msg, "conflict message must remain visible");
    assert.equal(rec.state.modalError, "");
    assert.equal(rec.state.reloadReportCount, 1);
    assert.equal(rec.state.reloadOverviewCount, 1);
  }
});

test("POST ignore 400 validation error keeps modal open without reloading", async () => {
  const rec = makeRecorder();
  const ok = await runSubmitHealthIgnore(
    async () => {
      throw new ApiError(400, "/api/servers/srv-1/health/ignores", "请填写忽略原因");
    },
    {
      serverId: "srv-1",
      check: { id: "ssh.password_auth", title: "SSH 密码认证" },
      reason: "",
      days: 7,
      reportVersion: "rv1",
      ignoreVersion: "r0:none",
    },
    rec.cb,
  );
  assert.equal(ok, false);
  assert.equal(rec.state.modalClosed, false);
  assert.equal(rec.state.modalError, "请填写忽略原因");
  assert.equal(rec.state.loadError, "");
  assert.equal(rec.state.reloadReportCount, 0);
});

test("DELETE ignore 409 and 404 trigger reload regardless of error wording", async () => {
  for (const [status, msg] of [
    [409, "该检查项的忽略状态已被其他操作修改，请刷新页面后重试"],
    [409, "completely different conflict message"],
    [404, "record already gone"],
  ] as const) {
    const rec = makeRecorder();
    let calledPath = "";
    const ok = await runRemoveHealthIgnore(
      async (path) => {
        calledPath = path;
        throw new ApiError(status, path, msg);
      },
      {
        serverId: "srv-1",
        check: {
          id: "ssh.password_auth",
          title: "SSH 密码认证",
          ignoreVersion: "r1:active",
          ignore: {
            version: "r1:active",
            reason: "temp",
            until: "2026-12-19T00:00:00Z",
            createdBy: "admin",
            createdAt: "2026-12-12T00:00:00Z",
          },
        },
      },
      rec.cb,
    );
    assert.equal(ok, false);
    assert.equal(calledPath, "/api/servers/srv-1/health/ignores/ssh.password_auth?version=r1%3Aactive");
    assert.equal(rec.state.loadError, msg);
    assert.equal(rec.state.reloadReportCount, 1);
    assert.equal(rec.state.reloadOverviewCount, 1);
  }
});

test("POST baseline 409 closes stale modal and reloads regardless of error wording", async () => {
  const rec = makeRecorder();
  const ok = await runConfirmHealthBaseline(
    async () => {
      throw new ApiError(409, "/api/servers/srv-1/health/baseline", "unrelated conflict wording");
    },
    {
      serverId: "srv-1",
      kind: "ssh_key",
      all: true,
      values: ["root:SHA256:abc"],
      reportVersion: "rv1",
    },
    rec.cb,
  );
  assert.equal(ok, false);
  assert.equal(rec.state.modalClosed, true);
  assert.equal(rec.state.loadError, "unrelated conflict wording");
  assert.equal(rec.state.reloadReportCount, 1);
  assert.equal(rec.state.reloadOverviewCount, 1);
});
