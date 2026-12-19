import assert from "node:assert/strict";
import { test } from "node:test";
import type { NodeImportPlan } from "../src/api.ts";
import { importRequest, importSummary } from "../src/app/nodeImportHelpers.ts";

const plan: NodeImportPlan = {
  lines: [
    { line: 1, status: "create", protocol: "ss", name: "a", address: "1.2.3.4", port: 443, serverKey: "addr:1.2.3.4" },
    { line: 2, status: "create", protocol: "socks5", name: "b", address: "5.6.7.8", port: 1080, serverKey: "addr:5.6.7.8" },
    { line: 3, status: "create", protocol: "anytls", name: "c", address: "9.9.9.9", port: 443, serverKey: "addr:9.9.9.9" },
    { line: 4, status: "duplicate", reason: "已存在，将跳过" },
    { line: 5, status: "unsupported", scheme: "vless", reason: "VLESS 不支持，将跳过" },
    { line: 6, status: "invalid", reason: "无法识别，将跳过" },
  ],
  servers: [
    { key: "addr:1.2.3.4", new: true, name: "香港 1.2.3.4", country: "HK", address: "1.2.3.4" },
    { key: "addr:5.6.7.8", new: true, name: "5.6.7.8", country: "", address: "5.6.7.8" },
    { key: "addr:9.9.9.9", id: "srv1", new: false, name: "seller", country: "SG", address: "9.9.9.9" },
  ],
};

test("importSummary counts each status and server kind", () => {
  assert.deepEqual(importSummary(plan), { create: 3, duplicate: 1, unsupported: 1, invalid: 1, newServers: 2, reused: 1 });
});

test("importRequest sends ticked importable lines and only the new servers they use", () => {
  const req = importRequest("text", plan, new Set([1, 3, 4, 5]), { "addr:1.2.3.4": { name: "  HK-1 ", country: "hk" } });
  assert.deepEqual(req.lines, [1, 3]);
  assert.deepEqual(req.servers, { "addr:1.2.3.4": { name: "HK-1", country: "HK" } });
  assert.equal(req.text, "text");
});

test("importRequest falls back to the preview's default server name", () => {
  const req = importRequest("t", plan, new Set([2]), {});
  assert.deepEqual(req.servers, { "addr:5.6.7.8": { name: "5.6.7.8", country: "" } });
});

test("importSummary counts multiple addresses of a reused server only once", () => {
  const alias = { ...plan.servers[2], key: "addr:edge.example.test", address: "edge.example.test" };
  assert.equal(importSummary({ ...plan, servers: [...plan.servers, alias] }).reused, 1);
});
