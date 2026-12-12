import assert from "node:assert/strict";
import { test } from "node:test";
import type { Server } from "../src/api.ts";
import {
  ATTENTION_NAMES_PREVIEW_LIMIT,
  buildAttentionList,
} from "../src/app/attentionHelpers.ts";

function makeServer(overrides: Partial<Server> & { id: string; name: string }): Server {
  return {
    id: overrides.id,
    name: overrides.name,
    managementMode: "online",
    firewallMode: "ufw",
    ufwStatus: "active",
    status: "online",
    roles: ["exit"],
    arch: "amd64",
    agentVersion: "0.6.40",
    agentBuild: "build-old",
    agentSelfUpdate: true,
    coreBuild: "core-old",
    coreVersion: "1.11.0",
    coreSelfUpdate: true,
    country: "HK",
    region: "",
    city: "",
    provider: "",
    tags: "",
    notes: "",
    ipv4: "",
    ipv6: "",
    domain: "",
    internalAddress: "",
    outboundInterface: "",
    autoSyncPublicIp: false,
    sshPort: 22,
    revision: 1,
    lastSeen: "2026-12-12T12:00:00Z",
    ...overrides,
  } as Server;
}

test("agent upgrade notice carries names separately, keeps text clean, and preserves read key fixture", () => {
  const servers: Server[] = [];
  for (let i = 1; i <= 50; i++) {
    servers.push(
      makeServer({
        id: `srv-${String(i).padStart(2, "0")}`,
        name: `hk-edge-${String(i).padStart(2, "0")}`,
        coreSelfUpdate: false,
      }),
    );
  }

  const list = buildAttentionList({
    servers,
    nodes: [],
    failedNodes: [],
    operations: [],
    certificates: [],
    liveSubs: [],
    pendingNodes: () => [],
    pendingSummary: () => "",
    serverName: (id) => id,
    kindLabel: (k) => k,
    agentReleases: { amd64: "build-new", releaseVersion: "0.6.41" },
    coreReleases: {},
    nowMs: Date.UTC(2026, 11, 12, 12, 0, 0),
  });

  assert.equal(list.length, 1);
  const item = list[0];
  assert.equal(item.tone, "info");
  assert.equal(item.tab, "servers");
  assert.equal(item.text, "50 台服务器有可用的 Agent 升级");
  assert.ok(!item.text.includes("hk-edge-01"), "text must not embed server names");
  assert.equal(item.names?.length, 50);
  assert.equal(item.names?.[0], "hk-edge-01");
  assert.equal(item.names?.[49], "hk-edge-50");
  assert.equal(ATTENTION_NAMES_PREVIEW_LIMIT, 8);

  // Fixture assertion: read key MUST match the pre-change format `info:agent-upgrades:<comma-joined-ids>`.
  const expectedKey = `info:agent-upgrades:${servers.map((s) => s.id).join(",")}`;
  assert.equal(item.key, expectedKey);
});

test("sing-box upgrade notice carries names separately and preserves read key fixture", () => {
  const s1 = makeServer({ id: "srv-a", name: "jp-exit-1", agentBuild: "build-new", coreBuild: "core-old" });
  const s2 = makeServer({ id: "srv-b", name: "sg-exit-2", agentBuild: "build-new", coreBuild: "core-old" });
  const s3 = makeServer({ id: "srv-c", name: "us-entry-3", roles: ["entry"], agentBuild: "build-new", coreBuild: "core-old" });

  const list = buildAttentionList({
    servers: [s1, s2, s3],
    nodes: [],
    failedNodes: [],
    operations: [],
    certificates: [],
    liveSubs: [],
    pendingNodes: () => [],
    pendingSummary: () => "",
    serverName: (id) => id,
    kindLabel: (k) => k,
    agentReleases: { amd64: "build-new", releaseVersion: "0.6.41" },
    coreReleases: { amd64: "core-new" },
    nowMs: Date.UTC(2026, 11, 12, 12, 0, 0),
  });

  assert.equal(list.length, 1);
  const item = list[0];
  assert.equal(item.text, "2 台服务器有可用的 sing-box 升级");
  assert.ok(!item.text.includes("jp-exit-1") && !item.text.includes("sg-exit-2"));
  assert.deepEqual(item.names, ["jp-exit-1", "sg-exit-2"]);
  assert.equal(item.key, "info:core-upgrades:srv-a,srv-b");
});
