import type { NodeImportPlan, NodeImportStatus } from "../api.ts";

export type ServerEdit = { name: string; country: string };

export function importSummary(plan: NodeImportPlan) {
  const count = (s: NodeImportStatus) => plan.lines.filter((l) => l.status === s).length;
  return {
    create: count("create"), duplicate: count("duplicate"), unsupported: count("unsupported"), invalid: count("invalid"),
    newServers: plan.servers.filter((s) => s.new).length, reused: new Set(plan.servers.filter((s) => !s.new).map((s) => s.id)).size,
  };
}

// The import body sent on confirm: the same text, the ticked lines and the
// edited names of the servers it will create.
export function importRequest(text: string, plan: NodeImportPlan, selected: Set<number>, edits: Record<string, ServerEdit>) {
  const lines = plan.lines.filter((l) => l.status === "create" && selected.has(l.line)).map((l) => l.line);
  const used = new Set(plan.lines.filter((l) => lines.includes(l.line)).map((l) => l.serverKey));
  const servers: Record<string, ServerEdit> = {};
  for (const s of plan.servers) {
    if (!s.new || !used.has(s.key)) continue;
    const edit = edits[s.key] || { name: s.name, country: s.country };
    servers[s.key] = { name: edit.name.trim(), country: edit.country.trim().toUpperCase() };
  }
  return { text, lines, servers };
}
