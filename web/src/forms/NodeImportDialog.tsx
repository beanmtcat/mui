import { useMemo, useState } from "react";
import { mutation, type NodeImportLine, type NodeImportPlan, type NodeImportResult, type NodeImportStatus } from "../api";
import { importRequest, importSummary, type ServerEdit } from "../app/nodeImportHelpers";
import { useApp } from "../app/context";
import { setError } from "../app/feedback";
import { Field, useBusy } from "../app/ui";
import { Dialog } from "./Dialog";

const STATUS_LABEL: Record<NodeImportStatus, string> = {
  create: "将导入",
  duplicate: "重复跳过",
  unsupported: "不支持跳过",
  invalid: "无法导入",
};

const PROTOCOL_LABEL: Record<string, string> = { ss: "SS", socks5: "SOCKS5", anytls: "AnyTLS" };

export default function NodeImportDialog() {
  const { act, closeModal, goTo } = useApp();
  const [text, setText] = useState("");
  const [plan, setPlan] = useState<NodeImportPlan | null>(null);
  const [selected, setSelected] = useState<Set<number>>(new Set());
  const [edits, setEdits] = useState<Record<string, ServerEdit>>({});
  const [result, setResult] = useState<NodeImportResult | null>(null);
  const { busy, run } = useBusy();

  const servers = useMemo(() => new Map((plan?.servers || []).map((s) => [s.key, s])), [plan]);
  const summary = plan ? importSummary(plan) : null;
  const request = plan ? importRequest(text, plan, selected, edits) : null;
  const missing = request ? Object.entries(request.servers).filter(([, s]) => !s.name || !/^[A-Z]{2}$/.test(s.country)).map(([k]) => servers.get(k)?.address || k) : [];

  const parse = (keepSelection = false) => run(async () => {
    setError("");
    try {
      const next = await mutation<NodeImportPlan>("/api/nodes/import/parse", "POST", { text });
      setPlan(next);
      const importable = next.lines.filter((l) => l.status === "create").map((l) => l.line);
      // Keep only the admin's unticks: a line that just became importable
      // (fixed elsewhere, or by a parser update) starts ticked like any other.
      const wasImportable = new Set((plan?.lines || []).filter((l) => l.status === "create").map((l) => l.line));
      setSelected((prev) => new Set(keepSelection ? importable.filter((l) => prev.has(l) || !wasImportable.has(l)) : importable));
      setEdits((prev) => {
        const out: Record<string, ServerEdit> = {};
        for (const s of next.servers) if (s.new) out[s.key] = prev[s.key] || { name: s.name, country: s.country };
        return out;
      });
    } catch (e) {
      setPlan(null);
      setError((e as Error).message);
    }
  });

  const confirm = () => run(async () => {
    if (!request) return;
    let done: NodeImportResult | null = null;
    const ok = await act(async () => { done = await mutation<NodeImportResult>("/api/nodes/import", "POST", request); }, "外部节点已导入");
    if (ok && done) setResult(done);
    else if (!ok) {
      // The preview may be stale (a port taken, a node added meanwhile): show
      // the current state of every line, keeping the admin's ticks and names.
      const keep = await mutation<NodeImportPlan>("/api/nodes/import/parse", "POST", { text }).catch(() => null);
      if (keep) {
        setPlan(keep);
        setSelected((prev) => new Set(keep.lines.filter((l) => l.status === "create" && prev.has(l.line)).map((l) => l.line)));
      }
    }
  });

  const toggle = (line: number) => setSelected((prev) => {
    const next = new Set(prev);
    if (next.has(line)) next.delete(line); else next.add(line);
    return next;
  });
  const importable = plan?.lines.filter((l) => l.status === "create") || [];
  const allTicked = importable.length > 0 && importable.every((l) => selected.has(l.line));

  if (result) {
    return <Dialog title="导入外部节点" value={null} initial={null} busy={false} wide>
      <form onSubmit={(e) => { e.preventDefault(); closeModal(); }}>
      <div className="migrateAlert" role="status">
        <strong>已导入 {result.nodes.length} 个外部节点{result.servers.length ? `，新建 ${result.servers.length} 台外部节点服务器` : ""}{result.skipped.length ? `，跳过 ${result.skipped.length} 条` : ""}。</strong>
        <p className="hint">导入的节点已开启允许直连、固定单用户，可以直接在订阅里选择。面板不会配置卖家服务器，也无法采集这些节点的流量。</p>
      </div>
      <ul className="hint">
        {result.nodes.map((n) => <li key={n.id}>{n.name}（{PROTOCOL_LABEL[n.protocol] || n.protocol} :{n.port}）</li>)}
      </ul>
      <div className="dialogActions">
        <button type="button" className="ghost" onClick={() => { closeModal(); goTo("subscriptions", ""); }}>去订阅</button>
        <button type="submit" className="primary">完成</button>
      </div>
      </form>
    </Dialog>;
  }

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!plan) void parse();
    else if (request?.lines.length && !missing.length) void confirm();
  };
  return <Dialog title="导入外部节点" value={text} initial="" busy={busy} wide>
    <form onSubmit={submit}>
    <Field label="分享链接" help="每行一个 ss://、socks://、socks5:// 或 anytls:// 链接，也可以粘贴整段 Base64 订阅内容（v2rayN、Shadowrocket）。只解析粘贴的文本，不会访问任何网址。">
      <textarea
        aria-label="分享链接"
        rows={plan ? 4 : 10}
        readOnly={busy}
        spellCheck={false}
        className="mono"
        value={text}
        placeholder={"ss://…#香港 01\nsocks5://user:pass@host:1080#备用\nanytls://password@host:443?sni=example.com#日本"}
        onChange={(e) => { setText(e.target.value); setPlan(null); }}
      />
    </Field>
    {!plan && <div className="dialogActions">
      <button type="button" className="ghost" onClick={closeModal}>取消</button>
      <button type="submit" className="primary" disabled={busy || !text.trim()}>{busy ? "解析中…" : "解析预览"}</button>
    </div>}
    {plan && summary && <>
      <p className="hint" role="status">
        共 {plan.lines.length} 条：将导入 {summary.create}，重复跳过 {summary.duplicate}，不支持跳过 {summary.unsupported}，无法导入 {summary.invalid}。
        {summary.create > 0 && ` 新建 ${summary.newServers} 台服务器，复用 ${summary.reused} 台。`}
      </p>
      {plan.servers.some((s) => s.new) && <div className="migrateSection">
        <div className="migrateBatchHead"><h3>新建的外部节点服务器</h3><span className="hint">同一地址的节点归到同一台；名称和国家代码可修改</span></div>
        <div className="migrateBatchTableWrap">
          <table className="migrateBatchTable nodeImportTable">
            <thead><tr><th>地址</th><th>服务器名</th><th>国家代码</th></tr></thead>
            <tbody>
              {plan.servers.filter((s) => s.new).map((s) => {
                const edit = edits[s.key] || { name: s.name, country: s.country };
                const used = request?.servers[s.key] !== undefined;
                return <tr key={s.key} className={used ? "" : "isBlocked"}>
                  <td data-label="地址" className="mono">{s.address}{!used && <div className="hint">未勾选节点，不会创建</div>}</td>
                  <td data-label="服务器名"><input aria-label={`${s.address} 服务器名`} maxLength={100} value={edit.name} onChange={(e) => setEdits({ ...edits, [s.key]: { ...edit, name: e.target.value } })} /></td>
                  <td data-label="国家代码"><input aria-label={`${s.address} 国家代码`} maxLength={2} size={4} placeholder="如 HK" value={edit.country} onChange={(e) => setEdits({ ...edits, [s.key]: { ...edit, country: e.target.value.toUpperCase() } })} /></td>
                </tr>;
              })}
            </tbody>
          </table>
        </div>
      </div>}
      <div className="migrateSection">
        <div className="migrateBatchHead">
          <h3>节点</h3>
          <span className={"hint mono " + (selected.size > 0 ? "migrateGoodText" : "migrateWarnText")}>已勾选 {selected.size} / {importable.length}</span>
        </div>
        <div className="migrateBatchTableWrap">
          <table className="migrateBatchTable nodeImportTable">
            <thead>
              <tr>
                <th><input type="checkbox" aria-label="全选可导入的节点" disabled={!importable.length} checked={allTicked} onChange={() => setSelected(new Set(allTicked ? [] : importable.map((l) => l.line)))} /></th>
                <th>行</th><th>节点</th><th>地址</th><th>服务器</th><th>结果</th>
              </tr>
            </thead>
            <tbody>
              {plan.lines.map((l) => <ImportRow key={l.line} line={l} checked={selected.has(l.line)} onToggle={() => toggle(l.line)} server={l.serverKey ? servers.get(l.serverKey) : undefined} edit={l.serverKey ? edits[l.serverKey] : undefined} />)}
            </tbody>
          </table>
        </div>
      </div>
      {missing.length > 0 && <p className="hint dangerText">请为新服务器填写名称和两位国家代码：{missing.join("、")}</p>}
      <p className="hint">导入的节点固定单用户、允许直连，与手工录入的外部节点相同。确认时服务端会重新校验；任一勾选的条目不通过，整批都不会写入。</p>
      <div className="dialogActions">
        <button type="button" className="ghost" onClick={() => setPlan(null)} disabled={busy}>返回修改</button>
        <button type="button" className="ghost" onClick={() => void parse(true)} disabled={busy}>重新解析</button>
        <button type="submit" className="primary" disabled={busy || !request?.lines.length || missing.length > 0}>
          {busy ? "导入中…" : `确认导入 ${request?.lines.length || 0} 个节点`}
        </button>
      </div>
    </>}
    </form>
  </Dialog>;
}

function ImportRow({ line, checked, onToggle, server, edit }: { line: NodeImportLine; checked: boolean; onToggle: () => void; server?: { new: boolean; name: string }; edit?: ServerEdit }) {
  const importable = line.status === "create";
  const serverText = !server ? "—" : server.new ? `新建：${edit?.name || server.name}` : `复用：${server.name}`;
  return <tr className={importable ? "" : "isBlocked"}>
    <td><input type="checkbox" aria-label={`导入第 ${line.line} 行`} disabled={!importable} checked={importable && checked} onChange={onToggle} /></td>
    <td data-label="行" className="mono">{line.line}</td>
    <td data-label="节点">
      <strong>{line.name || "—"}</strong>
      <div className="migrateRowMeta">
        {(line.protocol || line.scheme) && <span className="chip">{line.protocol ? PROTOCOL_LABEL[line.protocol] || line.protocol : line.scheme}</span>}
        {line.method && <span className="hint mono">{line.method}</span>}
      </div>
    </td>
    <td data-label="地址" className="mono">{line.address ? `${line.address.includes(":") ? `[${line.address}]` : line.address}${line.port ? ":" + line.port : ""}` : "—"}</td>
    <td data-label="服务器">{serverText}</td>
    <td data-label="结果">
      <span className={importable ? "migrateGoodText" : "migrateWarnText"}>{STATUS_LABEL[line.status]}</span>
      {line.reason && <div className="hint">{line.reason}</div>}
    </td>
  </tr>;
}
