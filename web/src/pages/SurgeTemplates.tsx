import { useState } from "react";
import { mutation, type ProfileTemplate, type Subscription } from "../api";
import { useApp } from "../app/context";
import { Empty, TableWrap } from "../app/ui";
import { useUrlParam } from "../app/url";

type Kind = {
  id: "surge" | "mihomo";
  label: string;
  api: string;
  hint: string;
  help: string;
  // Subscriptions whose complete configuration uses this template.
  uses: (sub: Subscription, id: string) => boolean;
};

const KINDS: Kind[] = [
  {
    id: "surge", label: "Surge", api: "/api/surge-templates",
    hint: "Surge 或自动识别订阅可选择一份模板，完整配置链接会随模板更新。",
    help: "{{PROXIES}} 放节点行，{{PROXY_NAMES}} 放节点名；[Rule] 段须以 FINAL 结尾。#!MANAGED-CONFIG 由面板添加。保存后，使用该模板的订阅在下次更新时生效。",
    uses: (sub, id) => (sub.format === "surge" || sub.format === "auto") && (sub.surgeTemplateId || "default") === id,
  },
  {
    id: "mihomo", label: "Mihomo", api: "/api/mihomo-templates",
    hint: "每条订阅都可选择一份 Mihomo 模板，用于 Mihomo / Clash 客户端的完整配置链接（?target=mihomo&profile=1）。Stash 不使用这些模板。",
    help: "YAML 格式的 Mihomo 配置。顶层 proxies 由面板生成，模板里不要写节点；在代理组的 proxies 列表中写 \"{{PROXY_NAMES}}\"（需加引号）放入全部节点名，至少一个代理组要引用；rules 须以 MATCH 规则结尾。保存后，使用该模板的订阅在下次更新时生效。",
    uses: (sub, id) => (sub.mihomoTemplateId || "default") === id,
  },
];

export default function SurgeTemplates() {
  const { subs, surgeTemplates, surgeTemplatesStatus, mihomoTemplates, mihomoTemplatesStatus, act, protect, setConfirmation } = useApp();
  const [kindParam, setKindParam] = useUrlParam("kind");
  const kind = KINDS.find((k) => k.id === kindParam) || KINDS[0];
  const templates = kind.id === "mihomo" ? mihomoTemplates : surgeTemplates;
  const status = kind.id === "mihomo" ? mihomoTemplatesStatus : surgeTemplatesStatus;
  const [editing, setEditing] = useState<(ProfileTemplate & { kind: Kind["id"] }) | null>(null);
  const [name, setName] = useState("");
  const [content, setContent] = useState("");
  const edit = (item?: ProfileTemplate) => {
    const builtin = templates.find((x) => x.id === "default");
    if (!item && !builtin) return;
    setEditing({ ...(item || { id: "", name: "", template: builtin?.template || "" }), kind: kind.id });
    setName(item?.name || "");
    setContent(item?.template || builtin?.template || "");
  };
  const switchKind = (id: Kind["id"]) => {
    setEditing(null);
    setKindParam(id === "surge" ? "" : id);
  };
  const save = () => void act(async () => {
    const path = editing?.id ? `${kind.api}/${editing.id}` : kind.api;
    await mutation(path, editing?.id ? "PATCH" : "POST", { name, template: content });
    setEditing(null);
  }, `${kind.label} 模板已保存`);
  const open = editing && editing.kind === kind.id ? editing : null;
  return protect(<section className="panel">
    <div className="panelHead">
      <div><h2>完整配置模板</h2><p>{kind.hint}</p></div>
      <button className="primary" type="button" disabled={!templates.length} onClick={() => edit()}>新建{kind.label}模板</button>
    </div>
    <div className="settingsTabs panelTabs" role="tablist" aria-label="模板客户端">
      {KINDS.map((k) => <button key={k.id} type="button" role="tab" aria-selected={k.id === kind.id} className={k.id === kind.id ? "active" : ""} onClick={() => switchKind(k.id)}>{k.label}</button>)}
    </div>
    <TableWrap><table><thead><tr><th>模板名称</th><th>使用中的订阅</th><th>操作</th></tr></thead><tbody>
      {templates.map((item) => {
        const used = subs.filter((sub) => kind.uses(sub, item.id));
        return <tr key={item.id}>
          <td><strong>{item.name}</strong>{item.id === "default" && <small>{item.custom ? "已自定义；可恢复内置内容" : "内置默认；随面板版本更新"}</small>}</td>
          <td>{used.length} 条{used.length > 0 && <small>{used.map((sub) => sub.name).join("、")}</small>}</td>
          <td><div className="actions">
            <button type="button" onClick={() => edit(item)}>编辑</button>
            {item.id !== "default" && <button type="button" className="dangerText" onClick={() => setConfirmation({
              title: `删除 ${kind.label} 模板`, message: `删除「${item.name}」？使用中的订阅需要先选择其他模板。`, confirmLabel: "删除",
              onConfirm: () => { void act(async () => { await mutation(`${kind.api}/${item.id}`, "DELETE"); if (editing?.id === item.id) setEditing(null); }, `${kind.label} 模板已删除`); },
            })}>删除</button>}
          </div></td>
        </tr>;
      })}
    </tbody></table>{!templates.length && <Empty text={status === "loading" ? "正在读取模板…" : status === "error" ? "模板加载失败，请点击刷新重试" : "暂无模板"} />}</TableWrap>
    {open && <form className="surgeProfileForm" onSubmit={(e) => { e.preventDefault(); save(); }}>
      <h3>{open.id ? `编辑「${open.name}」` : `新建 ${kind.label} 模板`}</h3>
      <label htmlFor="surge-template-name">模板名称</label>
      <input id="surge-template-name" required maxLength={80} value={name} disabled={open.id === "default"} onChange={(e) => setName(e.target.value)} />
      <label htmlFor="surge-template-content">完整配置内容</label>
      <textarea id="surge-template-content" required spellCheck={false} rows={22} value={content} onChange={(e) => setContent(e.target.value)} />
      <small>{kind.help}</small>
      <div className="surgeProfileActions">
        <button className="primary" type="submit">保存模板</button>
        {open.id === "default" && open.custom && <button className="ghost" type="button" onClick={() => void act(async () => { await mutation(`${kind.api}/default`, "PATCH", { name: "默认模板", template: "" }); setEditing(null); }, "已恢复内置默认模板")}>恢复内置默认</button>}
        <button className="ghost" type="button" onClick={() => setEditing(null)}>取消</button>
      </div>
    </form>}
  </section>);
}
