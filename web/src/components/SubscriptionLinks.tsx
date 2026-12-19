import { lazy, memo, Suspense, useEffect, useState } from "react";
import { api, apiErrorDetail } from "../api";
import { useApp } from "../app/context";
import { MemoMaskedValue as MaskedValue } from "./secrets";

const QRCode = lazy(() => import("./QRCode"));

type Client = {
  id: string;
  label: string;
  // ?target= value; the subscription's own format is served without it.
  target: string;
  hint: string;
  // One-tap import link opened by the client app; none for clients without one.
  importLink?: (link: string, profile: string) => string;
  // Complete configuration link, for clients that have one.
  profile?: (value: string, format: string) => string;
};

const enc = encodeURIComponent;

export const SUBSCRIPTION_CLIENTS: Client[] = [
  {
    id: "surge", label: "Surge", target: "surge", hint: "节点列表用于 policy-path；没有现成配置时用下方的完整配置链接。",
    importLink: (_link, profile) => `surge:///install-config?url=${enc(profile)}`,
    profile: (value, format) => format === "surge" ? withQuery(value, "profile=1") : withQuery(value, "target=surge&profile=1"),
  },
  {
    id: "mihomo", label: "Mihomo / Clash", target: "mihomo", hint: "适用于 Clash Verge Rev、FlClash、Mihomo Party 等 Mihomo 内核客户端。“一键导入”和二维码使用完整配置（按订阅选择的 Mihomo 模板生成，含代理组和分流规则）；节点列表链接只含 proxies，可在自己的配置中用 proxy-providers 引用。",
    importLink: (_link, profile) => `clash://install-config?url=${enc(profile)}&name=MUI`,
    profile: (value) => withQuery(value, "target=mihomo&profile=1"),
  },
  { id: "stash", label: "Stash", target: "stash", hint: "Stash 的节点列表（proxies），可在 Stash 中通过 URL 导入。", importLink: (link) => `stash://install-config?url=${enc(link)}` },
  { id: "shadowrocket", label: "Shadowrocket", target: "uri", hint: "Base64 编码的分享链接列表，在 Shadowrocket 中添加订阅即可。", importLink: (link) => `shadowrocket://add/sub://${btoa(link)}?remark=MUI` },
  { id: "quanx", label: "Quantumult X", target: "quanx", hint: "作为 server_remote 节点资源导入。", importLink: (link) => `quantumult-x:///add-resource?remote-resource=${enc(JSON.stringify({ server_remote: [`${link}, tag=MUI`] }))}` },
  { id: "loon", label: "Loon", target: "loon", hint: "在 Loon 中添加节点订阅。", importLink: (link) => `loon://import?nodelist=${enc(link)}` },
  { id: "sing-box", label: "sing-box", target: "sing-box", hint: "输出 sing-box 的 outbounds 片段，需合并到自己的配置中，不能直接作为远程配置导入。" },
  { id: "v2rayn", label: "v2rayN", target: "v2rayn", hint: "Base64 分享链接列表，添加到 v2rayN 的订阅分组；AnyTLS 节点需选择 sing-box 内核。" },
];

type Compat = { count: number; excluded: string[] } | { error: string } | null;

function withQuery(url: string, query: string) {
  return url + (url.includes("?") ? "&" : "?") + query;
}

// The automatic tab of an "auto" subscription: one link for every client.
const AUTO_CLIENT: Client = {
  id: "auto", label: "自动识别", target: "auto",
  hint: "同一条链接按客户端的 User-Agent 输出对应格式，识别不出时输出 Base64 分享链接列表。加 ?profile=1 的完整配置链接可直接用于 Surge 和 Mihomo 客户端“从 URL 安装配置”。各客户端会跳过哪些节点，见对应页签。",
  profile: (value) => withQuery(value, "profile=1"),
};

// SubscriptionLinks shows one subscription link per client. It is a secret
// component: in screenshot mode value is replaced and nothing is rendered.
function SubscriptionLinks({ value, subscriptionId, format }: { value: string; subscriptionId: string; format: string }) {
  const { copy, surgeImportHelp } = useApp();
  const clients = format === "auto" ? [AUTO_CLIENT, ...SUBSCRIPTION_CLIENTS] : SUBSCRIPTION_CLIENTS;
  const [active, setActive] = useState(() => format === "auto" ? "auto" : SUBSCRIPTION_CLIENTS.find((c) => c.target === format)?.id || "surge");
  const [showQR, setShowQR] = useState(false);
  const [compat, setCompat] = useState<Compat>(null);
  const client = clients.find((c) => c.id === active) || clients[0];
  // Keep the subscription's own format on the original link, so what was
  // handed out before stays recognisable.
  const link = client.target === format || client.target === "auto" ? value : withQuery(value, "target=" + client.target);
  const profile = client.profile?.(value, format) || "";
  const importLink = client.importLink?.(link, profile);
  // What the QR code carries: the complete configuration where the import
  // link installs one (Mihomo), otherwise the subscription link.
  const qrText = client.id === "mihomo" ? profile : link;

  useEffect(() => {
    let current = true;
    setCompat(null);
    setShowQR(false);
    if (client.target === "auto") return;
    api<{ count: number; excluded: string[] }>(`/api/subscriptions/${subscriptionId}/preview?target=${enc(client.target)}`)
      .then((result) => { if (current) setCompat({ count: result.count, excluded: result.excluded || [] }); })
      .catch((err) => { if (current) setCompat({ error: apiErrorDetail(err) }); });
    return () => { current = false; };
  }, [subscriptionId, client.target]);

  if (!value.includes("/s/")) return <code>{value}</code>;
  return (
    <div className="subscriptionLinks">
      <div className="settingsTabs" role="tablist" aria-label="订阅客户端">
        {clients.map((c) => (
          <button key={c.id} type="button" role="tab" aria-selected={c.id === active} className={c.id === active ? "active" : ""} onClick={() => setActive(c.id)}>
            {c.label}
          </button>
        ))}
      </div>
      <div role="tabpanel" aria-label={client.label}>
        <p className="hint">{client.hint}</p>
        <MaskedValue value={link}>
          <button type="button" onClick={() => void copy(link)}>复制链接</button>
          <button type="button" aria-expanded={showQR} onClick={() => setShowQR(!showQR)}>{showQR ? "收起二维码" : "显示二维码"}</button>
          {importLink && <button type="button" onClick={() => { window.location.href = importLink; }}>一键导入</button>}
          {importLink && <button type="button" onClick={() => void copy(importLink)}>复制导入链接</button>}
        </MaskedValue>
        {showQR && <Suspense fallback={<p className="hint">正在生成二维码…</p>}><QRCode text={qrText} label={`${client.label} 订阅链接二维码`} /></Suspense>}
        {profile && client.id !== "surge" && <>
          <p className="hint">完整配置链接：</p>
          <MaskedValue value={profile}><button type="button" onClick={() => void copy(profile)}>复制完整配置链接</button></MaskedValue>
        </>}
        {client.target === "auto" ? null : compat === null
          ? <p className="hint">正在检查该客户端可用的节点…</p>
          : "error" in compat
            ? <p className="hint">无法检查兼容性：{compat.error}</p>
            : compat.excluded.length === 0
              ? <p className="hint">全部 {compat.count} 个节点都会出现在 {client.label} 中。</p>
              : <div className="subscriptionSkipped">
                  <p className="hint">{compat.count} 个节点可用；以下 {compat.excluded.length} 个节点不会出现在 {client.label} 中：</p>
                  <ul>{compat.excluded.map((line) => <li key={line}>{line}</li>)}</ul>
                </div>}
        {client.id === "surge" && surgeImportHelp(link, profile)}
      </div>
    </div>
  );
}

export default memo(SubscriptionLinks);
export { SubscriptionLinks };
