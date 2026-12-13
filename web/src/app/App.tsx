import { type CSSProperties, lazy, Suspense, useEffect, useRef, useState } from "react";
import { mutation } from "../api";
import AgentDownloads from "../components/AgentDownloads";
import { BrandMark } from "../components/BrandMark";
import { HeaderClock } from "../components/HeaderClock";
import HelpPage from "../components/HelpPage";
import OfflineManager from "../components/OfflineManager";
import { AppContext } from "./context";
import { clearFeedback, setError, setNotice, useFeedback } from "./feedback";
import type { Tab } from "./helpers";
import { useAppState, type App as AppState } from "./state";
import { ConfirmDialog, Icon, type IconName } from "./ui";

type SubPage = "accesses" | "connections" | "audit";
type Entry = { id: Exclude<Tab, SubPage>; label: string; icon: IconName; children?: { id: Tab; label: string; icon: IconName }[] };
// An entry with children opens its first page, and its pages are listed
// beneath it while one of them is showing.
const groups: { title: string; entries: Entry[] }[] = [
  { title: "", entries: [{ id: "dashboard", label: "总览", icon: "dashboard" }] },
  { title: "资源", entries: [
    { id: "servers", label: "服务器", icon: "servers" },
    { id: "monitor", label: "监控", icon: "monitor" },
    { id: "globe", label: "全球网络", icon: "globe" },
    { id: "nodes", label: "节点", icon: "nodes" },
    { id: "templates", label: "节点模板", icon: "templates" },
    { id: "certificates", label: "证书", icon: "certificates" },
    { id: "firewall", label: "防火墙", icon: "firewall" },
  ] },
  { title: "流量", entries: [
    { id: "routes", label: "链路", icon: "routes" },
    { id: "forwards", label: "端口转发", icon: "forwards" },
  ] },
  { title: "用户", entries: [
    { id: "subscriptions", label: "订阅", icon: "subscriptions" },
    { id: "surge-templates", label: "Surge 模板", icon: "surge-templates" },
    { id: "customers", label: "客户端管理", icon: "customers", children: [
      { id: "customers", label: "客户", icon: "customer" },
      { id: "accesses", label: "订阅访问记录", icon: "accesses" },
      { id: "connections", label: "节点连接 IP", icon: "connections" },
    ] },
  ] },
  { title: "系统", entries: [
    { id: "operations", label: "操作记录", icon: "operations", children: [
      { id: "operations", label: "任务记录", icon: "tasks" },
      { id: "audit", label: "审计日志", icon: "audit" },
    ] },
    { id: "settings", label: "设置", icon: "settings" },
    { id: "help", label: "帮助", icon: "help" },
  ] },
];
const entries = groups.flatMap((group) => group.entries);

const Dashboard = lazy(() => import("../pages/Dashboard"));
const Servers = lazy(() => import("../pages/Servers"));
const Monitor = lazy(() => import("../pages/Monitor"));
const Globe = lazy(() => import("../pages/Globe"));
const Nodes = lazy(() => import("../pages/Nodes"));
const Templates = lazy(() => import("../pages/Templates"));
const Certificates = lazy(() => import("../pages/Certificates"));
const Firewall = lazy(() => import("../pages/Firewall"));
const Routes = lazy(() => import("../pages/Routes"));
const Forwards = lazy(() => import("../pages/Forwards"));
const Subscriptions = lazy(() => import("../pages/Subscriptions"));
const SurgeTemplates = lazy(() => import("../pages/SurgeTemplates"));
const Customers = lazy(() => import("../pages/Customers"));
const Settings = lazy(() => import("../pages/Settings"));
const Accesses = lazy(() => import("../pages/Logs").then((m) => ({ default: m.Accesses })));
const Connections = lazy(() => import("../pages/Logs").then((m) => ({ default: m.Connections })));
const Operations = lazy(() => import("../pages/Logs").then((m) => ({ default: m.Operations })));
const Audit = lazy(() => import("../pages/Logs").then((m) => ({ default: m.Audit })));
const Dialogs = lazy(() => import("../forms/Dialogs"));

function Page({ tab, onCopy }: { tab: Tab; onCopy: (value: string) => void }) {
  switch (tab) {
    case "dashboard": return <Dashboard />;
    case "servers": return <Servers />;
    case "monitor": return <Monitor />;
    case "globe": return <Globe />;
    case "nodes": return <Nodes />;
    case "templates": return <Templates />;
    case "certificates": return <Certificates />;
    case "firewall": return <Firewall />;
    case "routes": return <Routes />;
    case "forwards": return <Forwards />;
    case "subscriptions": return <Subscriptions />;
    case "surge-templates": return <SurgeTemplates />;
    case "customers": return <Customers />;
    case "accesses": return <Accesses />;
    case "connections": return <Connections />;
    case "operations": return <Operations />;
    case "audit": return <Audit />;
    case "help": return <HelpPage onCopy={onCopy} />;
    case "settings": return <Settings />;
  }
}

// Messages float over the page: they never push the table down. Inside an
// editing dialog an error shows there instead, next to the form.
function Toasts({ app }: { app: AppState }) {
  const { error, notice } = useFeedback();
  const inDialog = !!app.modal;
  return app.protect(<div className="toasts">
    {error && !inDialog && <div className="banner error" role="alert">
      <span>{error}</span>
      <button type="button" aria-label="关闭错误提示" onClick={() => setError("")}>×</button>
    </div>}
    {notice && !inDialog && <div className="banner success" role="status">
      <span>{notice}</span>
      <button type="button" aria-label="关闭操作提示" onClick={() => setNotice("")}>×</button>
    </div>}
  </div>);
}

function Login({ app }: { app: AppState }) {
  const { error } = useFeedback();
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [busy, setBusy] = useState(false);
  const [shaking, setShaking] = useState(false);
  const [errorSeq, setErrorSeq] = useState(0);
  const passwordRef = useRef<HTMLInputElement>(null);
  const isHttps = typeof window !== "undefined" && window.location.protocol === "https:";
  const host = typeof window !== "undefined" ? window.location.host : "";

  useEffect(() => {
    if (errorSeq === 0) return;
    passwordRef.current?.focus();
  }, [errorSeq]);

  return (
    <div className="loginShell">
      <div className="loginStage">
        <div className="loginBrand">
          <span className="brandMark loginBrandMark" aria-hidden="true">
            <BrandMark size={24} />
          </span>
          <h1 className="loginTitle">MUI 节点管理面板</h1>
          <p className="loginSubtitle">NODE CONTROL CONSOLE</p>
        </div>

        <div className="loginCardWrap">
          <div
            className={"loginCard" + (shaking ? " isShaking" : "")}
            onAnimationEnd={(e) => {
              if (e.target === e.currentTarget) setShaking(false);
            }}
          >
            <span className="loginCardCorners" aria-hidden="true" />
            <div className="loginStatusBar">
              <span className={"loginConnStatus " + (isHttps ? "is-secure" : "is-insecure")}>
                <span className="loginConnDot" aria-hidden="true" />
                <span>{isHttps ? "安全连接" : "未加密连接"}</span>
              </span>
              <HeaderClock />
            </div>

            <form
              className="loginForm"
              onSubmit={async (e) => {
                e.preventDefault();
                if (busy) return;
                setBusy(true);
                setShaking(false);
                clearFeedback();
                try {
                  const result = await mutation<{ totpEnabled: boolean }>("/api/login", "POST", { password, code });
                  app.setTotpEnabled(result.totpEnabled);
                  app.setAuthed(true);
                  await app.refresh();
                } catch (err) {
                  setError((err as Error).message);
                  setShaking(true);
                  setErrorSeq((n) => n + 1);
                } finally {
                  setBusy(false);
                }
              }}
            >
              <div className="loginField">
                <label htmlFor="login-password">管理员密码</label>
                <div className="loginPasswordWrap">
                  <input
                    ref={passwordRef}
                    id="login-password"
                    name="password"
                    type={showPassword ? "text" : "password"}
                    autoComplete="current-password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    required
                    autoFocus
                  />
                  <button
                    type="button"
                    className="loginPasswordToggle"
                    aria-label={showPassword ? "隐藏密码" : "显示密码"}
                    aria-pressed={showPassword}
                    onClick={() => setShowPassword((v) => !v)}
                  >
                    <Icon name={showPassword ? "eye-off" : "eye"} />
                  </button>
                </div>
              </div>

              <div className="loginField">
                <label htmlFor="login-code">动态验证码（未启用请留空）</label>
                <input
                  id="login-code"
                  className="loginCodeInput"
                  name="code"
                  type="text"
                  autoComplete="one-time-code"
                  inputMode="numeric"
                  pattern="[0-9]*"
                  maxLength={6}
                  placeholder="······"
                  value={code}
                  onChange={(e) => setCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
                  onPaste={(e) => {
                    const pasted = e.clipboardData?.getData("text");
                    if (!pasted) return;
                    e.preventDefault();
                    const el = e.currentTarget;
                    const start = el.selectionStart ?? code.length;
                    const end = el.selectionEnd ?? code.length;
                    const next = (code.slice(0, start) + pasted + code.slice(end)).replace(/\D/g, "").slice(0, 6);
                    setCode(next);
                  }}
                />
              </div>

              {error && <div className="loginError" role="alert">{error}</div>}

              <button className="primary loginSubmit" type="submit" disabled={busy}>
                {busy ? (
                  <>
                    <span className="loginSpinner" aria-hidden="true" />
                    <span>验证中…</span>
                  </>
                ) : (
                  "登录"
                )}
              </button>
            </form>
          </div>
        </div>

        <footer className="loginFooter">
          <span className="mono loginFooterHost">{host}</span>
          <span className="loginFooterSep" aria-hidden="true">·</span>
          <button
            type="button"
            className="loginThemeBtn"
            onClick={() => app.setTheme(app.theme === "dark" ? "light" : "dark")}
            aria-label={app.theme === "dark" ? "切换浅色模式" : "切换深色模式"}
            title={app.theme === "dark" ? "切换浅色模式" : "切换深色模式"}
          >
            <Icon name={app.theme === "dark" ? "sun" : "moon"} />
            <span>{app.theme === "dark" ? "浅色模式" : "深色模式"}</span>
          </button>
        </footer>
      </div>
    </div>
  );
}

export default function App() {
  const app = useAppState();
  const { tab, goTo, refresh, refreshing, screenshotMode, setScreenshotMode, theme, setTheme, expiring, unreadAttention, servers, confirmation, setConfirmation, offlineServer, setOfflineServer, agentDownloads, setAgentDownloads, agentReleases, copy, redactScreenshot, protect } = app;
  const [menuOpen, setMenuOpen] = useState(false);
  const [menuTop, setMenuTop] = useState(52);
  const [openGroups, setOpenGroups] = useState<Record<string, boolean>>({});
  const headerRef = useRef<HTMLElement>(null);
  useEffect(() => {
    if (!menuOpen) return;
    const syncTop = () => {
      const bottom = headerRef.current?.getBoundingClientRect().bottom;
      setMenuTop(bottom && bottom > 0 ? Math.max(52, Math.round(bottom)) : 52);
    };
    syncTop();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setMenuOpen(false);
    };
    const mql = typeof window !== "undefined" && typeof window.matchMedia === "function"
      ? window.matchMedia("(min-width: 761px)")
      : null;
    const onDesktop = (e: MediaQueryListEvent) => {
      if (e.matches) setMenuOpen(false);
    };
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    document.addEventListener("keydown", onKey);
    mql?.addEventListener?.("change", onDesktop);
    return () => {
      document.body.style.overflow = prevOverflow;
      document.removeEventListener("keydown", onKey);
      mql?.removeEventListener?.("change", onDesktop);
    };
  }, [menuOpen]);
  if (app.authed === null) return <div className="loading">正在加载面板…</div>;
  if (!app.authed) return <Login app={app} />;
  const activeGroup = groups.find((g) => g.entries.some((t) => t.id === tab || t.children?.some((c) => c.id === tab)));
  const activeParent = entries.find((t) => t.children?.some((c) => c.id === tab));
  const pageTitle = activeParent?.children?.find((child) => child.id === tab)?.label || entries.find((t) => t.id === tab)?.label;
  const urgent = unreadAttention.filter((item) => item.tone !== "info").length;
  const open = (target: Tab) => { goTo(target); setMenuOpen(false); };
  return <AppContext.Provider value={app}>
    {protect(<div className="app">
      <aside
        className={"sidebar" + (menuOpen ? " menuOpen" : "")}
        style={menuOpen ? ({ "--mobile-menu-top": `${menuTop}px` } as CSSProperties) : undefined}
      >
        <div className="brand">
          <span className="brandMark" aria-hidden="true">
            <BrandMark />
          </span>
          <span>MUI 节点管理面板</span>
        </div>
        {menuOpen && <div className="mobileNavBackdrop" aria-hidden="true" onClick={() => setMenuOpen(false)} />}
        <div className="sidebarDrawer">
          <nav>
            {groups.map((group) => <div className="navGroup" key={group.title}>
              {group.title && <div className="navTitle">{group.title}</div>}
              {group.entries.map((t) => {
                const hasActiveChild = !!t.children?.some((child) => child.id === tab);
                const expanded = !!t.children && (openGroups[t.id] ?? hasActiveChild);
                return <div key={t.id}>
                  <button
                    className={t.children ? (expanded ? "open" : "") : tab === t.id ? "active" : ""}
                    aria-expanded={t.children ? expanded : undefined}
                    onClick={() => {
                      if (t.children) {
                        if (!hasActiveChild) {
                          setOpenGroups((prev) => ({ ...prev, [t.id]: !expanded }));
                          if (!expanded) open(t.id);
                        } else {
                          setOpenGroups((prev) => ({ ...prev, [t.id]: !expanded }));
                        }
                      } else {
                        open(t.id);
                      }
                    }}
                  >
                    <Icon name={t.icon} />
                    <span>{t.label}</span>
                    {t.id === "dashboard" && urgent > 0 && <span className="navBadge" title={`${urgent} 项需要关注`}>{urgent}</span>}
                    {t.children && (
                      <svg className="navChevron" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                        <path d="m9 18 6-6-6-6" />
                      </svg>
                    )}
                  </button>
                  {expanded && <div className="navChildren">
                    {t.children!.map((child) => (
                      <button key={child.id} className={"child" + (tab === child.id ? " active" : "")} onClick={() => open(child.id)}>
                        <Icon name={child.icon} />
                        <span>{child.label}</span>
                      </button>
                    ))}
                  </div>}
                </div>;
              })}
            </div>)}
          </nav>
          <div className="sideBottom">
            <button
              onClick={async () => {
                try {
                  await mutation("/api/logout", "POST");
                  app.setAuthed(false);
                  clearFeedback();
                } catch (e) {
                  setError((e as Error).message);
                }
              }}
            >
              <Icon name="logout" />
              退出登录
            </button>
          </div>
        </div>
      </aside>
      <main>
        <header className="hudHeader" ref={headerRef}>
          <div className="hudHeaderLeft">
            <button
              type="button"
              className="iconButton menuButton"
              aria-label={menuOpen ? "关闭菜单" : "打开菜单"}
              aria-expanded={menuOpen}
              onClick={() => setMenuOpen((v) => !v)}
            >
              <Icon name="menu" />
            </button>
            <span
              className={"hudStatusDot" + (urgent > 0 ? " is-warn" : " is-ok")}
              title={urgent > 0 ? `有 ${urgent} 项需要处理` : "一切正常"}
              aria-hidden="true"
            />
            <h1>{pageTitle}</h1>
            <div className="headerBreadcrumb" aria-label="面包屑导航">
              {activeGroup?.title || activeParent ? (
                <>
                  {activeGroup?.title && <span>{activeGroup.title}</span>}
                  {activeGroup?.title && activeParent && <span className="sep">/</span>}
                  {activeParent && <span>{activeParent.label}</span>}
                </>
              ) : (
                <span>控制面板</span>
              )}
            </div>
          </div>
          <div className="headerActions">
            <HeaderClock />
            <span className="headerRefreshStatus" role="status" aria-live="polite">{refreshing ? "刷新中…" : ""}</span>
            <button className={"iconButton" + (refreshing ? " refreshing" : "")} type="button" disabled={refreshing} aria-busy={refreshing} onClick={() => void refresh(true)} aria-label={refreshing ? "刷新中" : "刷新"} title={refreshing ? "刷新中…" : "刷新"}><Icon name="refresh" /></button>
            <button className="iconButton" type="button" aria-pressed={screenshotMode} onClick={() => { const enabled = !screenshotMode; setScreenshotMode(enabled); localStorage.setItem("mui-screenshot-mode", String(enabled)); }} title={screenshotMode ? "关闭截图脱敏" : "开启截图脱敏"} aria-label={screenshotMode ? "关闭截图脱敏" : "开启截图脱敏"}><Icon name="privacy" /></button>
            <button className="iconButton" type="button" onClick={() => setTheme(theme === "dark" ? "light" : "dark")} aria-label={theme === "dark" ? "切换浅色模式" : "切换深色模式"} title={theme === "dark" ? "切换浅色模式" : "切换深色模式"}><Icon name={theme === "dark" ? "sun" : "moon"} /></button>
          </div>
        </header>
        <div className="mainBody">
          {screenshotMode && <div className="banner warning" role="status">截图脱敏已开启：名称、地址、凭据已隐藏，表单暂时只读。关闭后恢复显示。</div>}
          {expiring.length > 0 && <div className="banner warning">{expiring.length} 张 TLS 证书已过期或将在 30 天内到期，请尽快更新。</div>}
          <Suspense fallback={<div className="loading">正在加载…</div>}>
            <Page tab={tab} onCopy={(value) => void copy(value)} />
          </Suspense>
        </div>
      </main>
      {offlineServer && <OfflineManager server={servers.find((s) => s.id === offlineServer.id) || offlineServer} onClose={() => setOfflineServer(null)} onExported={() => refresh()} onCopy={(v) => void copy(v)} onDownloadAgent={() => setAgentDownloads({ arch: offlineServer.arch || "amd64" })} screenshotMode={screenshotMode} redact={redactScreenshot} />}
      {agentDownloads && <AgentDownloads initialArch={agentDownloads.arch} releaseVersion={agentReleases.releaseVersion || ""} releaseBuilds={agentReleases} onClose={() => setAgentDownloads(null)} onCopy={(v) => void copy(v)} screenshotMode={screenshotMode} redact={redactScreenshot} />}
      <Suspense fallback={null}><Dialogs /></Suspense>
      {confirmation && <ConfirmDialog confirmation={confirmation} onCancel={() => setConfirmation(null)} onConfirm={() => { setConfirmation(null); confirmation.onConfirm(); }} />}
    </div>)}
    <Toasts app={app} />
  </AppContext.Provider>;
}
