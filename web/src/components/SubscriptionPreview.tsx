import { useEffect, useState } from "react";
import { api, apiErrorDetail } from "../api";
import { useApp } from "../app/context";

type Preview = {
  target: string;
  count: number;
  excluded: string[];
  content: string;
  problem?: string;
  notice?: string;
};

export function useSubscriptionPreview(id: string, target: string, profile: boolean, summary = false, revision = 0) {
  const [state, setState] = useState<{ url: string; revision: number; result: Preview } | null>(null);
  const params = new URLSearchParams();
  if (target) params.set("target", target);
  if (profile) params.set("profile", "1");
  if (summary) params.set("summary", "1");
  const url = id ? `/api/subscriptions/${id}/preview?${params}` : "";
  useEffect(() => {
    setState(null);
    if (!url) return;
    const controller = new AbortController();
    api<Preview>(url, { signal: controller.signal })
      .then((result) => { if (!controller.signal.aborted) setState({ url, revision, result }); })
      .catch((err) => {
        if (!controller.signal.aborted) {
          setState({ url, revision, result: { target, content: "", count: 0, excluded: [], problem: apiErrorDetail(err) } });
        }
      });
    return () => controller.abort();
  }, [url, target, revision]);
  return state?.url === url && state.revision === revision ? state.result : null;
}

export function PreviewSummary({ title, result }: { title: string; result: Preview | null }) {
  const { protect } = useApp();
  if (!result) return <p className="hint">正在检查{title}…</p>;
  const { count, excluded, problem } = result;
  return protect(
    <div className="subscriptionSkipped" role="status">
      <p className={problem ? "hint dangerText" : "hint"}>
        {title} · {problem || `${count} 个节点可用`}
      </p>
      {!problem && result.notice && <p className="hint">{result.notice}</p>}
      {excluded.length > 0 && <details open={!!problem}>
        <summary>已跳过 {excluded.length} 个节点</summary>
        <ul>{excluded.map((line, i) => <li key={i}>{line}</li>)}</ul>
      </details>}
    </div>,
  );
}
