import { useState } from "react";
import { mutation } from "../api";
import { useApp } from "../app/context";
import { setError } from "../app/feedback";
import { Field, SubmitButton, useBusy } from "../app/ui";
import { Dialog } from "./Dialog";

const hoursByDuration = { "1": 1, "6": 6, "24": 24 } as const;
type Duration = "forever" | keyof typeof hoursByDuration | "custom";
type Draft = { note: string; duration: Duration; customUntil: string };

function defaultCustomLocalTime(): string {
  const dt = new Date(Date.now() + 2 * 3600_000);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${dt.getFullYear()}-${pad(dt.getMonth() + 1)}-${pad(dt.getDate())}T${pad(dt.getHours())}:${pad(dt.getMinutes())}`;
}

export default function ServerFaultDialog({ serverId }: { serverId: string }) {
  const { act, closeModal, servers } = useApp();
  const server = servers.find((s) => s.id === serverId);
  const initial: Draft = { note: server?.faultMark?.note || "", duration: "forever", customUntil: "" };
  const [draft, setDraft] = useState<Draft>(initial);
  const { busy, run } = useBusy();

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    let until: string | undefined;
    if (draft.duration === "custom") {
      if (!draft.customUntil) {
        setError("请选择故障标记的到期时间");
        return;
      }
      const parsed = new Date(draft.customUntil);
      if (Number.isNaN(parsed.getTime()) || parsed.getTime() <= Date.now()) {
        setError("到期时间必须在将来");
        return;
      }
      until = parsed.toISOString();
    } else if (draft.duration !== "forever") {
      until = new Date(Date.now() + hoursByDuration[draft.duration] * 3600_000).toISOString();
    }
    void run(async () => {
      if (
        await act(
          () => mutation(`/api/servers/${serverId}/fault`, "PUT", { note: draft.note, until }),
          "已标记服务器故障，订阅名称将附带故障提示",
        )
      ) {
        closeModal();
      }
    });
  };

  return (
    <Dialog
      title={server ? `标记故障 · ${server.name}` : "标记故障"}
      value={draft}
      initial={initial}
      busy={busy}
    >
      <form onSubmit={submit}>
        <div className="formGrid">
          <p className="hint">此标记只在订阅名称上提示，不改变转发。</p>
          <Field label="备注">
            <input
              value={draft.note}
              maxLength={200}
              placeholder="例如：机房断电，预计 2 小时后恢复"
              onChange={(e) => setDraft({ ...draft, note: e.target.value })}
            />
          </Field>
          <Field label="到期时间">
            <select
              value={draft.duration}
              onChange={(e) => {
                const next = e.target.value as Duration;
                setDraft({
                  ...draft,
                  duration: next,
                  customUntil: next === "custom" && !draft.customUntil ? defaultCustomLocalTime() : draft.customUntil,
                });
              }}
            >
              <option value="forever">不到期</option>
              <option value="1">1 小时</option>
              <option value="6">6 小时</option>
              <option value="24">24 小时</option>
              <option value="custom">自定义</option>
            </select>
          </Field>
          {draft.duration === "custom" && (
            <Field label="自定义到期时间">
              <input
                type="datetime-local"
                required
                value={draft.customUntil}
                onChange={(e) => setDraft({ ...draft, customUntil: e.target.value })}
              />
            </Field>
          )}
        </div>
        <SubmitButton busy={busy} label="标记故障" />
      </form>
    </Dialog>
  );
}
