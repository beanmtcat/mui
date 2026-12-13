import type {
  HealthRebootReadiness,
  HealthRebootReadinessGroup,
  HealthRebootReadinessItem,
} from "../api";

export type RebootVerdictTone = "good" | "warn" | "bad" | "neutral";

export type RebootVerdictMeta = {
  label: string;
  tone: RebootVerdictTone;
  badgeClass: string;
};

export const REBOOT_GROUP_ORDER: { id: HealthRebootReadinessGroup; label: string }[] = [
  { id: "boot", label: "引导" },
  { id: "access", label: "远程访问" },
  { id: "service", label: "业务恢复" },
];

const STATUS_PRIORITY: Record<string, number> = {
  fail: 0,
  warn: 1,
  unknown: 2,
  pass: 3,
};

export function formatRebootVerdictMeta(readiness?: HealthRebootReadiness | null): RebootVerdictMeta {
  if (!readiness) {
    return { label: "无法判断", tone: "neutral", badgeClass: "pill neutral" };
  }
  const items = readiness.items ?? [];
  switch (readiness.verdict) {
    case "safe":
      return { label: "可以安全重启", tone: "good", badgeClass: "pill good" };
    case "caution": {
      const warnCount = items.filter((it) => it.status === "warn").length;
      const label = warnCount > 0 ? `可以重启，留意 ${warnCount} 项` : (readiness.summary || "可以重启，请留意风险项");
      return { label, tone: "warn", badgeClass: "pill warn" };
    }
    case "blocked": {
      const failCount = items.filter((it) => it.status === "fail").length;
      const label = failCount > 0 ? `重启前需处理 ${failCount} 项` : (readiness.summary || "重启前需处理阻塞项");
      return { label, tone: "bad", badgeClass: "pill bad" };
    }
    default:
      return { label: "无法判断", tone: "neutral", badgeClass: "pill neutral" };
  }
}

export type GroupedRebootReadiness = {
  id: HealthRebootReadinessGroup;
  label: string;
  attention: HealthRebootReadinessItem[];
  passed: HealthRebootReadinessItem[];
};

export function groupRebootReadinessItems(items: HealthRebootReadinessItem[] = []): GroupedRebootReadiness[] {
  const byGroup: Record<HealthRebootReadinessGroup, HealthRebootReadinessItem[]> = {
    boot: [],
    access: [],
    service: [],
  };
  for (const item of items) {
    if (item.group === "boot" || item.group === "access" || item.group === "service") {
      byGroup[item.group].push(item);
    } else {
      byGroup.service.push(item);
    }
  }
  return REBOOT_GROUP_ORDER.map(({ id, label }) => {
    const list = byGroup[id];
    const attention = list
      .filter((it) => it.status !== "pass")
      .sort((a, b) => (STATUS_PRIORITY[a.status] ?? 9) - (STATUS_PRIORITY[b.status] ?? 9));
    const passed = list.filter((it) => it.status === "pass");
    return { id, label, attention, passed };
  });
}

export function rebootItemDotClass(status: string): string {
  switch (status) {
    case "pass":
      return "healthRebootDot is-pass";
    case "warn":
      return "healthRebootDot is-warn";
    case "fail":
      return "healthRebootDot is-fail";
    default:
      return "healthRebootDot is-unknown";
  }
}
