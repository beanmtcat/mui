import { ApiError, apiErrorDetail } from "../api.ts";
import type { HealthCheckResult, ServerHealthReport } from "../api.ts";

export type HealthMutationFn = <T>(path: string, method: string, data?: unknown) => Promise<T>;

export type HealthMutationCallbacks = {
  setReport: (report: ServerHealthReport) => void;
  setNotice: (msg: string) => void;
  setLoadError: (msg: string) => void;
  setModalError?: (msg: string) => void;
  closeModal?: () => void;
  reloadReport: () => void;
  reloadOverview: () => void;
};

export function isHealthConflictError(err: unknown): boolean {
  return err instanceof ApiError && err.status === 409;
}

export function isHealthNotFoundError(err: unknown): boolean {
  return err instanceof ApiError && err.status === 404;
}

export async function runSubmitHealthIgnore(
  mutate: HealthMutationFn,
  params: {
    serverId: string;
    check: Pick<HealthCheckResult, "id" | "title">;
    reason: string;
    days: number;
    reportVersion?: string;
    ignoreVersion?: string;
  },
  cb: HealthMutationCallbacks,
): Promise<boolean> {
  cb.setModalError?.("");
  try {
    const next = await mutate<ServerHealthReport>(
      `/api/servers/${encodeURIComponent(params.serverId)}/health/ignores`,
      "POST",
      {
        checkId: params.check.id,
        reason: params.reason,
        days: params.days,
        reportVersion: params.reportVersion || "",
        ignoreVersion: params.ignoreVersion || "",
      },
    );
    cb.setReport(next);
    cb.setLoadError("");
    cb.closeModal?.();
    cb.setNotice(`已忽略「${params.check.title}」（${params.days} 天）`);
    cb.reloadOverview();
    return true;
  } catch (e) {
    const msg = apiErrorDetail(e);
    if (isHealthConflictError(e)) {
      cb.closeModal?.();
      cb.setModalError?.("");
      cb.setLoadError(msg);
      cb.reloadReport();
      cb.reloadOverview();
    } else {
      cb.setModalError?.(msg);
    }
    return false;
  }
}

export async function runRemoveHealthIgnore(
  mutate: HealthMutationFn,
  params: {
    serverId: string;
    check: Pick<HealthCheckResult, "id" | "title" | "ignore" | "ignoreVersion">;
  },
  cb: HealthMutationCallbacks,
): Promise<boolean> {
  cb.setLoadError("");
  try {
    const version = params.check.ignore?.version || params.check.ignoreVersion || "";
    const next = await mutate<ServerHealthReport>(
      `/api/servers/${encodeURIComponent(params.serverId)}/health/ignores/${encodeURIComponent(params.check.id)}?version=${encodeURIComponent(version)}`,
      "DELETE",
    );
    cb.setReport(next);
    cb.setNotice(`已取消忽略「${params.check.title}」`);
    cb.reloadOverview();
    return true;
  } catch (e) {
    const msg = apiErrorDetail(e);
    cb.setLoadError(msg);
    if (isHealthConflictError(e) || isHealthNotFoundError(e)) {
      cb.reloadReport();
      cb.reloadOverview();
    }
    return false;
  }
}

export async function runConfirmHealthBaseline(
  mutate: HealthMutationFn,
  params: {
    serverId: string;
    kind: "ssh_key" | "login_user";
    all: boolean;
    values: string[];
    reportVersion?: string;
  },
  cb: HealthMutationCallbacks,
): Promise<boolean> {
  cb.setModalError?.("");
  try {
    const body: Record<string, unknown> = {
      kind: params.kind,
      values: params.values,
      reportVersion: params.reportVersion || "",
    };
    if (params.all) {
      body.all = true;
    }
    const next = await mutate<ServerHealthReport>(
      `/api/servers/${encodeURIComponent(params.serverId)}/health/baseline`,
      "POST",
      body,
    );
    cb.setReport(next);
    cb.setLoadError("");
    cb.closeModal?.();
    cb.setNotice(`已加入${params.kind === "ssh_key" ? "公钥" : "账户"}基线（共 ${params.values.length} 项）`);
    cb.reloadOverview();
    return true;
  } catch (e) {
    const msg = apiErrorDetail(e);
    if (isHealthConflictError(e)) {
      cb.closeModal?.();
      cb.setModalError?.("");
      cb.setLoadError(msg);
      cb.reloadReport();
      cb.reloadOverview();
    } else {
      cb.setModalError?.(msg);
    }
    return false;
  }
}
