import { useEffect, useMemo, useRef, useState, type DragEvent } from "react";
import { mutation, type Server } from "../api";
import { useApp } from "../app/context";
import { setError } from "../app/feedback";
import { countryFlag } from "../app/helpers";
import { ModalShell } from "../app/ui";

type Scope = "public" | "all";
type DropTarget = { id: string; position: "before" | "after" };
type ReorderResponse = { ok: boolean; weights: Record<string, number> };

function compareCodePoint(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function sortPublicLikeServers(list: Server[]): Server[] {
  return [...list].sort((a, b) => {
    const wa = a.sortWeight ?? 0;
    const wb = b.sortWeight ?? 0;
    if (wb !== wa) return wb - wa;
    const na = (a.publicName?.trim() || a.name || "").trim();
    const nb = (b.publicName?.trim() || b.name || "").trim();
    if (na !== nb) return compareCodePoint(na, nb);
    return compareCodePoint(a.id, b.id);
  });
}

function reorderIDs(
  ids: string[],
  srcId: string,
  targetId: string,
  position: "before" | "after",
): string[] {
  if (srcId === targetId) return ids;
  if (!ids.includes(srcId) || !ids.includes(targetId)) return ids;
  const without = ids.filter((id) => id !== srcId);
  const targetIdx = without.indexOf(targetId);
  if (targetIdx < 0) return ids;
  const insertAt = position === "before" ? targetIdx : targetIdx + 1;
  without.splice(insertAt, 0, srcId);
  return without;
}

function arraysEqual(a: string[], b: string[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function GripIcon() {
  return (
    <svg width="14" height="14" viewBox="0 0 16 16" fill="currentColor" aria-hidden="true">
      <circle cx="5.5" cy="3.5" r="1.25" />
      <circle cx="10.5" cy="3.5" r="1.25" />
      <circle cx="5.5" cy="8" r="1.25" />
      <circle cx="10.5" cy="8" r="1.25" />
      <circle cx="5.5" cy="12.5" r="1.25" />
      <circle cx="10.5" cy="12.5" r="1.25" />
    </svg>
  );
}

export function ServerOrderSorter({ embedded = false }: { embedded?: boolean }) {
  const { servers, applyServerWeights } = useApp();
  const [scope, setScope] = useState<Scope>("public");
  const [orderedIds, setOrderedIds] = useState<string[]>([]);
  const [draggingId, setDraggingId] = useState<string | null>(null);
  const [dropTarget, setDropTarget] = useState<DropTarget | null>(null);
  const [saveState, setSaveState] = useState<"idle" | "saving" | "saved">("idle");

  const saveSeqRef = useRef(0);
  const savedTimerRef = useRef<number | null>(null);

  const activeServers = useMemo(
    () => servers.filter((s) => s.status !== "revoked"),
    [servers],
  );
  const publicServers = useMemo(
    () => activeServers.filter((s) => s.publicVisible),
    [activeServers],
  );
  const hasHiddenServers = activeServers.length > publicServers.length;
  const effectiveScope: Scope = scope === "public" && publicServers.length > 0 ? "public" : "all";

  const scopedSorted = useMemo(() => {
    const base = effectiveScope === "public" ? publicServers : activeServers;
    return sortPublicLikeServers(base);
  }, [effectiveScope, publicServers, activeServers]);

  const serverById = useMemo(() => {
    const map = new Map<string, Server>();
    for (const s of scopedSorted) map.set(s.id, s);
    return map;
  }, [scopedSorted]);

  const canonicalIds = useMemo(() => scopedSorted.map((s) => s.id), [scopedSorted]);

  // Keep local order synchronized with canonical server order whenever no drag/save is active.
  useEffect(() => {
    if (draggingId !== null || saveState === "saving") return;
    setOrderedIds((prev) => (arraysEqual(prev, canonicalIds) ? prev : canonicalIds));
  }, [canonicalIds, draggingId, saveState]);

  useEffect(() => {
    return () => {
      if (savedTimerRef.current !== null) {
        window.clearTimeout(savedTimerRef.current);
      }
    };
  }, []);

  const orderedServers = useMemo(() => {
    const ids = orderedIds.length === canonicalIds.length && orderedIds.every((id) => serverById.has(id))
      ? orderedIds
      : canonicalIds;
    return ids.map((id) => serverById.get(id)!).filter(Boolean);
  }, [orderedIds, canonicalIds, serverById]);

  const hasCustomWeights = useMemo(
    () => orderedServers.some((s) => (s.sortWeight ?? 0) !== 0),
    [orderedServers],
  );

  const persistOrder = async (nextIds: string[], reset: boolean, prevIds: string[]) => {
    const seq = ++saveSeqRef.current;
    if (savedTimerRef.current !== null) {
      window.clearTimeout(savedTimerRef.current);
      savedTimerRef.current = null;
    }
    setSaveState("saving");
    try {
      const res = await mutation<ReorderResponse>("/api/servers/reorder", "PUT", {
        serverIds: nextIds,
        reset,
      });
      if (seq !== saveSeqRef.current) return;
      if (res?.weights) {
        applyServerWeights(res.weights);
      }
      setSaveState("saved");
      savedTimerRef.current = window.setTimeout(() => {
        if (seq === saveSeqRef.current) {
          setSaveState("idle");
        }
      }, 2200);
    } catch (e) {
      if (seq !== saveSeqRef.current) return;
      setOrderedIds(prevIds);
      setSaveState("idle");
      setError((e as Error).message);
    }
  };

  const commitOrder = (nextIds: string[]) => {
    const prevIds = orderedServers.map((s) => s.id);
    if (arraysEqual(prevIds, nextIds)) return;
    setOrderedIds(nextIds);
    void persistOrder(nextIds, false, prevIds);
  };

  const moveBy = (idx: number, delta: -1 | 1) => {
    const target = idx + delta;
    if (target < 0 || target >= orderedServers.length) return;
    const ids = orderedServers.map((s) => s.id);
    const [item] = ids.splice(idx, 1);
    ids.splice(target, 0, item);
    commitOrder(ids);
  };

  const handleReset = () => {
    const ids = orderedServers.map((s) => s.id);
    if (ids.length === 0) return;
    void persistOrder(ids, true, ids);
  };

  const handleDragStart = (id: string, e: DragEvent<HTMLLIElement>) => {
    setDraggingId(id);
    setDropTarget(null);
    e.dataTransfer.effectAllowed = "move";
    e.dataTransfer.setData("text/plain", id);
  };

  const handleDragOver = (targetId: string, e: DragEvent<HTMLLIElement>) => {
    if (!draggingId || draggingId === targetId) return;
    e.preventDefault();
    e.dataTransfer.dropEffect = "move";
    const rect = e.currentTarget.getBoundingClientRect();
    const position: "before" | "after" =
      e.clientY - rect.top < rect.height / 2 ? "before" : "after";
    setDropTarget((prev) =>
      prev && prev.id === targetId && prev.position === position ? prev : { id: targetId, position },
    );
  };

  const handleDrop = (targetId: string, e: DragEvent<HTMLLIElement>) => {
    e.preventDefault();
    const srcId = draggingId || e.dataTransfer.getData("text/plain");
    const rect = e.currentTarget.getBoundingClientRect();
    const position: "before" | "after" =
      dropTarget?.id === targetId
        ? dropTarget.position
        : e.clientY - rect.top < rect.height / 2
          ? "before"
          : "after";
    setDraggingId(null);
    setDropTarget(null);
    if (!srcId || srcId === targetId) return;
    const nextIds = reorderIDs(
      orderedServers.map((s) => s.id),
      srcId,
      targetId,
      position,
    );
    commitOrder(nextIds);
  };

  const handleDragEnd = () => {
    setDraggingId(null);
    setDropTarget(null);
  };

  return (
    <div className={embedded ? "serverOrderSection is-embedded" : "serverOrderSection"}>
      <div className="serverOrderHead">
        <div className="serverOrderTitleWrap">
          {embedded && <h3>卡片展示顺序</h3>}
          <p className="hint serverOrderHint">
            上下拖拽调整服务器卡片排列顺序（移动端可用右侧 ↑/↓ 按钮），松手即自动保存并实时同步到公开状态页与后台列表。
          </p>
        </div>
        <div className="serverOrderControls">
          {saveState === "saving" && <span className="serverOrderStatus">正在保存…</span>}
          {saveState === "saved" && (
            <span className="serverOrderStatus is-saved" role="status">
              已自动保存
            </span>
          )}
          {hasCustomWeights && orderedServers.length > 1 && (
            <button
              type="button"
              className="ghost serverOrderResetBtn"
              disabled={saveState === "saving"}
              onClick={handleReset}
              title="将当前列表中的服务器排序权重归零，恢复按名称排序"
            >
              恢复默认排序
            </button>
          )}
        </div>
      </div>

      {hasHiddenServers && publicServers.length > 0 && (
        <div className="serverOrderScopeBar" role="tablist" aria-label="排序范围">
          <button
            type="button"
            role="tab"
            aria-selected={effectiveScope === "public"}
            className={effectiveScope === "public" ? "active" : ""}
            onClick={() => setScope("public")}
          >
            公开状态页卡片（{publicServers.length}）
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={effectiveScope === "all"}
            className={effectiveScope === "all" ? "active" : ""}
            onClick={() => setScope("all")}
          >
            全部服务器（{activeServers.length}）
          </button>
        </div>
      )}

      {orderedServers.length === 0 ? (
        <p className="hint serverOrderEmpty">
          暂无可排序的服务器。请先创建服务器，或在服务器编辑页勾选「公开展示」。
        </p>
      ) : (
        <ol className="serverOrderList" aria-label="服务器卡片排序列表">
          {orderedServers.map((srv, idx) => {
            const displayName = srv.publicName?.trim() || srv.name;
            const showInternal = Boolean(srv.publicName?.trim() && srv.publicName.trim() !== srv.name);
            const flag = countryFlag(srv.country);
            const isDragging = draggingId === srv.id;
            const isDropBefore = dropTarget?.id === srv.id && dropTarget.position === "before";
            const isDropAfter = dropTarget?.id === srv.id && dropTarget.position === "after";
            const rowClass = [
              "serverOrderRow",
              isDragging ? "is-dragging" : "",
              isDropBefore ? "is-drop-before" : "",
              isDropAfter ? "is-drop-after" : "",
            ]
              .filter(Boolean)
              .join(" ");

            return (
              <li
                key={srv.id}
                className={rowClass}
                draggable={orderedServers.length > 1}
                data-server-id={srv.id}
                onDragStart={(e) => handleDragStart(srv.id, e)}
                onDragOver={(e) => handleDragOver(srv.id, e)}
                onDrop={(e) => handleDrop(srv.id, e)}
                onDragEnd={handleDragEnd}
              >
                <span className="serverOrderHandle" title="按住拖拽调整顺序">
                  <GripIcon />
                </span>
                <span className="serverOrderIndex">{idx + 1}</span>
                <span
                  className={`serverOrderDot ${srv.status === "online" ? "is-online" : ""}`}
                  title={srv.status === "online" ? "在线" : "离线"}
                  aria-hidden="true"
                />
                {flag && (
                  <span className="serverOrderFlag" aria-hidden="true">
                    {flag}
                  </span>
                )}
                <div className="serverOrderNameWrap">
                  <strong className="serverOrderName" title={displayName}>
                    {displayName}
                  </strong>
                  {showInternal && (
                    <span className="serverOrderSub" title={`内部名称：${srv.name}`}>
                      {srv.name}
                    </span>
                  )}
                </div>
                <div className="serverOrderTags">
                  {srv.group?.trim() && <span className="serverOrderTag">{srv.group.trim()}</span>}
                  {!srv.publicVisible && (
                    <span className="serverOrderTag is-hidden">未公开</span>
                  )}
                </div>
                <div className="serverOrderMoveBtns">
                  <button
                    type="button"
                    className="ghost serverOrderMoveBtn"
                    aria-label={`将 ${displayName} 上移`}
                    title="上移"
                    disabled={idx === 0}
                    onClick={(e) => {
                      e.stopPropagation();
                      moveBy(idx, -1);
                    }}
                  >
                    ↑
                  </button>
                  <button
                    type="button"
                    className="ghost serverOrderMoveBtn"
                    aria-label={`将 ${displayName} 下移`}
                    title="下移"
                    disabled={idx === orderedServers.length - 1}
                    onClick={(e) => {
                      e.stopPropagation();
                      moveBy(idx, 1);
                    }}
                  >
                    ↓
                  </button>
                </div>
              </li>
            );
          })}
        </ol>
      )}
    </div>
  );
}

export function ServerOrderModal({ onClose }: { onClose: () => void }) {
  const { setConfirmation } = useApp();
  return (
    <ModalShell
      title="调整卡片顺序"
      labelledBy="server-order-modal-title"
      dirty={false}
      onClose={onClose}
      onConfirm={setConfirmation}
    >
      <div className="serverOrderModalBody">
        <ServerOrderSorter />
      </div>
    </ModalShell>
  );
}
