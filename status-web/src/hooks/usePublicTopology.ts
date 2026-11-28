import { useCallback, useEffect, useState } from "react";
import type { PublicTopologyResponse } from "../topology/types";

export function usePublicTopology(enabled: boolean) {
  const [topology, setTopology] = useState<PublicTopologyResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [lastFetchedAt, setLastFetchedAt] = useState<number | null>(null);
  const [fetchSeq, setFetchSeq] = useState(0);

  const fetchTopology = useCallback(async () => {
    if (!enabled) return;
    try {
      const res = await fetch("/api/public/topology", {
        method: "GET",
        credentials: "omit",
        headers: { Accept: "application/json" },
      });
      if (res.status === 404) {
        setTopology(null);
        return;
      }
      if (!res.ok) return;
      const next = (await res.json()) as PublicTopologyResponse;
      setTopology(next);
      setLastFetchedAt(Date.now());
      setFetchSeq((n) => n + 1);
    } catch {
      // Keep last known snapshot on transient network error
    } finally {
      setLoading(false);
    }
  }, [enabled]);

  useEffect(() => {
    if (!enabled) {
      setLoading(false);
      return;
    }
    setLoading(true);
    void fetchTopology();
    const id = window.setInterval(() => {
      if (document.visibilityState === "visible") {
        void fetchTopology();
      }
    }, 5000);
    const onVisibility = () => {
      if (document.visibilityState === "visible") {
        void fetchTopology();
      }
    };
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      window.clearInterval(id);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [enabled, fetchTopology]);

  return { topology, loading, lastFetchedAt, fetchSeq };
}
