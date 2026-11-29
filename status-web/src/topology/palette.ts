import type { StatusTheme } from "../theme";

export type RGBTuple = readonly [number, number, number];

export const PARTICLE_SPEED_PX_PER_SEC = 40;
export const LANE_OFFSET_CSS_PX = 2.5;
export const LANE_OFFSET_3D_WORLD = 0.45; // ~0.0045 * GLOBE_RADIUS (100)

export type TopologyPalette = {
  theme: StatusTheme;
  useAdditive: boolean;

  // Ocean & atmosphere
  oceanStops: readonly [string, string, string];
  canvasOcean: string;
  oceanEmissive: string;
  oceanSpecular: string;
  atmosphere: string;
  grid: string;
  equator: string;

  // Dot-matrix continents & near-field glow
  dot: string;
  dotRgb: RGBTuple;
  dot2d: string;
  dot2dRgb: RGBTuple;
  dotActive: string;
  dotActiveRgb: RGBTuple;
  dotActiveGlowRgb: RGBTuple;

  // Always-lit subsea optical fiber base rails
  rail: string;
  railDim: string;
  railRgb: RGBTuple;
  railDegraded: string;
  railDegradedDim: string;
  railDegradedRgb: RGBTuple;

  // Bidirectional particle lanes (outbound cyan, return emerald green, degraded amber)
  particleUp: string;
  particleUpRgb: RGBTuple;
  particleDown: string;
  particleDownRgb: RGBTuple;
  particleDegraded: string;
  particleDegradedRgb: RGBTuple;

  // Fault (solid dark-red rail with 12% center gap + static 6px // break mark, no particles/sweep)
  down: string;
  downBright: string;
  downRgb: RGBTuple;

  // Nodes & 3D light pillars
  nodeOnline: string;
  nodeSelected: string;
  nodeOffline: string;
  nodeCore: string;
  pillarOnline: string;
  pillarSelected: string;
};

const DARK_PALETTE: TopologyPalette = {
  theme: "dark",
  useAdditive: true,

  oceanStops: ["#050d1c", "#09172d", "#050d1c"],
  canvasOcean: "transparent",
  oceanEmissive: "#050f22",
  oceanSpecular: "#1e3a5f",
  atmosphere: "#38bdf8",
  grid: "rgba(56, 189, 248, 0.042)",
  equator: "rgba(56, 189, 248, 0.085)",

  dot: "rgba(125, 211, 252, 0.44)",
  dotRgb: [125, 211, 252],
  dot2d: "rgba(125, 211, 252, 0.44)",
  dot2dRgb: [125, 211, 252],
  dotActive: "#7dd3fc",
  dotActiveRgb: [125, 211, 252],
  dotActiveGlowRgb: [56, 189, 248],

  rail: "rgba(56, 189, 248, 0.40)",
  railDim: "rgba(56, 189, 248, 0.09)",
  railRgb: [56, 189, 248],
  railDegraded: "rgba(245, 158, 11, 0.44)",
  railDegradedDim: "rgba(245, 158, 11, 0.10)",
  railDegradedRgb: [245, 158, 11],

  particleUp: "#38bdf8",
  particleUpRgb: [56, 189, 248],
  particleDown: "#34d399",
  particleDownRgb: [52, 211, 153],
  particleDegraded: "#fbbf24",
  particleDegradedRgb: [251, 191, 36],

  down: "#e11d48",
  downBright: "#fb7185",
  downRgb: [244, 63, 94],

  nodeOnline: "#34d399",
  nodeSelected: "#38bdf8",
  nodeOffline: "#64748b",
  nodeCore: "#e0f2fe",
  pillarOnline: "#38bdf8",
  pillarSelected: "#38bdf8",
};

const LIGHT_PALETTE: TopologyPalette = {
  theme: "light",
  useAdditive: false,

  oceanStops: ["#d0d8e2", "#d3dbe5", "#d0d8e2"],
  canvasOcean: "#dde3eb",
  oceanEmissive: "#d3dbe5",
  oceanSpecular: "#000000",
  atmosphere: "#94a3b8",
  grid: "rgba(15, 23, 42, 0.055)",
  equator: "rgba(15, 23, 42, 0.085)",

  dot: "#7d8ca1",
  dotRgb: [125, 140, 161],
  dot2d: "#a3b1c2",
  dot2dRgb: [163, 177, 194],
  dotActive: "#0284c7",
  dotActiveRgb: [2, 132, 199],
  dotActiveGlowRgb: [2, 132, 199],

  rail: "rgba(2, 132, 199, 0.55)",
  railDim: "rgba(2, 132, 199, 0.14)",
  railRgb: [2, 132, 199],
  railDegraded: "rgba(217, 119, 6, 0.55)",
  railDegradedDim: "rgba(217, 119, 6, 0.14)",
  railDegradedRgb: [217, 119, 6],

  particleUp: "#0284c7",
  particleUpRgb: [2, 132, 199],
  particleDown: "#059669",
  particleDownRgb: [5, 150, 105],
  particleDegraded: "#d97706",
  particleDegradedRgb: [217, 119, 6],

  down: "#dc2626",
  downBright: "#ef4444",
  downRgb: [220, 38, 38],

  nodeOnline: "#0284c7",
  nodeSelected: "#0369a1",
  nodeOffline: "#a3adbb",
  nodeCore: "#ffffff",
  pillarOnline: "#0284c7",
  pillarSelected: "#0284c7",
};

export function getTopologyPalette(theme: StatusTheme): TopologyPalette {
  return theme === "light" ? LIGHT_PALETTE : DARK_PALETTE;
}

/** Low subsea-cable arch altitude cap (approx 1/3 of ballistic arcs) */
export function cappedArcAltitude(angleRad: number): number {
  return Math.max(0.014, Math.min(0.12, angleRad * 0.08));
}

// three-globe draws arcs as a cubic Bezier: endpoints on the surface, control points at the
// 1/4 and 3/4 great-circle points raised to 1.5 x altitude. For long arcs a low altitude makes
// that chord sag below the sphere ("arcs dive into the sea"), so every 3D arc altitude must be
// floored at the smallest value that keeps the whole curve above the surface.
const ARC_CP_ALT_FACTOR = 1.5;
const ARC_CLEARANCE = 0.012; // min mid-arc clearance, in globe radii (land dots sit at 0.006)
const safeAltCache = new Map<number, number>();

function bezierStaysAboveSurface(angleRad: number, alt: number): boolean {
  const h = angleRad / 2;
  const q = angleRad / 4;
  const c = 1 + alt * ARC_CP_ALT_FACTOR;
  // 2D cross-section through the sphere centre (the curve is planar and symmetric).
  const p0x = -Math.sin(h), p0y = Math.cos(h);
  const p1x = -c * Math.sin(q), p1y = c * Math.cos(q);
  const p2x = c * Math.sin(q), p2y = c * Math.cos(q);
  const p3x = Math.sin(h), p3y = Math.cos(h);
  for (let i = 1; i < 48; i++) {
    const t = i / 48;
    const u = 1 - t;
    const b0 = u * u * u, b1 = 3 * u * u * t, b2 = 3 * u * t * t, b3 = t * t * t;
    const x = b0 * p0x + b1 * p1x + b2 * p2x + b3 * p3x;
    const y = b0 * p0y + b1 * p1y + b2 * p2y + b3 * p3y;
    if (Math.hypot(x, y) - 1 < ARC_CLEARANCE * Math.sin(Math.PI * t)) return false;
  }
  return true;
}

/** Smallest arc altitude whose Bezier never dips below the globe surface for this great-circle angle. */
export function minSafeArcAltitude(angleRad: number): number {
  const key = Math.round(angleRad * 1000);
  const cached = safeAltCache.get(key);
  if (cached !== undefined) return cached;
  let lo = 0;
  let hi = 2;
  for (let i = 0; i < 30; i++) {
    const mid = (lo + hi) / 2;
    if (bezierStaysAboveSurface(angleRad, mid)) hi = mid;
    else lo = mid;
  }
  safeAltCache.set(key, hi);
  return hi;
}

/** Final 3D arc altitude: low cable-style arch, never below the surface, fanned by bundle scale (>= 1). */
export function arcAltitudeFor(angleRad: number, archScale: number): number {
  return Math.max(cappedArcAltitude(angleRad), minSafeArcAltitude(angleRad)) * Math.max(1, archScale);
}

/** Per-direction particle count: 0 when idle, else clamp(round(2 + 10 * intensityDir), 0, 12) */
export function particleCountForDirection(bps: number, intensityDir: number): number {
  if (!Number.isFinite(bps) || bps <= 0) return 0;
  const clamped = Math.max(0, Math.min(1, intensityDir));
  return Math.max(0, Math.min(12, Math.round(2 + 10 * clamped)));
}

// Bundle spread fans upward only: lowering an arc below its base height would push long 3D arcs under the surface.
const ARCH_SPREAD_SEQ = [1, 1.16, 1.32, 1.48, 1.64, 1.8, 1.96];

function endpointDegDist(lat1: number, lng1: number, lat2: number, lng2: number): number {
  let dLng = Math.abs(lng1 - lng2);
  if (dLng > 180) dLng = 360 - dLng;
  return Math.hypot(lat1 - lat2, dLng);
}

/**
 * Group arcs whose endpoints fall within 3 deg of each other, sort each bundle by flowBps
 * descending, and assign arch height multipliers [1, 1.16, 1.32, ...] to spread them cleanly.
 */
export function computeArcArchScales<
  T extends { id: string; startLat: number; startLng: number; endLat: number; endLng: number; flowBps: number },
>(arcs: T[]): number[] {
  const n = arcs.length;
  const scales = new Array<number>(n).fill(1);
  if (n <= 1) return scales;

  const parent = Array.from({ length: n }, (_, i) => i);
  const find = (x: number): number => {
    while (parent[x] !== x) {
      parent[x] = parent[parent[x]];
      x = parent[x];
    }
    return x;
  };
  const unite = (a: number, b: number) => {
    const ra = find(a);
    const rb = find(b);
    if (ra !== rb) parent[ra] = rb;
  };

  for (let i = 0; i < n; i++) {
    const a = arcs[i];
    for (let j = i + 1; j < n; j++) {
      const b = arcs[j];
      const sameDir =
        endpointDegDist(a.startLat, a.startLng, b.startLat, b.startLng) <= 3 &&
        endpointDegDist(a.endLat, a.endLng, b.endLat, b.endLng) <= 3;
      const revDir =
        !sameDir &&
        endpointDegDist(a.startLat, a.startLng, b.endLat, b.endLng) <= 3 &&
        endpointDegDist(a.endLat, a.endLng, b.startLat, b.startLng) <= 3;
      if (sameDir || revDir) {
        unite(i, j);
      }
    }
  }

  const bundles = new Map<number, number[]>();
  for (let i = 0; i < n; i++) {
    const root = find(i);
    const list = bundles.get(root);
    if (list) list.push(i);
    else bundles.set(root, [i]);
  }

  for (const indices of bundles.values()) {
    if (indices.length <= 1) continue;
    indices.sort((ia, ib) => {
      const diff = arcs[ib].flowBps - arcs[ia].flowBps;
      return diff !== 0 ? diff : arcs[ia].id.localeCompare(arcs[ib].id);
    });
    for (let rank = 0; rank < indices.length; rank++) {
      const mult = rank < ARCH_SPREAD_SEQ.length ? ARCH_SPREAD_SEQ[rank] : 1 + rank * 0.16;
      scales[indices[rank]] = mult;
    }
  }

  return scales;
}

/** Gentle fiber internal light sweep period (4.0s .. 6.0s), staggered per arc */
export function fiberSweepPeriodSec(seed: number): number {
  return 4.0 + (seed % 1) * 2.0;
}

/** Stable deterministic [0, 1) phase seed from arc id */
export function arcPhaseSeed(id: string): number {
  let hash = 0;
  for (let i = 0; i < id.length; i++) {
    hash = (hash * 31 + id.charCodeAt(i)) % 10000;
  }
  return hash / 10000;
}

export function prefersReducedMotion(): boolean {
  return (
    typeof window !== "undefined" &&
    Boolean(window.matchMedia?.("(prefers-reduced-motion: reduce)").matches)
  );
}
