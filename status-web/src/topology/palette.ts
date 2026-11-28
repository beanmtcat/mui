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
  nodeCore: "#ffffff",
  pillarOnline: "#38bdf8",
  pillarSelected: "#e0f2fe",
};

const LIGHT_PALETTE: TopologyPalette = {
  theme: "light",
  useAdditive: false,

  oceanStops: ["#cee0f4", "#e3eefa", "#cee0f4"],
  canvasOcean: "#e3eefa",
  oceanEmissive: "#dbe7f5",
  oceanSpecular: "#94a3b8",
  atmosphere: "#0284c7",
  grid: "rgba(15, 23, 42, 0.032)",
  equator: "rgba(2, 132, 199, 0.07)",

  dot: "rgba(124, 147, 181, 0.72)",
  dotRgb: [124, 147, 181],
  dotActive: "#0369a1",
  dotActiveRgb: [3, 105, 161],
  dotActiveGlowRgb: [3, 105, 161],

  rail: "rgba(3, 105, 161, 0.40)",
  railDim: "rgba(3, 105, 161, 0.10)",
  railRgb: [3, 105, 161],
  railDegraded: "rgba(180, 83, 9, 0.44)",
  railDegradedDim: "rgba(180, 83, 9, 0.10)",
  railDegradedRgb: [180, 83, 9],

  particleUp: "#0891b2",
  particleUpRgb: [8, 145, 178],
  particleDown: "#059669",
  particleDownRgb: [5, 150, 105],
  particleDegraded: "#d97706",
  particleDegradedRgb: [217, 119, 6],

  down: "#be123c",
  downBright: "#e11d48",
  downRgb: [225, 29, 72],

  nodeOnline: "#0891b2",
  nodeSelected: "#0c4a6e",
  nodeOffline: "#94a3b8",
  nodeCore: "#ffffff",
  pillarOnline: "#0891b2",
  pillarSelected: "#0c4a6e",
};

export function getTopologyPalette(theme: StatusTheme): TopologyPalette {
  return theme === "light" ? LIGHT_PALETTE : DARK_PALETTE;
}

/** Low subsea-cable arch altitude cap (approx 1/3 of ballistic arcs) */
export function cappedArcAltitude(angleRad: number): number {
  return Math.max(0.014, Math.min(0.12, angleRad * 0.08));
}

/** Per-direction particle count: 0 when idle, else clamp(round(4 + 26 * intensityDir), 0, 30) */
export function particleCountForDirection(bps: number, intensityDir: number): number {
  if (!Number.isFinite(bps) || bps <= 0) return 0;
  const clamped = Math.max(0, Math.min(1, intensityDir));
  return Math.max(0, Math.min(30, Math.round(4 + 26 * clamped)));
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
