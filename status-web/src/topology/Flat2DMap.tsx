import {
  forwardRef,
  useCallback,
  useEffect,
  useImperativeHandle,
  useMemo,
  useRef,
  useState,
} from "react";
import { geoEquirectangular, geoInterpolate, geoPath } from "d3-geo";
import type { StatusTheme } from "../theme";
import { ArcChannelCard } from "./arcCard";
import type { LocationCluster, Point } from "./geo";
import type { FitPointsOptions, GeoPoint, TopologyMapHandle } from "./Globe3DCanvas";
import { worldFeatures } from "./landDots";
import {
  arcPhaseSeed,
  fiberSweepPeriodSec,
  getTopologyPalette,
  LANE_OFFSET_CSS_PX,
  PARTICLE_SPEED_PX_PER_SEC,
  particleCountForDirection,
  prefersReducedMotion,
  type RGBTuple,
} from "./palette";
import { formatSpeedBps, type ResolvedTopologyArc } from "./types";

const FLAT_LON = 150; // Pacific-centered flat map matching MUI admin Globe.tsx
const MIN_ZOOM = 1;
const MAX_ZOOM = 6;
const DEG = Math.PI / 180;
const TAU = Math.PI * 2;
const ARC_SAMPLES = 64;
const SWEEP_HALF_WIDTH = 0.06; // 12% total band width
const SWEEP_SUBSEGMENTS = 8;
const BAKE_OVERSCAN_PX = 160;

const worldFeatureCollection = {
  type: "FeatureCollection" as const,
  features: worldFeatures,
};

type Flat2DMapProps = {
  clusters: LocationCluster[];
  arcs: ResolvedTopologyArc[];
  selectedServerId: string;
  pinnedArcId: string;
  showLatency: boolean;
  theme: StatusTheme;
  suppressFloatingPinCard?: boolean;
  onSelectCluster: (cluster: LocationCluster) => void;
  onPinArc: (arcId: string) => void;
  onClearPinnedArc: () => void;
  onClearSelection: () => void;
};

type HoverTipState =
  | {
      kind: "arc";
      x: number;
      y: number;
      arc: ResolvedTopologyArc;
    }
  | {
      kind: "node";
      x: number;
      y: number;
      line1: string;
      line2: string;
    }
  | null;

type RectBox = { x: number; y: number; w: number; h: number };

type SampledArc2D = {
  arc: ResolvedTopologyArc;
  pts: [number, number][];
  normals: [number, number][];
  cumLen: Float32Array;
  arcLenPx: number;
  midPt: [number, number];
  hitPathD: string;
  upCount: number;
  downCount: number;
  sweepPeriodSec: number;
  seed: number;
};

type ProjectedNodeRef = {
  key: string;
  x: number;
  y: number;
  isOnline: boolean;
  isSelected: boolean;
  isDimmed: boolean;
  seed: number;
};

type BakedLandCache = {
  canvas: HTMLCanvasElement;
  width: number;
  height: number;
  overscan: number;
  originX: number;
  originY: number;
  zoom: number;
  theme: StatusTheme;
};

function wrapLon(lon: number): number {
  return ((((lon + 180) % 360) + 360) % 360) - 180;
}

function clampLat(lat: number): number {
  return Math.max(-75, Math.min(75, lat));
}

function greatCircleAngleRad(aLat: number, aLng: number, bLat: number, bLng: number): number {
  const lat1 = aLat * DEG;
  const lat2 = bLat * DEG;
  const dLat = (bLat - aLat) * DEG;
  const dLng = (bLng - aLng) * DEG;
  const s1 = Math.sin(dLat / 2);
  const s2 = Math.sin(dLng / 2);
  const h = Math.min(1, s1 * s1 + Math.cos(lat1) * Math.cos(lat2) * s2 * s2);
  return 2 * Math.asin(Math.sqrt(h));
}

function estimateLabelWidth(text: string): number {
  let width = 18;
  for (const ch of text) {
    const code = ch.codePointAt(0) || 0;
    width += code > 0x024f ? 11 : 6.6;
  }
  return Math.ceil(width);
}

function lerpRgb(a: RGBTuple, b: RGBTuple, t: number): [number, number, number] {
  return [
    Math.round(a[0] + (b[0] - a[0]) * t),
    Math.round(a[1] + (b[1] - a[1]) * t),
    Math.round(a[2] + (b[2] - a[2]) * t),
  ];
}

function samplePolyline(pts: [number, number][], frac: number): [number, number] {
  const n = pts.length - 1;
  if (n <= 0) return pts[0] || [0, 0];
  const clamped = Math.max(0, Math.min(1, frac));
  const f = clamped * n;
  const i = Math.min(n - 1, Math.floor(f));
  const localT = f - i;
  const p0 = pts[i];
  const p1 = pts[i + 1];
  return [p0[0] + (p1[0] - p0[0]) * localT, p0[1] + (p1[1] - p0[1]) * localT];
}

/** Sample polyline by true arc-length fraction [0..1] + interpolated lateral unit normal */
function samplePolylineByDistance(
  pts: [number, number][],
  normals: [number, number][],
  cumLen: Float32Array,
  arcLenPx: number,
  frac: number,
  out: [number, number, number, number],
) {
  const n = pts.length - 1;
  if (n <= 0 || arcLenPx <= 0.001) {
    const p = pts[0] || [0, 0];
    const nm = normals[0] || [0, -1];
    out[0] = p[0];
    out[1] = p[1];
    out[2] = nm[0];
    out[3] = nm[1];
    return;
  }
  const target = Math.max(0, Math.min(1, frac)) * arcLenPx;
  let lo = 0;
  let hi = n;
  while (lo + 1 < hi) {
    const mid = (lo + hi) >> 1;
    if (cumLen[mid] <= target) lo = mid;
    else hi = mid;
  }
  const segLen = cumLen[lo + 1] - cumLen[lo];
  const localT = segLen > 1e-4 ? (target - cumLen[lo]) / segLen : 0;
  const p0 = pts[lo];
  const p1 = pts[lo + 1];
  const n0 = normals[lo];
  const n1 = normals[lo + 1];
  out[0] = p0[0] + (p1[0] - p0[0]) * localT;
  out[1] = p0[1] + (p1[1] - p0[1]) * localT;
  const nx = n0[0] + (n1[0] - n0[0]) * localT;
  const ny = n0[1] + (n1[1] - n0[1]) * localT;
  const nLen = Math.hypot(nx, ny) || 1;
  out[2] = nx / nLen;
  out[3] = ny / nLen;
}

function boxesOverlap(a: RectBox, b: RectBox, pad = 3): boolean {
  return !(
    a.x + a.w < b.x - pad ||
    a.x > b.x + b.w + pad ||
    a.y + a.h < b.y - pad ||
    a.y > b.y + b.h + pad
  );
}

function createDotSprite(color: string): HTMLCanvasElement {
  const s = 16;
  const c = document.createElement("canvas");
  c.width = s;
  c.height = s;
  const ctx = c.getContext("2d");
  if (ctx) {
    ctx.fillStyle = color;
    ctx.beginPath();
    ctx.arc(s / 2, s / 2, s * 0.42, 0, TAU);
    ctx.fill();
  }
  return c;
}

/** Crisp solid circle sprite with ~1px soft outer feather (no glow halo, no tail) */
function createParticleSprite(rgb: RGBTuple): HTMLCanvasElement {
  const s = 16;
  const cx = s / 2;
  const c = document.createElement("canvas");
  c.width = s;
  c.height = s;
  const ctx = c.getContext("2d");
  if (ctx) {
    const [r, g, b] = rgb;
    const grad = ctx.createRadialGradient(cx, cx, 0, cx, cx, cx);
    grad.addColorStop(0, `rgba(${r}, ${g}, ${b}, 1)`);
    grad.addColorStop(0.62, `rgba(${r}, ${g}, ${b}, 0.96)`);
    grad.addColorStop(0.86, `rgba(${r}, ${g}, ${b}, 0.35)`);
    grad.addColorStop(1, `rgba(${r}, ${g}, ${b}, 0)`);
    ctx.fillStyle = grad;
    ctx.beginPath();
    ctx.arc(cx, cx, cx, 0, TAU);
    ctx.fill();
  }
  return c;
}

/** Soft radial halo sprite for 2.4s online node breathing (avoids per-frame createRadialGradient) */
function createNodeHaloSprite(rgb: RGBTuple): HTMLCanvasElement {
  const s = 48;
  const cx = s / 2;
  const c = document.createElement("canvas");
  c.width = s;
  c.height = s;
  const ctx = c.getContext("2d");
  if (ctx) {
    const [r, g, b] = rgb;
    const grad = ctx.createRadialGradient(cx, cx, 2, cx, cx, cx);
    grad.addColorStop(0, `rgba(${r}, ${g}, ${b}, 1)`);
    grad.addColorStop(0.55, `rgba(${r}, ${g}, ${b}, 0.35)`);
    grad.addColorStop(1, `rgba(${r}, ${g}, ${b}, 0)`);
    ctx.fillStyle = grad;
    ctx.beginPath();
    ctx.arc(cx, cx, cx, 0, TAU);
    ctx.fill();
  }
  return c;
}

type ThemeSpriteCache = {
  baseSprite: HTMLCanvasElement;
  tierSprites: [HTMLCanvasElement, HTMLCanvasElement, HTMLCanvasElement];
  particleUp: HTMLCanvasElement;
  particleDown: HTMLCanvasElement;
  particleDegraded: HTMLCanvasElement;
  nodeHalo: HTMLCanvasElement;
};

const themeSpriteCacheMap = new Map<StatusTheme, ThemeSpriteCache>();

function getThemeSprites(theme: StatusTheme): ThemeSpriteCache {
  const existing = themeSpriteCacheMap.get(theme);
  if (existing) return existing;

  const pal = getTopologyPalette(theme);
  const isLight = theme === "light";
  const baseSprite = createDotSprite(pal.dot2d);
  const tierAlphas = isLight ? [0.88, 0.94, 1.0] : [0.68, 0.85, 0.98];
  const tierMixes = [0.35, 0.7, 1.0];
  const tierSprites = tierMixes.map((mix, idx) => {
    const [r, g, b] = lerpRgb(pal.dot2dRgb, pal.dotActiveRgb, mix);
    return createDotSprite(`rgba(${r}, ${g}, ${b}, ${tierAlphas[idx]})`);
  }) as [HTMLCanvasElement, HTMLCanvasElement, HTMLCanvasElement];

  const entry: ThemeSpriteCache = {
    baseSprite,
    tierSprites,
    particleUp: createParticleSprite(pal.particleUpRgb),
    particleDown: createParticleSprite(pal.particleDownRgb),
    particleDegraded: createParticleSprite(pal.particleDegradedRgb),
    nodeHalo: createNodeHaloSprite(pal.dotActiveGlowRgb),
  };
  themeSpriteCacheMap.set(theme, entry);
  return entry;
}

export const Flat2DMap = forwardRef<TopologyMapHandle, Flat2DMapProps>(function Flat2DMap(
  {
    clusters,
    arcs,
    selectedServerId,
    pinnedArcId,
    showLatency,
    theme,
    suppressFloatingPinCard = false,
    onSelectCluster,
    onPinArc,
    onClearPinnedArc,
    onClearSelection,
  },
  ref,
) {
  const wrapRef = useRef<HTMLDivElement | null>(null);
  const landCanvasRef = useRef<HTMLCanvasElement | null>(null);
  const flowCanvasRef = useRef<HTMLCanvasElement | null>(null);
  const svgRef = useRef<SVGSVGElement | null>(null);

  // Offscreen reusable buffers for screen-space regular grid dot-matrix
  const maskCanvasRef = useRef<HTMLCanvasElement | null>(null);
  const bakedLandRef = useRef<BakedLandCache | null>(null);
  const interactingRef = useRef(false);
  const wheelSettleTimerRef = useRef<number | null>(null);
  const hoveredArcIdRef = useRef("");

  const [size, setSize] = useState({ width: 960, height: 560 });
  const [zoom, setZoom] = useState(1.08);
  const [center, setCenter] = useState<Point>([0, 16]); // relative to FLAT_LON
  const [hoverTip, setHoverTip] = useState<HoverTipState>(null);
  const [obstacles, setObstacles] = useState<RectBox[]>([]);
  const [bakeEpoch, setBakeEpoch] = useState(0);

  const reducedMotion = useMemo(() => prefersReducedMotion(), []);
  const palette = useMemo(() => getTopologyPalette(theme), [theme]);

  const viewRef = useRef({ zoom, center, size });
  viewRef.current = { zoom, center, size };

  const dragRef = useRef<{
    pointerId: number;
    startX: number;
    startY: number;
    startCenter: Point;
    moved: boolean;
    pendingCenter: Point | null;
    rafId: number;
  } | null>(null);

  // Per-arc continuous phase accumulators so zooming changes pace smoothly with zero jump
  const lanePhaseRef = useRef<Map<string, number>>(new Map());
  const clockRef = useRef({ elapsedMs: 0, lastTs: 0 });

  // Measure container size
  useEffect(() => {
    const el = wrapRef.current;
    if (!el) return;
    const sync = (w: number, h: number) => {
      if (w <= 0 || h <= 0) return;
      setSize((prev) =>
        prev.width === Math.round(w) && prev.height === Math.round(h)
          ? prev
          : { width: Math.round(w), height: Math.round(h) },
      );
    };
    sync(el.clientWidth, el.clientHeight);
    const observer = new ResizeObserver((entries) => {
      const box = entries[0]?.contentRect;
      if (box) sync(box.width, box.height);
    });
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  // Measure HUD overlays as obstacles (desktop + mobile)
  useEffect(() => {
    const measure = () => {
      const host = wrapRef.current;
      const viewport = host?.parentElement;
      if (!host || !viewport) return;
      const hostRect = host.getBoundingClientRect();
      const boxes: RectBox[] = [];
      for (const sel of [
        ".topoDetailCard",
        ".topoLegendTop",
        ".topoTickerCard",
        ".topoZoomBar",
        ".topoMobileDrawer",
        ".topoMobileControls",
        ".topoLegendToggleBtn",
        ".topoLegendPopover",
      ]) {
        const node = viewport.querySelector(sel);
        if (!node) continue;
        const r = node.getBoundingClientRect();
        if (r.width <= 0 || r.height <= 0) continue;
        boxes.push({
          x: r.left - hostRect.left - 6,
          y: r.top - hostRect.top - 6,
          w: r.width + 12,
          h: r.height + 12,
        });
      }
      setObstacles(boxes);
    };
    measure();
    const raf = window.requestAnimationFrame(measure);
    return () => window.cancelAnimationFrame(raf);
  }, [selectedServerId, pinnedArcId, size]);

  const baseScale = useMemo(() => Math.min(size.width / (2 * Math.PI), size.height / Math.PI) * 1.04, [size]);

  const clampCenter = useCallback(
    (nextCenter: Point, nextZoom: number): Point => {
      const scale = baseScale * nextZoom;
      const halfSpanLon = Math.min(180, size.width / 2 / (scale * DEG));
      const maxLon = Math.max(0, 180 - halfSpanLon);
      const halfSpanLat = Math.min(85, size.height / 2 / (scale * DEG));
      // Allow vertical headroom on narrow screens so mobile safe-viewport fitPoints can place points above bottom drawer
      const maxLat = Math.max(size.width < 780 ? 50 : 0, 82 - halfSpanLat);
      return [
        Math.max(-maxLon, Math.min(maxLon, nextCenter[0])),
        Math.max(-maxLat, Math.min(maxLat, nextCenter[1])),
      ];
    },
    [baseScale, size],
  );

  const triggerRebake = useCallback(() => {
    interactingRef.current = false;
    setBakeEpoch((n) => n + 1);
  }, []);

  useImperativeHandle(ref, () => ({
    zoomIn() {
      setZoom((z) => {
        const next = Math.min(MAX_ZOOM, z * 1.32);
        setCenter((c) => clampCenter(c, next));
        return next;
      });
      triggerRebake();
    },
    zoomOut() {
      setZoom((z) => {
        const next = Math.max(MIN_ZOOM, z / 1.32);
        setCenter((c) => clampCenter(c, next));
        return next;
      });
      triggerRebake();
    },
    resetView() {
      setZoom(1.08);
      setCenter([0, 16]);
      triggerRebake();
    },
    flyTo(lat: number, lng: number) {
      const nextZoom = Math.max(viewRef.current.zoom, 1.8);
      const relLon = wrapLon(lng - FLAT_LON);
      setZoom(nextZoom);
      setCenter(clampCenter([relLon, clampLat(lat)], nextZoom));
      triggerRebake();
    },
    fitPoints(points: GeoPoint[], opts?: FitPointsOptions) {
      if (points.length === 0) return;
      const curSize = viewRef.current.size;
      const isMobileView = curSize.width < 780;
      const drawerOpen = Boolean(opts?.drawerOpen);

      const relLons = points.map((p) => wrapLon(p.lng - FLAT_LON));
      const lats = points.map((p) => clampLat(p.lat));
      const minLon = Math.min(...relLons);
      const maxLon = Math.max(...relLons);
      const minLat = Math.min(...lats);
      const maxLat = Math.max(...lats);

      let padLeft = Math.min(72, curSize.width * 0.08);
      let padRight = curSize.width >= 900 ? 410 : 32;
      let padTop = 76;
      let padBottom = curSize.height >= 560 ? 156 : 56;
      if (isMobileView) {
        padLeft = 22;
        padRight = 22;
        padTop = 52;
        if (drawerOpen) {
          const ratio = Math.min(0.7, Math.max(0.2, opts?.drawerRatio ?? 0.6));
          const drawerEl = wrapRef.current?.parentElement?.querySelector(".topoMobileDrawer") as HTMLElement | null;
          const measuredH = drawerEl && drawerEl.offsetHeight > 40 ? drawerEl.offsetHeight : 0;
          const targetH = Math.round(curSize.height * ratio);
          const reservedH = measuredH > 0 ? Math.min(targetH, measuredH) : targetH;
          padBottom = reservedH + 12;
        } else {
          padBottom = 42;
        }
      }
      const usableW = Math.max(120, curSize.width - padLeft - padRight);
      const usableH = Math.max(100, curSize.height - padTop - padBottom);

      const dLon = Math.max(12, maxLon - minLon);
      const dLat = Math.max(10, maxLat - minLat);
      const zLon = usableW / (baseScale * dLon * DEG);
      const zLat = usableH / (baseScale * dLat * DEG);
      const nextZoom = Math.max(MIN_ZOOM, Math.min(3.4, Math.min(zLon, zLat) * 0.86));

      const safeCenterX = padLeft + usableW / 2;
      const safeCenterY = padTop + usableH / 2;
      const scale = baseScale * nextZoom;
      const degPerPx = 180 / (Math.PI * scale);
      const offsetLon = (curSize.width / 2 - safeCenterX) * degPerPx;
      const offsetLat = (safeCenterY - curSize.height / 2) * degPerPx;

      const boxMidLon = (minLon + maxLon) / 2;
      const boxMidLat = (minLat + maxLat) / 2;
      setZoom(nextZoom);
      setCenter(clampCenter([boxMidLon + offsetLon, clampLat(boxMidLat + offsetLat)], nextZoom));
      triggerRebake();
    },
  }));

  // Wheel zoom listener (blits cached bitmap during wheel, re-bakes grid 140ms after settle)
  useEffect(() => {
    const svg = svgRef.current;
    if (!svg) return;
    const onWheel = (event: WheelEvent) => {
      event.preventDefault();
      let dy = event.deltaY;
      if (event.deltaMode === 1) dy *= 16;
      else if (event.deltaMode === 2) dy *= 100;
      const sensitivity = event.ctrlKey ? 0.012 : 0.0025;
      const factor = Math.min(1.25, Math.max(0.8, Math.exp(-dy * sensitivity)));
      interactingRef.current = true;
      setZoom((prev) => {
        const next = Math.max(MIN_ZOOM, Math.min(MAX_ZOOM, prev * factor));
        setCenter((c) => clampCenter(c, next));
        return next;
      });
      if (wheelSettleTimerRef.current !== null) {
        window.clearTimeout(wheelSettleTimerRef.current);
      }
      wheelSettleTimerRef.current = window.setTimeout(() => {
        wheelSettleTimerRef.current = null;
        if (dragRef.current) return;
        interactingRef.current = false;
        setBakeEpoch((n) => n + 1);
      }, 140);
    };
    svg.addEventListener("wheel", onWheel, { passive: false });
    return () => {
      svg.removeEventListener("wheel", onWheel);
      if (wheelSettleTimerRef.current !== null) {
        window.clearTimeout(wheelSettleTimerRef.current);
        wheelSettleTimerRef.current = null;
      }
    };
  }, [clampCenter]);

  const projParams = useMemo(() => {
    const scale = baseScale * zoom;
    const pxPerDeg = scale * DEG;
    const originX = size.width / 2 - center[0] * pxPerDeg;
    const originY = size.height / 2 + center[1] * pxPerDeg;
    return { scale, pxPerDeg, originX, originY };
  }, [baseScale, zoom, size, center]);

  // Near-field glow hubs
  const glowHubs = useMemo(() => {
    return clusters
      .filter((c) => c.onlineCount > 0)
      .map((c) => {
        const trafficNorm = Math.min(1, Math.log10(1 + c.totalBps / 1e5) / 3.2);
        const isSel = Boolean(selectedServerId && c.items.some((s) => s.id === selectedServerId));
        const radiusDeg = 6.0 + trafficNorm * 4.5 + (isSel ? 2.5 : 0);
        const relLon = wrapLon(c.lon - FLAT_LON);
        const cosLat = Math.max(0.28, Math.cos(c.lat * DEG));
        return {
          relLon,
          lat: c.lat,
          cosLat,
          radiusDeg,
          radiusSq: radiusDeg * radiusDeg,
          boost: isSel ? 1.15 : 0.92,
        };
      });
  }, [clusters, selectedServerId]);

  // Bake screen-space regular grid dot-matrix into offscreen canvas (never mid-drag/wheel)
  const bakeScreenSpaceLand = useCallback(() => {
    const { scale, pxPerDeg, originX, originY } = projParams;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const overscan = BAKE_OVERSCAN_PX;
    const bakeCssW = Math.max(1, size.width + overscan * 2);
    const bakeCssH = Math.max(1, size.height + overscan * 2);

    let maskCanvas = maskCanvasRef.current;
    if (!maskCanvas) {
      maskCanvas = document.createElement("canvas");
      maskCanvasRef.current = maskCanvas;
    }
    if (maskCanvas.width !== bakeCssW || maskCanvas.height !== bakeCssH) {
      maskCanvas.width = bakeCssW;
      maskCanvas.height = bakeCssH;
    }
    const maskCtx = maskCanvas.getContext("2d", { willReadFrequently: true });
    if (!maskCtx) return null;
    maskCtx.clearRect(0, 0, bakeCssW, bakeCssH);
    const projection = geoEquirectangular()
      .rotate([-FLAT_LON, 0])
      .scale(scale)
      .translate([originX + overscan, originY + overscan]);
    const path = geoPath(projection, maskCtx);
    maskCtx.fillStyle = "#000000";
    maskCtx.beginPath();
    path(worldFeatureCollection as never);
    maskCtx.fill();

    const maskData = maskCtx.getImageData(0, 0, bakeCssW, bakeCssH).data;

    let bakedCanvas = bakedLandRef.current?.canvas;
    if (!bakedCanvas) {
      bakedCanvas = document.createElement("canvas");
    }
    const bakePxW = Math.round(bakeCssW * dpr);
    const bakePxH = Math.round(bakeCssH * dpr);
    if (bakedCanvas.width !== bakePxW || bakedCanvas.height !== bakePxH) {
      bakedCanvas.width = bakePxW;
      bakedCanvas.height = bakePxH;
    }
    const ctx = bakedCanvas.getContext("2d");
    if (!ctx) return null;

    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, bakeCssW, bakeCssH);

    const [gr, gg, gb] = palette.dotActiveGlowRgb;
    if (theme === "dark") {
      for (const s of glowHubs) {
        const gx = originX + overscan + s.relLon * pxPerDeg;
        const gy = originY + overscan - s.lat * pxPerDeg;
        const radiusPx = s.radiusDeg * pxPerDeg;
        if (gx + radiusPx < 0 || gx - radiusPx > bakeCssW || gy + radiusPx < 0 || gy - radiusPx > bakeCssH) {
          continue;
        }
        const grad = ctx.createRadialGradient(gx, gy, 0, gx, gy, radiusPx);
        const peakA = 0.16 * s.boost;
        grad.addColorStop(0, `rgba(${gr}, ${gg}, ${gb}, ${peakA.toFixed(3)})`);
        grad.addColorStop(0.55, `rgba(${gr}, ${gg}, ${gb}, ${(peakA * 0.35).toFixed(3)})`);
        grad.addColorStop(1, `rgba(${gr}, ${gg}, ${gb}, 0)`);
        ctx.fillStyle = grad;
        ctx.beginPath();
        ctx.arc(gx, gy, radiusPx, 0, TAU);
        ctx.fill();
      }
    }

    const sprites = getThemeSprites(theme);
    const stepCss = Math.max(5.5, Math.min(7.8, 6.0 + (zoom - 1) * 0.45));
    const dotR = Math.max(1.1, Math.min(1.4, 1.16 + (zoom - 1) * 0.08));
    const baseDiam = dotR / 0.42;
    const baseHalf = baseDiam / 2;
    const tierScales = [1.06, 1.14, 1.22];
    const invPxPerDeg = 1 / pxPerDeg;
    const bakeOriginX = originX + overscan;
    const bakeOriginY = originY + overscan;

    for (let y = stepCss * 0.5; y < bakeCssH; y += stepCss) {
      const py = Math.min(bakeCssH - 1, Math.round(y));
      const rowOffset = py * bakeCssW;
      const lat = (bakeOriginY - y) * invPxPerDeg;

      for (let x = stepCss * 0.5; x < bakeCssW; x += stepCss) {
        const px = Math.min(bakeCssW - 1, Math.round(x));
        if (maskData[(rowOffset + px) * 4 + 3] <= 64) continue;

        let influence = 0;
        if (glowHubs.length > 0) {
          const relLon = (x - bakeOriginX) * invPxPerDeg;
          for (let j = 0; j < glowHubs.length; j++) {
            const s = glowHubs[j];
            const dLat = lat - s.lat;
            if (dLat > s.radiusDeg || dLat < -s.radiusDeg) continue;
            const dLon = (relLon - s.relLon) * s.cosLat;
            if (dLon > s.radiusDeg || dLon < -s.radiusDeg) continue;
            const dSq = dLat * dLat + dLon * dLon;
            if (dSq < s.radiusSq) {
              const val = (1 - Math.sqrt(dSq) / s.radiusDeg) * s.boost;
              if (val > influence) influence = val;
            }
          }
        }

        if (influence <= 0.05) {
          ctx.drawImage(sprites.baseSprite, x - baseHalf, y - baseHalf, baseDiam, baseDiam);
        } else {
          const tierIdx = influence < 0.36 ? 0 : influence < 0.68 ? 1 : 2;
          const d = baseDiam * tierScales[tierIdx];
          const halfD = d / 2;
          ctx.drawImage(sprites.tierSprites[tierIdx], x - halfD, y - halfD, d, d);
        }
      }
    }

    const cache: BakedLandCache = {
      canvas: bakedCanvas,
      width: size.width,
      height: size.height,
      overscan,
      originX,
      originY,
      zoom,
      theme,
    };
    bakedLandRef.current = cache;
    return cache;
  }, [projParams, size, zoom, palette, theme, glowHubs]);

  useEffect(() => {
    if (interactingRef.current && bakedLandRef.current?.theme === theme) return;
    bakeScreenSpaceLand();
  }, [bakeEpoch, size, theme, glowHubs, bakeScreenSpaceLand]);

  // Layer 1 (Visible Land Canvas): single drawImage blit during pan/zoom
  useEffect(() => {
    const canvas = landCanvasRef.current;
    if (!canvas) return;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const cw = Math.max(1, Math.round(size.width * dpr));
    const ch = Math.max(1, Math.round(size.height * dpr));
    if (canvas.width !== cw || canvas.height !== ch) {
      canvas.width = cw;
      canvas.height = ch;
    }
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, size.width, size.height);

    if (palette.canvasOcean !== "transparent") {
      ctx.fillStyle = palette.canvasOcean;
      ctx.fillRect(0, 0, size.width, size.height);
    }

    const { pxPerDeg, originX, originY } = projParams;

    ctx.lineWidth = 0.7;
    ctx.strokeStyle = palette.grid;
    ctx.beginPath();
    for (let lon = -180; lon <= 180; lon += 30) {
      const x = originX + lon * pxPerDeg;
      if (x < -1 || x > size.width + 1) continue;
      ctx.moveTo(x, 0);
      ctx.lineTo(x, size.height);
    }
    for (let lat = -60; lat <= 60; lat += 30) {
      if (lat === 0) continue;
      const y = originY - lat * pxPerDeg;
      if (y < -1 || y > size.height + 1) continue;
      ctx.moveTo(0, y);
      ctx.lineTo(size.width, y);
    }
    ctx.stroke();

    const eqY = originY;
    if (eqY >= -1 && eqY <= size.height + 1) {
      ctx.strokeStyle = palette.equator;
      ctx.beginPath();
      ctx.moveTo(0, eqY);
      ctx.lineTo(size.width, eqY);
      ctx.stroke();
    }

    let baked = bakedLandRef.current;
    if (!baked || baked.theme !== theme) {
      baked = bakeScreenSpaceLand();
    }
    if (!baked) return;

    const ratio = zoom / baked.zoom;
    const dx = originX + (-baked.overscan - baked.originX) * ratio;
    const dy = originY + (-baked.overscan - baked.originY) * ratio;
    const dw = (baked.width + baked.overscan * 2) * ratio;
    const dh = (baked.height + baked.overscan * 2) * ratio;
    ctx.drawImage(baked.canvas, dx, dy, dw, dh);
  }, [size, zoom, projParams, palette, theme, bakeEpoch, glowHubs, bakeScreenSpaceLand]);

  // Pre-sample low-arch subsea fiber polylines ONLY when arcs change (~1/3 arch height + parallel bundle spread)
  const geoSampledArcs = useMemo(() => {
    return arcs.map((arc) => {
      const interp = geoInterpolate([arc.startLng, arc.startLat], [arc.endLng, arc.endLat]);
      const angleRad = greatCircleAngleRad(arc.startLat, arc.startLng, arc.endLat, arc.endLng);
      // ~1/3 of ballistic great-circle arch, spread cleanly for nearby bundled corridors
      const archBlend = 0.33 * Math.min(1, 0.12 / Math.max(0.001, angleRad * 0.08)) * arc.archScale;
      const startRelLon = wrapLon(arc.startLng - FLAT_LON);
      const endRelLon = wrapLon(arc.endLng - FLAT_LON);
      const dLon = endRelLon - startRelLon;
      const dLat = arc.endLat - arc.startLat;
      const chordDeg = Math.hypot(dLon, dLat) || 1;
      // Gentle perpendicular bow in degrees for collinear bundled corridors (e.g. parallel short arcs)
      const bowDeg = (arc.archScale - 1) * Math.min(2.2, chordDeg * 0.28);
      const perpLon = -dLat / chordDeg;
      const perpLat = dLon / chordDeg;

      const relLons = new Float32Array(ARC_SAMPLES + 1);
      const lats = new Float32Array(ARC_SAMPLES + 1);
      for (let i = 0; i <= ARC_SAMPLES; i++) {
        const t = i / ARC_SAMPLES;
        const [lng, lat] = interp(t);
        const gRelLon = wrapLon(lng - FLAT_LON);
        const lRelLon = startRelLon + dLon * t;
        const lLat = arc.startLat + dLat * t;
        const sinBow = Math.sin(Math.PI * t) * bowDeg;
        relLons[i] = lRelLon + (gRelLon - lRelLon) * archBlend + perpLon * sinBow;
        lats[i] = lLat + (lat - lLat) * archBlend + perpLat * sinBow;
      }
      const seed = arcPhaseSeed(arc.id);
      const upCount =
        arc.status === "down" ? 0 : particleCountForDirection(arc.effectiveUpBps, arc.upIntensity);
      const downCount =
        arc.status === "down" || !arc.hasDirectional
          ? 0
          : particleCountForDirection(arc.effectiveDownBps, arc.downIntensity);
      return {
        arc,
        relLons,
        lats,
        upCount,
        downCount,
        sweepPeriodSec: fiberSweepPeriodSec(seed),
        seed,
      };
    });
  }, [arcs]);

  // Project pre-sampled geographic curves with pure linear math + cumulative length & unit normals
  const sampledArcs = useMemo<SampledArc2D[]>(() => {
    const { originX, originY, pxPerDeg } = projParams;
    const out: SampledArc2D[] = [];
    for (const g of geoSampledArcs) {
      const pts: [number, number][] = new Array(ARC_SAMPLES + 1);
      const cumLen = new Float32Array(ARC_SAMPLES + 1);
      let arcLenPx = 0;
      for (let i = 0; i <= ARC_SAMPLES; i++) {
        const x = originX + g.relLons[i] * pxPerDeg;
        const y = originY - g.lats[i] * pxPerDeg;
        pts[i] = [x, y];
        if (i > 0) {
          arcLenPx += Math.hypot(x - pts[i - 1][0], y - pts[i - 1][1]);
        }
        cumLen[i] = arcLenPx;
      }

      const normals: [number, number][] = new Array(ARC_SAMPLES + 1);
      for (let i = 0; i <= ARC_SAMPLES; i++) {
        const prev = pts[Math.max(0, i - 1)];
        const next = pts[Math.min(ARC_SAMPLES, i + 1)];
        const tx = next[0] - prev[0];
        const ty = next[1] - prev[1];
        const len = Math.hypot(tx, ty) || 1;
        normals[i] = [-ty / len, tx / len];
      }

      let d = `M${pts[0][0].toFixed(1)},${pts[0][1].toFixed(1)}`;
      for (let i = 4; i <= ARC_SAMPLES; i += 4) {
        d += `L${pts[i][0].toFixed(1)},${pts[i][1].toFixed(1)}`;
      }
      out.push({
        arc: g.arc,
        pts,
        normals,
        cumLen,
        arcLenPx,
        midPt: pts[ARC_SAMPLES / 2],
        hitPathD: d,
        upCount: g.upCount,
        downCount: g.downCount,
        sweepPeriodSec: g.sweepPeriodSec,
        seed: g.seed,
      });
    }
    return out;
  }, [geoSampledArcs, projParams]);

  const connectedToFocus = useMemo(() => {
    const set = new Set<string>();
    if (!selectedServerId) return set;
    set.add(selectedServerId);
    for (const a of arcs) {
      if (a.from === selectedServerId) set.add(a.to);
      if (a.to === selectedServerId) set.add(a.from);
    }
    return set;
  }, [arcs, selectedServerId]);

  // Priority-based label collision avoidance treating HUD / Detail Card / Zoom Bar as obstacles
  const projectedClusters = useMemo(() => {
    const { originX, originY, pxPerDeg } = projParams;
    const raw = clusters.map((c) => {
      const x = originX + wrapLon(c.lon - FLAT_LON) * pxPerDeg;
      const y = originY - c.lat * pxPerDeg;
      const isSelected = Boolean(selectedServerId && c.items.some((s) => s.id === selectedServerId));
      const isConnected = Boolean(selectedServerId && c.items.some((s) => connectedToFocus.has(s.id)));
      const priority =
        (isSelected ? 1e12 : 0) +
        (isConnected ? 5e11 : 0) +
        (c.onlineCount > 0 ? 1e11 : 0) +
        c.totalBps;
      return { cluster: c, x, y, isSelected, isConnected, priority };
    });

    const ordered = [...raw].sort((a, b) => (b.priority !== a.priority ? b.priority - a.priority : a.y - b.y));

    const placed: RectBox[] = [...obstacles];
    const isMobileView = size.width < 780;
    if (selectedServerId && !isMobileView && !obstacles.some((b) => b.x > size.width * 0.55 && b.w > 260)) {
      placed.push({
        x: Math.max(0, size.width - 392),
        y: Math.max(0, size.height - 460),
        w: 392,
        h: 460,
      });
    } else if (
      isMobileView &&
      (selectedServerId || pinnedArcId) &&
      !obstacles.some((b) => b.y > size.height * 0.3 && b.w > size.width * 0.6)
    ) {
      const dh = Math.round(size.height * 0.6);
      placed.push({ x: 0, y: size.height - dh - 6, w: size.width, h: dh + 6 });
    }

    const maxVisibleLabels = isMobileView ? 6 : Number.POSITIVE_INFINITY;
    let visibleCount = 0;
    const maxShift = 42;
    const layoutByKey = new Map<
      string,
      { lx: number; ly: number; lw: number; lh: number; showLabel: boolean }
    >();

    for (const item of ordered) {
      const w = isMobileView ? Math.max(46, estimateLabelWidth(item.cluster.label) - 6) : estimateLabelWidth(item.cluster.label);
      const h = isMobileView ? 19 : 22;
      const baseLy = item.y - h / 2;

      if (visibleCount >= maxVisibleLabels && !item.isSelected) {
        layoutByKey.set(item.cluster.key, {
          lx: item.x + 10,
          ly: baseLy,
          lw: w,
          lh: h,
          showLabel: false,
        });
        continue;
      }

      const xCandidates =
        item.x + 10 + w <= size.width - 8 ? [item.x + 10, item.x - 10 - w] : [item.x - 10 - w, item.x + 10];

      let chosen: RectBox | null = null;
      for (const lx of xCandidates) {
        if (lx < 4 || lx + w > size.width - 4) continue;
        let shiftY = 0;
        let ok = true;
        for (let attempt = 0; attempt < 5; attempt++) {
          const box: RectBox = { x: lx, y: baseLy + shiftY, w, h };
          const clash = placed.find((b) => boxesOverlap(box, b, 3));
          if (!clash) {
            chosen = box;
            break;
          }
          const nextShift = clash.y + clash.h + 4 - baseLy;
          if (nextShift > maxShift) {
            ok = false;
            break;
          }
          shiftY = nextShift;
        }
        if (chosen && ok) break;
      }

      if (!chosen && item.isSelected) {
        const fallbackX = Math.max(6, Math.min(size.width - w - 6, item.x + 10));
        chosen = { x: fallbackX, y: Math.max(6, Math.min(size.height - h - 6, baseLy)), w, h };
      }

      if (chosen) {
        placed.push(chosen);
        visibleCount += 1;
        layoutByKey.set(item.cluster.key, {
          lx: chosen.x,
          ly: chosen.y,
          lw: w,
          lh: h,
          showLabel: true,
        });
      } else {
        layoutByKey.set(item.cluster.key, {
          lx: item.x + 10,
          ly: baseLy,
          lw: w,
          lh: h,
          showLabel: false,
        });
      }
    }

    return raw.map((item) => {
      const box = layoutByKey.get(item.cluster.key)!;
      return { ...item, ...box };
    });
  }, [clusters, projParams, size, selectedServerId, pinnedArcId, connectedToFocus, obstacles]);

  const projectedNodeRefs = useMemo<ProjectedNodeRef[]>(
    () =>
      projectedClusters.map(({ cluster, x, y, isSelected, isConnected }) => ({
        key: cluster.key,
        x,
        y,
        isOnline: cluster.onlineCount > 0,
        isSelected,
        isDimmed: Boolean(selectedServerId && !isSelected && !isConnected),
        seed: arcPhaseSeed(cluster.key),
      })),
    [projectedClusters, selectedServerId],
  );

  // Latest render inputs in ref so RAF loop stays continuous
  const flowStateRef = useRef({
    size,
    sampledArcs,
    nodes: projectedNodeRefs,
    selectedServerId,
    pinnedArcId,
    palette,
    reducedMotion,
  });
  flowStateRef.current = {
    size,
    sampledArcs,
    nodes: projectedNodeRefs,
    selectedServerId,
    pinnedArcId,
    palette,
    reducedMotion,
  };

  const drawFlowFrame = useCallback((nowMs: number, animate: boolean) => {
    const canvas = flowCanvasRef.current;
    if (!canvas) return;
    const {
      size: curSize,
      sampledArcs: curArcs,
      nodes: curNodes,
      selectedServerId: focusId,
      pinnedArcId: curPinnedId,
      palette: pal,
    } = flowStateRef.current;
    const curHoverId = hoveredArcIdRef.current;

    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const cw = Math.max(1, Math.round(curSize.width * dpr));
    const ch = Math.max(1, Math.round(curSize.height * dpr));
    if (canvas.width !== cw || canvas.height !== ch) {
      canvas.width = cw;
      canvas.height = ch;
    }
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, curSize.width, curSize.height);
    ctx.lineCap = "round";
    ctx.lineJoin = "round";

    let dtSec = 0;
    if (animate) {
      if (clockRef.current.lastTs > 0) {
        const dtMs = Math.min(100, Math.max(0, nowMs - clockRef.current.lastTs));
        clockRef.current.elapsedMs += dtMs;
        dtSec = dtMs / 1000;
      }
      clockRef.current.lastTs = nowMs;
    }
    const elapsedSec = clockRef.current.elapsedMs / 1000;
    const isLight = pal.theme === "light";

    // Pass 1: Always-lit subsea optical fiber rails + static dark-red 12%-gap fault rails
    ctx.globalCompositeOperation = "source-over";
    const lightWidthMult = isLight ? 1.3 : 1.0;
    for (const item of curArcs) {
      const { arc, pts, sweepPeriodSec, seed } = item;
      const focused = !focusId || arc.from === focusId || arc.to === focusId;
      const highlighted = arc.id === curHoverId || arc.id === curPinnedId;

      if (arc.status === "down") {
        // Static dark-red rail with 12% center gap (no particles, no sweep, no pulsing)
        const isSelectedFocus = Boolean(focusId && focused);
        const baseW = (isSelectedFocus ? 2.2 : focused ? 1.6 : 1.1) * lightWidthMult;
        const strokeW = highlighted ? baseW * 1.5 : baseW;
        const opacity = highlighted ? 0.9 : isSelectedFocus ? 0.85 : focused ? 0.72 : 0.22;
        const [r, g, b] = pal.downRgb;
        ctx.strokeStyle = `rgba(${r}, ${g}, ${b}, ${opacity.toFixed(3)})`;
        ctx.lineWidth = strokeW;

        ctx.beginPath();
        ctx.moveTo(pts[0][0], pts[0][1]);
        for (let i = 1; i <= 28; i++) ctx.lineTo(pts[i][0], pts[i][1]);
        ctx.stroke();

        ctx.beginPath();
        ctx.moveTo(pts[36][0], pts[36][1]);
        for (let i = 37; i <= ARC_SAMPLES; i++) ctx.lineTo(pts[i][0], pts[i][1]);
        ctx.stroke();
        continue;
      }

      const baseRailW = (1.0 + arc.intensity * 0.6) * (focused ? 1 : 0.68) * lightWidthMult;
      const railW = highlighted ? baseRailW * 1.5 : baseRailW;
      if (highlighted) {
        const [hr, hg, hb] = arc.status === "degraded" ? pal.railDegradedRgb : pal.railRgb;
        ctx.strokeStyle = `rgba(${hr}, ${hg}, ${hb}, 0.9)`;
      } else {
        ctx.strokeStyle =
          arc.status === "degraded"
            ? focused
              ? pal.railDegraded
              : pal.railDegradedDim
            : focused
              ? pal.rail
              : pal.railDim;
      }
      ctx.lineWidth = railW;
      ctx.beginPath();
      ctx.moveTo(pts[0][0], pts[0][1]);
      for (let i = 1; i <= ARC_SAMPLES; i++) ctx.lineTo(pts[i][0], pts[i][1]);
      ctx.stroke();

      // Subtle internal optical fiber sweep (~12% arc width, 4-6s staggered, peak ~1.6x base rail)
      if (animate && !highlighted) {
        const cycleFrac = ((elapsedSec / sweepPeriodSec) + seed) % 1;
        const sweepCenter = -SWEEP_HALF_WIDTH + cycleFrac * (1 + SWEEP_HALF_WIDTH * 2);
        const segStart = Math.max(0, sweepCenter - SWEEP_HALF_WIDTH);
        const segEnd = Math.min(1, sweepCenter + SWEEP_HALF_WIDTH);
        if (segEnd - segStart > 0.004) {
          const baseRgb = arc.status === "degraded" ? pal.railDegradedRgb : pal.railRgb;
          const tintRgb: RGBTuple = isLight ? [2, 132, 199] : [224, 242, 254];
          const [sr, sg, sb] = lerpRgb(baseRgb, tintRgb, isLight ? 0.12 : 0.22);
          const peakExtraAlpha = focused ? 0.24 : 0.06; // 0.40 + 0.24 = 0.64 = 1.6x base rail
          ctx.lineWidth = railW;
          let prevPt = samplePolyline(pts, segStart);
          for (let s = 1; s <= SWEEP_SUBSEGMENTS; s++) {
            const tCur = segStart + ((segEnd - segStart) * s) / SWEEP_SUBSEGMENTS;
            const tMid = (segStart + ((segEnd - segStart) * (s - 0.5)) / SWEEP_SUBSEGMENTS);
            const curPt = samplePolyline(pts, tCur);
            const dist = Math.abs(tMid - sweepCenter) / SWEEP_HALF_WIDTH;
            const bell = dist < 1 ? Math.cos(dist * Math.PI * 0.5) ** 2 : 0;
            const a = peakExtraAlpha * bell;
            if (a > 0.005) {
              ctx.strokeStyle = `rgba(${sr}, ${sg}, ${sb}, ${a.toFixed(3)})`;
              ctx.beginPath();
              ctx.moveTo(prevPt[0], prevPt[1]);
              ctx.lineTo(curPt[0], curPt[1]);
              ctx.stroke();
            }
            prevPt = curPt;
          }
        }
      }
    }

    // Pass 2: Bidirectional dual-lane steady particle stream (constant ~40 px/s, ±2.5 CSS px offset)
    // Under prefers-reduced-motion (animate=false), draws static distribution at initial phase.
    const sprites = getThemeSprites(pal.theme);
    ctx.globalCompositeOperation = pal.useAdditive ? "lighter" : "source-over";
    const sampleBuf: [number, number, number, number] = [0, 0, 0, 0];
    const particleRadiusMult = isLight ? 1.25 : 1.0;

    for (const item of curArcs) {
      const { arc, pts, normals, cumLen, arcLenPx, upCount, downCount, seed } = item;
      if (arc.status === "down" || (upCount === 0 && downCount === 0)) continue;

      const focused = !focusId || arc.from === focusId || arc.to === focusId;
      const isDegraded = arc.status === "degraded";
      const effLen = Math.max(40, arcLenPx);

      let phase = lanePhaseRef.current.get(arc.id);
      if (phase === undefined) phase = seed;
      if (animate && dtSec > 0) {
        phase = (phase + (PARTICLE_SPEED_PX_PER_SEC / effLen) * dtSec) % 1;
      }
      lanePhaseRef.current.set(arc.id, phase);

      const alpha = isLight ? (focused ? 0.95 : 0.24) : focused ? 0.6 : 0.16;
      ctx.globalAlpha = alpha;

      // Outbound lane (from -> to): cyan (or amber if degraded), offset +2.5px
      // Cap per-arc visual count only on very short projected arcs so dots stay distinct (min ~11px spacing)
      const maxReadable = Math.max(2, Math.floor(arcLenPx / 11));
      const effUpCount = Math.min(upCount, maxReadable);
      const effDownCount = Math.min(downCount, maxReadable);

      if (effUpCount > 0) {
        const sprite = isDegraded ? sprites.particleDegraded : sprites.particleUp;
        // Radius 1.0..1.2 CSS px in dark (1.25x in light)
        const radius = (1.0 + arc.upIntensity * 0.2) * particleRadiusMult;
        const drawSize = (radius / 0.62) * 2;
        const half = drawSize / 2;
        for (let k = 0; k < effUpCount; k++) {
          const frac = (phase + k / effUpCount) % 1;
          samplePolylineByDistance(pts, normals, cumLen, arcLenPx, frac, sampleBuf);
          const px = sampleBuf[0] + sampleBuf[2] * LANE_OFFSET_CSS_PX;
          const py = sampleBuf[1] + sampleBuf[3] * LANE_OFFSET_CSS_PX;
          ctx.drawImage(sprite, px - half, py - half, drawSize, drawSize);
        }
      }

      // Return lane (to -> from): green (or amber if degraded), offset -2.5px (only when directional)
      if (effDownCount > 0) {
        const sprite = isDegraded ? sprites.particleDegraded : sprites.particleDown;
        const radius = (1.0 + arc.downIntensity * 0.2) * particleRadiusMult;
        const drawSize = (radius / 0.62) * 2;
        const half = drawSize / 2;
        const revPhase = (phase + 0.37) % 1;
        for (let k = 0; k < effDownCount; k++) {
          const frac = 1 - ((revPhase + k / effDownCount) % 1);
          samplePolylineByDistance(pts, normals, cumLen, arcLenPx, frac, sampleBuf);
          const px = sampleBuf[0] - sampleBuf[2] * LANE_OFFSET_CSS_PX;
          const py = sampleBuf[1] - sampleBuf[3] * LANE_OFFSET_CSS_PX;
          ctx.drawImage(sprite, px - half, py - half, drawSize, drawSize);
        }
      }
    }
    ctx.globalAlpha = 1;

    // Pass 3: Subtle online node breathing halo (dark only; light nodes use crisp white-bordered solid dots)
    if (!isLight) {
      ctx.globalCompositeOperation = pal.useAdditive ? "lighter" : "source-over";
      for (const node of curNodes) {
        if (!node.isOnline) continue;
        if (node.x < -30 || node.x > curSize.width + 30 || node.y < -30 || node.y > curSize.height + 30) {
          continue;
        }
        const wave = animate ? Math.sin((elapsedSec / 2.4) * TAU + node.seed * TAU) : 0;
        const baseR = node.isSelected ? 13.5 : 10.0;
        const r = baseR * (1 + 0.1 * wave);
        const baseAlpha = 0.22 * (node.isSelected ? 1.25 : 1) * (node.isDimmed ? 0.25 : 1);
        ctx.globalAlpha = baseAlpha * (1 + 0.16 * wave);
        ctx.drawImage(sprites.nodeHalo, node.x - r, node.y - r, r * 2, r * 2);
      }
    }
    ctx.globalAlpha = 1;
    ctx.globalCompositeOperation = "source-over";
  }, []);

  // Visibility-aware RAF loop (pauses cleanly when document.hidden or prefers-reduced-motion)
  useEffect(() => {
    if (reducedMotion) {
      drawFlowFrame(performance.now(), false);
      return;
    }

    let rafId = 0;
    const loop = (ts: number) => {
      if (document.hidden) {
        rafId = 0;
        clockRef.current.lastTs = 0;
        return;
      }
      drawFlowFrame(ts, true);
      rafId = window.requestAnimationFrame(loop);
    };

    const startIfVisible = () => {
      if (document.hidden) {
        if (rafId) {
          window.cancelAnimationFrame(rafId);
          rafId = 0;
        }
        clockRef.current.lastTs = 0;
        return;
      }
      if (!rafId) {
        clockRef.current.lastTs = performance.now();
        rafId = window.requestAnimationFrame(loop);
      }
    };

    startIfVisible();
    document.addEventListener("visibilitychange", startIfVisible);
    return () => {
      document.removeEventListener("visibilitychange", startIfVisible);
      if (rafId) window.cancelAnimationFrame(rafId);
    };
  }, [reducedMotion, drawFlowFrame]);

  // Trigger static redraw under reduced-motion whenever data/view/theme/pin changes
  useEffect(() => {
    if (!reducedMotion) return;
    drawFlowFrame(performance.now(), false);
  }, [reducedMotion, size, sampledArcs, projectedNodeRefs, selectedServerId, pinnedArcId, palette, drawFlowFrame]);

  const pinnedSampled = useMemo(
    () => (pinnedArcId ? sampledArcs.find((s) => s.arc.id === pinnedArcId) ?? null : null),
    [sampledArcs, pinnedArcId],
  );
  const pinnedVisible =
    pinnedSampled !== null &&
    pinnedSampled.midPt[0] >= -20 &&
    pinnedSampled.midPt[0] <= size.width + 20 &&
    pinnedSampled.midPt[1] >= -20 &&
    pinnedSampled.midPt[1] <= size.height + 20;

  return (
    <div ref={wrapRef} className="topoCanvasHost topoFlatHost" data-theme={theme}>
      <canvas ref={landCanvasRef} className="topoFlatCanvas is-land" aria-hidden="true" />
      <canvas ref={flowCanvasRef} className="topoFlatCanvas is-flow" aria-hidden="true" />

      <svg
        ref={svgRef}
        className="topoFlatSvg"
        viewBox={`0 0 ${size.width} ${size.height}`}
        role="group"
        aria-label="2D 平面实时光纤粒子流拓扑图"
        onDoubleClick={(ev) => {
          if ((ev.target as Element | null)?.closest?.(".topoFlatInteractive")) return;
          setZoom((z) => {
            const next = Math.min(MAX_ZOOM, z * 1.6);
            setCenter((c) => clampCenter(c, next));
            return next;
          });
          triggerRebake();
        }}
        onPointerDown={(ev) => {
          if (ev.pointerType === "mouse" && ev.button !== 0) return;
          if ((ev.target as Element | null)?.closest?.(".topoFlatInteractive")) return;
          interactingRef.current = true;
          dragRef.current = {
            pointerId: ev.pointerId,
            startX: ev.clientX,
            startY: ev.clientY,
            startCenter: viewRef.current.center,
            moved: false,
            pendingCenter: null,
            rafId: 0,
          };
          try {
            ev.currentTarget.setPointerCapture(ev.pointerId);
          } catch {
            // ignore
          }
        }}
        onPointerMove={(ev) => {
          const drag = dragRef.current;
          if (!drag || drag.pointerId !== ev.pointerId) return;
          const dx = ev.clientX - drag.startX;
          const dy = ev.clientY - drag.startY;
          if (Math.hypot(dx, dy) > 4) drag.moved = true;
          const scale = baseScale * viewRef.current.zoom;
          const degPerPx = 180 / (Math.PI * scale);
          drag.pendingCenter = clampCenter(
            [drag.startCenter[0] - dx * degPerPx, drag.startCenter[1] + dy * degPerPx],
            viewRef.current.zoom,
          );
          if (!drag.rafId) {
            drag.rafId = window.requestAnimationFrame(() => {
              if (!dragRef.current) return;
              dragRef.current.rafId = 0;
              if (dragRef.current.pendingCenter) {
                setCenter(dragRef.current.pendingCenter);
              }
            });
          }
          setHoverTip(null);
        }}
        onPointerUp={(ev) => {
          const drag = dragRef.current;
          if (!drag || drag.pointerId !== ev.pointerId) return;
          if (drag.rafId) window.cancelAnimationFrame(drag.rafId);
          if (drag.pendingCenter) setCenter(drag.pendingCenter);
          const didMove = drag.moved;
          dragRef.current = null;
          if (ev.currentTarget.hasPointerCapture(ev.pointerId)) {
            try {
              ev.currentTarget.releasePointerCapture(ev.pointerId);
            } catch {
              // ignore
            }
          }
          if (didMove) {
            triggerRebake();
          } else {
            interactingRef.current = false;
            onClearSelection();
          }
        }}
        onPointerCancel={() => {
          if (dragRef.current?.rafId) window.cancelAnimationFrame(dragRef.current.rafId);
          dragRef.current = null;
          triggerRebake();
        }}
      >
        {/* Interactive transparent arc hit areas + static 6px parallel double-slash fault break marks */}
        <g className="topoFlatArcs">
          {sampledArcs.map(({ arc, hitPathD, midPt }) => {
            const focused = !selectedServerId || arc.from === selectedServerId || arc.to === selectedServerId;
            const showTip = (ev: React.PointerEvent<SVGElement>) => {
              if (ev.pointerType !== "mouse") return;
              hoveredArcIdRef.current = arc.id;
              if (reducedMotion) drawFlowFrame(performance.now(), false);
              if (arc.id === pinnedArcId || suppressFloatingPinCard) {
                setHoverTip(null);
                return;
              }
              const rect = wrapRef.current?.getBoundingClientRect();
              if (!rect) return;
              setHoverTip({
                kind: "arc",
                x: ev.clientX - rect.left,
                y: ev.clientY - rect.top,
                arc,
              });
            };
            const hideTip = () => {
              if (hoveredArcIdRef.current === arc.id) {
                hoveredArcIdRef.current = "";
                if (reducedMotion) drawFlowFrame(performance.now(), false);
              }
              setHoverTip(null);
            };
            return (
              <g key={arc.id} className={focused ? "" : "is-dimmed"}>
                <path
                  d={hitPathD}
                  className="topoFlatArcHit topoFlatInteractive"
                  onPointerEnter={showTip}
                  onPointerMove={showTip}
                  onPointerLeave={hideTip}
                  onClick={(ev) => {
                    ev.stopPropagation();
                    setHoverTip(null);
                    onPinArc(arc.id);
                  }}
                />
                {arc.status === "down" && (
                  <g
                    className="topoFlatFaultBreak topoFlatInteractive"
                    style={{ opacity: selectedServerId && !focused ? 0.22 : 0.8 }}
                    transform={`translate(${midPt[0]}, ${midPt[1]})`}
                    onPointerEnter={showTip}
                    onPointerMove={showTip}
                    onPointerLeave={hideTip}
                    onClick={(ev) => {
                      ev.stopPropagation();
                      setHoverTip(null);
                      onPinArc(arc.id);
                    }}
                  >
                    <circle r={7} fill="transparent" />
                    <line x1={-2.5} y1={2.8} x2={-0.3} y2={-2.8} className="topoFaultSlashLine" />
                    <line x1={0.7} y1={2.8} x2={2.9} y2={-2.8} className="topoFaultSlashLine" />
                  </g>
                )}
              </g>
            );
          })}
        </g>

        {/* Interactive node dots & collision-avoided labels */}
        <g className="topoFlatNodes">
          {projectedClusters.map(({ cluster, x, y, lx, ly, lw, lh, isSelected, isConnected, showLabel }) => {
            const isDimmed = Boolean(selectedServerId && !isSelected && !isConnected);
            const isOnline = cluster.onlineCount > 0;
            const dotFill = !isOnline
              ? palette.nodeOffline
              : isSelected
                ? palette.nodeSelected
                : palette.nodeOnline;
            const showNodeTip = (ev: React.PointerEvent<SVGGElement>) => {
              if (ev.pointerType !== "mouse") return;
              const rect = wrapRef.current?.getBoundingClientRect();
              if (!rect) return;
              const names = cluster.items.map((i) => i.name).join(" / ");
              setHoverTip({
                kind: "node",
                x: ev.clientX - rect.left,
                y: ev.clientY - rect.top,
                line1: names,
                line2: `${cluster.cityLabel} · 在线 ${cluster.onlineCount}/${cluster.items.length} · ${formatSpeedBps(cluster.totalBps)}`,
              });
            };
            const isLightUnlabeled = theme === "light" && !showLabel && !isSelected;
            return (
              <g
                key={cluster.key}
                data-server-names={cluster.items.map((i) => i.name).join(",")}
                className={`topoFlatNode topoFlatInteractive${isOnline ? " is-online" : " is-offline"}${isSelected ? " is-selected" : ""}${isDimmed ? " is-dimmed" : ""}`}
                onPointerEnter={showNodeTip}
                onPointerMove={showNodeTip}
                onPointerLeave={() => setHoverTip(null)}
                onClick={(ev) => {
                  ev.stopPropagation();
                  onSelectCluster(cluster);
                }}
              >
                {theme === "light" ? (
                  <circle
                    cx={x}
                    cy={y}
                    r={isSelected ? 4.4 : isLightUnlabeled ? 2.6 : 3.4}
                    fill={dotFill}
                    stroke="#ffffff"
                    strokeWidth={isLightUnlabeled ? 0.9 : 1}
                    opacity={isLightUnlabeled ? 0.48 : 1}
                  />
                ) : (
                  <>
                    <circle cx={x} cy={y} r={isSelected ? 6.2 : 4.6} fill={dotFill} />
                    <circle cx={x} cy={y} r={isSelected ? 2.4 : 1.9} fill={palette.nodeCore} />
                  </>
                )}
                {showLabel && (
                  <>
                    <rect x={lx} y={ly} width={lw} height={lh} rx={6} className="topoFlatLabelBg" />
                    <text x={lx + (size.width < 780 ? 7 : 9)} y={ly + lh / 2 + 0.5} className="topoFlatLabelText">
                      {cluster.label}
                    </text>
                  </>
                )}
              </g>
            );
          })}
        </g>
      </svg>

      {hoverTip && (
        <div
          className="topoFlatTooltip monTabular"
          style={{
            left: Math.min(size.width - 280, Math.max(12, hoverTip.x + 14)),
            top: Math.max(12, hoverTip.y - 14),
          }}
        >
          {hoverTip.kind === "arc" ? (
            <ArcChannelCard arc={hoverTip.arc} showLatency={showLatency} />
          ) : (
            <>
              <strong>{hoverTip.line1}</strong>
              <span>{hoverTip.line2}</span>
            </>
          )}
        </div>
      )}

      {!suppressFloatingPinCard && pinnedSampled && pinnedVisible && (
        <div
          className="topoArcCardAnchor"
          style={{
            left: `${Math.round(Math.max(120, Math.min(size.width - 120, pinnedSampled.midPt[0])))}px`,
            top: `${Math.round(
              pinnedSampled.midPt[1] < 96
                ? Math.max(12, Math.min(size.height - 96, pinnedSampled.midPt[1] + 14))
                : Math.max(96, Math.min(size.height - 12, pinnedSampled.midPt[1])),
            )}px`,
            transform:
              pinnedSampled.midPt[1] < 96 ? "translate(-50%, 0)" : "translate(-50%, calc(-100% - 12px))",
          }}
        >
          <ArcChannelCard
            arc={pinnedSampled.arc}
            showLatency={showLatency}
            pinned
            onClose={onClearPinnedArc}
          />
        </div>
      )}
    </div>
  );
});
