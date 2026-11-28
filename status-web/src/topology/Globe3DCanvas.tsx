import { forwardRef, useEffect, useImperativeHandle, useMemo, useRef } from "react";
import { geoInterpolate } from "d3-geo";
import Globe, { type GlobeInstance } from "globe.gl";
import * as THREE from "three";
import type { StatusTheme } from "../theme";
import type { LocationCluster } from "./geo";
import { LAND_H3_RESOLUTION, worldFeatures } from "./landDots";
import {
  arcPhaseSeed,
  arcAltitudeFor,
  fiberSweepPeriodSec,
  getTopologyPalette,
  LANE_OFFSET_3D_WORLD,
  PARTICLE_SPEED_PX_PER_SEC,
  particleCountForDirection,
  prefersReducedMotion,
  type TopologyPalette,
} from "./palette";
import { arcStatusLabel, formatSpeedBps, type ResolvedTopologyArc } from "./types";

export type GeoPoint = { lat: number; lng: number };

export type TopologyMapHandle = {
  zoomIn: () => void;
  zoomOut: () => void;
  resetView: () => void;
  flyTo: (lat: number, lng: number, altitude?: number) => void;
  fitPoints: (points: GeoPoint[]) => void;
};

type Globe3DCanvasProps = {
  clusters: LocationCluster[];
  arcs: ResolvedTopologyArc[];
  selectedServerId: string;
  showLatency: boolean;
  autoSpin: boolean;
  theme: StatusTheme;
  defaultCenter: GeoPoint;
  onSelectCluster: (cluster: LocationCluster) => void;
  onSelectServer: (serverId: string) => void;
  onClearSelection: () => void;
  onPovChange?: (lat: number, lng: number) => void;
  onWebGLUnavailable: () => void;
};

type PillCacheEntry = {
  anchor: HTMLDivElement;
  btn: HTMLButtonElement;
  textEl: HTMLSpanElement;
};

type FaultCacheEntry = {
  anchor: HTMLDivElement;
  btn: HTMLButtonElement;
};

type RenderArcItem = ResolvedTopologyArc & {
  renderKey: string;
  layer: "track" | "down";
  angleRad: number;
  sweepPeriodSec: number;
  seed: number;
  __threeObjArc?: THREE.Group;
};

type HtmlMarkerItem =
  | {
      kind: "cluster";
      key: string;
      lat: number;
      lng: number;
      altitude: number;
      cluster: LocationCluster;
    }
  | {
      kind: "fault";
      key: string;
      lat: number;
      lng: number;
      altitude: number;
      arc: ResolvedTopologyArc;
    };

type CustomNodeVisual = {
  key: string;
  lat: number;
  lng: number;
  trafficNorm: number;
  isSelected: boolean;
};

type TrackSweepRecord = {
  mat: THREE.ShaderMaterial;
};

type BreathingDiscRecord = {
  mesh: THREE.Mesh;
  baseRadius: number;
  basePeak: number;
  seed: number;
};

type SampledCurve3D = {
  arcId: string;
  pts: Float32Array; // (CURVE_SAMPLES + 1) * 3
  sides: Float32Array; // (CURVE_SAMPLES + 1) * 3
  cumLen: Float32Array; // CURVE_SAMPLES + 1
  worldLen: number;
  upCount: number;
  downCount: number;
  startIndexUp: number;
  startIndexDown: number;
  seed: number;
};

type ParticleSystemState = {
  points: THREE.Points;
  positions: Float32Array;
  lanes: SampledCurve3D[];
};

type RectBox = { x: number; y: number; w: number; h: number };

const DEFAULT_ALTITUDE = 1.45;
const CURVE_SAMPLES = 64;
const DEG = Math.PI / 180;
const RAD = 180 / Math.PI;
const TAU = Math.PI * 2;
const UP_AXIS = new THREE.Vector3(0, 1, 0);

function escapeHtml(text: string): string {
  return text
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function latLngToUnitVec3(lat: number, lng: number): THREE.Vector3 {
  const phi = (90 - lat) * DEG;
  const theta = (90 - lng) * DEG;
  return new THREE.Vector3(
    Math.sin(phi) * Math.cos(theta),
    Math.cos(phi),
    Math.sin(phi) * Math.sin(theta),
  ).normalize();
}

function unitVec3ToLatLng(v: THREE.Vector3): GeoPoint {
  const n = v.clone().normalize();
  const lat = Math.asin(Math.max(-1, Math.min(1, n.y))) * RAD;
  const lng = (Math.PI / 2 - Math.atan2(n.z, n.x)) * RAD;
  const wrappedLng = ((((lng + 180) % 360) + 360) % 360) - 180;
  return { lat, lng: wrappedLng };
}

function greatCircleMidpoint(a: GeoPoint, b: GeoPoint): { lat: number; lng: number; angleRad: number } {
  const va = latLngToUnitVec3(a.lat, a.lng);
  const vb = latLngToUnitVec3(b.lat, b.lng);
  const dot = Math.max(-1, Math.min(1, va.dot(vb)));
  const angleRad = Math.acos(dot);
  const mid = va.clone().add(vb);
  if (mid.lengthSq() < 1e-6) {
    return { lat: (a.lat + b.lat) / 2, lng: (a.lng + b.lng) / 2, angleRad };
  }
  const pt = unitVec3ToLatLng(mid);
  return { lat: pt.lat, lng: pt.lng, angleRad };
}

function createTechOceanTexture(pal: TopologyPalette): THREE.CanvasTexture {
  const w = 1024;
  const h = 512;
  const canvas = document.createElement("canvas");
  canvas.width = w;
  canvas.height = h;
  const ctx = canvas.getContext("2d");
  if (ctx) {
    const bg = ctx.createLinearGradient(0, 0, 0, h);
    bg.addColorStop(0, pal.oceanStops[0]);
    bg.addColorStop(0.5, pal.oceanStops[1]);
    bg.addColorStop(1, pal.oceanStops[2]);
    ctx.fillStyle = bg;
    ctx.fillRect(0, 0, w, h);

    ctx.strokeStyle = pal.grid;
    ctx.lineWidth = 1;
    for (let x = 0; x <= w; x += w / 24) {
      ctx.beginPath();
      ctx.moveTo(x, 0);
      ctx.lineTo(x, h);
      ctx.stroke();
    }
    for (let y = 0; y <= h; y += h / 12) {
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(w, y);
      ctx.stroke();
    }

    ctx.strokeStyle = pal.equator;
    ctx.beginPath();
    ctx.moveTo(0, h / 2);
    ctx.lineTo(w, h / 2);
    ctx.stroke();
  }
  const tex = new THREE.CanvasTexture(canvas);
  tex.colorSpace = THREE.SRGBColorSpace;
  tex.needsUpdate = true;
  return tex;
}

function createNearFieldDiscMaterial(pal: TopologyPalette): THREE.ShaderMaterial {
  const [r, g, b] = pal.dotActiveGlowRgb;
  // NormalBlending + cyan core + capped max opacity (<= 0.35) so nearby hubs never saturate to white
  return new THREE.ShaderMaterial({
    transparent: true,
    depthWrite: false,
    side: THREE.DoubleSide,
    blending: THREE.NormalBlending,
    uniforms: {
      uColor: { value: new THREE.Color(r / 255, g / 255, b / 255) },
      uPeak: { value: pal.theme === "dark" ? 0.24 : 0.18 },
    },
    vertexShader: `
      varying vec2 vUv;
      void main() {
        vUv = uv;
        gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0);
      }
    `,
    fragmentShader: `
      varying vec2 vUv;
      uniform vec3 uColor;
      uniform float uPeak;
      void main() {
        float d = length(vUv - vec2(0.5)) * 2.0;
        if (d > 1.0) discard;
        float alpha = pow(1.0 - d, 2.4) * min(uPeak, 0.35);
        gl_FragColor = vec4(uColor, alpha);
      }
    `,
  });
}

function createPillarMaterial(pal: TopologyPalette, isSelected: boolean): THREE.ShaderMaterial {
  return new THREE.ShaderMaterial({
    transparent: true,
    depthWrite: false,
    side: THREE.DoubleSide,
    blending: THREE.NormalBlending,
    uniforms: {
      uColor: { value: new THREE.Color(isSelected ? pal.pillarSelected : pal.pillarOnline) },
      uOpacity: { value: isSelected ? 0.65 : 0.42 },
    },
    vertexShader: `
      varying vec2 vUv;
      void main() {
        vUv = uv;
        gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0);
      }
    `,
    fragmentShader: `
      varying vec2 vUv;
      uniform vec3 uColor;
      uniform float uOpacity;
      void main() {
        float fade = pow(clamp(1.0 - vUv.y, 0.0, 1.0), 1.75);
        gl_FragColor = vec4(uColor, fade * uOpacity);
      }
    `,
  });
}

function createStarfield(): THREE.Points {
  const count = 850;
  const positions = new Float32Array(count * 3);
  const colors = new Float32Array(count * 3);
  let seed = 1337;
  const rand = () => {
    seed = (seed * 16807) % 2147483647;
    return (seed - 1) / 2147483646;
  };
  const palette = [
    new THREE.Color("#e0f2fe"),
    new THREE.Color("#7dd3fc"),
    new THREE.Color("#93c5fd"),
    new THREE.Color("#a7f3d0"),
  ];
  for (let i = 0; i < count; i++) {
    const u = rand();
    const v = rand();
    const theta = 2 * Math.PI * u;
    const phi = Math.acos(2 * v - 1);
    const r = 520 + rand() * 320;
    positions[i * 3] = r * Math.sin(phi) * Math.cos(theta);
    positions[i * 3 + 1] = r * Math.sin(phi) * Math.sin(theta);
    positions[i * 3 + 2] = r * Math.cos(phi);
    const col = palette[i % palette.length];
    const bright = 0.45 + rand() * 0.55;
    colors[i * 3] = col.r * bright;
    colors[i * 3 + 1] = col.g * bright;
    colors[i * 3 + 2] = col.b * bright;
  }
  const geo = new THREE.BufferGeometry();
  geo.setAttribute("position", new THREE.BufferAttribute(positions, 3));
  geo.setAttribute("color", new THREE.BufferAttribute(colors, 3));
  const mat = new THREE.PointsMaterial({
    size: 2.0,
    vertexColors: true,
    transparent: true,
    opacity: 0.72,
    depthWrite: false,
    sizeAttenuation: true,
  });
  const pts = new THREE.Points(geo, mat);
  pts.name = "mui-starfield";
  return pts;
}

function injectArcWorldPosVertex(mat: THREE.ShaderMaterial) {
  if (mat.userData.__muiWorldPosVert) return;
  mat.vertexShader =
    "varying vec3 vWorldPos;\n" +
    mat.vertexShader.replace(
      "void main() {",
      "void main() {\n      vWorldPos = (modelMatrix * vec4(position, 1.0)).xyz;",
    );
  mat.userData.__muiWorldPosVert = true;
}

const HORIZON_FADE_GLSL = `
          float camDist = length(cameraPosition);
          vec3 camDir = normalize(cameraPosition);
          float horizonCos = clamp(100.0 / max(camDist, 100.1), 0.0, 0.95);
          float horizonDot = dot(normalize(vWorldPos), camDir);
          float frontFade = smoothstep(horizonCos - 0.02, horizonCos + 0.06, horizonDot);
          vec3 toCenter = -camDir;
          vec3 toFrag = normalize(vWorldPos - cameraPosition);
          float globeCosAlpha = sqrt(max(0.0, 1.0 - (100.0 * 100.0) / max(camDist * camDist, 10001.0)));
          float limbMargin = dot(toFrag, toCenter) - globeCosAlpha;
          float silhouetteFade = smoothstep(-0.002, 0.024, limbMargin);
          float horizonFade = frontFade * silhouetteFade;
          if (horizonFade <= 0.001) discard;
`;

/**
 * Patch three-globe arc ShaderMaterial for both remaining layers:
 *   - "track": always-lit low subsea optical fiber + subtle 12%-wide internal sweep (1.6x peak) + horizon fadeout
 *   - "down":  static dark-red solid rail with 12% center gap + horizon fadeout (no sweep, no breathing)
 */
function patchArcMeshMaterial(
  mesh: THREE.Mesh,
  item: RenderArcItem,
  pal: TopologyPalette,
  enableSweep: boolean,
) {
  const mat = mesh.material as THREE.ShaderMaterial | undefined;
  if (!mat || !mat.uniforms || !mat.fragmentShader || !mat.vertexShader) return;

  injectArcWorldPosVertex(mat);

  if (item.layer === "down") {
    if (mat.userData.__muiPatch !== "down") {
      mat.uniforms.uOpacityScale = { value: 0.72 };
      mat.fragmentShader = mat.fragmentShader
        .replace(
          "uniform float gapSize;",
          "uniform float gapSize;\nuniform float uOpacityScale;\nvarying vec3 vWorldPos;",
        )
        .replace(
          "gl_FragColor = vColor;",
          `
          ${HORIZON_FADE_GLSL}
          float gapDist = abs(vRelDistance - 0.5);
          if (gapDist < 0.06) discard;
          float gapFeather = smoothstep(0.06, 0.075, gapDist);
          gl_FragColor = vec4(vColor.rgb, vColor.a * uOpacityScale * gapFeather * horizonFade);
          `,
        );
      mat.userData.__muiPatch = "down";
      mat.needsUpdate = true;
    }
    mat.depthWrite = false;
    if (mat.blending !== THREE.NormalBlending) {
      mat.blending = THREE.NormalBlending;
      mat.needsUpdate = true;
    }
    return;
  }

  // "track": always-lit fiber rail with subtle internal light sweep (12% width, 4-6s staggered, peak ~1.6x)
  const sweepTint = new THREE.Color(pal.theme === "dark" ? "#e0f2fe" : "#0c4a6e");
  const sweepEnabledVal = enableSweep ? 1.0 : 0.0;
  if (mat.userData.__muiPatch !== "track") {
    mat.uniforms.uTime = { value: 0 };
    mat.uniforms.uSweepPeriod = { value: item.sweepPeriodSec };
    mat.uniforms.uSweepPhase = { value: item.seed };
    mat.uniforms.uSweepEnabled = { value: sweepEnabledVal };
    mat.uniforms.uSweepTint = { value: sweepTint };
    mat.fragmentShader = mat.fragmentShader
      .replace(
        "uniform float gapSize;",
        "uniform float gapSize;\nuniform float uTime;\nuniform float uSweepPeriod;\nuniform float uSweepPhase;\nuniform float uSweepEnabled;\nuniform vec3 uSweepTint;\nvarying vec3 vWorldPos;",
      )
      .replace(
        "gl_FragColor = vColor;",
        `
        ${HORIZON_FADE_GLSL}
        float sweepCenter = -0.06 + fract(uTime / max(uSweepPeriod, 0.1) + uSweepPhase) * 1.12;
        float sweepDist = abs(vRelDistance - sweepCenter);
        float bell = smoothstep(0.06, 0.0, sweepDist) * uSweepEnabled;
        float alphaBoost = 1.0 + 0.6 * bell;
        vec3 fiberRgb = mix(vColor.rgb, uSweepTint, 0.18 * bell);
        gl_FragColor = vec4(fiberRgb, clamp(vColor.a * alphaBoost, 0.0, 1.0) * horizonFade);
        `,
      );
    mat.userData.__muiPatch = "track";
    mat.needsUpdate = true;
  } else {
    if (mat.uniforms.uSweepPeriod) mat.uniforms.uSweepPeriod.value = item.sweepPeriodSec;
    if (mat.uniforms.uSweepPhase) mat.uniforms.uSweepPhase.value = item.seed;
    if (mat.uniforms.uSweepEnabled) mat.uniforms.uSweepEnabled.value = sweepEnabledVal;
    if (mat.uniforms.uSweepTint) mat.uniforms.uSweepTint.value.copy(sweepTint);
  }
  mat.depthWrite = false;
  if (mat.blending !== THREE.NormalBlending) {
    mat.blending = THREE.NormalBlending;
    mat.needsUpdate = true;
  }
}

/** Exact cubic Bezier midpoint altitude of three-globe's arc curve at t = 0.5 */
function exactBezierMidpointAltitude(angleRad: number, arcAlt: number): number {
  const rRatio = 0.25 * Math.cos(angleRad * 0.5) + 0.75 * (1 + 1.5 * arcAlt) * Math.cos(angleRad * 0.25);
  return Math.max(0.01, rRatio - 1);
}

/** Sample a single point + lateral tangent-normal along a pre-sampled 3D Bezier curve by true arc-length fraction */
function sampleCurve3DAtDistance(
  lane: SampledCurve3D,
  frac: number,
  sideOffset: number,
  outArr: Float32Array,
  outIdx3: number,
) {
  const { pts, sides, cumLen, worldLen } = lane;
  const n = CURVE_SAMPLES;
  const target = Math.max(0, Math.min(1, frac)) * worldLen;
  let lo = 0;
  let hi = n;
  while (lo + 1 < hi) {
    const mid = (lo + hi) >> 1;
    if (cumLen[mid] <= target) lo = mid;
    else hi = mid;
  }
  const segLen = cumLen[lo + 1] - cumLen[lo];
  const t = segLen > 1e-5 ? (target - cumLen[lo]) / segLen : 0;
  const i0 = lo * 3;
  const i1 = (lo + 1) * 3;
  const px = pts[i0] + (pts[i1] - pts[i0]) * t;
  const py = pts[i0 + 1] + (pts[i1 + 1] - pts[i0 + 1]) * t;
  const pz = pts[i0 + 2] + (pts[i1 + 2] - pts[i0 + 2]) * t;
  const sx = sides[i0] + (sides[i1] - sides[i0]) * t;
  const sy = sides[i0 + 1] + (sides[i1 + 1] - sides[i0 + 1]) * t;
  const sz = sides[i0 + 2] + (sides[i1 + 2] - sides[i0 + 2]) * t;
  outArr[outIdx3] = px + sx * sideOffset;
  outArr[outIdx3 + 1] = py + sy * sideOffset;
  outArr[outIdx3 + 2] = pz + sz * sideOffset;
}

/** Build the unified THREE.Points bidirectional particle system for all visible active arcs */
function buildParticleSystem(
  globe: GlobeInstance,
  arcs: ResolvedTopologyArc[],
  focusId: string,
  pal: TopologyPalette,
): ParticleSystemState | null {
  const lanes: SampledCurve3D[] = [];
  let totalParticles = 0;

  for (const arc of arcs) {
    if (arc.status === "down") continue;
    const upCount = particleCountForDirection(arc.effectiveUpBps, arc.upIntensity);
    const downCount = arc.hasDirectional
      ? particleCountForDirection(arc.effectiveDownBps, arc.downIntensity)
      : 0;
    if (upCount === 0 && downCount === 0) continue;

    const mid = greatCircleMidpoint(
      { lat: arc.startLat, lng: arc.startLng },
      { lat: arc.endLat, lng: arc.endLng },
    );
    const alt = arcAltitudeFor(mid.angleRad, arc.archScale);
    const cpAlt = alt * 1.5;
    const interp = geoInterpolate([arc.startLng, arc.startLat], [arc.endLng, arc.endLat]);
    const [m1Lng, m1Lat] = interp(0.25);
    const [m2Lng, m2Lat] = interp(0.75);

    const toVec = (lat: number, lng: number, a: number) => {
      const c = globe.getCoords(lat, lng, a);
      return new THREE.Vector3(c.x, c.y, c.z);
    };
    const curve = new THREE.CubicBezierCurve3(
      toVec(arc.startLat, arc.startLng, 0),
      toVec(m1Lat, m1Lng, cpAlt),
      toVec(m2Lat, m2Lng, cpAlt),
      toVec(arc.endLat, arc.endLng, 0),
    );

    const pts = new Float32Array((CURVE_SAMPLES + 1) * 3);
    const sides = new Float32Array((CURVE_SAMPLES + 1) * 3);
    const cumLen = new Float32Array(CURVE_SAMPLES + 1);
    const vecs: THREE.Vector3[] = new Array(CURVE_SAMPLES + 1);
    let worldLen = 0;

    for (let i = 0; i <= CURVE_SAMPLES; i++) {
      const v = curve.getPoint(i / CURVE_SAMPLES);
      vecs[i] = v;
      pts[i * 3] = v.x;
      pts[i * 3 + 1] = v.y;
      pts[i * 3 + 2] = v.z;
      if (i > 0) {
        worldLen += v.distanceTo(vecs[i - 1]);
      }
      cumLen[i] = worldLen;
    }

    const tangent = new THREE.Vector3();
    const radial = new THREE.Vector3();
    const side = new THREE.Vector3();
    for (let i = 0; i <= CURVE_SAMPLES; i++) {
      const prev = vecs[Math.max(0, i - 1)];
      const next = vecs[Math.min(CURVE_SAMPLES, i + 1)];
      tangent.subVectors(next, prev);
      if (tangent.lengthSq() < 1e-8) tangent.set(1, 0, 0);
      else tangent.normalize();
      radial.copy(vecs[i]).normalize();
      side.crossVectors(radial, tangent);
      if (side.lengthSq() < 1e-8) side.set(0, 1, 0);
      else side.normalize();
      sides[i * 3] = side.x;
      sides[i * 3 + 1] = side.y;
      sides[i * 3 + 2] = side.z;
    }

    const maxReadable = Math.max(2, Math.floor(worldLen / 3.0));
    const effUpCount = Math.min(upCount, maxReadable);
    const effDownCount = Math.min(downCount, maxReadable);

    const startIndexUp = totalParticles;
    totalParticles += effUpCount;
    const startIndexDown = totalParticles;
    totalParticles += effDownCount;

    lanes.push({
      arcId: arc.id,
      pts,
      sides,
      cumLen,
      worldLen: Math.max(1, worldLen),
      upCount: effUpCount,
      downCount: effDownCount,
      startIndexUp,
      startIndexDown,
      seed: arcPhaseSeed(arc.id),
    });
  }

  if (totalParticles === 0) return null;

  const positions = new Float32Array(totalParticles * 3);
  const colors = new Float32Array(totalParticles * 3);
  const alphas = new Float32Array(totalParticles);
  const sizes = new Float32Array(totalParticles);

  const arcById = new Map(arcs.map((a) => [a.id, a]));
  for (const lane of lanes) {
    const arc = arcById.get(lane.arcId)!;
    const focused = !focusId || arc.from === focusId || arc.to === focusId;
    const isDegraded = arc.status === "degraded";
    const alpha = focused ? 0.6 : 0.16;

    if (lane.upCount > 0) {
      const [r, g, b] = isDegraded ? pal.particleDegradedRgb : pal.particleUpRgb;
      // Total point quad size 3.3..4.0 CSS px -> solid inner core radius ~1.0..1.2 CSS px
      const sizeCss = 3.3 + arc.upIntensity * 0.7;
      for (let k = 0; k < lane.upCount; k++) {
        const idx = lane.startIndexUp + k;
        colors[idx * 3] = r / 255;
        colors[idx * 3 + 1] = g / 255;
        colors[idx * 3 + 2] = b / 255;
        alphas[idx] = alpha;
        sizes[idx] = sizeCss;
      }
    }

    if (lane.downCount > 0) {
      const [r, g, b] = isDegraded ? pal.particleDegradedRgb : pal.particleDownRgb;
      const sizeCss = 3.3 + arc.downIntensity * 0.7;
      for (let k = 0; k < lane.downCount; k++) {
        const idx = lane.startIndexDown + k;
        colors[idx * 3] = r / 255;
        colors[idx * 3 + 1] = g / 255;
        colors[idx * 3 + 2] = b / 255;
        alphas[idx] = alpha;
        sizes[idx] = sizeCss;
      }
    }
  }

  const geo = new THREE.BufferGeometry();
  const posAttr = new THREE.BufferAttribute(positions, 3);
  posAttr.setUsage(THREE.DynamicDrawUsage);
  geo.setAttribute("position", posAttr);
  geo.setAttribute("aColor", new THREE.BufferAttribute(colors, 3));
  geo.setAttribute("aAlpha", new THREE.BufferAttribute(alphas, 1));
  geo.setAttribute("aSize", new THREE.BufferAttribute(sizes, 1));

  const mat = new THREE.ShaderMaterial({
    transparent: true,
    depthWrite: false,
    blending: pal.useAdditive ? THREE.AdditiveBlending : THREE.NormalBlending,
    uniforms: {
      uPixelRatio: { value: globe.renderer().getPixelRatio() },
    },
    vertexShader: `
      attribute vec3 aColor;
      attribute float aAlpha;
      attribute float aSize;
      uniform float uPixelRatio;
      varying vec3 vColor;
      varying float vAlpha;
      varying vec3 vWorldPos;
      void main() {
        vColor = aColor;
        vAlpha = aAlpha;
        vec4 worldPos = modelMatrix * vec4(position, 1.0);
        vWorldPos = worldPos.xyz;
        gl_Position = projectionMatrix * viewMatrix * worldPos;
        gl_PointSize = aSize * uPixelRatio;
      }
    `,
    fragmentShader: `
      varying vec3 vColor;
      varying float vAlpha;
      varying vec3 vWorldPos;
      void main() {
        ${HORIZON_FADE_GLSL}
        float d = length(gl_PointCoord - vec2(0.5)) * 2.0;
        if (d > 1.0) discard;
        float edge = 1.0 - smoothstep(0.60, 1.0, d);
        gl_FragColor = vec4(vColor, vAlpha * edge * horizonFade);
      }
    `,
  });

  const points = new THREE.Points(geo, mat);
  points.name = "mui-fiber-particles";
  points.frustumCulled = false;
  points.renderOrder = 3;

  return { points, positions, lanes };
}

function boxesOverlap(a: RectBox, b: RectBox, pad = 3): boolean {
  return !(
    a.x + a.w < b.x - pad ||
    a.x > b.x + b.w + pad ||
    a.y + a.h < b.y - pad ||
    a.y > b.y + b.h + pad
  );
}

export const Globe3DCanvas = forwardRef<TopologyMapHandle, Globe3DCanvasProps>(function Globe3DCanvas(
  {
    clusters,
    arcs,
    selectedServerId,
    showLatency,
    autoSpin,
    theme,
    defaultCenter,
    onSelectCluster,
    onSelectServer,
    onClearSelection,
    onPovChange,
    onWebGLUnavailable,
  },
  ref,
) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const globeRef = useRef<GlobeInstance | null>(null);
  const starfieldRef = useRef<THREE.Points | null>(null);
  const oceanTexRef = useRef<THREE.CanvasTexture | null>(null);
  const nodeVisualCacheRef = useRef<Map<string, CustomNodeVisual>>(new Map());
  const breathingDiscsRef = useRef<Map<string, BreathingDiscRecord>>(new Map());
  const idleTimerRef = useRef<number | null>(null);
  const interactingRef = useRef(false);

  // Cached DOM wrappers & stable marker objects keyed by cluster.key / fault key.
  const pillCacheRef = useRef<Map<string, PillCacheEntry>>(new Map());
  const faultCacheRef = useRef<Map<string, FaultCacheEntry>>(new Map());
  const markerObjCacheRef = useRef<Map<string, HtmlMarkerItem>>(new Map());
  const clusterByKeyRef = useRef<Map<string, LocationCluster>>(new Map());
  const faultByKeyRef = useRef<Map<string, ResolvedTopologyArc>>(new Map());
  const markersRef = useRef<HtmlMarkerItem[]>([]);

  // Active shader & particle animation records
  const layeredArcsRef = useRef<RenderArcItem[]>([]);
  const trackSweepsRef = useRef<TrackSweepRecord[]>([]);
  const particleSystemRef = useRef<ParticleSystemState | null>(null);
  const lanePhaseRef = useRef<Map<string, number>>(new Map());
  const syncArcPatchesRef = useRef<() => void>(() => {});
  const clockRef = useRef({ elapsedMs: 0, lastTs: 0 });

  const selectedIdRef = useRef(selectedServerId);
  const connectedSetRef = useRef<Set<string>>(new Set());
  const themeRef = useRef(theme);
  themeRef.current = theme;

  const callbacksRef = useRef({
    onSelectCluster,
    onSelectServer,
    onClearSelection,
    onPovChange,
    onWebGLUnavailable,
  });
  callbacksRef.current = {
    onSelectCluster,
    onSelectServer,
    onClearSelection,
    onPovChange,
    onWebGLUnavailable,
  };

  const autoSpinRef = useRef(autoSpin);
  autoSpinRef.current = autoSpin;
  selectedIdRef.current = selectedServerId;

  const defaultCenterRef = useRef(defaultCenter);
  defaultCenterRef.current = defaultCenter;

  const reducedMotion = useMemo(() => prefersReducedMotion(), []);
  const palette = useMemo(() => getTopologyPalette(theme), [theme]);

  useImperativeHandle(ref, () => ({
    zoomIn() {
      const g = globeRef.current;
      if (!g) return;
      const pov = g.pointOfView();
      g.pointOfView({ altitude: Math.max(0.55, pov.altitude * 0.76) }, 260);
    },
    zoomOut() {
      const g = globeRef.current;
      if (!g) return;
      const pov = g.pointOfView();
      g.pointOfView({ altitude: Math.min(3.5, pov.altitude * 1.32) }, 260);
    },
    resetView() {
      const g = globeRef.current;
      if (!g) return;
      const c = defaultCenterRef.current;
      g.pointOfView({ lat: c.lat, lng: c.lng, altitude: DEFAULT_ALTITUDE }, 550);
    },
    flyTo(lat: number, lng: number, altitude = 1.4) {
      const g = globeRef.current;
      if (!g) return;
      const cur = g.pointOfView();
      g.pointOfView({ lat, lng, altitude: Math.min(cur.altitude, altitude) }, 650);
    },
    fitPoints(points: GeoPoint[]) {
      const g = globeRef.current;
      if (!g || points.length === 0) return;
      if (points.length === 1) {
        g.pointOfView({ lat: points[0].lat, lng: points[0].lng, altitude: 1.4 }, 650);
        return;
      }
      const vecs = points.map((p) => latLngToUnitVec3(p.lat, p.lng));
      let pairA = vecs[0];
      let pairB = vecs[1];
      let minPairDot = 2;
      for (let i = 0; i < vecs.length; i++) {
        for (let j = i + 1; j < vecs.length; j++) {
          const d = vecs[i].dot(vecs[j]);
          if (d < minPairDot) {
            minPairDot = d;
            pairA = vecs[i];
            pairB = vecs[j];
          }
        }
      }
      const sum = pairA.clone().add(pairB);
      const centerVec = sum.lengthSq() > 1e-6 ? sum.normalize() : vecs[0];
      let maxAngleRad = 0;
      for (const v of vecs) {
        const ang = Math.acos(Math.max(-1, Math.min(1, centerVec.dot(v))));
        if (ang > maxAngleRad) maxAngleRad = ang;
      }
      const maxAngleDeg = maxAngleRad * RAD;
      const center = unitVec3ToLatLng(centerVec);
      const altitude = Math.max(1.3, Math.min(2.6, 0.9 + maxAngleDeg / 60));
      g.pointOfView({ lat: center.lat, lng: center.lng, altitude }, 680);
    },
  }));

  // Update particle positions along pre-sampled 3D curves at constant ~40 px/s screen velocity
  const updateParticlesRef = useRef<(dtSec: number, animate: boolean) => void>(() => {});
  updateParticlesRef.current = (dtSec: number, animate: boolean) => {
    const sys = particleSystemRef.current;
    const globe = globeRef.current;
    const container = containerRef.current;
    if (!sys || !globe || !container) return;

    const pMat = sys.points.material as THREE.ShaderMaterial;
    if (pMat.uniforms?.uPixelRatio) {
      pMat.uniforms.uPixelRatio.value = globe.renderer().getPixelRatio();
    }

    const cam = globe.camera() as THREE.PerspectiveCamera;
    const camDist = cam.position.length();
    const dSurface = Math.max(25, camDist - 100);
    const viewH = container.clientHeight || 640;
    const fovRad = ((cam.fov || 50) * Math.PI) / 180;
    const pxPerWorldUnit = viewH / (2 * dSurface * Math.tan(fovRad / 2));

    const { positions, lanes } = sys;
    for (const lane of lanes) {
      let phase = lanePhaseRef.current.get(lane.arcId);
      if (phase === undefined) phase = lane.seed;
      if (animate && dtSec > 0) {
        const arcPxLen = Math.max(40, lane.worldLen * pxPerWorldUnit);
        phase = (phase + (PARTICLE_SPEED_PX_PER_SEC / arcPxLen) * dtSec) % 1;
      }
      lanePhaseRef.current.set(lane.arcId, phase);

      if (lane.upCount > 0) {
        for (let k = 0; k < lane.upCount; k++) {
          const frac = (phase + k / lane.upCount) % 1;
          sampleCurve3DAtDistance(
            lane,
            frac,
            LANE_OFFSET_3D_WORLD,
            positions,
            (lane.startIndexUp + k) * 3,
          );
        }
      }
      if (lane.downCount > 0) {
        const revPhase = (phase + 0.37) % 1;
        for (let k = 0; k < lane.downCount; k++) {
          const frac = 1 - ((revPhase + k / lane.downCount) % 1);
          sampleCurve3DAtDistance(
            lane,
            frac,
            -LANE_OFFSET_3D_WORLD,
            positions,
            (lane.startIndexDown + k) * 3,
          );
        }
      }
    }

    const posAttr = sys.points.geometry.getAttribute("position") as THREE.BufferAttribute;
    posAttr.needsUpdate = true;
  };

  // Update label dot-product limb fading, fault // break mark horizon hiding, and screen-space collision avoidance
  const layoutLabelsRef = useRef<() => void>(() => {});
  layoutLabelsRef.current = () => {
    const globe = globeRef.current;
    const container = containerRef.current;
    if (!globe || !container) return;

    const cam = globe.camera();
    const camPos = cam.position;
    const camDist = camPos.length();
    const camDir = camPos.clone().normalize();
    const toCenter = camDir.clone().negate();
    const horizonCos = Math.max(0, Math.min(0.95, 100 / Math.max(camDist, 100.1)));
    const globeCosAlpha = Math.sqrt(Math.max(0, 1 - (100 * 100) / Math.max(camDist * camDist, 10001)));
    const width = container.clientWidth || 1200;
    const height = container.clientHeight || 720;
    const focusId = selectedIdRef.current;
    const connected = connectedSetRef.current;

    const placed: RectBox[] = [];
    const viewport = container.parentElement;
    if (viewport) {
      const hostRect = container.getBoundingClientRect();
      for (const sel of [".topoDetailCard", ".topoLegendTop", ".topoTickerCard", ".topoZoomBar"]) {
        const node = viewport.querySelector(sel);
        if (!node) continue;
        const r = node.getBoundingClientRect();
        if (r.width <= 0 || r.height <= 0) continue;
        placed.push({
          x: r.left - hostRect.left - 4,
          y: r.top - hostRect.top - 4,
          w: r.width + 8,
          h: r.height + 8,
        });
      }
    }

    type Candidate = {
      el: HTMLButtonElement;
      sx: number;
      sy: number;
      w: number;
      h: number;
      baseOpacity: number;
      priority: number;
      isSelected: boolean;
    };

    const candidates: Candidate[] = [];

    for (const marker of markersRef.current) {
      if (marker.kind === "fault") {
        const entry = faultCacheRef.current.get(marker.key);
        if (!entry) continue;
        const w = globe.getCoords(marker.lat, marker.lng, marker.altitude);
        const worldPos = new THREE.Vector3(w.x, w.y, w.z);
        const dot = worldPos.clone().normalize().dot(camDir);
        const frontFade =
          dot <= horizonCos - 0.02
            ? 0
            : dot >= horizonCos + 0.06
              ? 1
              : (dot - (horizonCos - 0.02)) / 0.08;
        const toFrag = worldPos.sub(camPos).normalize();
        const limbMargin = toFrag.dot(toCenter) - globeCosAlpha;
        const silhouetteFade =
          limbMargin <= -0.002 ? 0 : limbMargin >= 0.024 ? 1 : (limbMargin + 0.002) / 0.026;
        const fade = frontFade * silhouetteFade;
        const isFocused = !focusId || marker.arc.from === focusId || marker.arc.to === focusId;
        const finalOpacity = fade * (isFocused ? 0.8 : 0.22);
        if (fade <= 0.02) {
          entry.btn.style.visibility = "hidden";
          entry.btn.style.opacity = "0";
          entry.btn.style.pointerEvents = "none";
        } else {
          entry.btn.style.visibility = "visible";
          entry.btn.style.opacity = finalOpacity.toFixed(3);
          entry.btn.style.pointerEvents = finalOpacity > 0.15 ? "auto" : "none";
        }
        continue;
      }

      const entry = pillCacheRef.current.get(marker.key);
      if (!entry) continue;
      const el = entry.btn;
      const c = marker.cluster;
      const normal = latLngToUnitVec3(c.lat, c.lon);
      const dot = normal.dot(camDir);
      const limbFade = dot <= 0.14 ? 0 : dot >= 0.3 ? 1 : (dot - 0.14) / 0.16;
      if (limbFade <= 0.01) {
        el.style.opacity = "0";
        el.style.pointerEvents = "none";
        continue;
      }

      const screen = globe.getScreenCoords(c.lat, c.lon, marker.altitude);
      if (
        !screen ||
        !Number.isFinite(screen.x) ||
        !Number.isFinite(screen.y) ||
        screen.x < -40 ||
        screen.x > width + 40 ||
        screen.y < -30 ||
        screen.y > height + 30
      ) {
        el.style.opacity = "0";
        el.style.pointerEvents = "none";
        continue;
      }

      const isSelected = Boolean(focusId && c.items.some((s) => s.id === focusId));
      const isConnected = Boolean(focusId && c.items.some((s) => connected.has(s.id)));
      const dimMult = focusId && !isSelected && !isConnected ? 0.26 : 1;
      const estW = Math.max(72, el.offsetWidth || c.label.length * 9 + 26);
      const estH = Math.max(22, el.offsetHeight || 22);
      const priority =
        (isSelected ? 1e12 : 0) +
        (isConnected ? 5e11 : 0) +
        (c.onlineCount > 0 ? 1e11 : 0) +
        c.totalBps;

      candidates.push({
        el,
        sx: screen.x,
        sy: screen.y,
        w: estW,
        h: estH,
        baseOpacity: limbFade * dimMult,
        priority,
        isSelected,
      });
    }

    candidates.sort((a, b) => (b.priority !== a.priority ? b.priority - a.priority : a.sy - b.sy));
    const maxShift = 44;

    for (const item of candidates) {
      const baseY = item.sy - item.h / 2;
      const sides = [
        { offsetX: 10, x: item.sx + 10 },
        { offsetX: -10 - item.w, x: item.sx - 10 - item.w },
      ];

      let chosen: { box: RectBox; offsetX: number; shiftY: number } | null = null;
      for (const side of sides) {
        if (side.x < 4 || side.x + item.w > width - 4) continue;
        let shiftY = 0;
        let ok = true;
        for (let attempt = 0; attempt < 4; attempt++) {
          const box: RectBox = { x: side.x, y: baseY + shiftY, w: item.w, h: item.h };
          const clash = placed.find((b) => boxesOverlap(box, b, 3));
          if (!clash) {
            chosen = { box, offsetX: side.offsetX, shiftY };
            break;
          }
          const nextShift = clash.y + clash.h + 4 - baseY;
          if (nextShift > maxShift) {
            ok = false;
            break;
          }
          shiftY = nextShift;
        }
        if (chosen && ok) break;
      }

      if (!chosen && item.isSelected) {
        chosen = {
          box: { x: item.sx + 10, y: baseY, w: item.w, h: item.h },
          offsetX: 10,
          shiftY: 0,
        };
      }

      if (!chosen) {
        item.el.style.opacity = "0";
        item.el.style.pointerEvents = "none";
      } else {
        placed.push(chosen.box);
        item.el.style.transform = `translate(${Math.round(chosen.offsetX)}px, calc(-50% + ${Math.round(chosen.shiftY)}px))`;
        item.el.style.opacity = item.baseOpacity.toFixed(3);
        item.el.style.pointerEvents = item.baseOpacity > 0.15 ? "auto" : "none";
      }
    }
  };

  // Mount Three.js / globe.gl instance once
  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;

    let globe: GlobeInstance;
    try {
      globe = new Globe(el, {
        animateIn: false,
        rendererConfig: { antialias: true, alpha: true, powerPreference: "high-performance" },
      });
    } catch {
      callbacksRef.current.onWebGLUnavailable();
      return;
    }

    globeRef.current = globe;
    const rect = el.getBoundingClientRect();
    globe
      .width(Math.max(300, Math.round(rect.width)))
      .height(Math.max(300, Math.round(rect.height)))
      .backgroundColor("rgba(0,0,0,0)")
      .showGlobe(true)
      .showGraticules(false)
      .showAtmosphere(true)
      .atmosphereAltitude(0.2)
      .hexPolygonsData(worldFeatures)
      .hexPolygonResolution(LAND_H3_RESOLUTION)
      .hexPolygonMargin(0.3)
      .hexPolygonUseDots(true)
      .hexPolygonAltitude(0.006)
      .hexPolygonsTransitionDuration(0)
      .arcsTransitionDuration(0)
      .pointsTransitionDuration(0)
      .htmlTransitionDuration(0)
      .arcStartLat((d) => (d as RenderArcItem).startLat)
      .arcStartLng((d) => (d as RenderArcItem).startLng)
      .arcEndLat((d) => (d as RenderArcItem).endLat)
      .arcEndLng((d) => (d as RenderArcItem).endLng)
      // Low subsea-cable arch cap with parallel bundle spread multiplier
      .arcAltitude((d) => {
        const item = d as RenderArcItem;
        return arcAltitudeFor(item.angleRad, item.archScale);
      })
      .arcCurveResolution(56)
      .arcCircularResolution(8)
      .pointLat((d) => (d as LocationCluster).lat)
      .pointLng((d) => (d as LocationCluster).lon)
      // Online node breathing surface glow disc + subtle radial pillar
      .customThreeObject((d) => {
        const node = d as CustomNodeVisual;
        const pal = getTopologyPalette(themeRef.current);
        const group = new THREE.Group();

        const discGeo = new THREE.CircleGeometry(1, 32);
        discGeo.rotateX(-Math.PI / 2);
        const disc = new THREE.Mesh(discGeo, createNearFieldDiscMaterial(pal));
        disc.name = "near-field-disc";
        disc.renderOrder = 1;
        group.add(disc);

        const pillarGeo = new THREE.CylinderGeometry(0.14, 0.34, 1, 10, 1, true);
        pillarGeo.translate(0, 0.5, 0);
        const pillar = new THREE.Mesh(pillarGeo, createPillarMaterial(pal, node.isSelected));
        pillar.name = "node-pillar";
        pillar.renderOrder = 2;
        group.add(pillar);

        return group;
      })
      .customThreeObjectUpdate((obj, d) => {
        const node = d as CustomNodeVisual;
        const pal = getTopologyPalette(themeRef.current);
        const coords = globe.getCoords(node.lat, node.lng, 0.008);
        obj.position.set(coords.x, coords.y, coords.z);
        const normal = new THREE.Vector3(coords.x, coords.y, coords.z).normalize();
        obj.quaternion.setFromUnitVectors(UP_AXIS, normal);

        const disc = obj.getObjectByName("near-field-disc") as THREE.Mesh | undefined;
        if (disc) {
          const discR = 5.4 + node.trafficNorm * 4.2 + (node.isSelected ? 1.8 : 0);
          const basePeak = (pal.theme === "dark" ? 0.24 : 0.18) * (node.isSelected ? 1.28 : 1.0);
          disc.scale.set(discR, 1, discR);
          const mat = disc.material as THREE.ShaderMaterial;
          const [r, g, b] = pal.dotActiveGlowRgb;
          mat.uniforms.uColor.value.setRGB(r / 255, g / 255, b / 255);
          mat.uniforms.uPeak.value = Math.min(0.35, basePeak);
          if (mat.blending !== THREE.NormalBlending) {
            mat.blending = THREE.NormalBlending;
            mat.needsUpdate = true;
          }
          breathingDiscsRef.current.set(node.key, {
            mesh: disc,
            baseRadius: discR,
            basePeak: Math.min(0.32, basePeak),
            seed: arcPhaseSeed(node.key),
          });
        }

        const pillar = obj.getObjectByName("node-pillar") as THREE.Mesh | undefined;
        if (pillar) {
          const h = node.isSelected ? 6.2 : 3.6 + node.trafficNorm * 1.2;
          const wScale = node.isSelected ? 1.15 : 0.95;
          pillar.scale.set(wScale, h, wScale);
          const mat = pillar.material as THREE.ShaderMaterial;
          mat.uniforms.uColor.value.set(node.isSelected ? pal.pillarSelected : pal.pillarOnline);
          mat.uniforms.uOpacity.value = node.isSelected ? 0.65 : 0.42;
          if (mat.blending !== THREE.NormalBlending) {
            mat.blending = THREE.NormalBlending;
            mat.needsUpdate = true;
          }
        }
      })
      .htmlLat((d) => (d as HtmlMarkerItem).lat)
      .htmlLng((d) => (d as HtmlMarkerItem).lng)
      .htmlAltitude((d) => (d as HtmlMarkerItem).altitude)
      .htmlElementVisibilityModifier(() => {})
      .htmlElement((obj) => {
        const marker = obj as HtmlMarkerItem;
        if (marker.kind === "fault") {
          let entry = faultCacheRef.current.get(marker.key);
          if (!entry) {
            const anchor = document.createElement("div");
            anchor.className = "topoFaultAnchor";
            const btn = document.createElement("button");
            btn.type = "button";
            btn.className = "topoFaultBreak";
            btn.innerHTML =
              '<svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true"><line x1="2.2" y1="8" x2="4.6" y2="2" /><line x1="5.4" y1="8" x2="7.8" y2="2" /></svg>';
            const k = marker.key;
            btn.addEventListener("click", (ev) => {
              ev.stopPropagation();
              const cur = faultByKeyRef.current.get(k);
              if (cur) callbacksRef.current.onSelectServer(cur.from);
            });
            anchor.append(btn);
            entry = { anchor, btn };
            faultCacheRef.current.set(marker.key, entry);
          }
          entry.btn.title = `${marker.arc.fromServer.name} → ${marker.arc.toServer.name} · 故障`;
          return entry.anchor;
        }

        let entry = pillCacheRef.current.get(marker.key);
        if (!entry) {
          const anchor = document.createElement("div");
          anchor.className = "topoNodeAnchor";
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "topoNodePill";
          const dot = document.createElement("span");
          dot.className = "topoNodePillDot";
          const textEl = document.createElement("span");
          textEl.className = "topoNodePillText";
          btn.append(dot, textEl);
          const k = marker.key;
          btn.addEventListener("click", (ev) => {
            ev.stopPropagation();
            const latest = clusterByKeyRef.current.get(k);
            if (latest) callbacksRef.current.onSelectCluster(latest);
          });
          anchor.append(btn);
          entry = { anchor, btn, textEl };
          pillCacheRef.current.set(marker.key, entry);
        }
        const c = marker.cluster;
        const focusId = selectedIdRef.current;
        const connected = connectedSetRef.current;
        const isSelected = Boolean(focusId && c.items.some((s) => s.id === focusId));
        const isDimmed = Boolean(focusId && !c.items.some((s) => connected.has(s.id)));
        entry.btn.className = `topoNodePill${c.onlineCount > 0 ? " is-online" : " is-offline"}${isSelected ? " is-selected" : ""}${isDimmed ? " is-dimmed" : ""}`;
        entry.textEl.textContent = c.label;
        return entry.anchor;
      })
      .onPointClick((pt) => {
        callbacksRef.current.onSelectCluster(pt as LocationCluster);
      })
      .onArcClick((arcObj) => {
        const arc = arcObj as RenderArcItem;
        callbacksRef.current.onSelectServer(arc.from);
      })
      .onGlobeClick(() => {
        callbacksRef.current.onClearSelection();
      })
      .onZoom((pov) => {
        callbacksRef.current.onPovChange?.(pov.lat, pov.lng);
      });

    const stars = createStarfield();
    starfieldRef.current = stars;
    globe.scene().add(stars);

    const controls = globe.controls();
    controls.enableDamping = true;
    controls.dampingFactor = 0.08;
    controls.enablePan = false;
    controls.minDistance = 128;
    controls.maxDistance = 470;
    controls.rotateSpeed = 0.65;
    controls.zoomSpeed = 0.8;
    controls.autoRotateSpeed = 0.22;

    const handleControlStart = () => {
      interactingRef.current = true;
      controls.autoRotate = false;
      if (idleTimerRef.current !== null) {
        window.clearTimeout(idleTimerRef.current);
        idleTimerRef.current = null;
      }
    };
    const handleControlEnd = () => {
      interactingRef.current = false;
      const pov = globe.pointOfView();
      callbacksRef.current.onPovChange?.(pov.lat, pov.lng);
      layoutLabelsRef.current();
      if (idleTimerRef.current !== null) {
        window.clearTimeout(idleTimerRef.current);
      }
      idleTimerRef.current = window.setTimeout(() => {
        if (!interactingRef.current && autoSpinRef.current && !selectedIdRef.current && !reducedMotion) {
          controls.autoRotate = true;
        }
      }, 4500);
    };
    controls.addEventListener("start", handleControlStart);
    controls.addEventListener("end", handleControlEnd);

    const initCenter = defaultCenterRef.current;
    globe.pointOfView({ lat: initCenter.lat, lng: initCenter.lng, altitude: DEFAULT_ALTITUDE }, 0);
    callbacksRef.current.onPovChange?.(initCenter.lat, initCenter.lng);

    // Unified visibility-aware RAF loop:
    //   - Throttled (160ms) label collision & limb fade
    //   - Ensures newly digested arc meshes have horizon + fiber sweep shaders patched
    //   - Fiber internal sweep uTime advance (4-6s)
    //   - Dual-lane bidirectional particle stream (constant ~40 px/s screen speed)
    //   - Subtle 2.4s sine breathing on online node surface glow discs
    let rafId = 0;
    let lastLayoutAt = 0;
    const tick = (ts: number) => {
      if (document.hidden) {
        rafId = 0;
        clockRef.current.lastTs = 0;
        return;
      }
      rafId = window.requestAnimationFrame(tick);

      let dtSec = 0;
      if (clockRef.current.lastTs > 0) {
        const dtMs = Math.min(100, Math.max(0, ts - clockRef.current.lastTs));
        clockRef.current.elapsedMs += dtMs;
        dtSec = dtMs / 1000;
      }
      clockRef.current.lastTs = ts;
      const elapsedSec = clockRef.current.elapsedMs / 1000;

      if (ts - lastLayoutAt >= 160) {
        lastLayoutAt = ts;
        layoutLabelsRef.current();
      }

      if (layeredArcsRef.current.length > 0) {
        let needsPatch = false;
        for (const item of layeredArcsRef.current) {
          const mesh = item.__threeObjArc?.children?.[0] as THREE.Mesh | undefined;
          const mat = mesh?.material as THREE.ShaderMaterial | undefined;
          if (mat && mat.userData.__muiPatch !== item.layer) {
            needsPatch = true;
            break;
          }
        }
        if (needsPatch) syncArcPatchesRef.current();
      }

      if (!reducedMotion) {
        // 1) Update fiber internal sweep time uniform
        for (const rec of trackSweepsRef.current) {
          if (rec.mat.uniforms.uTime) {
            rec.mat.uniforms.uTime.value = elapsedSec;
          }
        }

        // 2) Advance dual-lane bidirectional particle stream at constant ~40 px/s
        updateParticlesRef.current(dtSec, true);

        // 3) Gentle 2.4s sine breathing on online node surface glow discs
        for (const rec of breathingDiscsRef.current.values()) {
          const wave = Math.sin((elapsedSec / 2.4) * TAU + rec.seed * TAU);
          const r = rec.baseRadius * (1 + 0.08 * wave);
          rec.mesh.scale.set(r, 1, r);
          const mat = rec.mesh.material as THREE.ShaderMaterial;
          if (mat.uniforms?.uPeak) {
            mat.uniforms.uPeak.value = rec.basePeak * (1 + 0.14 * wave);
          }
        }
      }
    };

    const syncVisibility = () => {
      if (document.hidden) {
        if (rafId) {
          window.cancelAnimationFrame(rafId);
          rafId = 0;
        }
        clockRef.current.lastTs = 0;
        globe.pauseAnimation?.();
      } else {
        globe.resumeAnimation?.();
        if (!rafId) {
          clockRef.current.lastTs = performance.now();
          rafId = window.requestAnimationFrame(tick);
        }
      }
    };

    syncVisibility();
    document.addEventListener("visibilitychange", syncVisibility);

    const observer = new ResizeObserver((entries) => {
      const box = entries[0]?.contentRect;
      if (!box || box.width <= 0 || box.height <= 0) return;
      globe.renderer().setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
      globe.width(Math.round(box.width)).height(Math.round(box.height));
      layoutLabelsRef.current();
    });
    observer.observe(el);

    return () => {
      document.removeEventListener("visibilitychange", syncVisibility);
      if (rafId) window.cancelAnimationFrame(rafId);
      if (idleTimerRef.current !== null) {
        window.clearTimeout(idleTimerRef.current);
        idleTimerRef.current = null;
      }
      controls.removeEventListener("start", handleControlStart);
      controls.removeEventListener("end", handleControlEnd);
      observer.disconnect();
      pillCacheRef.current.clear();
      faultCacheRef.current.clear();
      markerObjCacheRef.current.clear();
      nodeVisualCacheRef.current.clear();
      breathingDiscsRef.current.clear();
      trackSweepsRef.current = [];
      if (particleSystemRef.current) {
        globe.scene().remove(particleSystemRef.current.points);
        particleSystemRef.current.points.geometry.dispose();
        (particleSystemRef.current.points.material as THREE.Material).dispose();
        particleSystemRef.current = null;
      }
      if (starfieldRef.current) {
        globe.scene().remove(starfieldRef.current);
        starfieldRef.current.geometry.dispose();
        (starfieldRef.current.material as THREE.Material).dispose();
        starfieldRef.current = null;
      }
      if (oceanTexRef.current) {
        oceanTexRef.current.dispose();
        oceanTexRef.current = null;
      }
      globe._destructor();
      globeRef.current = null;
    };
  }, [reducedMotion]);

  // Apply dark/light theme procedural ocean texture, dot-matrix continents, starfield & atmosphere
  useEffect(() => {
    const globe = globeRef.current;
    if (!globe) return;

    const prevOcean = oceanTexRef.current;
    const nextOcean = createTechOceanTexture(palette);
    oceanTexRef.current = nextOcean;
    if (prevOcean) prevOcean.dispose();

    const mat = new THREE.MeshPhongMaterial({
      map: nextOcean,
      emissive: new THREE.Color(palette.oceanEmissive),
      emissiveIntensity: theme === "dark" ? 0.55 : 0.1,
      specular: new THREE.Color(palette.oceanSpecular),
      shininess: theme === "dark" ? 15 : 6,
    });
    globe
      .globeMaterial(mat)
      .atmosphereColor(palette.atmosphere)
      .hexPolygonColor(() => palette.dot);

    if (starfieldRef.current) {
      starfieldRef.current.visible = theme === "dark";
    }
  }, [palette, theme]);

  // Sync auto-rotate toggle
  useEffect(() => {
    const globe = globeRef.current;
    if (!globe) return;
    const controls = globe.controls();
    if (!autoSpin || reducedMotion || Boolean(selectedServerId)) {
      controls.autoRotate = false;
    } else if (!interactingRef.current) {
      controls.autoRotate = true;
    }
  }, [autoSpin, reducedMotion, selectedServerId]);

  // One solid fiber rail per arc: "track" for normal/degraded, "down" for 12%-gap fault rail
  const layeredArcs = useMemo<RenderArcItem[]>(() => {
    const out: RenderArcItem[] = [];
    for (const arc of arcs) {
      const mid = greatCircleMidpoint(
        { lat: arc.startLat, lng: arc.startLng },
        { lat: arc.endLat, lng: arc.endLng },
      );
      const seed = arcPhaseSeed(arc.id);
      if (arc.status === "down") {
        out.push({
          ...arc,
          renderKey: `${arc.id}:down`,
          layer: "down",
          angleRad: mid.angleRad,
          sweepPeriodSec: 0,
          seed,
        });
      } else {
        out.push({
          ...arc,
          renderKey: `${arc.id}:track`,
          layer: "track",
          angleRad: mid.angleRad,
          sweepPeriodSec: fiberSweepPeriodSec(seed),
          seed,
        });
      }
    }
    return out;
  }, [arcs]);

  // Sync fiber rails + patch horizon fadeout & internal fiber sweep shaders + 2-line directional tooltip
  useEffect(() => {
    const globe = globeRef.current;
    if (!globe) return;
    const focusId = selectedServerId;

    layeredArcsRef.current = layeredArcs;

    globe
      .arcsData(layeredArcs)
      .arcColor((obj: object) => {
        const a = obj as RenderArcItem;
        const focused = !focusId || a.from === focusId || a.to === focusId;
        if (a.layer === "down") {
          return focusId && focused ? palette.downBright : palette.down;
        }
        if (a.status === "degraded") return focused ? palette.railDegraded : palette.railDegradedDim;
        return focused ? palette.rail : palette.railDim;
      })
      .arcStroke((obj) => {
        const a = obj as RenderArcItem;
        const focused = !focusId || a.from === focusId || a.to === focusId;
        if (a.layer === "down") {
          if (focusId && focused) return 0.24;
          return !focusId ? 0.17 : 0.11;
        }
        const trackW = 0.11 + a.intensity * 0.07; // ~1.0 to 1.6 CSS px at default altitude
        return focused ? trackW : trackW * 0.62;
      })
      .arcDashLength(() => 1)
      .arcDashGap(() => 0)
      .arcDashInitialGap(() => 0)
      .arcDashAnimateTime(() => 0)
      .arcLabel((obj) => {
        const a = obj as RenderArcItem;
        const line1 = a.hasDirectional
          ? `去程 ${formatSpeedBps(a.effectiveUpBps)} · 回程 ${formatSpeedBps(a.effectiveDownBps)}`
          : `去程 ${formatSpeedBps(a.effectiveUpBps)}`;
        const statusText = arcStatusLabel(a.status);
        const latText =
          showLatency && typeof a.latencyMs === "number" ? ` · ${Math.round(a.latencyMs)} ms` : "";
        const line2 = `${statusText}${latText}`;
        return `<div class="topoGlobeTip monTabular"><strong>${escapeHtml(line1)}</strong><span>${escapeHtml(line2)}</span></div>`;
      });

    const applyMeshPatches = () => {
      const nextSweeps: TrackSweepRecord[] = [];
      for (const item of layeredArcs) {
        const grp = item.__threeObjArc;
        const mesh = grp?.children?.[0] as THREE.Mesh | undefined;
        if (!mesh) continue;
        patchArcMeshMaterial(mesh, item, palette, !reducedMotion);
        const mat = mesh.material as THREE.ShaderMaterial | undefined;
        if (item.layer === "down") {
          const focused = !focusId || item.from === focusId || item.to === focusId;
          if (mat?.uniforms?.uOpacityScale) {
            mat.uniforms.uOpacityScale.value = focusId && focused ? 0.85 : !focusId ? 0.72 : 0.22;
          }
        } else if (mat) {
          if (mat.uniforms?.uTime) {
            mat.uniforms.uTime.value = clockRef.current.elapsedMs / 1000;
          }
          nextSweeps.push({ mat });
        }
      }
      trackSweepsRef.current = nextSweeps;
    };
    syncArcPatchesRef.current = applyMeshPatches;
    applyMeshPatches();
    const patchRaf = window.requestAnimationFrame(applyMeshPatches);
    const patchTimer = window.setTimeout(applyMeshPatches, 80);
    return () => {
      window.cancelAnimationFrame(patchRaf);
      window.clearTimeout(patchTimer);
    };
  }, [layeredArcs, selectedServerId, showLatency, palette, reducedMotion]);

  // Rebuild unified THREE.Points bidirectional particle stream when arcs / focus / theme changes
  useEffect(() => {
    const globe = globeRef.current;
    if (!globe) return;

    if (particleSystemRef.current) {
      globe.scene().remove(particleSystemRef.current.points);
      particleSystemRef.current.points.geometry.dispose();
      (particleSystemRef.current.points.material as THREE.Material).dispose();
      particleSystemRef.current = null;
    }

    const nextSys = buildParticleSystem(globe, arcs, selectedServerId, palette);
    if (nextSys) {
      particleSystemRef.current = nextSys;
      globe.scene().add(nextSys.points);
      // Populate initial positions immediately (also provides static particle distribution for reducedMotion)
      updateParticlesRef.current(0, false);
    }
  }, [arcs, selectedServerId, palette]);

  // Sync online near-field ground glow discs + translucent vertical light pillars
  useEffect(() => {
    const globe = globeRef.current;
    if (!globe) return;
    const activeKeys = new Set<string>();
    const list: CustomNodeVisual[] = [];
    for (const c of clusters) {
      if (c.onlineCount <= 0) continue;
      activeKeys.add(c.key);
      const trafficNorm = Math.min(1, Math.log10(1 + c.totalBps / 1e5) / 3.2);
      const isSelected = Boolean(selectedServerId && c.items.some((s) => s.id === selectedServerId));
      let item = nodeVisualCacheRef.current.get(c.key);
      if (item) {
        item.lat = c.lat;
        item.lng = c.lon;
        item.trafficNorm = trafficNorm;
        item.isSelected = isSelected;
      } else {
        item = { key: c.key, lat: c.lat, lng: c.lon, trafficNorm, isSelected };
        nodeVisualCacheRef.current.set(c.key, item);
      }
      list.push(item);
    }
    for (const key of [...nodeVisualCacheRef.current.keys()]) {
      if (!activeKeys.has(key)) {
        nodeVisualCacheRef.current.delete(key);
        breathingDiscsRef.current.delete(key);
      }
    }
    globe.customLayerData(list);
  }, [clusters, selectedServerId, theme]);

  // Sync 3D node pins + cached DOM pills + surface-pinned static // fault break marks
  useEffect(() => {
    const globe = globeRef.current;
    if (!globe) return;
    const focusId = selectedServerId;

    const connectedToFocus = new Set<string>();
    if (focusId) {
      connectedToFocus.add(focusId);
      for (const a of arcs) {
        if (a.from === focusId) connectedToFocus.add(a.to);
        if (a.to === focusId) connectedToFocus.add(a.from);
      }
    }
    connectedSetRef.current = connectedToFocus;

    const stableMarkers: HtmlMarkerItem[] = [];
    const activeClusterKeys = new Set<string>();
    const activeFaultKeys = new Set<string>();
    const activeMarkerKeys = new Set<string>();

    for (const c of clusters) {
      activeClusterKeys.add(c.key);
      activeMarkerKeys.add(c.key);
      clusterByKeyRef.current.set(c.key, c);

      let marker = markerObjCacheRef.current.get(c.key);
      if (marker && marker.kind === "cluster") {
        marker.lat = c.lat;
        marker.lng = c.lon;
        marker.altitude = 0.024;
        marker.cluster = c;
      } else {
        marker = { kind: "cluster", key: c.key, lat: c.lat, lng: c.lon, altitude: 0.024, cluster: c };
        markerObjCacheRef.current.set(c.key, marker);
      }
      stableMarkers.push(marker);

      const entry = pillCacheRef.current.get(c.key);
      if (entry) {
        const isSelected = Boolean(focusId && c.items.some((s) => s.id === focusId));
        const isDimmed = Boolean(focusId && !c.items.some((s) => connectedToFocus.has(s.id)));
        const nextClass = `topoNodePill${c.onlineCount > 0 ? " is-online" : " is-offline"}${isSelected ? " is-selected" : ""}${isDimmed ? " is-dimmed" : ""}`;
        if (entry.btn.className !== nextClass) entry.btn.className = nextClass;
        if (entry.textEl.textContent !== c.label) entry.textEl.textContent = c.label;
      }
    }

    for (const arc of arcs) {
      if (arc.status !== "down") continue;
      const key = `fault:${arc.id}`;
      activeFaultKeys.add(key);
      activeMarkerKeys.add(key);
      faultByKeyRef.current.set(key, arc);

      const mid = greatCircleMidpoint(
        { lat: arc.startLat, lng: arc.startLng },
        { lat: arc.endLat, lng: arc.endLng },
      );
      const arcAlt = arcAltitudeFor(mid.angleRad, arc.archScale);
      const apexAlt = exactBezierMidpointAltitude(mid.angleRad, arcAlt);
      let marker = markerObjCacheRef.current.get(key);
      if (marker && marker.kind === "fault") {
        marker.lat = mid.lat;
        marker.lng = mid.lng;
        marker.altitude = apexAlt;
        marker.arc = arc;
      } else {
        marker = { kind: "fault", key, lat: mid.lat, lng: mid.lng, altitude: apexAlt, arc };
        markerObjCacheRef.current.set(key, marker);
      }
      stableMarkers.push(marker);

      const entry = faultCacheRef.current.get(key);
      if (entry) {
        entry.btn.title = `${arc.fromServer.name} → ${arc.toServer.name} · 故障`;
      }
    }

    for (const key of [...markerObjCacheRef.current.keys()]) {
      if (!activeMarkerKeys.has(key)) markerObjCacheRef.current.delete(key);
    }
    for (const key of [...pillCacheRef.current.keys()]) {
      if (!activeClusterKeys.has(key)) {
        pillCacheRef.current.delete(key);
        clusterByKeyRef.current.delete(key);
      }
    }
    for (const key of [...faultCacheRef.current.keys()]) {
      if (!activeFaultKeys.has(key)) {
        faultCacheRef.current.delete(key);
        faultByKeyRef.current.delete(key);
      }
    }
    markersRef.current = stableMarkers;

    globe
      .pointsData(clusters)
      .pointAltitude((obj) => {
        const c = obj as LocationCluster;
        const active = focusId && c.items.some((s) => s.id === focusId);
        return active ? 0.022 : 0.01;
      })
      .pointRadius((obj) => {
        const c = obj as LocationCluster;
        const active = focusId && c.items.some((s) => s.id === focusId);
        return (active ? 0.42 : 0.28) + (c.items.length > 1 ? 0.08 : 0);
      })
      .pointColor((obj) => {
        const c = obj as LocationCluster;
        if (c.onlineCount === 0) return palette.nodeOffline;
        if (focusId && c.items.some((s) => s.id === focusId)) return palette.nodeSelected;
        return palette.nodeOnline;
      })
      .htmlElementsData(stableMarkers);

    const layoutRaf = window.requestAnimationFrame(() => layoutLabelsRef.current());
    return () => window.cancelAnimationFrame(layoutRaf);
  }, [clusters, arcs, selectedServerId, palette]);

  return <div ref={containerRef} className="topoCanvasHost" aria-label="3D 实时光纤粒子流拓扑地球" />;
});
