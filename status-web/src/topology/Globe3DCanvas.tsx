import { forwardRef, useEffect, useImperativeHandle, useMemo, useRef } from "react";
import { geoInterpolate } from "d3-geo";
import Globe, { type GlobeInstance } from "globe.gl";
import * as THREE from "three";
import type { StatusTheme } from "../theme";
import { ArcChannelCard, buildArcHoverHtml } from "./arcCard";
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
import type { ResolvedTopologyArc } from "./types";

export type GeoPoint = { lat: number; lng: number };

export type FitPointsOptions = {
  drawerOpen?: boolean;
  drawerRatio?: number;
};

export type TopologyMapHandle = {
  zoomIn: () => void;
  zoomOut: () => void;
  resetView: () => void;
  flyTo: (lat: number, lng: number, altitude?: number) => void;
  fitPoints: (points: GeoPoint[], opts?: FitPointsOptions) => void;
};

type Globe3DCanvasProps = {
  clusters: LocationCluster[];
  arcs: ResolvedTopologyArc[];
  selectedServerId: string;
  pinnedArcId: string;
  showLatency: boolean;
  autoSpin: boolean;
  theme: StatusTheme;
  defaultCenter: GeoPoint;
  suppressFloatingPinCard?: boolean;
  mobileDrawerRatio?: number;
  onSelectCluster: (cluster: LocationCluster) => void;
  onPinArc: (arcId: string) => void;
  onClearPinnedArc: () => void;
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
  layer: "track" | "down" | "hit";
  angleRad: number;
  sweepPeriodSec: number;
  seed: number;
  baseStroke: number;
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
  isOnline: boolean;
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

type LightNodeMeshRecord = {
  borderMesh: THREE.Mesh;
  fillMesh: THREE.Mesh;
  isSelected: boolean;
  isOnline: boolean;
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
const GLOBE_RADIUS = 100;
const CURVE_SAMPLES = 64;
const DEG = Math.PI / 180;
const RAD = 180 / Math.PI;
const TAU = Math.PI * 2;
const UP_AXIS = new THREE.Vector3(0, 1, 0);

/**
 * Aspect-ratio minimum altitude so the full globe contour fits inside the canvas.
 *
 * Derivation (globe.gl vertical FOV vfov = 50° default, read dynamically from camera.fov):
 *   - Globe radius R = 100; camera-to-center distance D = R * (1 + altitude).
 *   - Apparent angular radius of the sphere from distance D is alpha = asin(R / D).
 *   - Horizontal half-FOV: hHalf = atan(tan(vfov / 2) * aspect), where aspect = width / height.
 *   - Requiring the globe diameter to stay within 92% of the canvas width:
 *       asin(R / D) <= 0.92 * hHalf
 *       => D >= R / sin(0.92 * hHalf)
 *       => altitude_min = 1 / sin(0.92 * hHalf) - 1
 *   - Reference values:
 *       375x812 raw aspect (0.462): hHalf ≈ 12.2°, altitude_min ≈ 4.14
 *       375x812 canvas (~375x610, aspect ≈ 0.61): hHalf ≈ 15.9°, altitude_min ≈ 2.97 (~3.4 at tighter aspect)
 *       Desktop landscape (1440x740, aspect ≈ 1.95): hHalf ≈ 42.2°, altitude_min ≈ 0.59 < 1.45 (desktop unchanged)
 *   - On short landscape phones (height < 420, e.g. 844x390), also apply the same 92% bound
 *     vertically against vHalf = vfov / 2 (altitude_min ≈ 1.56) so top/bottom limb stays in frame.
 */
function computeMinWholeGlobeAltitude(width: number, height: number, fovDeg: number): number {
  const safeW = Math.max(1, width);
  const safeH = Math.max(1, height);
  const vHalf = ((fovDeg || 50) * DEG) / 2;
  const aspect = safeW / safeH;
  const hHalf = Math.atan(Math.tan(vHalf) * aspect);
  const horizAltMin = 1 / Math.sin(Math.min(Math.PI / 2 - 0.02, 0.92 * hHalf)) - 1;
  if (safeH < 420) {
    const vertAltMin = 1 / Math.sin(Math.min(Math.PI / 2 - 0.02, 0.92 * vHalf)) - 1;
    return Math.max(horizAltMin, vertAltMin);
  }
  return horizAltMin;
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
  mat.uniforms.uHoverExpand = { value: 0 };
  mat.vertexShader =
    "uniform float uHoverExpand;\nvarying vec3 vWorldPos;\n" +
    mat.vertexShader
      .replace(
        "void main() {",
        "void main() {\n      vec3 muiPos = position + normal * uHoverExpand;\n      vWorldPos = (modelMatrix * vec4(muiPos, 1.0)).xyz;",
      )
      .replace("vec4(position, 1.0)", "vec4(muiPos, 1.0)");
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
 * Patch three-globe arc ShaderMaterial for all three layers:
 *   - "hit":   wide invisible raycast tube (transparent, opacity 0, depthWrite/colorWrite false)
 *   - "track": always-lit low subsea optical fiber + subtle 12%-wide internal sweep + hover highlight + horizon fadeout
 *   - "down":  static dark-red solid rail with 12% center gap + hover highlight + horizon fadeout
 */
function patchArcMeshMaterial(
  mesh: THREE.Mesh,
  item: RenderArcItem,
  pal: TopologyPalette,
  enableSweep: boolean,
) {
  const mat = mesh.material as THREE.ShaderMaterial | undefined;
  if (!mat || !mat.uniforms || !mat.fragmentShader || !mat.vertexShader) return;

  if (item.layer === "hit") {
    if (mat.userData.__muiPatch !== "hit") {
      mat.fragmentShader = mat.fragmentShader.replace("gl_FragColor = vColor;", "gl_FragColor = vec4(0.0);");
      mat.userData.__muiPatch = "hit";
      mat.needsUpdate = true;
    }
    mat.transparent = true;
    mat.opacity = 0;
    mat.depthWrite = false;
    mat.colorWrite = false;
    return;
  }

  injectArcWorldPosVertex(mat);
  mat.colorWrite = true;

  if (item.layer === "down") {
    if (mat.userData.__muiPatch !== "down") {
      mat.uniforms.uOpacityScale = { value: 0.72 };
      mat.uniforms.uHoverBoost = { value: 0 };
      mat.fragmentShader = mat.fragmentShader
        .replace(
          "uniform float gapSize;",
          "uniform float gapSize;\nuniform float uOpacityScale;\nuniform float uHoverBoost;\nvarying vec3 vWorldPos;",
        )
        .replace(
          "gl_FragColor = vColor;",
          `
          ${HORIZON_FADE_GLSL}
          float gapDist = abs(vRelDistance - 0.5);
          if (gapDist < 0.06) discard;
          float gapFeather = smoothstep(0.06, 0.075, gapDist);
          float finalAlpha = mix(vColor.a * uOpacityScale, 0.9, uHoverBoost);
          gl_FragColor = vec4(vColor.rgb, finalAlpha * gapFeather * horizonFade);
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
  const sweepTint = new THREE.Color(pal.theme === "dark" ? "#e0f2fe" : "#0284c7");
  const sweepEnabledVal = enableSweep ? 1.0 : 0.0;
  if (mat.userData.__muiPatch !== "track") {
    mat.uniforms.uTime = { value: 0 };
    mat.uniforms.uSweepPeriod = { value: item.sweepPeriodSec };
    mat.uniforms.uSweepPhase = { value: item.seed };
    mat.uniforms.uSweepEnabled = { value: sweepEnabledVal };
    mat.uniforms.uSweepTint = { value: sweepTint };
    mat.uniforms.uHoverBoost = { value: 0 };
    mat.fragmentShader = mat.fragmentShader
      .replace(
        "uniform float gapSize;",
        "uniform float gapSize;\nuniform float uTime;\nuniform float uSweepPeriod;\nuniform float uSweepPhase;\nuniform float uSweepEnabled;\nuniform vec3 uSweepTint;\nuniform float uHoverBoost;\nvarying vec3 vWorldPos;",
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
        float baseAlpha = clamp(vColor.a * alphaBoost, 0.0, 1.0);
        float finalAlpha = mix(baseAlpha, 0.9, uHoverBoost);
        gl_FragColor = vec4(fiberRgb, finalAlpha * horizonFade);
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

  const isLight = pal.theme === "light";
  const sizeScale = isLight ? 1.25 : 1.0;
  const arcById = new Map(arcs.map((a) => [a.id, a]));
  for (const lane of lanes) {
    const arc = arcById.get(lane.arcId)!;
    const focused = !focusId || arc.from === focusId || arc.to === focusId;
    const isDegraded = arc.status === "degraded";
    const alpha = isLight ? (focused ? 0.95 : 0.24) : focused ? 0.6 : 0.16;

    if (lane.upCount > 0) {
      const [r, g, b] = isDegraded ? pal.particleDegradedRgb : pal.particleUpRgb;
      // Total point quad size 3.3..4.0 CSS px in dark (1.25x in light)
      const sizeCss = (3.3 + arc.upIntensity * 0.7) * sizeScale;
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
      const sizeCss = (3.3 + arc.downIntensity * 0.7) * sizeScale;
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
    pinnedArcId,
    showLatency,
    autoSpin,
    theme,
    defaultCenter,
    suppressFloatingPinCard = false,
    mobileDrawerRatio = 0,
    onSelectCluster,
    onPinArc,
    onClearPinnedArc,
    onClearSelection,
    onPovChange,
    onWebGLUnavailable,
  },
  ref,
) {
  const hostRef = useRef<HTMLDivElement | null>(null);
  const containerRef = useRef<HTMLDivElement | null>(null);
  const pinnedCardWrapRef = useRef<HTMLDivElement | null>(null);
  const globeRef = useRef<GlobeInstance | null>(null);
  const starfieldRef = useRef<THREE.Points | null>(null);
  const oceanTexRef = useRef<THREE.CanvasTexture | null>(null);
  const nodeVisualCacheRef = useRef<Map<string, CustomNodeVisual>>(new Map());
  const breathingDiscsRef = useRef<Map<string, BreathingDiscRecord>>(new Map());
  const lightNodeMeshesRef = useRef<Map<string, LightNodeMeshRecord>>(new Map());
  const idleTimerRef = useRef<number | null>(null);
  const interactingRef = useRef(false);
  const pointerInsideRef = useRef(false);
  const hoveredArcIdRef = useRef("");
  const suppressFloatingPinCardRef = useRef(suppressFloatingPinCard);
  suppressFloatingPinCardRef.current = suppressFloatingPinCard;
  const mobileDrawerRatioRef = useRef(mobileDrawerRatio);
  mobileDrawerRatioRef.current = mobileDrawerRatio;
  const targetViewOffsetYRef = useRef(0);
  const currentViewOffsetYRef = useRef(0);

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
  const syncArcHoverUniformsRef = useRef<() => void>(() => {});
  const positionPinnedCardRef = useRef<() => void>(() => {});
  const clockRef = useRef({ elapsedMs: 0, lastTs: 0 });

  const selectedIdRef = useRef(selectedServerId);
  const pinnedArcIdRef = useRef(pinnedArcId);
  const showLatencyRef = useRef(showLatency);
  const connectedSetRef = useRef<Set<string>>(new Set());
  const themeRef = useRef(theme);
  themeRef.current = theme;
  pinnedArcIdRef.current = pinnedArcId;
  showLatencyRef.current = showLatency;

  const callbacksRef = useRef({
    onSelectCluster,
    onPinArc,
    onClearPinnedArc,
    onClearSelection,
    onPovChange,
    onWebGLUnavailable,
  });
  callbacksRef.current = {
    onSelectCluster,
    onPinArc,
    onClearPinnedArc,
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

  const pinnedArcMeta = useMemo(() => {
    if (!pinnedArcId) return null;
    const arc = arcs.find((a) => a.id === pinnedArcId);
    if (!arc) return null;
    const mid = greatCircleMidpoint(
      { lat: arc.startLat, lng: arc.startLng },
      { lat: arc.endLat, lng: arc.endLng },
    );
    const arcAlt = arcAltitudeFor(mid.angleRad, arc.archScale);
    const apexAlt = exactBezierMidpointAltitude(mid.angleRad, arcAlt);
    return { arc, lat: mid.lat, lng: mid.lng, apexAlt };
  }, [arcs, pinnedArcId]);

  const pinnedArcMetaRef = useRef(pinnedArcMeta);
  pinnedArcMetaRef.current = pinnedArcMeta;

  // Update uHoverBoost / uHoverExpand directly on existing arc shaders (zero geometry rebuild, zero flicker)
  syncArcHoverUniformsRef.current = () => {
    const hoveredId = hoveredArcIdRef.current;
    const pinnedId = pinnedArcIdRef.current;
    for (const item of layeredArcsRef.current) {
      if (item.layer === "hit") continue;
      const mesh = item.__threeObjArc?.children?.[0] as THREE.Mesh | undefined;
      const mat = mesh?.material as THREE.ShaderMaterial | undefined;
      if (!mat?.uniforms) continue;
      const active = item.id === hoveredId || item.id === pinnedId;
      if (mat.uniforms.uHoverBoost) {
        mat.uniforms.uHoverBoost.value = active ? 1.0 : 0.0;
      }
      if (mat.uniforms.uHoverExpand) {
        // TubeGeometry radius is baseStroke / 2 -> expanding by baseStroke * 0.25 yields exact 1.5x width
        mat.uniforms.uHoverExpand.value = active ? item.baseStroke * 0.25 : 0.0;
      }
    }
  };

  // Track pinned channel card to its 3D arc apex every frame (hides smoothly behind globe limb)
  positionPinnedCardRef.current = () => {
    const wrap = pinnedCardWrapRef.current;
    const meta = pinnedArcMetaRef.current;
    const globe = globeRef.current;
    const host = hostRef.current;
    if (!wrap || !meta || !globe || !host) return;

    const cam = globe.camera();
    const camPos = cam.position;
    const camDist = camPos.length();
    const camDir = camPos.clone().normalize();
    const toCenter = camDir.clone().negate();
    const horizonCos = Math.max(0, Math.min(0.95, 100 / Math.max(camDist, 100.1)));
    const globeCosAlpha = Math.sqrt(Math.max(0, 1 - (100 * 100) / Math.max(camDist * camDist, 10001)));

    const w = globe.getCoords(meta.lat, meta.lng, meta.apexAlt);
    const worldPos = new THREE.Vector3(w.x, w.y, w.z);
    const dot = worldPos.clone().normalize().dot(camDir);
    const toFrag = worldPos.clone().sub(camPos).normalize();
    const limbMargin = toFrag.dot(toCenter) - globeCosAlpha;

    if (dot <= horizonCos - 0.01 || limbMargin <= -0.002) {
      wrap.style.visibility = "hidden";
      wrap.style.opacity = "0";
      wrap.style.pointerEvents = "none";
      return;
    }

    const screen = globe.getScreenCoords(meta.lat, meta.lng, meta.apexAlt);
    const viewW = host.clientWidth || 1200;
    const viewH = host.clientHeight || 720;
    if (
      !screen ||
      !Number.isFinite(screen.x) ||
      !Number.isFinite(screen.y) ||
      screen.x < -40 ||
      screen.x > viewW + 40 ||
      screen.y < -40 ||
      screen.y > viewH + 40
    ) {
      wrap.style.visibility = "hidden";
      wrap.style.opacity = "0";
      wrap.style.pointerEvents = "none";
      return;
    }

    const cardW = wrap.offsetWidth || 220;
    const cardH = wrap.offsetHeight || 74;
    const clampedX = Math.max(cardW / 2 + 12, Math.min(viewW - cardW / 2 - 12, screen.x));
    const placeBelow = screen.y < cardH + 24;
    const clampedY = placeBelow
      ? Math.max(12, Math.min(viewH - cardH - 12, screen.y + 14))
      : Math.max(cardH + 16, Math.min(viewH - 12, screen.y));

    wrap.style.left = `${Math.round(clampedX)}px`;
    wrap.style.top = `${Math.round(clampedY)}px`;
    wrap.style.transform = placeBelow ? "translate(-50%, 0)" : "translate(-50%, calc(-100% - 12px))";
    wrap.style.visibility = "visible";
    wrap.style.opacity = "1";
    wrap.style.pointerEvents = "auto";
  };

  const computeDrawerViewOffsetY = (viewW: number, viewH: number, ratio: number): number => {
    if (viewW >= 780 || ratio <= 0) return 0;
    const clampedRatio = Math.min(0.65, Math.max(0, ratio));
    const padTop = 48;
    const usableBottom = Math.max(padTop + 80, viewH - Math.round(viewH * clampedRatio));
    const usableCenterY = (padTop + usableBottom) / 2;
    return Math.max(0, Math.round(viewH / 2 - usableCenterY));
  };

  const applyCameraViewOffset = (offsetY: number) => {
    const g = globeRef.current;
    const container = containerRef.current;
    if (!g || !container) return;
    const cam = g.camera() as THREE.PerspectiveCamera;
    const w = container.clientWidth || 1200;
    const h = container.clientHeight || 720;
    if (w >= 780 || Math.abs(offsetY) < 0.5) {
      if (cam.view) {
        cam.clearViewOffset();
        cam.updateProjectionMatrix();
      }
      return;
    }
    cam.setViewOffset(w, h, 0, offsetY, w, h);
    cam.updateProjectionMatrix();
  };

  const getMinWholeAltitude = () => {
    const g = globeRef.current;
    const container = containerRef.current;
    if (!g || !container) return DEFAULT_ALTITUDE;
    const cam = g.camera() as THREE.PerspectiveCamera;
    const w = container.clientWidth || 1200;
    const h = container.clientHeight || 720;
    return computeMinWholeGlobeAltitude(w, h, cam.fov || 50);
  };

  useImperativeHandle(ref, () => ({
    zoomIn() {
      const g = globeRef.current;
      if (!g) return;
      const pov = g.pointOfView();
      const minAlt = Math.max(0.55, g.controls().minDistance / GLOBE_RADIUS - 1);
      g.pointOfView({ altitude: Math.max(minAlt, pov.altitude * 0.76) }, 260);
    },
    zoomOut() {
      const g = globeRef.current;
      if (!g) return;
      const pov = g.pointOfView();
      const maxAlt = Math.max(3.5, g.controls().maxDistance / GLOBE_RADIUS - 1);
      g.pointOfView({ altitude: Math.min(maxAlt, pov.altitude * 1.32) }, 260);
    },
    resetView() {
      const g = globeRef.current;
      if (!g) return;
      const c = defaultCenterRef.current;
      const targetAlt = Math.max(DEFAULT_ALTITUDE, getMinWholeAltitude());
      g.pointOfView({ lat: c.lat, lng: c.lng, altitude: targetAlt }, 550);
    },
    flyTo(lat: number, lng: number, altitude = 1.4) {
      const g = globeRef.current;
      if (!g) return;
      const cur = g.pointOfView();
      const targetAlt = Math.max(Math.min(cur.altitude, altitude), getMinWholeAltitude());
      g.pointOfView({ lat, lng, altitude: targetAlt }, 650);
    },
    fitPoints(points: GeoPoint[], opts?: FitPointsOptions) {
      const g = globeRef.current;
      const container = containerRef.current;
      if (!g || !container || points.length === 0) return;

      const viewW = container.clientWidth || 1200;
      const viewH = container.clientHeight || 720;
      const cam = g.camera() as THREE.PerspectiveCamera;
      const fovDeg = cam.fov || 50;
      const minWholeAlt = computeMinWholeGlobeAltitude(viewW, viewH, fovDeg);
      const isNarrowOrShort = viewW < 780 || viewH < 420;
      const drawerOpen = Boolean(opts?.drawerOpen);

      // Desktop (>= 780x420 without mobile drawer): preserve exact desktop framing
      if (!isNarrowOrShort && !drawerOpen) {
        if (points.length === 1) {
          g.pointOfView(
            { lat: points[0].lat, lng: points[0].lng, altitude: Math.max(1.4, minWholeAlt) },
            650,
          );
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
        const desktopAlt = Math.max(1.3, Math.min(2.6, 0.9 + maxAngleDeg / 60));
        g.pointOfView(
          { lat: center.lat, lng: center.lng, altitude: Math.max(desktopAlt, minWholeAlt) },
          680,
        );
        return;
      }

      // Mobile / Safe-Viewport Solver: subtract top toolbar and current mobile bottom drawer detent
      // (e.g. 60% half-open, 90% full-open) and shift the perspective frustum upward via setViewOffset
      // so the globe and fitted points sit centered in the visible upper map window without top dead space.
      const padLeft = 22;
      const padRight = 22;
      const padTop = 52;
      const effectiveRatio = drawerOpen ? (opts?.drawerRatio ?? mobileDrawerRatioRef.current ?? 0.6) : 0;
      let padBottom = 42;
      if (drawerOpen && effectiveRatio > 0) {
        const clampedRatio = Math.min(0.65, effectiveRatio);
        padBottom = Math.round(viewH * clampedRatio) + 12;
      }

      const viewOffsetY = drawerOpen ? computeDrawerViewOffsetY(viewW, viewH, effectiveRatio) : 0;
      targetViewOffsetYRef.current = viewOffsetY;
      if (reducedMotion) {
        currentViewOffsetYRef.current = viewOffsetY;
        applyCameraViewOffset(viewOffsetY);
      }

      const ndcXMin = (padLeft / viewW) * 2 - 1;
      const ndcXMax = ((viewW - padRight) / viewW) * 2 - 1;
      const ndcYMax = 1 - (padTop / viewH) * 2;
      const ndcYMin = 1 - ((viewH - padBottom) / viewH) * 2;

      const vecs = points.map((p) => latLngToUnitVec3(p.lat, p.lng));
      const worldPts = points.map((p) => {
        const c = g.getCoords(p.lat, p.lng, 0.024);
        return new THREE.Vector3(c.x, c.y, c.z);
      });

      // Candidate center directions: midpoint of farthest pair + centroid of all points
      const centerCandidates: GeoPoint[] = [];
      if (points.length === 1) {
        centerCandidates.push({ lat: points[0].lat, lng: points[0].lng });
      } else {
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
        const pairMid = pairA.clone().add(pairB);
        if (pairMid.lengthSq() > 1e-6) {
          centerCandidates.push(unitVec3ToLatLng(pairMid));
        }
        const meanVec = new THREE.Vector3();
        for (const v of vecs) meanVec.add(v);
        if (meanVec.lengthSq() > 1e-6) {
          centerCandidates.push(unitVec3ToLatLng(meanVec));
        }
      }

      const desktopBaseAlt =
        points.length === 1
          ? 1.4
          : Math.max(
              1.3,
              Math.min(
                2.6,
                0.9 +
                  (Math.acos(Math.max(-1, Math.min(1, vecs.reduce((m, v) => {
                    const cVec = latLngToUnitVec3(centerCandidates[0].lat, centerCandidates[0].lng);
                    return Math.min(m, cVec.dot(v));
                  }, 1)))) *
                    RAD) /
                    60,
              ),
            );
      const lowAlt = Math.max(desktopBaseAlt, minWholeAlt);
      const highAlt = Math.max(10.5, minWholeAlt * 3.0);

      const testCam = new THREE.PerspectiveCamera(fovDeg, viewW / viewH, 0.1, 20000);
      if (viewOffsetY > 0.5 && viewW < 780) {
        testCam.setViewOffset(viewW, viewH, 0, viewOffsetY, viewW, viewH);
      }
      const proj = new THREE.Vector3();
      const camDir = new THREE.Vector3();

      const fitsAll = (camLat: number, camLng: number, alt: number): boolean => {
        const camCoords = g.getCoords(camLat, camLng, alt);
        testCam.position.set(camCoords.x, camCoords.y, camCoords.z);
        testCam.up.set(0, 1, 0);
        testCam.lookAt(0, 0, 0);
        testCam.updateMatrixWorld(true);
        testCam.updateProjectionMatrix();

        const camDist = testCam.position.length();
        camDir.copy(testCam.position).normalize();
        const horizonCos = GLOBE_RADIUS / Math.max(camDist, GLOBE_RADIUS + 0.1);

        for (let i = 0; i < worldPts.length; i++) {
          if (vecs[i].dot(camDir) < horizonCos + 0.03) return false;
          proj.copy(worldPts[i]).project(testCam);
          if (
            proj.z < -1 ||
            proj.z > 1 ||
            proj.x < ndcXMin ||
            proj.x > ndcXMax ||
            proj.y < ndcYMin ||
            proj.y > ndcYMax
          ) {
            return false;
          }
        }
        return true;
      };

      const latShifts = drawerOpen
        ? [0, 4, -4, 8, -8, 12, 16, 20, -12]
        : [0, 4, -4, 8, -8, 12];

      let best: { lat: number; lng: number; altitude: number } | null = null;
      for (const baseCenter of centerCandidates) {
        for (const shift of latShifts) {
          const camLat = Math.max(-72, Math.min(72, baseCenter.lat - shift));
          const camLng = baseCenter.lng;
          if (!fitsAll(camLat, camLng, highAlt)) continue;

          let lo = lowAlt;
          let hi = highAlt;
          if (fitsAll(camLat, camLng, lo)) {
            hi = lo;
          } else {
            for (let iter = 0; iter < 15; iter++) {
              const mid = (lo + hi) * 0.5;
              if (fitsAll(camLat, camLng, mid)) hi = mid;
              else lo = mid;
            }
          }
          // Add tiny 3% breathing cushion so final points stay well inside margin
          const solvedAlt = Math.min(highAlt, hi * 1.03);
          if (!best || solvedAlt < best.altitude - 0.02) {
            best = { lat: camLat, lng: camLng, altitude: solvedAlt };
          }
        }
      }

      const fallbackCenter = centerCandidates[0] ?? points[0];
      const chosen = best ?? {
        lat: Math.max(-72, Math.min(72, fallbackCenter.lat - (drawerOpen ? 18 : 0))),
        lng: fallbackCenter.lng,
        altitude: Math.max(lowAlt, minWholeAlt * 1.35),
      };

      // Ensure OrbitControls maxDistance & camera.far never clamp the solved mobile altitude
      const controls = g.controls();
      const neededDist = GLOBE_RADIUS * (1 + chosen.altitude);
      if (neededDist * 1.25 > controls.maxDistance) {
        controls.maxDistance = Math.round(neededDist * 1.25);
      }
      if (cam.far < controls.maxDistance + 1200) {
        cam.far = controls.maxDistance + 1200;
        cam.updateProjectionMatrix();
      }

      g.pointOfView(chosen, 680);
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
    const viewport = hostRef.current?.parentElement ?? container.parentElement;
    if (viewport) {
      const hostRect = container.getBoundingClientRect();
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
        placed.push({
          x: r.left - hostRect.left - 4,
          y: r.top - hostRect.top - 4,
          w: r.width + 8,
          h: r.height + 8,
        });
      }
    }

    type Candidate = {
      key: string;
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
    const visibleLabelKeys = new Set<string>();
    const isMobileView = width < 780;
    const maxVisibleLabels = isMobileView ? 6 : Number.POSITIVE_INFINITY;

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
      const estW = Math.max(isMobileView ? 54 : 72, el.offsetWidth || c.label.length * 8 + 20);
      const estH = Math.max(isMobileView ? 19 : 22, el.offsetHeight || 20);
      const priority =
        (isSelected ? 1e12 : 0) +
        (isConnected ? 5e11 : 0) +
        (c.onlineCount > 0 ? 1e11 : 0) +
        c.totalBps;

      candidates.push({
        key: marker.key,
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
    let visibleCount = 0;

    for (const item of candidates) {
      if (visibleCount >= maxVisibleLabels && !item.isSelected) {
        item.el.style.opacity = "0";
        item.el.style.pointerEvents = "none";
        continue;
      }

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
        const clampedOffsetX = item.sx + 10 + item.w <= width - 4 ? 10 : Math.max(4 - item.sx, -10 - item.w);
        chosen = {
          box: { x: item.sx + clampedOffsetX, y: baseY, w: item.w, h: item.h },
          offsetX: clampedOffsetX,
          shiftY: 0,
        };
      }

      if (!chosen) {
        item.el.style.opacity = "0";
        item.el.style.pointerEvents = "none";
      } else {
        placed.push(chosen.box);
        visibleCount += 1;
        visibleLabelKeys.add(item.key);
        item.el.style.transform = `translate(${Math.round(chosen.offsetX)}px, calc(-50% + ${Math.round(chosen.shiftY)}px))`;
        item.el.style.opacity = item.baseOpacity.toFixed(3);
        item.el.style.pointerEvents = item.baseOpacity > 0.15 ? "auto" : "none";
      }
    }

    // Light 3D nodes: shrink & dim nodes whose labels were hidden by collision avoidance or mobile cap
    // so an unlabeled dot never draws more visual attention than labeled peers.
    if (themeRef.current === "light") {
      for (const [key, rec] of lightNodeMeshesRef.current.entries()) {
        const hasLabel = visibleLabelKeys.has(key);
        const cluster = clusterByKeyRef.current.get(key);
        const isConnected = Boolean(focusId && cluster?.items.some((s) => connected.has(s.id)));
        const isUnfocused = Boolean(focusId && !rec.isSelected && !isConnected);
        let innerR = 0.56;
        let borderR = 0.74;
        let alpha = isUnfocused ? 0.34 : 1.0;
        if (rec.isSelected) {
          innerR = 0.72;
          borderR = 0.9;
          alpha = 1.0;
        } else if (!hasLabel) {
          innerR = 0.38;
          borderR = 0.5;
          alpha = isUnfocused ? 0.24 : 0.48;
        }
        rec.borderMesh.scale.set(borderR, 1, borderR);
        rec.fillMesh.scale.set(innerR, 1, innerR);
        const borderMat = rec.borderMesh.material as THREE.MeshBasicMaterial;
        const fillMat = rec.fillMesh.material as THREE.MeshBasicMaterial;
        borderMat.opacity = alpha * 0.95;
        fillMat.opacity = alpha;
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
      // Dark: breathing surface glow disc + subtle radial pillar; Light: crisp white-bordered solid dot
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

        const borderGeo = new THREE.CircleGeometry(1, 28);
        borderGeo.rotateX(-Math.PI / 2);
        const borderMesh = new THREE.Mesh(
          borderGeo,
          new THREE.MeshBasicMaterial({
            color: "#ffffff",
            side: THREE.DoubleSide,
            transparent: true,
            opacity: 0.95,
            depthWrite: false,
          }),
        );
        borderMesh.name = "light-node-border";
        borderMesh.position.y = 0.08;
        borderMesh.renderOrder = 4;
        group.add(borderMesh);

        const fillGeo = new THREE.CircleGeometry(1, 28);
        fillGeo.rotateX(-Math.PI / 2);
        const fillMesh = new THREE.Mesh(
          fillGeo,
          new THREE.MeshBasicMaterial({
            color: node.isOnline ? pal.nodeOnline : pal.nodeOffline,
            side: THREE.DoubleSide,
            transparent: true,
            opacity: 1,
            depthWrite: false,
          }),
        );
        fillMesh.name = "light-node-fill";
        fillMesh.position.y = 0.14;
        fillMesh.renderOrder = 5;
        group.add(fillMesh);

        return group;
      })
      .customThreeObjectUpdate((obj, d) => {
        const node = d as CustomNodeVisual;
        const pal = getTopologyPalette(themeRef.current);
        const isDark = pal.theme === "dark";
        const coords = globe.getCoords(node.lat, node.lng, 0.008);
        obj.position.set(coords.x, coords.y, coords.z);
        const normal = new THREE.Vector3(coords.x, coords.y, coords.z).normalize();
        obj.quaternion.setFromUnitVectors(UP_AXIS, normal);

        const disc = obj.getObjectByName("near-field-disc") as THREE.Mesh | undefined;
        if (disc) {
          disc.visible = isDark && node.isOnline;
          if (disc.visible) {
            const discR = 5.4 + node.trafficNorm * 4.2 + (node.isSelected ? 1.8 : 0);
            const basePeak = 0.24 * (node.isSelected ? 1.28 : 1.0);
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
          } else {
            breathingDiscsRef.current.delete(node.key);
          }
        }

        const pillar = obj.getObjectByName("node-pillar") as THREE.Mesh | undefined;
        if (pillar) {
          pillar.visible = isDark && node.isOnline;
          if (pillar.visible) {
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
        }

        const borderMesh = obj.getObjectByName("light-node-border") as THREE.Mesh | undefined;
        const fillMesh = obj.getObjectByName("light-node-fill") as THREE.Mesh | undefined;
        if (borderMesh && fillMesh) {
          borderMesh.visible = !isDark;
          fillMesh.visible = !isDark;
          if (!isDark) {
            // Crisp ~6-7px diameter dot with 1px white border matching Dark visual weight
            const innerR = node.isSelected ? 0.72 : 0.56;
            const borderR = innerR + 0.18;
            borderMesh.scale.set(borderR, 1, borderR);
            fillMesh.scale.set(innerR, 1, innerR);
            const fillMat = fillMesh.material as THREE.MeshBasicMaterial;
            fillMat.color.set(
              !node.isOnline ? pal.nodeOffline : node.isSelected ? pal.nodeSelected : pal.nodeOnline,
            );
            lightNodeMeshesRef.current.set(node.key, {
              borderMesh,
              fillMesh,
              isSelected: node.isSelected,
              isOnline: node.isOnline,
            });
          } else {
            lightNodeMeshesRef.current.delete(node.key);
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
              if (cur) callbacksRef.current.onPinArc(cur.id);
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
        entry.anchor.dataset.clusterKey = c.key;
        entry.anchor.dataset.serverIds = c.items.map((s) => s.id).join(",");
        entry.anchor.dataset.serverNames = c.items.map((s) => s.name).join(",");
        entry.btn.className = `topoNodePill${c.onlineCount > 0 ? " is-online" : " is-offline"}${isSelected ? " is-selected" : ""}${isDimmed ? " is-dimmed" : ""}`;
        entry.textEl.textContent = c.label;
        return entry.anchor;
      })
      .pointerEventsFilter((obj, data) => {
        const globeType = (obj as { __globeObjType?: string }).__globeObjType;
        if (globeType === "arc") {
          return (data as RenderArcItem | null)?.layer === "hit";
        }
        if (globeType === "custom") {
          return themeRef.current === "light";
        }
        return true;
      })
      .onPointClick((pt) => {
        callbacksRef.current.onSelectCluster(pt as LocationCluster);
      })
      .onCustomLayerClick((obj) => {
        const key = (obj as CustomNodeVisual | null)?.key;
        if (!key) return;
        const latest = clusterByKeyRef.current.get(key);
        if (latest) callbacksRef.current.onSelectCluster(latest);
      })
      .onArcHover((arcObj) => {
        const nextId = (arcObj as RenderArcItem | null)?.id ?? "";
        hoveredArcIdRef.current = nextId;
        if (hostRef.current) {
          hostRef.current.style.cursor = nextId ? "pointer" : "";
        }
        const tipEl = containerRef.current?.querySelector(".float-tooltip-kap") as HTMLElement | null;
        if (tipEl && nextId && nextId !== pinnedArcIdRef.current && !suppressFloatingPinCardRef.current) {
          tipEl.style.visibility = "";
        }
        syncArcHoverUniformsRef.current();
      })
      .onArcClick((arcObj) => {
        const arc = arcObj as RenderArcItem;
        const tipEl = containerRef.current?.querySelector(".float-tooltip-kap") as HTMLElement | null;
        if (tipEl) tipEl.style.visibility = "hidden";
        callbacksRef.current.onPinArc(arc.id);
      })
      .onGlobeClick(() => {
        callbacksRef.current.onClearSelection();
      })
      .onZoom((pov) => {
        if (hostRef.current) {
          hostRef.current.dataset.povLat = pov.lat.toFixed(4);
          hostRef.current.dataset.povLng = pov.lng.toFixed(4);
          hostRef.current.dataset.povAlt = pov.altitude.toFixed(4);
        }
        callbacksRef.current.onPovChange?.(pov.lat, pov.lng);
      });

    const stars = createStarfield();
    starfieldRef.current = stars;
    globe.scene().add(stars);

    const controls = globe.controls();
    controls.enableDamping = true;
    controls.dampingFactor = 0.08;
    controls.enablePan = false;
    controls.rotateSpeed = 0.65;
    controls.zoomSpeed = 0.8;
    controls.autoRotateSpeed = 0.22;

    const syncViewportCameraBounds = (w: number, h: number) => {
      const cam = globe.camera() as THREE.PerspectiveCamera;
      const minWholeAlt = computeMinWholeGlobeAltitude(w, h, cam.fov || 50);
      const fitDist = GLOBE_RADIUS * (1 + minWholeAlt);
      const isNarrowOrShort = w < 780 || h < 420;
      // Preserve exact desktop [128, 470]; scale smoothly on portrait/landscape mobile
      // so zooming out always keeps the whole globe visible and fitPoints is never clamped.
      controls.minDistance = isNarrowOrShort ? Math.max(128, Math.round(fitDist * 0.42)) : 128;
      controls.maxDistance = isNarrowOrShort ? Math.max(470, Math.round(fitDist * 2.4)) : 470;
      if (cam.far < controls.maxDistance + 1200) {
        cam.far = controls.maxDistance + 1200;
        cam.updateProjectionMatrix();
      }
      return minWholeAlt;
    };

    const initW = Math.max(300, Math.round(rect.width));
    const initH = Math.max(240, Math.round(rect.height));
    const initMinAlt = syncViewportCameraBounds(initW, initH);

    const clearIdleTimer = () => {
      if (idleTimerRef.current !== null) {
        window.clearTimeout(idleTimerRef.current);
        idleTimerRef.current = null;
      }
    };
    const scheduleAutoRotateResume = (delayMs: number) => {
      clearIdleTimer();
      if (
        interactingRef.current ||
        pointerInsideRef.current ||
        !autoSpinRef.current ||
        Boolean(selectedIdRef.current) ||
        Boolean(pinnedArcIdRef.current) ||
        reducedMotion
      ) {
        controls.autoRotate = false;
        return;
      }
      idleTimerRef.current = window.setTimeout(() => {
        idleTimerRef.current = null;
        if (
          !interactingRef.current &&
          !pointerInsideRef.current &&
          autoSpinRef.current &&
          !selectedIdRef.current &&
          !pinnedArcIdRef.current &&
          !reducedMotion
        ) {
          controls.autoRotate = true;
        }
      }, delayMs);
    };

    const handlePointerEnter = (ev: PointerEvent) => {
      if (ev.pointerType !== "mouse") return;
      pointerInsideRef.current = true;
      controls.autoRotate = false;
      clearIdleTimer();
    };
    const handlePointerLeave = (ev: PointerEvent) => {
      if (ev.pointerType !== "mouse") return;
      pointerInsideRef.current = false;
      scheduleAutoRotateResume(2000);
    };
    const hostEl = hostRef.current;
    hostEl?.addEventListener("pointerenter", handlePointerEnter);
    hostEl?.addEventListener("pointerleave", handlePointerLeave);

    const handleControlStart = () => {
      interactingRef.current = true;
      controls.autoRotate = false;
      clearIdleTimer();
    };
    const handleControlEnd = () => {
      interactingRef.current = false;
      const pov = globe.pointOfView();
      if (hostRef.current) {
        hostRef.current.dataset.povLat = pov.lat.toFixed(4);
        hostRef.current.dataset.povLng = pov.lng.toFixed(4);
        hostRef.current.dataset.povAlt = pov.altitude.toFixed(4);
      }
      callbacksRef.current.onPovChange?.(pov.lat, pov.lng);
      layoutLabelsRef.current();
      positionPinnedCardRef.current();
      if (!pointerInsideRef.current) {
        scheduleAutoRotateResume(4500);
      }
    };
    controls.addEventListener("start", handleControlStart);
    controls.addEventListener("end", handleControlEnd);

    const initCenter = defaultCenterRef.current;
    const initAlt = Math.max(DEFAULT_ALTITUDE, initMinAlt);
    globe.pointOfView({ lat: initCenter.lat, lng: initCenter.lng, altitude: initAlt }, 0);
    if (hostRef.current) {
      hostRef.current.dataset.povLat = initCenter.lat.toFixed(4);
      hostRef.current.dataset.povLng = initCenter.lng.toFixed(4);
      hostRef.current.dataset.povAlt = initAlt.toFixed(4);
    }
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

      // Smoothly animate vertical camera view offset when mobile bottom drawer opens/changes/closes
      const offsetDiff = targetViewOffsetYRef.current - currentViewOffsetYRef.current;
      if (Math.abs(offsetDiff) > 0.25) {
        const step = dtSec > 0 ? 1 - Math.exp(-dtSec * 16) : 1;
        currentViewOffsetYRef.current += offsetDiff * step;
        if (Math.abs(targetViewOffsetYRef.current - currentViewOffsetYRef.current) <= 0.35) {
          currentViewOffsetYRef.current = targetViewOffsetYRef.current;
        }
        applyCameraViewOffset(currentViewOffsetYRef.current);
      }

      if (ts - lastLayoutAt >= 160) {
        lastLayoutAt = ts;
        layoutLabelsRef.current();
        if (hostRef.current) {
          const pov = globe.pointOfView();
          hostRef.current.dataset.povLat = pov.lat.toFixed(4);
          hostRef.current.dataset.povLng = pov.lng.toFixed(4);
        }
      }

      if (pinnedArcMetaRef.current) {
        positionPinnedCardRef.current();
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
      const rw = Math.round(box.width);
      const rh = Math.round(box.height);
      globe.renderer().setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
      globe.width(rw).height(rh);
      const minWholeAlt = syncViewportCameraBounds(rw, rh);
      targetViewOffsetYRef.current = computeDrawerViewOffsetY(rw, rh, mobileDrawerRatioRef.current);
      currentViewOffsetYRef.current = targetViewOffsetYRef.current;
      applyCameraViewOffset(currentViewOffsetYRef.current);
      if (!interactingRef.current && !selectedIdRef.current && !pinnedArcIdRef.current) {
        const curPov = globe.pointOfView();
        const targetMin = Math.max(DEFAULT_ALTITUDE, minWholeAlt);
        if (curPov.altitude < targetMin - 0.04) {
          globe.pointOfView({ lat: curPov.lat, lng: curPov.lng, altitude: targetMin }, 0);
        }
      }
      layoutLabelsRef.current();
      positionPinnedCardRef.current();
    });
    observer.observe(el);

    return () => {
      document.removeEventListener("visibilitychange", syncVisibility);
      if (rafId) window.cancelAnimationFrame(rafId);
      clearIdleTimer();
      hostEl?.removeEventListener("pointerenter", handlePointerEnter);
      hostEl?.removeEventListener("pointerleave", handlePointerLeave);
      controls.removeEventListener("start", handleControlStart);
      controls.removeEventListener("end", handleControlEnd);
      observer.disconnect();
      pillCacheRef.current.clear();
      faultCacheRef.current.clear();
      markerObjCacheRef.current.clear();
      nodeVisualCacheRef.current.clear();
      breathingDiscsRef.current.clear();
      lightNodeMeshesRef.current.clear();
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

    const mat =
      theme === "dark"
        ? new THREE.MeshPhongMaterial({
            map: nextOcean,
            emissive: new THREE.Color(palette.oceanEmissive),
            emissiveIntensity: 0.55,
            specular: new THREE.Color(palette.oceanSpecular),
            shininess: 15,
          })
        : new THREE.MeshBasicMaterial({
            map: nextOcean,
          });
    globe
      .globeMaterial(mat)
      .atmosphereAltitude(theme === "dark" ? 0.2 : 0.08)
      .atmosphereColor(palette.atmosphere)
      .hexPolygonColor(() => palette.dot);

    if (starfieldRef.current) {
      starfieldRef.current.visible = theme === "dark";
    }
  }, [palette, theme]);

  // Keep camera vertical view offset synced when mobile bottom drawer opens, resizes detents, or closes
  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    const w = el.clientWidth || 1200;
    const h = el.clientHeight || 720;
    const nextOffset = computeDrawerViewOffsetY(w, h, mobileDrawerRatio);
    targetViewOffsetYRef.current = nextOffset;
    if (reducedMotion || w >= 780) {
      currentViewOffsetYRef.current = nextOffset;
      applyCameraViewOffset(nextOffset);
    }
  }, [mobileDrawerRatio, reducedMotion]);

  // Sync auto-rotate toggle (paused while interacting, hovering canvas, node selected, or arc pinned)
  useEffect(() => {
    const globe = globeRef.current;
    if (!globe) return;
    const controls = globe.controls();
    if (!autoSpin || reducedMotion || Boolean(selectedServerId) || Boolean(pinnedArcId)) {
      if (idleTimerRef.current !== null) {
        window.clearTimeout(idleTimerRef.current);
        idleTimerRef.current = null;
      }
      controls.autoRotate = false;
    } else if (!interactingRef.current && !pointerInsideRef.current) {
      controls.autoRotate = true;
    }
  }, [autoSpin, reducedMotion, selectedServerId, pinnedArcId]);

  // Sync hover/pinned rail highlights and pinned card screen position without rebuilding arcsData
  useEffect(() => {
    const tipEl = containerRef.current?.querySelector(".float-tooltip-kap") as HTMLElement | null;
    if (tipEl) {
      tipEl.style.visibility =
        pinnedArcId && hoveredArcIdRef.current === pinnedArcId ? "hidden" : "";
    }
    syncArcHoverUniformsRef.current();
    positionPinnedCardRef.current();
    const raf = window.requestAnimationFrame(() => positionPinnedCardRef.current());
    return () => window.cancelAnimationFrame(raf);
  }, [pinnedArcId, pinnedArcMeta]);

  // Visual rail ("track" or "down") + wide invisible "hit" tube for every arc
  const layeredArcs = useMemo<RenderArcItem[]>(() => {
    const out: RenderArcItem[] = [];
    const lightWidthMult = theme === "light" ? 1.3 : 1.0;
    const focusId = selectedServerId;
    for (const arc of arcs) {
      const mid = greatCircleMidpoint(
        { lat: arc.startLat, lng: arc.startLng },
        { lat: arc.endLat, lng: arc.endLng },
      );
      const seed = arcPhaseSeed(arc.id);
      const focused = !focusId || arc.from === focusId || arc.to === focusId;
      const baseStroke =
        arc.status === "down"
          ? (focusId && focused ? 0.24 : !focusId ? 0.17 : 0.11) * lightWidthMult
          : (0.11 + arc.intensity * 0.07) * (focused ? 1 : 0.62) * lightWidthMult;

      if (arc.status === "down") {
        out.push({
          ...arc,
          renderKey: `${arc.id}:down`,
          layer: "down",
          angleRad: mid.angleRad,
          sweepPeriodSec: 0,
          seed,
          baseStroke,
        });
      } else {
        out.push({
          ...arc,
          renderKey: `${arc.id}:track`,
          layer: "track",
          angleRad: mid.angleRad,
          sweepPeriodSec: fiberSweepPeriodSec(seed),
          seed,
          baseStroke,
        });
      }

      // Invisible wide raycast layer (arcStroke 0.9) handles hover/click cleanly
      out.push({
        ...arc,
        renderKey: `${arc.id}:hit`,
        layer: "hit",
        angleRad: mid.angleRad,
        sweepPeriodSec: 0,
        seed,
        baseStroke: 0.9,
      });
    }
    return out;
  }, [arcs, selectedServerId, theme]);

  // Sync fiber rails + invisible hit tubes + shader patches + 3-line tooltip
  useEffect(() => {
    const globe = globeRef.current;
    if (!globe) return;
    const focusId = selectedServerId;

    layeredArcsRef.current = layeredArcs;

    globe
      .arcsData(layeredArcs)
      .arcColor((obj: object) => {
        const a = obj as RenderArcItem;
        if (a.layer === "hit") return "rgba(0,0,0,0)";
        const focused = !focusId || a.from === focusId || a.to === focusId;
        if (a.layer === "down") {
          return focusId && focused ? palette.downBright : palette.down;
        }
        if (a.status === "degraded") return focused ? palette.railDegraded : palette.railDegradedDim;
        return focused ? palette.rail : palette.railDim;
      })
      .arcStroke((obj) => (obj as RenderArcItem).baseStroke)
      .arcDashLength(() => 1)
      .arcDashGap(() => 0)
      .arcDashInitialGap(() => 0)
      .arcDashAnimateTime(() => 0)
      .arcLabel((obj) => {
        const a = obj as RenderArcItem;
        if (a.layer !== "hit") return "";
        if (suppressFloatingPinCardRef.current) return "";
        if (a.id === pinnedArcIdRef.current) return "";
        return buildArcHoverHtml(a, showLatencyRef.current);
      });

    const applyMeshPatches = () => {
      const nextSweeps: TrackSweepRecord[] = [];
      for (const item of layeredArcs) {
        const grp = item.__threeObjArc;
        const mesh = grp?.children?.[0] as THREE.Mesh | undefined;
        if (!mesh) continue;
        patchArcMeshMaterial(mesh, item, palette, !reducedMotion);
        if (item.layer === "hit") continue;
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
      syncArcHoverUniformsRef.current();
    };
    syncArcPatchesRef.current = applyMeshPatches;
    applyMeshPatches();
    const patchRaf = window.requestAnimationFrame(applyMeshPatches);
    const patchTimer = window.setTimeout(applyMeshPatches, 80);
    return () => {
      window.cancelAnimationFrame(patchRaf);
      window.clearTimeout(patchTimer);
    };
  }, [layeredArcs, selectedServerId, palette, reducedMotion]);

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

  // Sync online near-field ground glow discs + pillars (dark) / white-bordered surface markers (light)
  useEffect(() => {
    const globe = globeRef.current;
    if (!globe) return;
    const activeKeys = new Set<string>();
    const list: CustomNodeVisual[] = [];
    for (const c of clusters) {
      const isOnline = c.onlineCount > 0;
      if (theme === "dark" && !isOnline) continue;
      activeKeys.add(c.key);
      const trafficNorm = Math.min(1, Math.log10(1 + c.totalBps / 1e5) / 3.2);
      const isSelected = Boolean(selectedServerId && c.items.some((s) => s.id === selectedServerId));
      let item = nodeVisualCacheRef.current.get(c.key);
      if (item) {
        item.lat = c.lat;
        item.lng = c.lon;
        item.trafficNorm = trafficNorm;
        item.isSelected = isSelected;
        item.isOnline = isOnline;
      } else {
        item = { key: c.key, lat: c.lat, lng: c.lon, trafficNorm, isSelected, isOnline };
        nodeVisualCacheRef.current.set(c.key, item);
      }
      list.push(item);
    }
    for (const key of [...nodeVisualCacheRef.current.keys()]) {
      if (!activeKeys.has(key)) {
        nodeVisualCacheRef.current.delete(key);
        breathingDiscsRef.current.delete(key);
        lightNodeMeshesRef.current.delete(key);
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
        entry.anchor.dataset.clusterKey = c.key;
        entry.anchor.dataset.serverIds = c.items.map((s) => s.id).join(",");
        entry.anchor.dataset.serverNames = c.items.map((s) => s.name).join(",");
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
        if (theme === "light") return 0.001;
        const c = obj as LocationCluster;
        const active = focusId && c.items.some((s) => s.id === focusId);
        return active ? 0.022 : 0.01;
      })
      .pointRadius((obj) => {
        const c = obj as LocationCluster;
        const active = focusId && c.items.some((s) => s.id === focusId);
        if (theme === "light") return active ? 0.36 : 0.24;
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
  }, [clusters, arcs, selectedServerId, palette, theme]);

  return (
    <div ref={hostRef} className="topoCanvasHost" aria-label="3D 实时光纤粒子流拓扑地球">
      <div ref={containerRef} className="topoGlobeInner" />
      {pinnedArcMeta && !suppressFloatingPinCard && (
        <div
          ref={pinnedCardWrapRef}
          className="topoArcCardAnchor"
          style={{ visibility: "hidden", opacity: 0, pointerEvents: "none" }}
        >
          <ArcChannelCard
            arc={pinnedArcMeta.arc}
            showLatency={showLatency}
            pinned
            onClose={onClearPinnedArc}
          />
        </div>
      )}
    </div>
  );
});
