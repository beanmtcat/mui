import { cellToLatLng, polygonToCells } from "h3-js";
import worldLandRaw from "./data/world-110m.json";

export type GeoPosition = [number, number];
export type GeoRing = GeoPosition[];
export type GeoPolygonCoords = GeoRing[];

export type GeoFeature = {
  type: string;
  properties?: { code?: string; name?: string };
  geometry:
    | { type: "Polygon"; coordinates: GeoPolygonCoords }
    | { type: "MultiPolygon"; coordinates: GeoPolygonCoords[] };
};

export const LAND_H3_RESOLUTION = 3;

function cleanGeoRing(ring: GeoRing): GeoRing | null {
  if (!Array.isArray(ring) || ring.length < 3) return null;
  const out: GeoRing = [];
  for (const pt of ring) {
    if (!Array.isArray(pt) || pt.length < 2 || !Number.isFinite(pt[0]) || !Number.isFinite(pt[1])) continue;
    const prev = out[out.length - 1];
    if (!prev || Math.abs(prev[0] - pt[0]) > 1e-7 || Math.abs(prev[1] - pt[1]) > 1e-7) {
      out.push([pt[0], pt[1]]);
    }
  }
  if (out.length < 3) return null;
  const first = out[0];
  const last = out[out.length - 1];
  if (Math.abs(first[0] - last[0]) > 1e-7 || Math.abs(first[1] - last[1]) > 1e-7) {
    out.push([first[0], first[1]]);
  }
  if (out.length < 4) return null;

  // Reject zero-area degenerate rings (e.g. collapsed polygons that cause h3-js to throw)
  let area2 = 0;
  for (let i = 0; i < out.length - 1; i++) {
    area2 += out[i][0] * out[i + 1][1] - out[i + 1][0] * out[i][1];
  }
  if (!Number.isFinite(area2) || Math.abs(area2) * 0.5 < 1e-5) return null;
  return out;
}

function cleanGeoPolygon(rings: GeoPolygonCoords): GeoPolygonCoords | null {
  if (!Array.isArray(rings) || rings.length === 0) return null;
  const exterior = cleanGeoRing(rings[0]);
  if (!exterior) return null;
  const cleaned: GeoPolygonCoords = [exterior];
  for (let i = 1; i < rings.length; i++) {
    const hole = cleanGeoRing(rings[i]);
    if (hole) cleaned.push(hole);
  }
  return cleaned;
}

export function sanitizeGeoFeatures(raw: GeoFeature[]): GeoFeature[] {
  const out: GeoFeature[] = [];
  for (const f of raw) {
    if (!f?.geometry) continue;
    if (f.geometry.type === "Polygon") {
      const cleaned = cleanGeoPolygon(f.geometry.coordinates);
      if (cleaned) {
        out.push({ ...f, geometry: { type: "Polygon", coordinates: cleaned } });
      }
    } else if (f.geometry.type === "MultiPolygon") {
      const polys: GeoPolygonCoords[] = [];
      for (const poly of f.geometry.coordinates) {
        const cleaned = cleanGeoPolygon(poly);
        if (cleaned) polys.push(cleaned);
      }
      if (polys.length > 0) {
        out.push({ ...f, geometry: { type: "MultiPolygon", coordinates: polys } });
      }
    }
  }
  return out;
}

export const worldFeatures: GeoFeature[] = sanitizeGeoFeatures(
  ((worldLandRaw as unknown as { features: GeoFeature[] }).features || []),
);

export type LandDotField = {
  count: number;
  /** Packed [lng0, lat0, lng1, lat1, ...] for cache-friendly Canvas rendering */
  coords: Float32Array;
};

let cachedLandDots: LandDotField | null = null;

/**
 * Compute and cache H3 resolution-3 land dot centers shared with 3D's hexPolygonsData.
 * Computed once per page lifetime on first access.
 */
export function getWorldLandDots(): LandDotField {
  if (cachedLandDots) return cachedLandDots;

  const seen = new Set<string>();
  const flat: number[] = [];

  for (const feature of worldFeatures) {
    const g = feature.geometry;
    const polygons = g.type === "Polygon" ? [g.coordinates] : g.coordinates;
    for (const poly of polygons) {
      let cells: string[];
      try {
        cells = polygonToCells(poly, LAND_H3_RESOLUTION, true);
      } catch {
        continue;
      }
      for (const idx of cells) {
        if (seen.has(idx)) continue;
        seen.add(idx);
        const [lat, lng] = cellToLatLng(idx);
        flat.push(lng, lat);
      }
    }
  }

  cachedLandDots = {
    count: flat.length / 2,
    coords: new Float32Array(flat),
  };
  return cachedLandDots;
}
