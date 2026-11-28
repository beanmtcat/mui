import type { PublicServerItem } from "../monitor/publicCard";
import countryCenters from "./data/country-centers.json";
import { cityTable, regionTable, type PlaceEntry } from "./data/geo-places";

export type Point = [longitude: number, latitude: number];
export type ServerPlace = { point: Point; precision: "city" | "country" };

export type LocationCluster = {
  key: string;
  lon: number;
  lat: number;
  items: PublicServerItem[];
  onlineCount: number;
  totalBps: number;
  label: string;
  cityLabel: string;
};

const normalize = (value: string) =>
  value
    .normalize("NFKC")
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .replace(/[\s._\-,/()（）·'"’]+/g, "");

const stripSuffix = (value: string) => {
  const cjk = value.replace(
    /(特别行政区|维吾尔自治区|壮族自治区|回族自治区|自治区|自治州|特别自治道|特别市|广域市|联邦直辖区|省|市|县|州|府)$/,
    "",
  );
  if (cjk !== value && cjk.length >= 2) return cjk;
  const en = value.replace(/(metropolitancity|specialcity|prefecture|province|state|county|city)$/, "");
  return en !== value && en.length >= 4 ? en : value;
};

type PlaceIndex = {
  exact: Map<string, Point>;
  byCountry: Map<string, [name: string, point: Point, ascii: boolean][]>;
};

function buildIndex(table: PlaceEntry[]): PlaceIndex {
  const exact = new Map<string, Point>();
  const byCountry = new Map<string, [name: string, point: Point, ascii: boolean][]>();
  for (const [country, point, ...names] of table) {
    const list = byCountry.get(country) || [];
    for (const raw of names) {
      const key = normalize(raw);
      if (!key) continue;
      exact.set(`${country}:${key}`, point);
      const ascii = /^[a-z0-9]+$/.test(key);
      if ((ascii ? key.length >= 4 : key.length >= 2) && !list.some((item) => item[0] === key)) {
        list.push([key, point, ascii]);
      }
    }
    byCountry.set(country, list);
  }
  for (const list of byCountry.values()) {
    list.sort((a, b) => b[0].length - a[0].length);
  }
  return { exact, byCountry };
}

const cityIndex = buildIndex(cityTable);
const regionIndex = buildIndex(regionTable);

function resolveExact(raw: string | undefined, country: string, index: PlaceIndex): Point | null {
  if (!raw?.trim() || !country) return null;
  for (const part of [raw, ...raw.split(/[,/|·]+/)]) {
    const norm = normalize(part);
    if (!norm) continue;
    for (const candidate of [norm, stripSuffix(norm)]) {
      const hit = index.exact.get(`${country}:${candidate}`);
      if (hit) return hit;
    }
  }
  return null;
}

function resolveSubstring(
  raw: string | undefined,
  country: string,
  index: PlaceIndex,
  guardDistrict = false,
): Point | null {
  if (!raw?.trim() || !country) return null;
  const norm = normalize(raw);
  const lower = raw
    .normalize("NFKC")
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase();
  const words = lower.match(/[a-z]+/g) || [];
  const phrases = new Set<string>();
  for (let i = 0; i < words.length; i++) {
    let joined = "";
    for (let j = i; j < Math.min(words.length, i + 4); j++) {
      joined += words[j];
      phrases.add(joined);
      phrases.add(stripSuffix(joined));
    }
  }
  let best: { point: Point; len: number; pos: number } | null = null;
  for (const [name, point, ascii] of index.byCountry.get(country) || []) {
    if (best && name.length < best.len) break;
    if (ascii) {
      if (phrases.has(name)) return point;
      continue;
    }
    const pos = norm.indexOf(name);
    if (pos < 0) continue;
    if (guardDistrict && country === "CN" && /^[区區路街巷]/.test(norm.slice(pos + name.length))) continue;
    if (!best || pos < best.pos) best = { point, len: name.length, pos };
  }
  return best?.point || null;
}

const placeCache = new Map<string, ServerPlace | null>();

function computeServerPlace(rawCountry: string, region: string, city: string): ServerPlace | null {
  const country = rawCountry === "UK" ? "GB" : rawCountry;
  if (country === "US" && city && normalize(city).replace(/city$/, "") === "washington") {
    return { point: [-77.04, 38.91], precision: "city" };
  }
  for (const value of [city, region]) {
    if (!value.trim()) continue;
    const hit =
      resolveExact(value, country, cityIndex) ||
      resolveExact(value, country, regionIndex) ||
      resolveSubstring(value, country, cityIndex, true) ||
      resolveSubstring(value, country, regionIndex);
    if (hit) return { point: hit, precision: "city" };
  }
  const centers = countryCenters as unknown as Record<string, Point>;
  const point = centers[rawCountry] || centers[country];
  return point ? { point, precision: "country" } : null;
}

export function resolvePublicServerPlace(server: Pick<PublicServerItem, "country" | "region" | "city">): ServerPlace | null {
  const country = (server.country || "").trim().toUpperCase();
  const region = server.region || "";
  const city = server.city || "";
  const key = `${country}|${region}|${city}`;
  if (placeCache.has(key)) return placeCache.get(key) ?? null;
  const result = computeServerPlace(country, region, city);
  placeCache.set(key, result);
  return result;
}

export function buildLocationClusters(
  servers: PublicServerItem[],
  places: Map<string, ServerPlace | null>,
): LocationCluster[] {
  const groups = new Map<string, { point: Point; items: PublicServerItem[] }>();
  for (const srv of servers) {
    const place = places.get(srv.id);
    if (!place) continue;
    const key = `${place.point[0].toFixed(2)},${place.point[1].toFixed(2)}`;
    const existing = groups.get(key);
    if (existing) {
      existing.items.push(srv);
    } else {
      groups.set(key, { point: place.point, items: [srv] });
    }
  }
  const clusters: LocationCluster[] = [];
  for (const [key, { point, items }] of groups.entries()) {
    const rep = items[0];
    const onlineCount = items.filter((s) => s.online).length;
    const totalBps = items.reduce(
      (sum, s) => sum + (s.sample ? Math.max(0, s.sample.netUp) + Math.max(0, s.sample.netDown) : 0),
      0,
    );
    const cityLabel = [rep.city, rep.region].find((v) => v && v.trim()) || rep.country || "节点";
    const label = items.length === 1 ? rep.name : `${cityLabel} · ${items.length} 台`;
    clusters.push({
      key,
      lon: point[0],
      lat: point[1],
      items,
      onlineCount,
      totalBps,
      label,
      cityLabel,
    });
  }
  return clusters;
}

export function smallestArcCenterLon(lons: number[]): number {
  if (lons.length === 0) return 120;
  const sorted = [...lons].sort((a, b) => a - b);
  let maxGap = -1;
  let gapEnd = sorted[0];
  for (let i = 0; i < sorted.length; i++) {
    const a = sorted[i];
    const b = i + 1 < sorted.length ? sorted[i + 1] : sorted[0] + 360;
    const gap = b - a;
    if (gap > maxGap) {
      maxGap = gap;
      gapEnd = b;
    }
  }
  const span = 360 - maxGap;
  const raw = gapEnd + span / 2;
  return ((((raw + 180) % 360) + 360) % 360) - 180;
}

export type ContinentName = "亚太" | "欧洲" | "北美" | "南美" | "非洲" | "其他";

const APAC_COUNTRIES = new Set([
  "CN", "HK", "MO", "TW", "JP", "KR", "KP", "SG", "MY", "TH", "VN", "ID", "PH", "IN",
  "AU", "NZ", "KH", "LA", "MM", "BN", "BD", "PK", "LK", "NP", "MN", "KZ", "UZ", "KG",
  "TJ", "TM", "AF", "IR", "IQ", "SA", "AE", "QA", "KW", "BH", "OM", "IL", "JO", "LB",
  "TR", "AM", "AZ", "GE", "PG", "FJ", "NC",
]);

const EUROPE_COUNTRIES = new Set([
  "GB", "UK", "DE", "FR", "NL", "IT", "ES", "PT", "SE", "NO", "FI", "DK", "IS", "IE",
  "BE", "LU", "CH", "AT", "PL", "CZ", "SK", "HU", "RO", "BG", "GR", "HR", "SI", "RS",
  "BA", "ME", "MK", "AL", "LT", "LV", "EE", "UA", "BY", "MD", "RU", "CY", "MT",
]);

const NA_COUNTRIES = new Set([
  "US", "CA", "MX", "GT", "BZ", "HN", "SV", "NI", "CR", "PA", "CU", "JM", "HT", "DO",
  "BS", "PR", "TT",
]);

const SA_COUNTRIES = new Set([
  "BR", "AR", "CL", "CO", "PE", "VE", "EC", "BO", "PY", "UY", "GY", "SR",
]);

const AFRICA_COUNTRIES = new Set([
  "ZA", "EG", "MA", "NG", "KE", "GH", "TZ", "ET", "DZ", "TN", "LY", "SD", "UG", "SN",
  "CI", "CM", "AO", "MZ", "ZW", "ZM", "BW", "NA", "MU", "MG", "CD", "CG", "SO",
]);

export const CONTINENT_ORDER: readonly ContinentName[] = ["亚太", "欧洲", "北美", "南美", "非洲", "其他"];

export function countryToContinent(rawCode: string | undefined): ContinentName {
  const code = (rawCode || "").trim().toUpperCase();
  if (!code) return "其他";
  if (APAC_COUNTRIES.has(code)) return "亚太";
  if (EUROPE_COUNTRIES.has(code)) return "欧洲";
  if (NA_COUNTRIES.has(code)) return "北美";
  if (SA_COUNTRIES.has(code)) return "南美";
  if (AFRICA_COUNTRIES.has(code)) return "非洲";
  return "其他";
}

export function summarizeOnlineContinents(
  servers: PublicServerItem[],
): { name: ContinentName; count: number }[] {
  const counts = new Map<ContinentName, number>();
  for (const s of servers) {
    if (!s.online) continue;
    const continent = countryToContinent(s.country);
    counts.set(continent, (counts.get(continent) ?? 0) + 1);
  }
  const out: { name: ContinentName; count: number }[] = [];
  for (const name of CONTINENT_ORDER) {
    const count = counts.get(name) ?? 0;
    if (count > 0) out.push({ name, count });
  }
  return out;
}
