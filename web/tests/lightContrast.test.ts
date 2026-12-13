import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, "../..");
const baseCssPath = path.join(repoRoot, "web/src/styles/base.css");
const nocTokensPath = path.join(repoRoot, "web/src/styles/noc-tokens.css");

type RGB = [number, number, number];
type RGBA = [number, number, number, number];

function stripComments(css: string): string {
  return css.replace(/\/\*[\s\S]*?\*\//g, "");
}

function extractBlockVars(css: string, selector: string): Record<string, string> {
  const clean = stripComments(css);
  const escaped = selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const blockRe = new RegExp(`(?:^|\\n)\\s*${escaped}\\s*\\{([\\s\\S]*?)\\}`, "g");
  const vars: Record<string, string> = {};
  let match: RegExpExecArray | null;
  while ((match = blockRe.exec(clean)) !== null) {
    const body = match[1];
    const declRe = /(--[a-z0-9-]+)\s*:\s*([^;]+);/gi;
    let decl: RegExpExecArray | null;
    while ((decl = declRe.exec(body)) !== null) {
      vars[decl[1]] = decl[2].replace(/\s+/g, " ").trim();
    }
  }
  return vars;
}

function parseColor(raw: string): RGBA {
  const s = raw.trim();
  const hex = s.match(/^#([0-9a-f]{6})$/i);
  if (hex) {
    const n = parseInt(hex[1], 16);
    return [(n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff, 1];
  }
  const rgba = s.match(/^rgba?\(\s*([\d.]+)[,\s]+([\d.]+)[,\s]+([\d.]+)(?:\s*[,/]\s*([\d.]+))?\s*\)$/i);
  assert.ok(rgba, `expected hex or rgb(a) color, got: ${raw}`);
  return [
    parseFloat(rgba[1]),
    parseFloat(rgba[2]),
    parseFloat(rgba[3]),
    rgba[4] !== undefined ? parseFloat(rgba[4]) : 1,
  ];
}

function compositeOver(overlay: RGBA, base: RGB): RGB {
  return mixSrgb([overlay[0], overlay[1], overlay[2]], overlay[3], base);
}

// Simulates CSS `color-mix(in srgb, overlay pct, transparent)` composited over `base`
function mixSrgb(overlay: RGB, pct: number, base: RGB): RGB {
  return [
    overlay[0] * pct + base[0] * (1 - pct),
    overlay[1] * pct + base[1] * (1 - pct),
    overlay[2] * pct + base[2] * (1 - pct),
  ];
}

function relativeLuminance([r, g, b]: RGB): number {
  const linear = (v: number) => {
    const s = v / 255;
    return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * linear(r) + 0.7152 * linear(g) + 0.0722 * linear(b);
}

function contrastRatio(fg: RGB, bg: RGB): number {
  const l1 = relativeLuminance(fg);
  const l2 = relativeLuminance(bg);
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
}

test("light-theme text color tokens meet WCAG AA contrast (>= 4.5:1)", () => {
  const baseCss = readFileSync(baseCssPath, "utf8");
  const nocCss = readFileSync(nocTokensPath, "utf8");

  const lightTextVars = extractBlockVars(baseCss, ':root:not([data-theme="dark"])');
  const darkVars = extractBlockVars(baseCss, ':root[data-theme="dark"]');
  const nocLight = extractBlockVars(nocCss, ":root");

  // Dark theme must keep *-text aliased to original variables so dark rendering is unchanged.
  assert.equal(darkVars["--accent-text"], "var(--accent)");
  assert.equal(darkVars["--good-text"], "var(--good)");
  assert.equal(darkVars["--warn-text"], "var(--warn)");
  assert.equal(darkVars["--bad-text"], "var(--bad)");

  const parseHex = (v: string): RGB => {
    const [r, g, b] = parseColor(v);
    return [r, g, b];
  };
  const pageBg = parseHex(nocLight["--noc-page-bg"]); // #dde3eb
  const surfaceBg = parseHex(nocLight["--noc-surface"]); // #f2f5f8
  const surfaceSubtleOverSurface = compositeOver(parseColor(nocLight["--noc-surface-subtle"]), surfaceBg);
  const nocTextMuted = parseHex(nocLight["--noc-text-muted"]); // #505c6e
  const nocAccent = parseHex(nocLight["--noc-accent"]); // #0284c7
  const nocOk = parseHex(nocLight["--noc-ok"]); // #059669
  const nocWarn = parseHex(nocLight["--noc-warn"]); // #d97706
  const nocError = parseHex(nocLight["--noc-error"]); // #dc2626

  const accentText = parseHex(lightTextVars["--accent-text"]);
  const goodText = parseHex(lightTextVars["--good-text"]);
  const warnText = parseHex(lightTextVars["--warn-text"]);
  const badText = parseHex(lightTextVars["--bad-text"]);

  const cases: Array<{ name: string; fg: RGB; bg: RGB }> = [
    {
      name: "--accent-text on #dde3eb + 8% #0284c7 (sidebar active)",
      fg: accentText,
      bg: mixSrgb(nocAccent, 0.08, pageBg),
    },
    {
      name: "--good-text on #f2f5f8 + 12% #059669 (good badge)",
      fg: goodText,
      bg: mixSrgb(nocOk, 0.12, surfaceBg),
    },
    {
      name: "--warn-text on #f2f5f8 + 12% #d97706 (warn badge)",
      fg: warnText,
      bg: mixSrgb(nocWarn, 0.12, surfaceBg),
    },
    {
      name: "--bad-text on #f2f5f8 (error text)",
      fg: badText,
      bg: surfaceBg,
    },
    {
      name: "--bad-text on #f2f5f8 + 12% #dc2626 (bad badge)",
      fg: badText,
      bg: mixSrgb(nocError, 0.12, surfaceBg),
    },
    {
      name: "--noc-text-muted on #f2f5f8 overlaid with --noc-surface-subtle (monitor recessed text)",
      fg: nocTextMuted,
      bg: surfaceSubtleOverSurface,
    },
    {
      name: "--good-text on --surface #f2f5f8 (route latency label)",
      fg: goodText,
      bg: surfaceBg,
    },
  ];

  for (const c of cases) {
    const ratio = contrastRatio(c.fg, c.bg);
    assert.ok(
      ratio >= 4.5,
      `${c.name} contrast ratio ${ratio.toFixed(2)}:1 is below WCAG AA 4.5:1`,
    );
  }
});
