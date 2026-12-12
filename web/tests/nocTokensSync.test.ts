import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, "../..");
const webTokensPath = path.join(repoRoot, "web/src/styles/noc-tokens.css");
const statusTokensPath = path.join(repoRoot, "status-web/src/styles/noc-tokens.css");

function stripComments(css: string): string {
  return css.replace(/\/\*[\s\S]*?\*\//g, "");
}

function normalizeValue(raw: string): string {
  return raw.replace(/\s+/g, " ").trim();
}

function extractBlockVars(css: string, selector: string): Record<string, string> {
  const clean = stripComments(css);
  const escaped = selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const blockRe = new RegExp(`(?:^|\\n)\\s*${escaped}\\s*\\{([\\s\\S]*?)\\}`, "g");
  const vars: Record<string, string> = {};
  let match: RegExpExecArray | null;
  while ((match = blockRe.exec(clean)) !== null) {
    const body = match[1];
    const declRe = /(--noc-[a-z0-9-]+)\s*:\s*([^;]+);/gi;
    let decl: RegExpExecArray | null;
    while ((decl = declRe.exec(body)) !== null) {
      vars[decl[1]] = normalizeValue(decl[2]);
    }
  }
  return vars;
}

test("web/src/styles/noc-tokens.css stays strictly in sync with status-web/src/styles/noc-tokens.css", () => {
  const webCss = readFileSync(webTokensPath, "utf8");
  const statusCss = readFileSync(statusTokensPath, "utf8");

  const webLight = extractBlockVars(webCss, ":root");
  const statusLight = extractBlockVars(statusCss, ":root");
  assert.ok(Object.keys(statusLight).length >= 25, "expected at least 25 light --noc-* variables");
  assert.deepEqual(webLight, statusLight, "light :root --noc-* tokens diverged between web and status-web");

  const webDark = extractBlockVars(webCss, ':root[data-theme="dark"]');
  const statusDark = extractBlockVars(statusCss, ':root[data-theme="dark"]');
  assert.ok(Object.keys(statusDark).length >= 25, "expected at least 25 dark --noc-* variables");
  assert.deepEqual(webDark, statusDark, 'dark :root[data-theme="dark"] --noc-* tokens diverged between web and status-web');
});
