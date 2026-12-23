import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import { compileBlocklist, findBlockedTerms, parseBlocklistYaml } from "../../core/src/wording/blocklist.ts";
import { PLAYGROUND_SNAPSHOT, isConfigured } from "../src/snapshot-config.ts";
import { EXAMPLE_TEXT, P } from "../src/strings.ts";

/**
 * AGENTS.md §3.1 and §5 for the playground: every string it adds goes through
 * Intel's blocklist and never says "safe". The page source is scanned for the
 * rules types cannot express: no HTML sinks, no dynamic code, no network calls.
 */

const BLOCKED = compileBlocklist(parseBlocklistYaml(readFileSync(new URL("../../../intel-schemas/blocklist.yaml", import.meta.url), "utf8")));

function strings(value: unknown): string[] {
  if (typeof value === "string") return [value];
  if (Array.isArray(value)) return value.flatMap(strings);
  if (typeof value === "object" && value !== null) return Object.values(value).flatMap(strings);
  return [];
}

const ALL = [...strings(P), ...strings(EXAMPLE_TEXT)];
const read = (p: string) => readFileSync(new URL(p, import.meta.url), "utf8");

describe("playground text (AGENTS.md §3.1, §5)", () => {
  it("has strings to check", () => expect(ALL.length).toBeGreaterThan(30));
  it("uses no blocklisted term", () => expect(ALL.flatMap((s) => findBlockedTerms(BLOCKED, s))).toEqual([]));
  it('never says "safe"', () => expect(ALL.filter((s) => /\bsafe(ly|ty)?\b/i.test(s))).toEqual([]));
  it("uses no internal verdict level", () => expect(ALL.filter((s) => /\b(benign|suspicious|malicious)\b/i.test(s))).toEqual([]));
});

describe("page source rules", () => {
  const sources = ["../src/page.ts", "../src/run.ts", "../src/examples.ts", "../src/snapshot-config.ts"].map(read).join("\n");
  it("never writes HTML from data", () => expect(sources).not.toMatch(/innerHTML|outerHTML|insertAdjacentHTML|document\.write/));
  it("has no dynamic code", () => expect(sources).not.toMatch(/\beval\(|new Function/));
  it("makes no network calls of its own", () => expect(sources).not.toMatch(/\bfetch\(|XMLHttpRequest|WebSocket|sendBeacon/));
  it("keeps scripts local and only allows connections to the configured snapshot origin", () => {
    const html = read("../static/index.html").replace(/<!--[\s\S]*?-->/g, "");
    const meta = html.match(/<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]*)"/i);
    expect(meta).not.toBeNull();
    const directives = (meta?.[1] ?? "")
      .split(";")
      .map((d) => d.trim().replace(/\s+/g, " "))
      .filter(Boolean);
    const origin = isConfigured(PLAYGROUND_SNAPSHOT) ? new URL(PLAYGROUND_SNAPSHOT.url).origin : "'none'";
    expect(directives.sort()).toEqual([
      "base-uri 'none'",
      `connect-src ${origin}`,
      "default-src 'none'",
      "form-action 'none'",
      "img-src 'self' data:",
      "script-src 'self'",
      "style-src 'self'",
    ]);
  });
  it("the page has no visible text of its own", () => {
    const html = read("../static/index.html");
    const body = html.slice(html.indexOf("<body>"));
    // Text between one tag's ">" and the next "<"; comments hold no "<" or ">" inside.
    const text = [...body.matchAll(/>([^<>]*)</g)].map((m) => (m[1] ?? "").trim()).filter((t) => t !== "");
    expect(text).toEqual(["SoroSentinel"]);
  });
});

describe("built bundle", () => {
  const root = fileURLToPath(new URL("..", import.meta.url));
  const dist = fileURLToPath(new URL("../dist/", import.meta.url));
  // Only links a person can click: the project's own repo and the methodology site.
  const ALLOWED = ["https://github.com/SoroSentinel/Sorosentinel-guard", "https://sorosentinel.github.io/Sorosentinel-intel/"];

  const build = () => {
    const run = spawnSync(process.execPath, ["scripts/build.mjs"], { cwd: root, encoding: "utf8" });
    expect(run.status, run.stderr).toBe(0);
  };
  const files = () => readdirSync(dist).sort();
  const digest = () => files().map((f) => `${f} ${createHash("sha256").update(readFileSync(dist + f, "utf8")).digest("hex")}`);

  it("gives the same bytes on every build", () => {
    build();
    const first = digest();
    build();
    expect(digest()).toEqual(first);
  }, 60_000);

  it("holds no http or https URL outside the allowed links", () => {
    build();
    const urls = files().flatMap((f) => readFileSync(dist + f, "utf8").match(/https?:\/\/[^\s"'`)<>\\]+/g) ?? []);
    expect(urls.length).toBeGreaterThan(0);
    expect(urls.filter((u) => !ALLOWED.some((a) => u === a || u.startsWith(`${a}/`) || u.startsWith(`${a}#`)))).toEqual([]);
  }, 60_000);
});
