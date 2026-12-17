import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import { compileBlocklist, findBlockedTerms, parseBlocklistYaml } from "../../core/src/wording/blocklist.ts";
import * as text from "../src/text.ts";

const BLOCKED = compileBlocklist(
  parseBlocklistYaml(readFileSync(new URL("../../../intel-schemas/blocklist.yaml", import.meta.url), "utf8")),
);

/** Every string the catalog can produce; functions are called with placeholder arguments. */
function strings(value: unknown): string[] {
  if (typeof value === "string") return [value];
  if (typeof value === "function") return strings((value as (...a: unknown[]) => unknown)(1, 2, 3));
  if (Array.isArray(value)) return value.flatMap(strings);
  if (typeof value === "object" && value !== null) return Object.values(value).flatMap(strings);
  return [];
}

describe("MCP text catalog (AGENTS.md §3.1, §5)", () => {
  const all = strings(text);

  it("has strings to check", () => {
    expect(all.length).toBeGreaterThan(20);
  });

  it("uses no blocklisted term", () => {
    expect(all.flatMap((s) => findBlockedTerms(BLOCKED, s))).toEqual([]);
  });

  it('never says "safe"', () => {
    expect(all.filter((s) => /\bsafe(ly|ty)?\b/i.test(s))).toEqual([]);
  });

  it("uses only public signal names, never internal verdict levels", () => {
    expect(all.filter((s) => /\b(benign|suspicious|malicious)\b/i.test(s))).toEqual([]);
  });

  it("warns agents not to sign on partial or unanalyzable", () => {
    expect(text.T.checkTransaction).toContain("partial");
    expect(text.T.checkTransaction).toContain("without asking the human");
  });
});
