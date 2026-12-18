import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import { compileBlocklist, findBlockedTerms, parseBlocklistYaml } from "../../core/src/wording/blocklist.ts";
import type { ServerConfig } from "../src/config.ts";
import { createServer } from "../src/server.ts";
import * as text from "../src/text.ts";
import { TOOLS, callTool } from "../src/tools.ts";

const BLOCKLIST_TERMS = parseBlocklistYaml(
  readFileSync(new URL("../../../intel-schemas/blocklist.yaml", import.meta.url), "utf8"),
);
const BLOCKED = compileBlocklist(BLOCKLIST_TERMS);
const SAFE_RE = /\bsafe(ly|ty)?\b/i;
const INTERNAL_VERDICT_RE = /\b(benign|suspicious|malicious)\b/i;

/** Every string the catalog can produce; functions are called with placeholder arguments. */
function strings(value: unknown): string[] {
  if (typeof value === "string") return [value];
  if (typeof value === "function") return strings((value as (...a: unknown[]) => unknown)(1, 2, 3));
  if (Array.isArray(value)) return value.flatMap(strings);
  if (typeof value === "object" && value !== null) return Object.values(value).flatMap(strings);
  return [];
}

describe("MCP text catalog (AGENTS.md §3.1, §5)", () => {
  const all = [...strings(text), ...strings(TOOLS)];

  it("loads the full Intel blocklist and has strings to check", () => {
    expect(BLOCKLIST_TERMS.length).toBeGreaterThanOrEqual(17);
    expect(all.length).toBeGreaterThan(20);
  });

  it("uses no blocklisted term", () => {
    expect(all.flatMap((s) => findBlockedTerms(BLOCKED, s))).toEqual([]);
  });

  it('never says "safe"', () => {
    expect(all.filter((s) => /\bsafe\b/i.test(s) || SAFE_RE.test(s))).toEqual([]);
  });

  it("uses only public signal names, never internal verdict levels", () => {
    expect(all.filter((s) => INTERNAL_VERDICT_RE.test(s))).toEqual([]);
  });

  it("warns agents not to sign on partial or unanalyzable", () => {
    expect(text.T.checkTransaction).toContain("partial");
    expect(text.T.checkTransaction).toContain("without asking the human");
  });

  it("validates live MCP tool descriptions and responses against blocklist and no-'safe' lint", async () => {
    const cfg: ServerConfig = {
      rpc: null,
      intel: null,
      timeoutMs: 5000,
      failOn: "info",
      now: () => new Date("2026-12-03T12:00:00Z"),
      fetch: () => Promise.reject(new Error("unexpected network call")),
    };
    const server = createServer(cfg);
    const initLine = await server.handleLine(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }));
    const listLine = await server.handleLine(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }));
    const codesRes = await callTool(cfg, "explain_codes", {});
    const missingRes = await callTool(cfg, "check_transaction", {});
    const badAsOfRes = await callTool(cfg, "check_transaction", { xdr: "AAAA", as_of: "not-a-date" });

    const outputs = [
      initLine ?? "",
      listLine ?? "",
      ...codesRes.content.map((c) => c.text),
      ...missingRes.content.map((c) => c.text),
      ...badAsOfRes.content.map((c) => c.text),
    ];

    expect(outputs.every((s) => s.length > 0)).toBe(true);
    expect(outputs.flatMap((s) => findBlockedTerms(BLOCKED, s))).toEqual([]);
    expect(outputs.filter((s) => /\bsafe\b/i.test(s) || SAFE_RE.test(s))).toEqual([]);
    expect(outputs.filter((s) => INTERNAL_VERDICT_RE.test(s))).toEqual([]);
  });

  it("rejects hostile strings with blocklisted terms, 'safe', or internal verdicts", () => {
    expect(findBlockedTerms(BLOCKED, "Designed to defraud users")).toEqual(["designed to"]);
    expect(findBlockedTerms(BLOCKED, "Known scammer address")).toEqual(["scammer"]);
    expect(SAFE_RE.test("Safe to execute")).toBe(true);
    expect(/\bsafe\b/i.test("safe")).toBe(true);
    expect(INTERNAL_VERDICT_RE.test("status: benign")).toBe(true);
    expect(INTERNAL_VERDICT_RE.test("status: suspicious")).toBe(true);
    expect(INTERNAL_VERDICT_RE.test("status: malicious")).toBe(true);
  });
});
