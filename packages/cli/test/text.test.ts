import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import { compileBlocklist, findBlockedTerms, parseBlocklistYaml } from "../../core/src/wording/blocklist.ts";
import * as text from "../src/text.ts";

const BLOCKLIST_TERMS = parseBlocklistYaml(
  readFileSync(new URL("../../../intel-schemas/blocklist.yaml", import.meta.url), "utf8"),
);
const BLOCKED = compileBlocklist(BLOCKLIST_TERMS);
const SAFE_RE = /\bsafe(ly|ty)?\b/i;
const INTERNAL_VERDICT_RE = /\b(benign|suspicious|malicious)\b/i;

/** Every string the catalog can produce; functions are called with placeholder arguments. */
function strings(value: unknown): string[] {
  if (typeof value === "string") return [value];
  if (typeof value === "function") return strings((value as (...a: unknown[]) => unknown)("x", "y", "z"));
  if (Array.isArray(value)) return value.flatMap(strings);
  if (typeof value === "object" && value !== null) return Object.values(value).flatMap(strings);
  return [];
}

/** Exercise conditional branches in catalog functions that placeholder string args miss. */
function branchStrings(): string[] {
  return [
    text.T.unknownCommand("foo", null),
    text.T.unknownCommand("foo", "check"),
    text.T.snapshotRejected("stale", null),
    text.T.snapshotRejected("stale", "download a fresh snapshot"),
    text.T.bookDuplicates(1),
    text.T.bookDuplicates(2),
    text.AUDIT.accountNotFoundHint("public"),
    text.AUDIT.accountNotFoundHint("testnet"),
  ];
}

describe("CLI text catalog (AGENTS.md §3.1, §5)", () => {
  const all = [...strings(text), ...branchStrings()];

  it("loads the full Intel blocklist and has strings to check", () => {
    expect(BLOCKLIST_TERMS.length).toBeGreaterThanOrEqual(17);
    expect(all.length).toBeGreaterThan(80);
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

  it("rejects hostile strings with blocklisted terms, 'safe', or internal verdicts", () => {
    expect(findBlockedTerms(BLOCKED, "This contract is a scam and rug-pull")).toEqual(["rug-pull", "scam"]);
    expect(findBlockedTerms(BLOCKED, "Account is malicious")).toEqual(["malicious"]);
    expect(SAFE_RE.test("This transaction is safe to sign")).toBe(true);
    expect(/\bsafe\b/i.test("SAFE")).toBe(true);
    expect(INTERNAL_VERDICT_RE.test("verdict: benign")).toBe(true);
    expect(INTERNAL_VERDICT_RE.test("verdict: suspicious")).toBe(true);
    expect(INTERNAL_VERDICT_RE.test("verdict: malicious")).toBe(true);
  });
});
