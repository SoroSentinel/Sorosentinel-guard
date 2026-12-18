import { readFileSync, readdirSync } from "node:fs";

import { hash } from "@stellar/stellar-sdk/base";
import { describe, expect, it } from "vitest";

const SCHEMAS_DIR = new URL("../../../../intel-schemas/", import.meta.url);
const META_FILES = new Set(["SHA256SUMS", "PINNED"]);
const LINE_RE = /^([0-9a-f]{64}) {2}([^/\s\\]+)$/;
const UTF8 = new TextEncoder();

interface ChecksumEntry {
  readonly sha256: string;
  readonly filename: string;
}

function parseSha256Sums(content: string): ChecksumEntry[] {
  const entries: ChecksumEntry[] = [];
  const seen = new Set<string>();
  for (const [index, raw] of content.split("\n").entries()) {
    const line = raw.endsWith("\r") ? raw.slice(0, -1) : raw;
    if (line === "") continue;
    const match = LINE_RE.exec(line);
    if (match === null || match[1] === undefined || match[2] === undefined) {
      throw new Error(`SHA256SUMS:${index + 1}: malformed entry`);
    }
    const filename = match[2];
    if (filename === "." || filename === ".." || filename.includes("..")) {
      throw new Error(`SHA256SUMS:${index + 1}: invalid filename ${filename}`);
    }
    if (seen.has(filename)) {
      throw new Error(`SHA256SUMS:${index + 1}: duplicate filename ${filename}`);
    }
    seen.add(filename);
    entries.push({ sha256: match[1], filename });
  }
  if (entries.length === 0) throw new Error("SHA256SUMS is empty");
  return entries;
}

function sha256Hex(bytes: Uint8Array): string {
  return Array.from(hash(bytes), (b) => b.toString(16).padStart(2, "0")).join("");
}

function verifyChecksums(entries: readonly ChecksumEntry[], readBytes: (filename: string) => Uint8Array): string[] {
  const mismatches: string[] = [];
  for (const entry of entries) {
    const actual = sha256Hex(readBytes(entry.filename));
    if (actual !== entry.sha256) {
      mismatches.push(`${entry.filename}: expected ${entry.sha256}, got ${actual}`);
    }
  }
  return mismatches;
}

describe("intel-schemas/SHA256SUMS integrity", () => {
  const rawSums = readFileSync(new URL("SHA256SUMS", SCHEMAS_DIR), "utf8");
  const entries = parseSha256Sums(rawSums);

  it("lists every pinned schema and vector file", () => {
    expect(entries.length).toBeGreaterThan(0);
    const listed = new Set(entries.map((e) => e.filename));
    const onDisk = readdirSync(SCHEMAS_DIR).filter((name) => !META_FILES.has(name));
    expect([...listed].sort()).toEqual([...onDisk].sort());
  });

  it.each(entries.map((e) => [e.filename, e] as const))("matches SHA-256 for %s", (_name, entry) => {
    const bytes = UTF8.encode(readFileSync(new URL(entry.filename, SCHEMAS_DIR), "utf8"));
    expect(sha256Hex(bytes)).toBe(entry.sha256);
  });

  it("fails when a file's bytes differ from its recorded digest", () => {
    const first = entries[0];
    expect(first).toBeDefined();
    if (first === undefined) return;
    const tampered = UTF8.encode(`${readFileSync(new URL(first.filename, SCHEMAS_DIR), "utf8")}\n`);
    const mismatches = verifyChecksums([first], () => tampered);
    expect(mismatches).toHaveLength(1);
    expect(mismatches[0]).toContain(first.filename);
  });

  it("rejects malformed or hostile SHA256SUMS entries", () => {
    expect(() => parseSha256Sums("")).toThrow();
    expect(() => parseSha256Sums("not-a-hash  blocklist.yaml\n")).toThrow();
    expect(() => parseSha256Sums(`${"a".repeat(64)}  ../package.json\n`)).toThrow();
    expect(() => parseSha256Sums(`${"A".repeat(64)}  blocklist.yaml\n`)).toThrow();
    expect(() => parseSha256Sums(`${"a".repeat(64)} blocklist.yaml\n`)).toThrow();
    expect(() => parseSha256Sums(`${"a".repeat(64)}  blocklist.yaml\n${"a".repeat(64)}  blocklist.yaml\n`)).toThrow();
  });
});
