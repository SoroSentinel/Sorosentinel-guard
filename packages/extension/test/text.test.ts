import { readFileSync, readdirSync } from "node:fs";

import { describe, expect, it } from "vitest";

import { CLI_TEXT } from "@sorosentinel/cli";

import { compileBlocklist, findBlockedTerms, parseBlocklistYaml } from "../../core/src/wording/blocklist.ts";
import { MANIFEST, T } from "../src/strings.ts";

/**
 * AGENTS.md §5 for the extension: every string it can show goes through Intel's
 * blocklist, nothing says "safe", and the manifest is not a second, unchecked
 * copy of the wording. The source scan is a guard rail for the rules the types
 * cannot express: no HTML sinks, no storage.sync, no dynamic code.
 */

const BLOCKED = compileBlocklist(
  parseBlocklistYaml(readFileSync(new URL("../../../intel-schemas/blocklist.yaml", import.meta.url), "utf8")),
);

/**
 * Every string a catalog can produce, tagged with its key path. Template
 * functions are invoked with both singular/plural numeric samples (0, 1, 2)
 * and string placeholders so every grammatical branch is checked.
 */
function collectEntries(value: unknown, path: string): Array<{ path: string; text: string }> {
  if (typeof value === "string") return [{ path, text: value }];
  if (typeof value === "function") {
    const fn = value as (...a: unknown[]) => unknown;
    const samples: ReadonlyArray<readonly unknown[]> = [
      [0, 0, 0],
      [1, 1, 1],
      [2, 2, 2],
      ["x", "y", "z"],
    ];
    return samples.flatMap((args, idx) => collectEntries(fn(...args), `${path}[sample:${idx}]`));
  }
  if (Array.isArray(value)) {
    return value.flatMap((item, idx) => collectEntries(item, `${path}[${idx}]`));
  }
  if (typeof value === "object" && value !== null) {
    return Object.entries(value).flatMap(([k, v]) => collectEntries(v, `${path}.${k}`));
  }
  return [];
}

const EXTENSION_ENTRIES = [
  ...collectEntries(T, "T"),
  ...collectEntries(MANIFEST, "MANIFEST"),
];
const ALL_ENTRIES = [
  ...EXTENSION_ENTRIES,
  ...collectEntries(CLI_TEXT, "CLI_TEXT"),
];

function read(relative: string): string {
  return readFileSync(new URL(relative, import.meta.url), "utf8");
}

describe("extension text catalog (AGENTS.md §3.1, §5)", () => {
  it("has strings to check across T, MANIFEST, and CLI_TEXT", () => {
    expect(EXTENSION_ENTRIES.length).toBeGreaterThan(100);
    expect(ALL_ENTRIES.length).toBeGreaterThan(EXTENSION_ENTRIES.length);
  });

  it("uses no blocklisted term in any extension or shared catalog string", () => {
    const violations = ALL_ENTRIES.flatMap(({ path, text }) => {
      const terms = findBlockedTerms(BLOCKED, text);
      return terms.length > 0 ? [{ path, terms, text }] : [];
    });
    expect(violations).toEqual([]);
  });

  it('never says "safe" (or safely/safety) in any branch', () => {
    const violations = ALL_ENTRIES.filter(({ text }) => /\bsafe(ly|ty)?\b/i.test(text));
    expect(violations).toEqual([]);
  });

  it("uses only public signal names, never internal verdict levels", () => {
    const violations = ALL_ENTRIES.filter(({ text }) => /\b(benign|suspicious|malicious)\b/i.test(text));
    expect(violations).toEqual([]);
  });

  it("blocklist and no-safe checks reject prohibited terms (self-check)", () => {
    expect(findBlockedTerms(BLOCKED, "This address is a scam").length).toBeGreaterThan(0);
    expect(findBlockedTerms(BLOCKED, "Contract appears malicious").length).toBeGreaterThan(0);
    expect(/\bsafe\b/i.test("This transaction looks safe")).toBe(true);
  });
});

describe("manifest", () => {
  const manifest = JSON.parse(read("../static/manifest.json")) as Record<string, unknown>;

  it("is Manifest V3 and keeps the strings module as the only source of its name and description", () => {
    expect(manifest["manifest_version"]).toBe(3);
    expect(manifest["name"]).toBe(MANIFEST.name);
    expect(manifest["description"]).toBe(MANIFEST.description);
    const pkg = JSON.parse(read("../package.json")) as { version: string };
    expect(manifest["version"]).toBe(pkg.version);
  });

  it("asks for no host permission by default and only optional https hosts", () => {
    expect(manifest["host_permissions"]).toBeUndefined();
    expect(manifest["permissions"]).toEqual(["storage", "contextMenus", "scripting", "activeTab"]);
    expect(manifest["optional_host_permissions"]).toEqual(["https://*/*"]);
  });

  it("runs only its own scripts under a strict CSP", () => {
    const csp = (manifest["content_security_policy"] as Record<string, string>)["extension_pages"] ?? "";
    expect(csp).toContain("script-src 'self'");
    expect(csp).toContain("object-src 'none'");
    expect(csp).not.toContain("unsafe-eval");
    expect(csp).not.toContain("unsafe-inline");
    expect(csp).not.toMatch(/https?:\/\//);
  });
});

describe("popup.html", () => {
  const html = read("../static/popup.html");

  it("has no inline script, inline event handler or remote resource", () => {
    expect(html).not.toMatch(/<script(?![^>]*\bsrc=)/i);
    expect(html).not.toMatch(/\son[a-z]+\s*=/i);
    expect(html).not.toMatch(/https?:\/\//i);
  });
});

describe("source guard rails", () => {
  const files = (readdirSync(new URL("../src", import.meta.url), { recursive: true }) as string[]).filter((f) =>
    f.endsWith(".ts"),
  );
  const sources = files.map((f) => ({ file: f, text: read(`../src/${f}`) }));

  it("has sources to scan", () => {
    expect(sources.length).toBeGreaterThan(5);
  });

  it("never assigns markup from data", () => {
    for (const { file, text } of sources) {
      expect(text, file).not.toMatch(/\.(inner|outer)HTML\s*=/);
      expect(text, file).not.toMatch(/insertAdjacentHTML|document\.write/);
    }
  });

  it("never uses chrome.storage.sync (the book must not leave the device)", () => {
    for (const { file, text } of sources) expect(text, file).not.toMatch(/chrome\.storage\.sync/);
  });

  it("contains no dynamic code evaluation", () => {
    for (const { file, text } of sources) {
      expect(text, file).not.toMatch(/\beval\s*\(/);
      expect(text, file).not.toMatch(/new\s+Function\s*\(/);
    }
  });
});
