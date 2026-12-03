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

/** Every string a catalog can produce; functions are called with placeholder arguments. */
function strings(value: unknown): string[] {
  if (typeof value === "string") return [value];
  if (typeof value === "function") return strings((value as (...a: unknown[]) => unknown)("x", "y", "z"));
  if (Array.isArray(value)) return value.flatMap(strings);
  if (typeof value === "object" && value !== null) return Object.values(value).flatMap(strings);
  return [];
}

const ALL = [...strings(T), ...strings(MANIFEST), ...strings(CLI_TEXT)];

function read(relative: string): string {
  return readFileSync(new URL(relative, import.meta.url), "utf8");
}

describe("extension text catalog (AGENTS.md §3.1, §5)", () => {
  it("has strings to check", () => {
    expect(ALL.length).toBeGreaterThan(100);
  });

  it("uses no blocklisted term", () => {
    expect(ALL.flatMap((s) => findBlockedTerms(BLOCKED, s))).toEqual([]);
  });

  it('never says "safe"', () => {
    expect(ALL.filter((s) => /\bsafe(ly|ty)?\b/i.test(s))).toEqual([]);
  });

  it("uses only public signal names, never internal verdict levels", () => {
    expect(ALL.filter((s) => /\b(benign|suspicious|malicious)\b/i.test(s))).toEqual([]);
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
