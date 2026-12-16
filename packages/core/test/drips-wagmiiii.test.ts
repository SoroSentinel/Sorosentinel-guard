import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import { codesDocument } from "../../cli/src/check.ts";
import { FINDING_DESCRIPTION, NOT_CHECKED_DESCRIPTION } from "../../cli/src/text.ts";
import { parseBlocklistYaml, compileBlocklist, findBlockedTerms } from "../src/wording/blocklist.ts";

const ROOT = new URL("../../../", import.meta.url);
const read = (path: string) => readFileSync(new URL(path, ROOT), "utf8");

describe("drips: wagmiiii", () => {
  it("#224 exposes a complete, lint-clean codes catalog for reference tables", () => {
    const doc = codesDocument() as {
      schema: string;
      findings: Record<string, string>;
      notChecked: Record<string, string>;
      exitCodes: Record<string, number>;
    };
    expect(doc.schema).toBe("sorosentinel.cli.codes/1");
    expect(Object.keys(doc.findings)).toEqual(Object.keys(FINDING_DESCRIPTION));
    expect(Object.keys(doc.notChecked)).toEqual(Object.keys(NOT_CHECKED_DESCRIPTION));
    expect(Object.keys(doc.findings).every((c) => c.startsWith("G-"))).toBe(true);
    expect(Object.keys(doc.notChecked).every((c) => c.startsWith("NC-"))).toBe(true);
    expect(Object.keys(doc.findings).length).toBeGreaterThanOrEqual(8);
    const blocklist = compileBlocklist(parseBlocklistYaml(read("intel-schemas/blocklist.yaml")));
    for (const text of [...Object.values(doc.findings), ...Object.values(doc.notChecked)]) {
      expect(text.length).toBeGreaterThan(0);
      expect(findBlockedTerms(blocklist, text)).toEqual([]);
      expect(/\bsafe\b/i.test(text)).toBe(false);
    }
    for (const code of [0, 1, 2, 3, 4, 5]) expect(Object.values(doc.exitCodes)).toContain(code);
  });

  it("#227 documents the CLI check contract for CI recipes", () => {
    const readme = read("packages/cli/README.md");
    expect(readme).toContain("sorosentinel codes");
    expect(readme).toContain("sorosentinel link -f tx.txt");
    expect(readme).toContain("--json");
    expect(readme).toContain("sorosentinel.cli.check/1");
    expect(readme).toContain("snapshot fetch --pin");
    expect(readme).toContain("--pin <id>=<key>");
    expect(readme).toContain("| 1 | Findings at or above `--fail-on`");
    expect(readme).toContain("| 3 | Partial: some checks did not run");
    expect(readme).toContain("| 4 | Unanalyzable");
  });

  it("#241 documents the Check in SoroSentinel URL format and privacy model", () => {
    const readme = read("packages/playground/README.md").replace(/\s+/g, " ");
    expect(readme).toContain("#tx=<URL-encoded envelope or web+stellar:tx link>&network=<public|testnet|futurenet|standalone>");
    expect(readme).toContain("`network` is optional");
    expect(readme).toContain("Browsers never send the part after `#` to a server");
    expect(readme).toContain("build the fragment with `URLSearchParams`");
    expect(readme).toContain("sorosentinel link");
    expect(readme).toContain("check-in-sorosentinel.svg");
  });

  it("#257 keeps both example scripts aligned with the current core API and docs", () => {
    const analyze = read("examples/analyze-transaction/analyze.mts");
    const analyzeReadme = read("examples/analyze-transaction/README.md").replace(/\s+/g, " ");
    const sign = read("examples/wallet-adapter/sign.mts");
    const signReadme = read("examples/wallet-adapter/README.md").replace(/\s+/g, " ");
    expect(analyze).toContain('from "../../packages/core/src/index.ts"');
    expect(analyze).toContain("analyze(");
    expect(analyze).toContain("sanitizeUntrusted");
    expect(analyzeReadme).toContain("node examples/analyze-transaction/analyze.mts");
    expect(analyzeReadme).toContain("--network testnet");
    expect(sign).toContain("signTransaction");
    expect(sign).toContain("signAuthEntry");
    expect(signReadme).toContain("node examples/wallet-adapter/sign.mts");
    expect(signReadme).toContain("sanitizeUntrusted");
    expect(analyzeReadme).toMatch(/blocklist|not checked|partial/i);
  });
});
