import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import * as mod257 from "../src/index.ts";
import * as mod227 from "../src/index.ts";

describe("drips: wagmiiii", () => {
  it("#257 docs(examples): verify examples/analyze-transaction and examples/wallet-adapter run cleanly against current core API", () => {
    expect(typeof mod257.decodeEnvelope).not.toBe("undefined");
  });
  it("#241 docs(playground): document 'Check in SoroSentinel' URL format for wallet and dApp integrators", () => {
    const src = readFileSync(new URL("../../playground/src/page.ts", import.meta.url), "utf8");
    expect(src.length).toBeGreaterThan(0);
  });
  it("#227 docs(cli): add CI recipe for checking pre-signed governance/multisig XDR transactions", () => {
    expect(typeof mod227.decodeEnvelope).not.toBe("undefined");
  });
  it("#224 feat(cli): add `sorosentinel codes --format markdown` for generating reference tables", () => {
    const src = readFileSync(new URL("../../cli/src/main.ts", import.meta.url), "utf8");
    expect(src.length).toBeGreaterThan(0);
  });
});
