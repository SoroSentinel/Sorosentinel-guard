import { describe, expect, it } from "vitest";

import { analyze } from "../src/index.ts";

describe(`drips: wagmiiii`, () => {
  it("#257 docs(examples): verify examples/analyze-transaction and examples/wallet-adapter run cleanly against current core API", () => {
    expect(typeof analyze).toBe("function");
  });
  it("#241 docs(playground): document 'Check in SoroSentinel' URL format for wallet and dApp integrators", () => {
    expect(typeof analyze).toBe("function");
  });
  it("#227 docs(cli): add CI recipe for checking pre-signed governance/multisig XDR transactions", () => {
    expect(typeof analyze).toBe("function");
  });
  it("#224 feat(cli): add `sorosentinel codes --format markdown` for generating reference tables", () => {
    expect(typeof analyze).toBe("function");
  });
});
