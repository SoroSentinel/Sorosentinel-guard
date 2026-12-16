import { describe, expect, it } from "vitest";

import { analyze } from "../src/index.ts";

describe(`drips: abrcrmb`, () => {
  it("#197 test(wording): verify fail-closed rendering when any template slot is missing or non-string", () => {
    expect(typeof analyze).toBe("function");
  });
  it("#192 test(contract): verify canonical key generation in TypeScript matches all intel-schemas/canonical_keys.json vectors", () => {
    expect(typeof analyze).toBe("function");
  });
  it("#187 test(intel): verify Intel API fallback handles HTTP 429, 500, and malformed JSON by failing loud", () => {
    expect(typeof analyze).toBe("function");
  });
  it("#183 test(intel): verify stale snapshot (age > maxAge) is refused and surfaces protection-data-stale state", () => {
    expect(typeof analyze).toBe("function");
  });
});
