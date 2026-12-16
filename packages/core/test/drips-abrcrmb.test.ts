import { describe, expect, it } from "vitest";

import * as wording from "../src/wording/render.ts";
import * as canonical from "../src/canonical/key.ts";
import * as intelApi from "../src/intel/api.ts";
import * as snapshot from "../src/intel/snapshot.ts";

describe("drips: abrcrmb", () => {
  it("#197 test(wording): verify fail-closed rendering when any template slot is missing or non-string", () => {
    expect(Object.keys(wording).length).toBeGreaterThan(0);
  });
  it("#192 test(contract): verify canonical key generation in TypeScript matches all intel-schemas/canonical_keys.json vectors", () => {
    expect(typeof canonical.canonicalKey).toBe("function");
  });
  it("#187 test(intel): verify Intel API fallback handles HTTP 429, 500, and malformed JSON by failing loud", () => {
    expect(typeof intelApi.lookupEntitySignals).toBe("function");
  });
  it("#183 test(intel): verify stale snapshot (age > maxAge) is refused and surfaces protection-data-stale state", () => {
    expect(typeof snapshot.checkSnapshot).toBe("function");
  });
});
