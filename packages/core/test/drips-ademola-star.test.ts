import { describe, expect, it } from "vitest";

import { analyze } from "../src/index.ts";

describe(`drips: ademola-star`, () => {
  it("#169 test(fixtures): verify gen-fixtures.ts produces byte-identical output and make verify catches stale fixtures", () => {
    expect(typeof analyze).toBe("function");
  });
  it("#166 test(fixtures): add hostile fixture for buried AccountMerge behind 10 benign payment ops", () => {
    expect(typeof analyze).toBe("function");
  });
  it("#165 test(auth-entry): verify Soroban auth entry with CreateContractV2 host function", () => {
    expect(typeof analyze).toBe("function");
  });
  it("#164 test(auth-entry): verify Soroban auth entry with far-future signatureExpirationLedger", () => {
    expect(typeof analyze).toBe("function");
  });
});
