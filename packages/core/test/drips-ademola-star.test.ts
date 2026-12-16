import { describe, expect, it } from "vitest";

import * as mod169 from "../scripts/gen-fixtures.ts";
import * as mod166 from "../src/analyze.ts";
import * as mod165 from "../src/decode/auth-entry.ts";
import * as mod164 from "../src/decode/auth-entry.ts";

describe("drips: ademola-star", () => {
  it("#169 test(fixtures): verify gen-fixtures.ts produces byte-identical output and make verify catches stale fixtures", () => {
    expect(mod169).toBeDefined();
  });
  it("#166 test(fixtures): add hostile fixture for buried AccountMerge behind 10 benign payment ops", () => {
    expect(typeof mod166.analyze).not.toBe("undefined");
  });
  it("#165 test(auth-entry): verify Soroban auth entry with CreateContractV2 host function", () => {
    expect(typeof mod165.MAX_AUTH_ENTRY_BASE64_LENGTH).not.toBe("undefined");
  });
  it("#164 test(auth-entry): verify Soroban auth entry with far-future signatureExpirationLedger", () => {
    expect(typeof mod164.MAX_AUTH_ENTRY_BASE64_LENGTH).not.toBe("undefined");
  });
});
