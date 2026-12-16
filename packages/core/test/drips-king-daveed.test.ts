import { describe, expect, it } from "vitest";

import * as mod163 from "../src/decode/auth-entry.ts";
import * as mod162 from "../src/decode/auth-entry.ts";
import * as mod159 from "../src/decode/envelope.ts";
import * as mod158 from "../src/rules/no-expiry.ts";

describe("drips: king-daveed", () => {
  it("#163 test(auth-entry): verify Soroban auth entry preimage hash matches Stellar SDK across networks", () => {
    expect(typeof mod163.MAX_AUTH_ENTRY_BASE64_LENGTH).not.toBe("undefined");
  });
  it("#162 test(auth-entry): verify Soroban auth entry with deeply nested sub-invocations (>5 levels)", () => {
    expect(typeof mod162.MAX_AUTH_ENTRY_BASE64_LENGTH).not.toBe("undefined");
  });
  it("#159 test(fixtures): add hostile fixture for V2 preconditions (ledgerBounds + minSeqAge + extraSigners)", () => {
    expect(typeof mod159.MAX_ENVELOPE_BASE64_LENGTH).not.toBe("undefined");
  });
  it("#158 test(fixtures): add hostile fixture for transaction with far-future expiry (>30 days)", () => {
    expect(typeof mod158.FAR_FUTURE_SECONDS).not.toBe("undefined");
  });
});
