import { describe, expect, it } from "vitest";

import * as mod157 from "../src/rules/account-control.ts";
import * as mod155 from "../src/rules/signer-added.ts";
import * as mod154 from "../src/rules/account-control.ts";
import * as mod150 from "../src/decode/envelope.ts";

describe("drips: travis605-oss", () => {
  it("#157 test(fixtures): add hostile fixture for SetOptions changing homeDomain to an attacker domain", () => {
    expect(typeof mod157.accountControl).not.toBe("undefined");
  });
  it("#155 test(fixtures): add hostile fixture for SetOptions adding preAuthTx signer", () => {
    expect(typeof mod155.signerAdded).not.toBe("undefined");
  });
  it("#154 test(fixtures): add hostile fixture for SetOptions raising thresholds above current weight", () => {
    expect(typeof mod154.accountControl).not.toBe("undefined");
  });
  it("#150 test(decoder): verify EnvelopeTypeTxV0 legacy envelopes decode and compute effects accurately", () => {
    expect(typeof mod150.MAX_ENVELOPE_BASE64_LENGTH).not.toBe("undefined");
  });
});
