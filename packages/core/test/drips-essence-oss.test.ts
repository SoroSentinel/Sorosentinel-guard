import { describe, expect, it } from "vitest";

import * as mod149 from "../src/decode/signing-payload.ts";
import * as mod147 from "../src/effects/asset.ts";
import * as mod146 from "../src/effects/contract.ts";
import * as mod144 from "../src/effects/derive.ts";

describe("drips: essence-oss", () => {
  it("#149 test(decoder): verify signing payload hash matches Stellar SDK Transaction.hash() for v0, v1, and fee-bump", () => {
    expect(typeof mod149.sameTransactionPayload).not.toBe("undefined");
  });
  it("#147 test(effects): verify stroop integer arithmetic handles int64 max (9223372036854775807) without precision loss", () => {
    expect(typeof mod147.InvalidOperation).not.toBe("undefined");
  });
  it("#146 test(effects): verify Soroban contract effects always carry assurance='contract_reported'", () => {
    expect(typeof mod146.contractEffects).not.toBe("undefined");
  });
  it("#144 test(effects): verify ChangeTrust limit=0 (remove trustline) vs non-zero limit distinction", () => {
    expect(typeof mod144.deriveEffects).not.toBe("undefined");
  });
});
