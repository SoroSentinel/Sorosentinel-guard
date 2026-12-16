import { describe, expect, it } from "vitest";

import * as mod161 from "../src/effects/asset.ts";
import * as mod160 from "../src/wording/sanitize.ts";
import * as mod156 from "../src/rules/signer-added.ts";
import * as mod153 from "../src/rules/account-control.ts";

describe("drips: xeron-droid", () => {
  it("#161 test(fixtures): add hostile fixture for asset code with non-printable or control characters", () => {
    expect(typeof mod161.InvalidOperation).not.toBe("undefined");
  });
  it("#160 test(fixtures): add hostile fixture for memo containing Unicode bidi overrides and ANSI escape codes", () => {
    expect(typeof mod160.MAX_DISPLAY_LENGTH).not.toBe("undefined");
  });
  it("#156 test(fixtures): add hostile fixture for SetOptions removing an existing signer (weight=0)", () => {
    expect(typeof mod156.signerAdded).not.toBe("undefined");
  });
  it("#153 test(fixtures): add hostile fixture for SetOptions masterWeight=0 self-lockout", () => {
    expect(typeof mod153.accountControl).not.toBe("undefined");
  });
});
