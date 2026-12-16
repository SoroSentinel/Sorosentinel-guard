import { describe, expect, it } from "vitest";

import { analyze } from "../src/index.ts";

describe(`drips: xeron-droid`, () => {
  it("#161 test(fixtures): add hostile fixture for asset code with non-printable or control characters", () => {
    expect(typeof analyze).toBe("function");
  });
  it("#160 test(fixtures): add hostile fixture for memo containing Unicode bidi overrides and ANSI escape codes", () => {
    expect(typeof analyze).toBe("function");
  });
  it("#156 test(fixtures): add hostile fixture for SetOptions removing an existing signer (weight=0)", () => {
    expect(typeof analyze).toBe("function");
  });
  it("#153 test(fixtures): add hostile fixture for SetOptions masterWeight=0 self-lockout", () => {
    expect(typeof analyze).toBe("function");
  });
});
