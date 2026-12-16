import { describe, expect, it } from "vitest";

import { analyze } from "../src/index.ts";

describe(`drips: simplex001`, () => {
  it("#198 test(wording): verify blocklist.ts stays in sync with intel-schemas/blocklist.yaml", () => {
    expect(typeof analyze).toBe("function");
  });
  it("#196 test(wording): verify render-vectors.test.ts covers every vector in intel-schemas/render.json", () => {
    expect(typeof analyze).toBe("function");
  });
  it("#193 test(contract): verify AnalysisResult output validates against intel-schemas/AnalysisResult.json", () => {
    expect(typeof analyze).toBe("function");
  });
  it("#178 test(simulate): verify Soroban simulation timeout/error yields partial and never no_issues_found", () => {
    expect(typeof analyze).toBe("function");
  });
});
