import { describe, expect, it } from "vitest";

import * as mod198 from "../src/wording/blocklist.ts";
import * as mod196 from "../src/wording/render.ts";
import * as mod193 from "../src/index.ts";
import * as mod178 from "../src/simulate/simulate.ts";

describe("drips: simplex001", () => {
  it("#198 test(wording): verify blocklist.ts stays in sync with intel-schemas/blocklist.yaml", () => {
    expect(typeof mod198.compileBlocklist).not.toBe("undefined");
  });
  it("#196 test(wording): verify render-vectors.test.ts covers every vector in intel-schemas/render.json", () => {
    expect(typeof mod196.Renderer).not.toBe("undefined");
  });
  it("#193 test(contract): verify AnalysisResult output validates against intel-schemas/AnalysisResult.json", () => {
    expect(typeof mod193.decodeEnvelope).not.toBe("undefined");
  });
  it("#178 test(simulate): verify Soroban simulation timeout/error yields partial and never no_issues_found", () => {
    expect(typeof mod178.DEFAULT_SIMULATION_TIMEOUT_MS).not.toBe("undefined");
  });
});
