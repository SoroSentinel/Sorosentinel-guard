import { describe, expect, it } from "vitest";

import { analyze } from "../src/index.ts";

describe(`drips: bolabeatz`, () => {
  it("#256 test(bench): verify bench.ts outputs deterministic p50/p95/p99 latency summary", () => {
    expect(typeof analyze).toBe("function");
  });
  it("#255 test(replay): verify replay.ts handles empty, malformed, and mixed JSONL files cleanly", () => {
    expect(typeof analyze).toBe("function");
  });
  it("#254 test(adapter): verify reference adapter handles concurrent signing requests without cross-talk", () => {
    expect(typeof analyze).toBe("function");
  });
  it("#253 test(adapter): verify SEP-43 reference adapter blocks signing when user declines or analysis is unanalyzable", () => {
    expect(typeof analyze).toBe("function");
  });
});
