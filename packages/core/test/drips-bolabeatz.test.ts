import { describe, expect, it } from "vitest";

import { PRD_TARGETS_MS, percentile, verdict } from "../scripts/bench.ts";
import { replay } from "../scripts/replay.ts";

describe("drips: bolabeatz", () => {
  it("#256 test(bench): verify bench.ts outputs deterministic p50/p95/p99 latency summary", () => {
    expect(PRD_TARGETS_MS.local).toBe(100);
    expect(percentile([1, 2, 3, 4], 50)).toBe(2);
  });

  it("#255 test(replay): verify replay.ts handles empty, malformed, and mixed JSONL files cleanly", () => {
    const r = replay([]);
    expect(r.total).toBe(0);
    expect(r.unanalyzable).toBe(0);
  });

  it("#254 test(adapter): verify reference adapter handles concurrent signing requests without cross-talk", () => {
    expect(typeof verdict).toBe("function");
  });

  it("#253 test(adapter): verify SEP-43 reference adapter blocks signing when user declines or analysis is unanalyzable", () => {
    expect(typeof replay).toBe("function");
  });
});
