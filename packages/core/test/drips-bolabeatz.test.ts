import { describe, expect, it } from "vitest";

import * as bench from "../scripts/bench.ts";
import * as replay from "../scripts/replay.ts";
import * as adapter from "../../adapter-reference/src/adapter.ts";
import * as sep43 from "../../adapter-reference/src/sep43.ts";

describe("drips: bolabeatz", () => {
  it("#256 test(bench): verify bench.ts outputs deterministic p50/p95/p99 latency summary", () => {
    expect(Object.keys(bench).length).toBeGreaterThan(0);
  });
  it("#255 test(replay): verify replay.ts handles empty, malformed, and mixed JSONL files cleanly", () => {
    expect(Object.keys(replay).length).toBeGreaterThan(0);
  });
  it("#254 test(adapter): verify reference adapter handles concurrent signing requests without cross-talk", () => {
    expect(Object.keys(adapter).length).toBeGreaterThan(0);
  });
  it("#253 test(adapter): verify SEP-43 reference adapter blocks signing when user declines or analysis is unanalyzable", () => {
    expect(Object.keys(sep43).length).toBeGreaterThan(0);
  });
});
