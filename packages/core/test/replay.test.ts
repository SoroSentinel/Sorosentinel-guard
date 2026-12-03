import { readdirSync, readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import { replay } from "../scripts/replay.ts";

const FIXTURES = new URL("../../../fixtures/tx/", import.meta.url);

function fixtureLines(dir: "benign" | "hostile"): string[] {
  const base = new URL(`${dir}/`, FIXTURES);
  return readdirSync(base)
    .filter((f) => f.endsWith(".json"))
    .sort()
    .map((f) => {
      const { xdr, network_passphrase } = JSON.parse(readFileSync(new URL(f, base), "utf8")) as { xdr: string; network_passphrase: string };
      return JSON.stringify({ xdr, network_passphrase });
    });
}

describe("replay harness (E2)", () => {
  it("decodes every benign fixture", () => {
    const lines = fixtureLines("benign");
    const s = replay(lines);
    expect(s.total).toBe(lines.length);
    expect(s.unanalyzable).toBe(0);
    expect(s.unanalyzableRate).toBe(0);
    expect(Object.keys(s.operations)).toHaveLength(27);
    expect(s.benignWarningRate).toBe("not_measured");
  });

  it("counts failures by reason and reports line numbers only", () => {
    const lines = [...fixtureLines("hostile"), "", "not json", JSON.stringify({ xdr: 1 })];
    const s = replay(lines);
    expect(s.total).toBe(lines.length - 1); // blank line skipped
    expect(s.unanalyzableByReason).toEqual({ decode_failed: 6, bad_input_line: 2 });
    expect(s.unanalyzable).toBe(8);
    expect(s.networks.unknown).toBe(1);
    expect(s.envelopes.fee_bump).toBe(1);
    expect(s.firstFailureLines.every((n) => Number.isInteger(n) && n > 0)).toBe(true);
  });

  it("never emits raw XDR or account keys", () => {
    const lines = fixtureLines("benign");
    const out = JSON.stringify(replay(lines));
    expect(out).not.toMatch(/\bG[A-Z2-7]{55}\b/);
    expect(out).not.toMatch(/AAAA[A-Za-z0-9+/]{40,}/);
  });

  it("handles empty input", () => {
    expect(replay([]).unanalyzableRate).toBe(0);
  });

  it("accepts the replay-set shape and reports the ledger range", () => {
    const { xdr, network_passphrase } = JSON.parse(readFileSync(new URL("benign/payment_native.json", FIXTURES), "utf8")) as {
      xdr: string;
      network_passphrase: string;
    };
    const lines = [
      JSON.stringify({ hash: "a".repeat(64), envelope_xdr: xdr, ledger: 120, network_passphrase }),
      JSON.stringify({ hash: "b".repeat(64), envelope_xdr: xdr, ledger: 240, network_passphrase }),
    ];
    const s = replay(lines);
    expect(s.total).toBe(2);
    expect(s.decoded).toBe(2);
    expect(s.ledgerRange).toEqual([120, 240]);
    expect(replay(fixtureLines("benign")).ledgerRange).toBeNull();
  });

  it("accepts the network label export-rpc-txs writes, with no passphrase", () => {
    const { xdr } = JSON.parse(readFileSync(new URL("benign/payment_native.json", FIXTURES), "utf8")) as { xdr: string };
    const s = replay([JSON.stringify({ hash: "c".repeat(64), envelope_xdr: xdr, ledger: 7, network: "public" })]);
    expect(s.decoded).toBe(1);
    expect(s.unanalyzable).toBe(0);
  });

  it("falls back to --network when a line carries no passphrase, and refuses neither", () => {
    const { xdr } = JSON.parse(readFileSync(new URL("benign/payment_native.json", FIXTURES), "utf8")) as { xdr: string };
    const line = JSON.stringify({ envelope_xdr: xdr });
    expect(replay([line]).unanalyzableByReason).toEqual({ bad_input_line: 1 });
    const s = replay([line], { network: "public" });
    expect(s.decoded).toBe(1);
    expect(s.unanalyzable).toBe(0);
  });

  it("counts findings per code and measures offline latency", () => {
    const s = replay(fixtureLines("benign"));
    expect(s.findings["G-SIGNER-ADDED"] ?? 0).toBeGreaterThan(0);
    expect(s.latencyMs.p50).not.toBeNull();
    expect(s.latencyMs.p95).not.toBeNull();
    expect(s.sdkVersion).toMatch(/^\d+\.\d+\.\d+/);
  });
});
