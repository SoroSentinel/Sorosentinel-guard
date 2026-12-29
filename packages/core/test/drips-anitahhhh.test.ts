import { readFileSync, readdirSync } from "node:fs";

import { Account, Keypair, Networks, Operation, TransactionBuilder } from "@stellar/stellar-sdk/base";
import { describe, expect, it } from "vitest";

import { analyze, analyzeAuthEntry } from "../src/index.ts";

const TX = new URL("../../../fixtures/tx/", import.meta.url);
const AUTH = new URL("../../../fixtures/auth_entry/", import.meta.url);
const PUBLIC = "Public Global Stellar Network ; September 2015";
const key = (b: number) => Keypair.fromRawEd25519Seed(new Uint8Array(32).fill(b));
const S = key(1).publicKey();
const MIN_TIME = 1_793_059_200;

interface Fixture { name: string; xdr: string; network_passphrase: string }

function load(dir: "benign" | "hostile", name: string): Fixture {
  return JSON.parse(readFileSync(new URL(`${dir}/${name}`, TX), "utf8")) as Fixture;
}

function fixtures(base: URL, sub: "benign" | "hostile"): Fixture[] {
  return readdirSync(new URL(`${sub}/`, base)).filter((n) => n.endsWith(".json")).map((n) => JSON.parse(readFileSync(new URL(`${sub}/${n}`, base), "utf8")) as Fixture);
}

describe("drips: anitahhhh", () => {
  it("#168 marks an unknown network passphrase partial with G-NETWORK-UNKNOWN", () => {
    const f = load("hostile", "unknown_network.json");
    const r = analyze(f.xdr, { networkPassphrase: f.network_passphrase });
    expect(r.network).toBe("unknown");
    expect(r.findings.some((x) => x.code === "G-NETWORK-UNKNOWN")).toBe(true);
    expect(r.notChecked).toContain("NC-NETWORK-COVERAGE");
    expect(r.status).toBe("partial");
  });

  it("#170 never throws on 500 arbitrary or mutated base64 envelopes", () => {
    let seed = 0x12345678;
    const next = () => {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      return seed;
    };
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=!@# ";
    for (let i = 0; i < 500; i++) {
      const len = next() % 80;
      let s = "";
      for (let j = 0; j < len; j++) s += alphabet[next() % alphabet.length];
      const r = analyze(s, { networkPassphrase: PUBLIC });
      expect(["unanalyzable", "partial", "findings_present", "no_issues_found"]).toContain(r.status);
    }
  });

  it("#171 never emits the word 'safe' for any transaction or auth-entry fixture", () => {
    const txs = [...fixtures(TX, "benign"), ...fixtures(TX, "hostile")];
    for (const f of txs) {
      const r = analyze(f.xdr, { networkPassphrase: f.network_passphrase });
      expect(JSON.stringify(r, (_k, v) => (typeof v === "bigint" ? v.toString() : v)), f.name).not.toMatch(/\bsafe\b/i);
    }
    const entries = [...fixtures(AUTH, "benign"), ...fixtures(AUTH, "hostile")];
    for (const f of entries) {
      const r = analyzeAuthEntry(f.xdr, { networkPassphrase: f.network_passphrase });
      expect(JSON.stringify(r, (_k, v) => (typeof v === "bigint" ? v.toString() : v)), f.name).not.toMatch(/\bsafe\b/i);
    }
  });

  it("#174 exposes the exact high fee in XLM stroops", () => {
    const fee = "2000000000"; // 200 XLM in stroops
    const tx = new TransactionBuilder(new Account(S, "1"), { fee, networkPassphrase: Networks.TESTNET })
      .setTimebounds(MIN_TIME, MIN_TIME + 300)
      .addOperation(Operation.bumpSequence({ bumpTo: "2" }))
      .build();
    const r = analyze(tx.toXDR(), { networkPassphrase: Networks.TESTNET });
    expect(r.effects.find((e) => e.account === S && e.asset === "native")?.deltaMin).toBe(-2_000_000_000n);
    expect(r.notChecked).not.toContain("NC-OPERATION-EFFECTS");
    expect(r.accountEffects).toContainEqual({ kind: "bump_sequence", operationIndex: 0, account: S, bumpTo: 2n });
  });
});
