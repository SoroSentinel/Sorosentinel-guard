import { readFileSync, readdirSync } from "node:fs";

import { Account, Keypair, Networks, Operation, TransactionBuilder } from "@stellar/stellar-sdk/base";
import { describe, expect, it } from "vitest";

import { MAX_ENVELOPE_BASE64_LENGTH, analyze, decodeEnvelope, operationSupport } from "../src/index.ts";
import type { OperationType } from "../src/index.ts";

const FIXTURES = new URL("../../../fixtures/tx/", import.meta.url);
const PUBLIC = "Public Global Stellar Network ; September 2015";
const key = (b: number) => Keypair.fromRawEd25519Seed(new Uint8Array(32).fill(b));
const S = key(1).publicKey();
const FEE_PAYER = key(4).publicKey();
const MIN_TIME = 1_793_059_200;

function load(name: string): { xdr: string; network_passphrase: string; expected: { operations: { type: string }[] } } {
  return JSON.parse(readFileSync(new URL(name, FIXTURES), "utf8")) as { xdr: string; network_passphrase: string; expected: { operations: { type: string }[] } };
}

const ALL_TYPES: readonly OperationType[] = [
  "createAccount", "payment", "pathPaymentStrictReceive", "pathPaymentStrictSend", "manageSellOffer",
  "createPassiveSellOffer", "setOptions", "changeTrust", "allowTrust", "accountMerge", "inflation",
  "manageData", "bumpSequence", "manageBuyOffer", "createClaimableBalance", "claimClaimableBalance",
  "beginSponsoringFutureReserves", "endSponsoringFutureReserves", "revokeSponsorship", "clawback",
  "clawbackClaimableBalance", "setTrustLineFlags", "liquidityPoolDeposit", "liquidityPoolWithdraw",
  "invokeHostFunction", "extendFootprintTtl", "restoreFootprint",
];

describe("drips: kesh-oss", () => {
  it("#145 attributes fee-bump fee to outer fee source and hashes the fee-bump envelope", () => {
    const f = load("hostile/fee_bump.json");
    const decoded = decodeEnvelope(f.xdr, f.network_passphrase);
    expect(decoded.ok).toBe(true);
    if (!decoded.ok) return;
    expect(decoded.tx.envelope).toBe("fee_bump");
    expect(decoded.tx.feeSource?.account).toBe(FEE_PAYER);
    const r = analyze(f.xdr, { networkPassphrase: f.network_passphrase });
    const fee = r.effects.find((e) => e.account === FEE_PAYER && e.asset === "native");
    expect(fee?.deltaMin).toBeLessThan(0n);
    expect(fee?.deltaMax).toBe(0n);
    expect(decoded.tx.txHash).toMatch(/^[0-9a-f]{64}$/);
  });

  it("#148 covers every operation type and throws on a forged variant", () => {
    for (const type of ALL_TYPES) expect(["effects", "decode_only"]).toContain(operationSupport(type));
    expect(() => operationSupport("forgedOperation" as never)).toThrow();
    const files = readdirSync(new URL("benign/", FIXTURES)).filter((n) => n.endsWith(".json"));
    for (const name of files) {
      const f = JSON.parse(readFileSync(new URL(`benign/${name}`, FIXTURES), "utf8")) as { xdr: string; network_passphrase: string; expected: { operations: { type: string }[] } };
      const res = decodeEnvelope(f.xdr, f.network_passphrase);
      expect(res.ok, name).toBe(true);
      if (!res.ok) continue;
      expect(res.tx.operations.map((o) => o.type), name).toEqual(f.expected.operations.map((o) => o.type));
      for (const op of res.tx.operations) expect(op.support).toBe(operationSupport(op.type));
    }
  });

  it("#151 decodes a 100-operation transaction without truncation in under 100ms", () => {
    const builder = new TransactionBuilder(new Account(S, "1"), { fee: "100", networkPassphrase: Networks.TESTNET })
      .setTimebounds(MIN_TIME, MIN_TIME + 300);
    for (let i = 0; i < 100; i++) builder.addOperation(Operation.bumpSequence({ bumpTo: String(i + 2) }));
    const tx = builder.build();
    const start = performance.now();
    const r = analyze(tx.toXDR(), { networkPassphrase: Networks.TESTNET });
    const elapsed = performance.now() - start;
    expect(r.operationCount).toBe(100);
    expect(r.txHash).toMatch(/^[0-9a-f]{64}$/);
    expect(elapsed).toBeLessThan(100);
  });

  it("#152 rejects an envelope over the byte cap before decoding", () => {
    const oversized = "A".repeat(MAX_ENVELOPE_BASE64_LENGTH + 1);
    expect(decodeEnvelope(oversized, PUBLIC)).toEqual({ ok: false, status: "unanalyzable", reason: "input_too_large" });
    expect(analyze(oversized, { networkPassphrase: PUBLIC }).unanalyzableReason).toBe("input_too_large");
  });
});
