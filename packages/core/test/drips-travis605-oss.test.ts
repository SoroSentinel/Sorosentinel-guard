import { readFileSync } from "node:fs";

import { Account, Keypair, Networks, Operation, TransactionBuilder, xdr } from "@stellar/stellar-sdk/base";
import { describe, expect, it } from "vitest";

import { analyze, decodeEnvelope, sanitizeHexBytes } from "../src/index.ts";

const FIXTURES = new URL("../../../fixtures/tx/", import.meta.url);
const key = (b: number) => Keypair.fromRawEd25519Seed(new Uint8Array(32).fill(b));
const S = key(1).publicKey();
const OTHER = key(2).publicKey();
const TESTNET = "Test SDF Network ; September 2015";
const MIN_TIME = 1_793_059_200;

function load(name: string): { xdr: string; network_passphrase: string } {
  return JSON.parse(readFileSync(new URL(name, FIXTURES), "utf8")) as { xdr: string; network_passphrase: string };
}

function asV0(envelopeBase64: string): string {
  const env = xdr.TransactionEnvelope.fromXdr(envelopeBase64, "base64");
  if (env.type !== "envelopeTypeTx") throw new Error("fixture is not v1");
  const t = env.v1.tx;
  if (t.sourceAccount.type !== "keyTypeEd25519") throw new Error("v0 needs plain source");
  const timeBounds = t.cond.type === "precondTime" ? t.cond.timeBounds : t.cond.type === "precondV2" ? t.cond.v2.timeBounds : null;
  const v0 = new xdr.TransactionV0({
    sourceAccountEd25519: t.sourceAccount.ed25519.toBytes(),
    fee: t.fee,
    seqNum: t.seqNum,
    timeBounds,
    memo: t.memo,
    operations: t.operations,
    ext: xdr.TransactionV0Ext.v0(),
  });
  return xdr.TransactionEnvelope.envelopeTypeTxV0(new xdr.TransactionV0Envelope({ tx: v0, signatures: env.v1.signatures })).toXDR("base64");
}

function setOptionsTx(op: Parameters<TransactionBuilder["addOperation"]>[0]) {
  return new TransactionBuilder(new Account(S, "1"), { fee: "100", networkPassphrase: Networks.TESTNET })
    .setTimebounds(MIN_TIME, MIN_TIME + 300)
    .addOperation(op)
    .build();
}

describe("drips: travis605-oss", () => {
  it("#150 decodes legacy v0 envelopes and derives their effects", () => {
    const f = load("benign/payment_native.json");
    const v0 = asV0(f.xdr);
    const res = decodeEnvelope(v0, f.network_passphrase);
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.tx.envelope).toBe("tx_v0");
    expect(res.tx.txHash).toMatch(/^[0-9a-f]{64}$/);
    expect(res.tx.operations[0]?.type).toBe("payment");
    const r = analyze(v0, { networkPassphrase: f.network_passphrase });
    expect(r.effects.length).toBeGreaterThan(0);
    expect(r.accountEffects).toEqual([]);
  });

  it("#154 reports SetOptions thresholds above current weight as account control", () => {
    const r = analyze(setOptionsTx(Operation.setOptions({ lowThreshold: 2, medThreshold: 2, highThreshold: 2 })).toXDR(), { networkPassphrase: TESTNET });
    const finding = r.findings.find((f) => f.code === "G-ACCOUNT-CONTROL");
    expect(finding?.severity).toBe("critical");
    expect(finding?.facts).toMatchObject({ account: S, low_threshold: "2", medium_threshold: "2", high_threshold: "2" });
  });

  it("#155 ranks a pre-auth-transaction signer above a plain Ed25519 signer", () => {
    const tx = new TransactionBuilder(new Account(S, "1"), { fee: "100", networkPassphrase: Networks.TESTNET })
      .setTimebounds(MIN_TIME, MIN_TIME + 300)
      .addOperation(Operation.setOptions({ signer: { ed25519PublicKey: OTHER, weight: 1 } }))
      .addOperation(Operation.setOptions({ signer: { preAuthTx: new Uint8Array(32).fill(9), weight: 1 } }))
      .build();
    const r = analyze(tx.toXDR(), { networkPassphrase: TESTNET });
    const signers = r.findings.filter((f) => f.code === "G-SIGNER-ADDED");
    expect(signers).toHaveLength(2);
    expect(signers[0]).toMatchObject({ severity: "critical", facts: { signer_type: "pre_auth_tx" } });
    expect(signers[1]).toMatchObject({ severity: "high", facts: { signer_type: "ed25519" } });
  });

  it("#157 sanitizes a hostile homeDomain before display", () => {
    const r = analyze(setOptionsTx(Operation.setOptions({ homeDomain: "evil\u202e.com" })).toXDR(), { networkPassphrase: TESTNET });
    const effect = r.accountEffects.find((e) => e.kind === "home_domain");
    expect(effect?.kind).toBe("home_domain");
    if (effect?.kind !== "home_domain") return;
    const shown = sanitizeHexBytes(effect.bytesHex);
    expect(shown).toBe("evil.com");
    expect(shown).not.toContain("\u202e");
  });
});
