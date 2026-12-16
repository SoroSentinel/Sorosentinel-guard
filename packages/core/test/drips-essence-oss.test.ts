import { readFileSync } from "node:fs";

import { Account, Address, Asset, Keypair, Networks, Operation, StrKey, TransactionBuilder, nativeToScVal, xdr } from "@stellar/stellar-sdk/base";
import { describe, expect, it } from "vitest";

import { analyze, decodeEnvelope } from "../src/index.ts";
import { contractEffects } from "../src/effects/contract.ts";

const FIXTURES = new URL("../../../fixtures/tx/", import.meta.url);
const key = (b: number) => Keypair.fromRawEd25519Seed(new Uint8Array(32).fill(b));
const S = key(1).publicKey();
const OTHER = key(2).publicKey();
const ISSUER = key(3).publicKey();
const MIN_TIME = 1_793_059_200;
const USDC = new Asset("USDC", ISSUER);
const PASSPHRASE = "Test SDF Network ; September 2015";

function load(name: string): { xdr: string; network_passphrase: string } {
  return JSON.parse(readFileSync(new URL(name, FIXTURES), "utf8")) as { xdr: string; network_passphrase: string };
}

function trustTx(limit: string) {
  return new TransactionBuilder(new Account(S, "1"), { fee: "100", networkPassphrase: Networks.TESTNET })
    .setTimebounds(MIN_TIME, MIN_TIME + 300)
    .addOperation(Operation.changeTrust({ asset: USDC, limit }))
    .build();
}

function transferEvent(contract: string, amount: bigint): xdr.DiagnosticEvent {
  const id = new Address(contract).toScAddress();
  if (id.type !== "scAddressTypeContract") throw new Error("not contract");
  return new xdr.DiagnosticEvent({
    inSuccessfulContractCall: true,
    event: new xdr.ContractEvent({
      ext: xdr.ExtensionPoint.v0(),
      contractId: id.contractId,
      type: xdr.ContractEventType.contract,
      body: xdr.ContractEventBody.v0(new xdr.ContractEventV0({
        topics: [xdr.ScVal.scvSymbol("transfer"), new Address(S).toScVal(), new Address(OTHER).toScVal()],
        data: nativeToScVal(amount, { type: "i128" }),
      })),
    }),
  });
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

describe("drips: essence-oss", () => {
  it("#144 distinguishes trustline limit increases, decreases and zero removal", () => {
    const limits = [
      ["100", 1_000_000_000n],
      ["200", 2_000_000_000n],
      ["50", 500_000_000n],
      ["0", 0n],
    ] as const;
    for (const [input, expected] of limits) {
      const r = analyze(trustTx(input).toXDR(), { networkPassphrase: Networks.TESTNET });
      const line = r.accountEffects.find((e) => e.kind === "trustline");
      expect(line?.kind === "trustline" ? line.limit : undefined).toBe(expected);
    }
  });

  it("#146 marks classic ledger effects ledger and contract-derived effects contract_reported", () => {
    const f = load("benign/payment_native.json");
    const classic = analyze(f.xdr, { networkPassphrase: f.network_passphrase });
    expect(classic.effects.length).toBeGreaterThan(0);
    expect(classic.effects.every((e) => e.assurance === "ledger")).toBe(true);
    const token = StrKey.encodeContract(new Uint8Array(32).fill(9));
    const contract = contractEffects({ ok: true, events: [transferEvent(token, 42n)], stateChanges: null }, PASSPHRASE);
    expect(contract.deltas.length).toBe(2);
    expect(contract.deltas.every((d) => d.assurance === "contract_reported")).toBe(true);
  });

  it("#147 keeps int64-max stroop amounts exact without floating point rounding", () => {
    const max = 9_223_372_036_854_775_807n;
    const tx = new TransactionBuilder(new Account(S, "1"), { fee: "1", networkPassphrase: Networks.TESTNET })
      .setTimebounds(MIN_TIME, MIN_TIME + 300)
      .addOperation(Operation.payment({ destination: OTHER, asset: Asset.native(), amount: "922337203685.4775807" }))
      .build();
    const r = analyze(tx.toXDR(), { networkPassphrase: Networks.TESTNET });
    const dest = r.effects.find((e) => e.account === OTHER && e.asset === "native");
    expect(dest?.deltaMax).toBe(max);
    expect(String(dest?.deltaMax)).toBe("9223372036854775807");
    const source = r.effects.find((e) => e.account === S && e.asset === "native");
    expect(source?.deltaMin).toBe(-(max + 1n));
  });

  it("#149 matches the Stellar SDK transaction hash for v0, v1 and fee bump envelopes", () => {
    const v1 = load("benign/payment_native.json");
    const feeBump = load("hostile/fee_bump.json");
    const v0xdr = asV0(v1.xdr);
    for (const passphrase of ["Test SDF Network ; September 2015", "Public Global Stellar Network ; September 2015"]) {
      for (const [label, xdrValue] of [["v1", v1.xdr], ["v0", v0xdr], ["fee-bump", feeBump.xdr]] as const) {
        const decoded = decodeEnvelope(xdrValue, passphrase);
        expect(decoded.ok, label).toBe(true);
        if (!decoded.ok) continue;
        expect(decoded.tx.txHash, label).toBe(Array.from(TransactionBuilder.fromXdr(xdrValue, passphrase).hash(), (b) => b.toString(16).padStart(2, "0")).join(""));
      }
    }
  });
});
