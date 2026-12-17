import { readFileSync } from "node:fs";

import { xdr } from "@stellar/stellar-sdk/base";
import { describe, expect, it, vi } from "vitest";

import { guardSignTransaction, type Sep43Signer } from "../../adapter-reference/src/index.ts";
import { PRD_TARGETS_MS, percentile } from "../scripts/bench.ts";
import { replay } from "../scripts/replay.ts";

const FIXTURES = new URL("../../../fixtures/tx/", import.meta.url);
const REPLAY = new URL("../../../fixtures/replay/", import.meta.url);
const TESTNET = "Test SDF Network ; September 2015";

function load(name: string): { xdr: string; network_passphrase: string } {
  return JSON.parse(readFileSync(new URL(name, FIXTURES), "utf8")) as { xdr: string; network_passphrase: string };
}

const txA = load("benign/payment_native.json");
const txB = load("benign/create_account.json");
const ctx = { networkPassphrase: TESTNET };

function signedLike(envelopeBase64: string): string {
  const env = xdr.TransactionEnvelope.fromXdr(envelopeBase64, "base64");
  if (env.type !== "envelopeTypeTx") throw new Error("fixture is not v1");
  const extra = new xdr.DecoratedSignature({ hint: new Uint8Array(4).fill(9), signature: new Uint8Array(64).fill(8) });
  return xdr.TransactionEnvelope.envelopeTypeTx(new xdr.TransactionV1Envelope({ tx: env.v1.tx, signatures: [...env.v1.signatures, extra] })).toXDR("base64");
}

function walletFor(expected: string): Pick<Sep43Signer, "signTransaction"> {
  return { signTransaction: async () => ({ signedTxXdr: signedLike(expected), signerAddress: "G-signer" }) };
}

describe("drips: bolabeatz", () => {
  it("#253 blocks signing on decline or unanalyzable input and passes approved bytes unchanged", async () => {
    const deniedWallet = { signTransaction: vi.fn(async () => ({ signedTxXdr: signedLike(txA.xdr) })) };
    const denied = await guardSignTransaction(deniedWallet, txA.xdr, ctx, () => false);
    expect(denied.outcome).toBe("not_signed");
    if (denied.outcome === "not_signed") expect(denied.reason).toBe("review_declined");
    expect(deniedWallet.signTransaction).not.toHaveBeenCalled();

    const badWallet = { signTransaction: vi.fn(async () => ({ signedTxXdr: txA.xdr })) };
    const unanalyzable = await guardSignTransaction(badWallet, "AAAA", ctx, (analysis) => analysis.status !== "unanalyzable");
    expect(unanalyzable.outcome).toBe("not_signed");
    expect(badWallet.signTransaction).not.toHaveBeenCalled();

    const wallet = { signTransaction: vi.fn(async (xdrValue: string) => ({ signedTxXdr: signedLike(xdrValue) })) };
    const approved = await guardSignTransaction(wallet, txA.xdr, ctx, () => true);
    expect(approved.outcome).toBe("signed");
    expect(wallet.signTransaction).toHaveBeenCalledWith(txA.xdr, expect.objectContaining({ networkPassphrase: TESTNET }));
  });

  it("#254 keeps two concurrent signing requests separate", async () => {
    const [a, b] = await Promise.all([
      guardSignTransaction(walletFor(txA.xdr), txA.xdr, ctx, () => true),
      guardSignTransaction(walletFor(txB.xdr), txB.xdr, ctx, () => true),
    ]);
    expect(a.outcome).toBe("signed");
    expect(b.outcome).toBe("signed");
    if (a.outcome !== "signed" || b.outcome !== "signed") return;
    expect(a.signedTxXdr).toBe(signedLike(txA.xdr));
    expect(b.signedTxXdr).toBe(signedLike(txB.xdr));
    expect(a.signedTxXdr).not.toBe(b.signedTxXdr);
  });

  it("#255 replay counts empty, malformed and valid JSONL input accurately", () => {
    expect(replay([])).toMatchObject({ total: 0, unanalyzable: 0 });
    expect(replay(["not json"])).toMatchObject({ total: 1, unanalyzable: 1 });
    const smoke = readFileSync(new URL("smoke-200.jsonl", REPLAY), "utf8").split("\n").filter((l) => l.trim() !== "");
    const valid = replay(smoke);
    expect(valid.total).toBe(smoke.length);
    expect(valid.unanalyzable).toBe(0);
    expect(valid.decoded).toBe(smoke.length);
    const mixed = replay([smoke[0]!, "not json"]);
    expect(mixed.total).toBe(2);
    expect(mixed.unanalyzable).toBe(1);
  });

  it("#256 computes nearest-rank percentiles and exposes the PRD latency targets", () => {
    expect(PRD_TARGETS_MS.local).toBe(100);
    expect(PRD_TARGETS_MS.withSimulation).toBe(800);
    const samples = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
    expect(percentile(samples, 50)).toBe(5);
    expect(percentile(samples, 95)).toBe(10);
    expect(percentile(samples, 99)).toBe(10);
    expect(percentile([42], 50)).toBe(42);
  });
});
