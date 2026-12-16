import { Account, Asset, Keypair, Memo, Networks, Operation, TransactionBuilder, xdr } from "@stellar/stellar-sdk/base";
import { describe, expect, it } from "vitest";

import { analyze, decodeEnvelope, sanitizeHexBytes, sanitizeUntrusted } from "../src/index.ts";
import { assetKey, InvalidOperation } from "../src/effects/asset.ts";

const key = (b: number) => Keypair.fromRawEd25519Seed(new Uint8Array(32).fill(b));
const S = key(1).publicKey();
const OTHER = key(2).publicKey();
const TESTNET = "Test SDF Network ; September 2015";
const MIN_TIME = 1_793_059_200;

function txWith(...ops: Parameters<TransactionBuilder["addOperation"]>[0][]) {
  const b = new TransactionBuilder(new Account(S, "1"), { fee: "100", networkPassphrase: Networks.TESTNET }).setTimebounds(MIN_TIME, MIN_TIME + 300);
  for (const op of ops) b.addOperation(op);
  return b.build();
}

describe("drips: xeron-droid", () => {
  it("#153 reports masterWeight=0 with no other signer as critical self-lockout control change", () => {
    const tx = txWith(
      Operation.payment({ destination: OTHER, asset: Asset.native(), amount: "1" }),
      Operation.setOptions({ masterWeight: 0 }),
    );
    const r = analyze(tx.toXDR(), { networkPassphrase: TESTNET });
    expect(r.findings[0]).toMatchObject({
      code: "G-ACCOUNT-CONTROL",
      severity: "critical",
      operationIndex: 1,
      facts: { account: S, master_weight: "0" },
    });
    expect(r.findings[0]?.code).not.toBe("G-SIGNER-ADDED");
  });

  it("#156 reports removing a signer as signer removal, not signer addition", () => {
    const r = analyze(txWith(Operation.setOptions({ signer: { ed25519PublicKey: OTHER, weight: 0 } })).toXDR(), { networkPassphrase: TESTNET });
    expect(r.findings).toHaveLength(1);
    expect(r.findings[0]).toMatchObject({
      code: "G-ACCOUNT-CONTROL",
      severity: "critical",
      facts: { account: S, removed_signer: OTHER, signer_type: "ed25519" },
    });
    expect(r.findings.some((f) => f.code === "G-SIGNER-ADDED")).toBe(false);
  });

  it("#160 strips bidi overrides and terminal escapes from memo text before display", () => {
    const memo = Memo.text("Pay \u202e100\x1b[31m now");
    const tx = new TransactionBuilder(new Account(S, "1"), { fee: "100", networkPassphrase: Networks.TESTNET })
      .setTimebounds(MIN_TIME, MIN_TIME + 300)
      .addMemo(memo)
      .addOperation(Operation.payment({ destination: OTHER, asset: Asset.native(), amount: "1" }))
      .build();
    const dec = decodeEnvelope(tx.toXDR(), TESTNET);
    expect(dec.ok).toBe(true);
    if (!dec.ok) return;
    expect(dec.tx.memo.type).toBe("text");
    if (dec.tx.memo.type !== "text") return;
    const shown = sanitizeHexBytes(dec.tx.memo.bytesHex);
    expect(shown).toBe("Pay 100[31m now");
    expect(shown).not.toContain("\u202e");
    expect(shown).not.toContain("\x1b");
    expect(sanitizeUntrusted(shown)).toBe(shown);
  });

  it("#161 rejects non-printable asset-code bytes without crashing canonical key generation", () => {
    const bad = xdr.Asset.assetTypeCreditAlphanum4(
      new xdr.AlphaNum4({
        assetCode: Uint8Array.from([0x41, 0x1b, 0x7f, 0x20]),
        issuer: xdr.PublicKey.publicKeyTypeEd25519(key(3).rawPublicKey()),
      }),
    );
    expect(() => assetKey(bad)).toThrow(InvalidOperation);
    const good = xdr.Asset.assetTypeCreditAlphanum4(
      new xdr.AlphaNum4({
        assetCode: Uint8Array.from([0x55, 0x53, 0x44, 0x00]),
        issuer: xdr.PublicKey.publicKeyTypeEd25519(key(3).rawPublicKey()),
      }),
    );
    expect(assetKey(good)).toBe(`USD:${key(3).publicKey()}`);
  });
});
