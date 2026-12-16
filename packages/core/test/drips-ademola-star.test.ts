import { readFileSync, readdirSync } from "node:fs";

import { Account, Asset, Keypair, Networks, Operation, TransactionBuilder, xdr } from "@stellar/stellar-sdk/base";
import { describe, expect, it } from "vitest";

import { analyze, analyzeAuthEntry, decodeAuthEntry } from "../src/index.ts";

const FIXTURES = new URL("../../../fixtures/tx/", import.meta.url);
const AUTH = new URL("../../../fixtures/auth_entry/", import.meta.url);
const key = (b: number) => Keypair.fromRawEd25519Seed(new Uint8Array(32).fill(b));
const S = key(1).publicKey();
const OTHER = key(2).publicKey();
const MIN_TIME = 1_793_059_200;

function authFixture(name: string): { xdr: string; network_passphrase: string; expected: Record<string, unknown> } {
  return JSON.parse(readFileSync(new URL(name, AUTH), "utf8")) as { xdr: string; network_passphrase: string; expected: Record<string, unknown> };
}

describe("drips: ademola-star", () => {
  it("#164 extracts signatureExpirationLedger including u32::MAX without overflow", () => {
    const f = authFixture("benign/credential_address_v2.json");
    const original = decodeAuthEntry(f.xdr, f.network_passphrase);
    expect(original.ok).toBe(true);
    if (original.ok) expect(original.entry.signatureExpirationLedger).toBe(5_000_000);
    const entry = xdr.SorobanAuthorizationEntry.fromXdr(f.xdr, "base64");
    if (entry.credentials.type !== "sorobanCredentialsAddressV2") throw new Error("expected V2 credential");
    const old = entry.credentials.addressV2;
    const creds = xdr.SorobanCredentials.sorobanCredentialsAddressV2(new xdr.SorobanAddressCredentials({
      address: old.address,
      nonce: old.nonce,
      signatureExpirationLedger: 0xffffffff,
      signature: old.signature,
    }));
    const withMax = new xdr.SorobanAuthorizationEntry({ credentials: creds, rootInvocation: entry.rootInvocation });
    const r = analyzeAuthEntry(withMax.toXDR("base64"), { networkPassphrase: f.network_passphrase });
    expect(r.signatureExpirationLedger).toBe(4_294_967_295);
    expect(r.status).toBe("partial");
  });

  it("#165 decodes a CreateContract host function as an unchecked contract creation", () => {
    const f = authFixture("benign/invocation_creates_contract.json");
    const r = decodeAuthEntry(f.xdr, f.network_passphrase);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.entry.invocationNodes).toBe(1);
    expect(r.entry.contracts).toEqual([]);
    expect(r.entry.contractsUnchecked).toBe(true);
    expect(analyzeAuthEntry(f.xdr, { networkPassphrase: f.network_passphrase }).status).toBe("partial");
  });

  it("#166 reports a buried AccountMerge at op index 10 and counts all 11 operations", () => {
    const tx = new TransactionBuilder(new Account(S, "1"), { fee: "100", networkPassphrase: Networks.TESTNET })
      .setTimebounds(MIN_TIME, MIN_TIME + 300)
      .addOperation(Operation.payment({ destination: OTHER, asset: Asset.native(), amount: "1" }))
      .addOperation(Operation.payment({ destination: OTHER, asset: Asset.native(), amount: "1" }))
      .addOperation(Operation.payment({ destination: OTHER, asset: Asset.native(), amount: "1" }))
      .addOperation(Operation.payment({ destination: OTHER, asset: Asset.native(), amount: "1" }))
      .addOperation(Operation.payment({ destination: OTHER, asset: Asset.native(), amount: "1" }))
      .addOperation(Operation.payment({ destination: OTHER, asset: Asset.native(), amount: "1" }))
      .addOperation(Operation.payment({ destination: OTHER, asset: Asset.native(), amount: "1" }))
      .addOperation(Operation.payment({ destination: OTHER, asset: Asset.native(), amount: "1" }))
      .addOperation(Operation.payment({ destination: OTHER, asset: Asset.native(), amount: "1" }))
      .addOperation(Operation.payment({ destination: OTHER, asset: Asset.native(), amount: "1" }))
      .addOperation(Operation.accountMerge({ destination: OTHER }))
      .build();
    const r = analyze(tx.toXDR(), { networkPassphrase: Networks.TESTNET });
    expect(r.operationCount).toBe(11);
    expect(r.accountEffects).toContainEqual({ kind: "merge", operationIndex: 10, account: S, destination: OTHER });
  });

  it("#169 keeps fixture JSON in deterministic generated formatting", () => {
    for (const dir of ["benign", "hostile"] as const) {
      const base = new URL(`${dir}/`, FIXTURES);
      for (const name of readdirSync(base).filter((n) => n.endsWith(".json"))) {
        const raw = readFileSync(new URL(name, base), "utf8");
        const parsed: unknown = JSON.parse(raw);
        expect(JSON.stringify(parsed, null, 2) + "\n", `${dir}/${name}`).toBe(raw);
      }
    }
  });
});
