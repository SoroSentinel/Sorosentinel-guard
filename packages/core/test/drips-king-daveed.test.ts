import { readFileSync } from "node:fs";

import { Account, Contract, Keypair, Networks, Operation, StrKey, TransactionBuilder, buildAuthorizationEntryPreimage, hash, xdr } from "@stellar/stellar-sdk/base";
import { describe, expect, it } from "vitest";

import { analyze, analyzeAuthEntry, decodeAuthEntry } from "../src/index.ts";

const AUTH = new URL("../../../fixtures/auth_entry/", import.meta.url);
const key = (b: number) => Keypair.fromRawEd25519Seed(new Uint8Array(32).fill(b));
const S = key(1).publicKey();
const OTHER = key(2).publicKey();
const TESTNET = "Test SDF Network ; September 2015";
const PUBLIC = "Public Global Stellar Network ; September 2015";
const MIN_TIME = 1_793_059_200;
const CONTRACT = StrKey.encodeContract(new Uint8Array(32).fill(7));

function txWithExpiry(maxTime: number) {
  return new TransactionBuilder(new Account(S, "1"), { fee: "100", networkPassphrase: Networks.TESTNET })
    .setTimebounds(MIN_TIME, maxTime)
    .addOperation(Operation.bumpSequence({ bumpTo: "2" }))
    .build();
}

function callNode(): xdr.SorobanAuthorizedInvocation {
  const call = new Contract(CONTRACT).call("transfer");
  if (call.body.type !== "invokeHostFunction" || call.body.invokeHostFunctionOp.hostFunction.type !== "hostFunctionTypeInvokeContract") throw new Error("bad call");
  return new xdr.SorobanAuthorizedInvocation({
    function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(call.body.invokeHostFunctionOp.hostFunction.invokeContract),
    subInvocations: [],
  });
}

function nestedEntry(depth: number): string {
  let root = callNode();
  for (let i = 1; i < depth; i++) root = new xdr.SorobanAuthorizedInvocation({ function: root.function, subInvocations: [root] });
  return new xdr.SorobanAuthorizationEntry({ credentials: xdr.SorobanCredentials.sorobanCredentialsSourceAccount(), rootInvocation: root }).toXDR("base64");
}

function authEntry(name: string): { xdr: string; network_passphrase: string; expected: Record<string, unknown> } {
  return JSON.parse(readFileSync(new URL(name, AUTH), "utf8")) as { xdr: string; network_passphrase: string; expected: Record<string, unknown> };
}

describe("drips: king-daveed", () => {
  it("#158 fires G-NO-EXPIRY only beyond the far-future threshold", () => {
    const near = analyze(txWithExpiry(MIN_TIME + 3600).toXDR(), { networkPassphrase: TESTNET, asOf: new Date(MIN_TIME * 1000) });
    expect(near.findings.some((f) => f.code === "G-NO-EXPIRY")).toBe(false);
    const far = analyze(txWithExpiry(MIN_TIME + 10 * 24 * 3600).toXDR(), { networkPassphrase: TESTNET, asOf: new Date(MIN_TIME * 1000) });
    expect(far.findings.some((f) => f.code === "G-NO-EXPIRY")).toBe(true);
  });

  it("#159 decodes V2 preconditions and still flags an unbounded expiry", () => {
    const tx = new TransactionBuilder(new Account(S, "1"), { fee: "100", networkPassphrase: Networks.TESTNET })
      .setTimebounds(0, 0)
      .setLedgerbounds(1, 100)
      .setMinAccountSequenceAge(10n)
      .setExtraSigners([OTHER])
      .addOperation(Operation.bumpSequence({ bumpTo: "2" }))
      .build();
    const r = analyze(tx.toXDR(), { networkPassphrase: TESTNET });
    expect(r.txHash).toMatch(/^[0-9a-f]{64}$/);
    expect(r.operationCount).toBe(1);
    expect(r.findings.some((f) => f.code === "G-NO-EXPIRY")).toBe(true);
  });

  it("#162 decodes deeply nested auth invocations and enforces the depth limit", () => {
    const six = decodeAuthEntry(nestedEntry(6), TESTNET);
    expect(six.ok).toBe(true);
    if (six.ok) {
      expect(six.entry.invocationNodes).toBe(6);
      expect(six.entry.contracts).toEqual([CONTRACT]);
    }
    const tooDeep = analyzeAuthEntry(nestedEntry(25), { networkPassphrase: TESTNET });
    expect(tooDeep.status).toBe("unanalyzable");
    expect(tooDeep.unanalyzableReason).toBe("input_too_large");
  });

  it("#163 auth preimage hash matches SDK across networks and changes on mutation", () => {
    const f = authEntry("benign/credential_address.json");
    const entry = xdr.SorobanAuthorizationEntry.fromXdr(f.xdr, "base64");
    const expiry = entry.credentials.type === "sorobanCredentialsAddress" ? entry.credentials.address.signatureExpirationLedger : 0;
    const digest = (e: xdr.SorobanAuthorizationEntry, pass: string) => hash(buildAuthorizationEntryPreimage(e, expiry, pass).toXDR());
    const testHash = digest(entry, TESTNET);
    const publicHash = digest(entry, PUBLIC);
    expect(testHash).not.toEqual(publicHash);
    const altered = xdr.SorobanAuthorizationEntry.fromXdr(f.xdr, "base64");
    if (altered.credentials.type === "sorobanCredentialsAddress") {
      const old = altered.credentials.address;
      const creds = xdr.SorobanCredentials.sorobanCredentialsAddress(new xdr.SorobanAddressCredentials({
        address: old.address,
        nonce: old.nonce + 1n,
        signatureExpirationLedger: old.signatureExpirationLedger,
        signature: old.signature,
      }));
      const mutated = new xdr.SorobanAuthorizationEntry({ credentials: creds, rootInvocation: altered.rootInvocation });
      expect(digest(mutated, TESTNET)).not.toEqual(testHash);
    }
  });
});
