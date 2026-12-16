import { readFileSync } from "node:fs";

import { Address, Keypair, StrKey, nativeToScVal, xdr } from "@stellar/stellar-sdk/base";
import { describe, expect, it, vi } from "vitest";

import { analyze, checkSnapshot, lookupEntitySignals, snapshotPayload } from "../src/index.ts";
import type { Snapshot } from "../src/index.ts";
import { contractEffects } from "../src/effects/contract.ts";

const FIXTURES = new URL("../../../fixtures/tx/", import.meta.url);
const key = (b: number) => Keypair.fromRawEd25519Seed(new Uint8Array(32).fill(b));
const S = key(1).publicKey();
const OTHER = key(2).publicKey();
const SNAPSHOT_KEY = key(7);
const PINNED = { "test-key-1": SNAPSHOT_KEY.rawPublicKey() };
const PASSPHRASE = "Test SDF Network ; September 2015";

function load(name: string): { xdr: string; network_passphrase: string } {
  return JSON.parse(readFileSync(new URL(name, FIXTURES), "utf8")) as { xdr: string; network_passphrase: string };
}

function signedSnapshot(entries: string[] = []): Snapshot {
  const s: Snapshot = {
    format_version: 1,
    network: "public",
    version: 1,
    generated_at: "2026-10-27T00:00:00Z",
    ruleset_version: "2026.10.1",
    key_id: "test-key-1",
    entries,
    signature: "",
  };
  s.signature = btoa(String.fromCharCode(...SNAPSHOT_KEY.sign(snapshotPayload(s))));
  return s;
}

const entities = { accounts: new Map([[S, new Set(["source" as const])]]), assets: new Map(), contracts: new Map(), contractsUnchecked: false };

function transferEvent(token: string, amount: bigint): xdr.DiagnosticEvent {
  const id = new Address(token).toScAddress();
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

describe("drips: abercrombie04", () => {
  it("#195 rejects plaintext Intel URLs and accepts HTTPS", async () => {
    const fetchMock = vi.fn(async (_input: string | URL | Request, init?: RequestInit) => {
      const body = JSON.parse(String(init?.body)) as { entities: { network: string; type: string; key: string }[] };
      return new Response(JSON.stringify({ results: body.entities.map((e) => ({ entity: e, signal_level: "no_signals", as_of: "2026-10-27T00:00:00Z", facts: {}, statements: [] })) }), { status: 200 });
    });
    const bad = await lookupEntitySignals(entities, "public", { url: "http://intel.example.test", fetch: fetchMock }, new Date("2026-10-27T00:00:00Z"));
    expect(bad.ok).toBe(false);
    expect(fetchMock).not.toHaveBeenCalled();
    const good = await lookupEntitySignals(entities, "public", { url: "https://intel.example.test", fetch: fetchMock }, new Date("2026-10-27T00:00:00Z"));
    expect(good.ok).toBe(true);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("#194 extracts exact i128 token amounts as bigint with contract_reported assurance", () => {
    const token = StrKey.encodeContract(new Uint8Array(32).fill(9));
    for (const amount of [42n, 2n ** 80n + 7n, 2n ** 127n - 1n]) {
      const result = contractEffects({ ok: true, events: [transferEvent(token, amount)], stateChanges: null }, PASSPHRASE);
      const transfer = result.deltas.find((d) => d.account === OTHER);
      expect(transfer?.min).toBe(amount);
      expect(transfer?.max).toBe(amount);
      expect(transfer?.assurance).toBe("contract_reported");
    }
  });

  it("#190 trustedSigners suppresses expected signer additions but flags unknown ones", () => {
    const f = load("benign/set_options_add_signer.json");
    const base = analyze(f.xdr, { networkPassphrase: f.network_passphrase });
    const finding = base.findings.find((x) => x.code === "G-SIGNER-ADDED");
    expect(finding).toBeDefined();
    const signer = finding?.facts["signer"];
    expect(typeof signer).toBe("string");
    const trusted = analyze(f.xdr, { networkPassphrase: f.network_passphrase, trustedSigners: [signer!] });
    expect(trusted.findings.some((x) => x.code === "G-SIGNER-ADDED")).toBe(false);
    const other = analyze(f.xdr, { networkPassphrase: f.network_passphrase, trustedSigners: [key(9).publicKey()] });
    expect(other.findings.some((x) => x.code === "G-SIGNER-ADDED")).toBe(true);
  });

  it("#188 accepts a validly signed 0-entry snapshot and exposes zero entries", () => {
    const result = checkSnapshot(signedSnapshot([]), { pinnedKeys: PINNED, network: "public", asOf: new Date("2026-10-27T00:00:00Z") });
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.snapshot.entries).toEqual([]);
      expect(result.entries.size).toBe(0);
    }
  });
});
