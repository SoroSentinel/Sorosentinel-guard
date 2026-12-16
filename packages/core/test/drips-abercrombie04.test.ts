import { readFileSync } from "node:fs";

import { Address, Keypair, StrKey, nativeToScVal, xdr } from "@stellar/stellar-sdk/base";
import { describe, expect, it } from "vitest";

import { analyze } from "../src/index.ts";
import { contractEffects } from "../src/effects/contract.ts";
import { checkSnapshot, snapshotPayload, type Snapshot } from "../src/intel/snapshot.ts";
import { lookupEntitySignals } from "../src/intel/api.ts";
import type { SimulationTrace } from "../src/simulate/simulate.ts";

const FIXTURES = new URL("../../../fixtures/tx/", import.meta.url);
const VECTOR = JSON.parse(readFileSync(new URL("../../../intel-schemas/snapshot_signing.json", import.meta.url), "utf8")) as { seed_hex: string; snapshot: Snapshot; public_key_hex: string };

const key = (b: number) => Keypair.fromRawEd25519Seed(new Uint8Array(32).fill(b));
const S = key(1).publicKey();
const OTHER = key(2).publicKey();
const SNAPSHOT_KEY = Keypair.fromRawEd25519Seed(Uint8Array.from(VECTOR.seed_hex.match(/../g)!.map((b: string) => Number.parseInt(b, 16))));

function load(f: string) { return JSON.parse(readFileSync(new URL(f, FIXTURES), "utf8")) as { xdr: string; network_passphrase: string }; }

describe("drips: abercrombie04", () => {
  it("#195 rejects non-HTTPS Intel URLs", async () => {
    const entities: any = { accounts: new Map(), assets: new Map(), contracts: new Map(), contractsUnchecked: false };
    entities.accounts.set(S, new Set(["source"]));
    const r = await lookupEntitySignals(entities as any, "public", { url: "http://example.com", fetch: async () => new Response("{}") }, new Date());
    expect(r.ok).toBe(false);
  });

  it("#194 extracts exact i128 amounts from SEP-41 events", () => {
    const TOKEN = StrKey.encodeContract(new Uint8Array(32).fill(7));
    const evt = new xdr.DiagnosticEvent({
      inSuccessfulContractCall: true,
      event: new xdr.ContractEvent({
        ext: xdr.ExtensionPoint.v0(),
        contractId: new Address(TOKEN).toScAddress().contractId,
        type: xdr.ContractEventType.contract,
        body: xdr.ContractEventBody.v0(new xdr.ContractEventV0({
          topics: [xdr.ScVal.scvSymbol("transfer"), new Address(S).toScVal(), new Address(OTHER).toScVal()],
          data: nativeToScVal(42n, { type: "i128" }),
        })),
      }),
    });
    const trace: SimulationTrace = { ok: true, events: [evt], stateChanges: null };
    const ce = contractEffects(trace, "Test SDF Network ; September 2015");
    expect(ce.deltas[1]?.min).toBe(42n);
  });

  it("#190 suppresses trusted signer alerts", () => {
    const f = load("benign/set_options_add_signer.json");
    const r = analyze(f.xdr, { networkPassphrase: f.network_passphrase, trustedSigners: [OTHER] });
    expect(r.findings.some((x) => x.code === "G-SIGNER-ADDED")).toBe(false);
  });

  it("#188 accepts a 0-entry signed snapshot", () => {
    const s: Snapshot = { ...VECTOR.snapshot, entries: [] };
    const unsigned: Snapshot = { ...s, signature: "" };
    const signed: Snapshot = { ...unsigned, signature: btoa(String.fromCharCode(...SNAPSHOT_KEY.sign(snapshotPayload(unsigned)))) };
    const r = checkSnapshot(signed, { pinnedKeys: { "test-key-1": SNAPSHOT_KEY.rawPublicKey() }, network: "public", asOf: new Date(Date.parse(s.generated_at) + 60_000) });
    expect(r.ok).toBe(true);
  });
});
