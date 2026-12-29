import { readFileSync } from "node:fs";

import { Account, Address, Keypair, Networks, Operation, StrKey, TransactionBuilder } from "@stellar/stellar-sdk/base";
import { describe, expect, it, vi } from "vitest";

import { analyze, analyzeAsync, canonicalKey, snapshotHash, snapshotPayload } from "../src/index.ts";
import type { AnalysisResult, AnalyzeContext, IntelApiConfig, Snapshot } from "../src/index.ts";

const FIXTURES = new URL("../../../fixtures/tx/", import.meta.url);

// Fixture accounts (scripts/gen-fixtures.ts) and Intel's test snapshot key (seed 0x07 x32).
const key = (b: number) => Keypair.fromRawEd25519Seed(new Uint8Array(32).fill(b));
const S = key(1).publicKey();
const OTHER = key(2).publicKey();
const ISSUER = key(3).publicKey();
const USDC = `USDC:${ISSUER}`;
const INVOKED = StrKey.encodeContract(new Uint8Array(32).fill(7)); // benign/invoke_contract.json
const SNAPSHOT_KEY = key(7);
const PINNED = { "test-key-1": SNAPSHOT_KEY.rawPublicKey() };

const MIN_TIME = 1_793_059_200; // fixture time bounds start here
const GENERATED = new Date(MIN_TIME * 1000);
const AS_OF = new Date(MIN_TIME * 1000 + 60_000);

function snapshot(network: "public" | "testnet", flagged: [string, string][], overrides: Partial<Snapshot> = {}): Snapshot {
  const entries = [...new Set(flagged.map(([t, k]) => snapshotHash(canonicalKey(network, t, k))))].sort();
  const s: Snapshot = {
    format_version: 1,
    network,
    version: 1,
    generated_at: GENERATED.toISOString().replace(".000Z", "Z"),
    ruleset_version: "2026.10.1",
    key_id: "test-key-1",
    entries,
    signature: "",
    ...overrides,
  };
  s.signature = btoa(String.fromCharCode(...SNAPSHOT_KEY.sign(snapshotPayload(s))));
  return s;
}

function run(fixture: string, ctx: Partial<AnalyzeContext> = {}): AnalysisResult {
  const f = JSON.parse(readFileSync(new URL(fixture, FIXTURES), "utf8")) as { xdr: string; network_passphrase: string };
  return analyze(f.xdr, { networkPassphrase: f.network_passphrase, ...ctx });
}

async function runAsync(fixture: string, ctx: Partial<AnalyzeContext> = {}): Promise<AnalysisResult> {
  const f = JSON.parse(readFileSync(new URL(fixture, FIXTURES), "utf8")) as { xdr: string; network_passphrase: string };
  return analyzeAsync(f.xdr, { networkPassphrase: f.network_passphrase, ...ctx });
}

const withSnapshot = (data: unknown, extra: Partial<AnalyzeContext> = {}): Partial<AnalyzeContext> => ({
  asOf: AS_OF,
  snapshot: { data, pinnedKeys: PINNED },
  ...extra,
});

const INTEL_URL = "https://intel.example.test";

interface IntelRequest {
  url: string;
  body: { entities: { network: string; type: string; key: string }[] };
}

/** A mocked Intel API that records every request and flags the entities named in `levels`. */
function mockIntel(levels: Record<string, string> = {}): {
  config: IntelApiConfig;
  fetch: ReturnType<typeof vi.fn>;
  calls: IntelRequest[];
} {
  const calls: IntelRequest[] = [];
  const fetchMock = vi.fn(async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const body = JSON.parse(String(init?.body)) as IntelRequest["body"];
    calls.push({ url: String(input), body });
    const results = body.entities.map((e) => ({
      entity: e,
      signal_level: levels[`${e.type}|${e.key}`] ?? "no_signals",
      as_of: AS_OF.toISOString().replace(".000Z", "Z"),
      facts: {},
      statements: [],
    }));
    return new Response(JSON.stringify({ results }), { status: 200, headers: { "content-type": "application/json" } });
  });
  return { config: { url: INTEL_URL, fetch: fetchMock }, fetch: fetchMock, calls };
}

const staleSnapshot = (network: "public" | "testnet"): Snapshot =>
  snapshot(network, [], { generated_at: new Date(GENERATED.getTime() - 3 * 3600_000).toISOString().replace(".000Z", "Z") });

describe("counterparty lookup", () => {
  // An offer names no other account and Intel covers assets, so `analyze` can check it completely.
  it("a verified snapshot with no hits gives the first clean result", () => {
    const r = run("benign/decode_only_manage_sell_offer.json", withSnapshot(snapshot("public", [])));
    expect(r.snapshotStatus).toBe("verified");
    expect(r.snapshotVersion).toBe(1);
    expect(r.notChecked).toEqual(["NC-EXECUTION-TIME"]);
    expect(r.status).toBe("no_issues_found");
    expect(r.findings).toEqual([]);
  });

  it("a flagged destination account raises G-DEST-FLAGGED", () => {
    const r = run("benign/memo_id.json", withSnapshot(snapshot("public", [["account", OTHER]])));
    expect(r.status).toBe("findings_present");
    expect(r.findings).toEqual([
      {
        code: "G-DEST-FLAGGED",
        severity: "high",
        operationIndex: null,
        facts: { entity_type: "account", key: OTHER, roles: "balance" },
        statement: null,
      },
    ]);
  });

  it("a trustline to a flagged asset raises G-TRUST-FLAGGED", () => {
    const r = run("benign/change_trust.json", withSnapshot(snapshot("testnet", [["asset", USDC]])));
    expect(r.findings).toEqual([
      {
        code: "G-TRUST-FLAGGED",
        severity: "high",
        operationIndex: null,
        facts: { entity_type: "asset", key: USDC, roles: "trustline" },
        statement: null,
      },
    ]);
  });

  it("a flagged asset received in a payment is G-TRUST-FLAGGED with the balance role", () => {
    const r = run("benign/path_payment_strict_receive.json", withSnapshot(snapshot("public", [["asset", USDC]])));
    expect(r.findings.map((f) => [f.code, f.facts["roles"]])).toEqual([["G-TRUST-FLAGGED", "balance"]]);
  });

  it("a flagged account added as a signer reports both roles and the signer finding", () => {
    const r = run("benign/set_options_add_signer.json", withSnapshot(snapshot("public", [["account", OTHER]])));
    expect(r.findings.map((f) => f.code).sort()).toEqual(["G-DEST-FLAGGED", "G-SIGNER-ADDED"]);
    expect(r.findings.find((f) => f.code === "G-DEST-FLAGGED")?.facts["roles"]).toBe("signer");
  });

  it("the transaction source itself can be flagged", () => {
    const r = run("benign/payment_native.json", withSnapshot(snapshot("public", [["account", S]])));
    expect(r.findings[0]?.facts["roles"]).toBe("balance,source");
  });

  it("an invoked contract is looked up; the call stays partial without simulated effects", () => {
    const r = run("benign/invoke_contract.json", withSnapshot(snapshot("testnet", [["contract", INVOKED]])));
    expect(r.snapshotStatus).toBe("verified");
    expect(r.status).toBe("partial");
    expect(r.findings.map((f) => f.code)).toEqual(["G-CONTRACT-FLAGGED"]);
    expect(r.notChecked).toEqual(["NC-EXECUTION-TIME", "NC-OPERATION-EFFECTS", "NC-SIMULATION"]);
  });

  it("an invoked contract Intel has no data about is not checked", () => {
    const r = run("benign/invoke_contract.json", withSnapshot(snapshot("testnet", [])));
    expect(r.snapshotStatus).toBe("verified");
    expect(r.notChecked).toContain("NC-COUNTERPARTY-SIGNALS");
  });
});

describe("snapshot states", () => {
  it("no snapshot: not_provided, partial", () => {
    const r = run("benign/payment_native.json");
    expect(r.snapshotStatus).toBe("not_provided");
    expect(r.status).toBe("partial");
    expect(r.notChecked).toContain("NC-COUNTERPARTY-SIGNALS");
  });

  it("no asOf: the snapshot is not used", () => {
    const r = run("benign/payment_native.json", { snapshot: { data: snapshot("public", [["account", OTHER]]), pinnedKeys: PINNED } });
    expect(r.snapshotStatus).toBe("no_as_of");
    expect(r.status).toBe("partial");
    expect(r.findings).toEqual([]);
  });

  it.each([
    ["stale", { asOf: new Date(AS_OF.getTime() + 2 * 3600_000) }, () => snapshot("public", [])],
    ["bad_signature", {}, () => ({ ...snapshot("public", []), version: 2 })],
    ["network_mismatch", {}, () => snapshot("testnet", [])],
    ["unknown_key", {}, () => snapshot("public", [], { key_id: "other-key" })],
    ["malformed", {}, () => ({ hello: "world" })],
  ] as const)("%s: partial, and a hit is never reported from an unusable snapshot", (reason, extra, make) => {
    const r = run("benign/payment_native.json", withSnapshot(make(), extra));
    expect(r.snapshotStatus).toBe(reason);
    expect(r.status).toBe("partial");
    expect(r.notChecked).toContain("NC-COUNTERPARTY-SIGNALS");
  });

  it("rejects a testnet snapshot for a public transaction before trusting its findings", () => {
    const testnet = snapshot("testnet", [["account", OTHER]]);
    const r = run("benign/payment_native.json", withSnapshot(testnet));
    expect(r.network).toBe("public");
    expect(r.snapshotStatus).toBe("network_mismatch");
    expect(r.snapshotVersion).toBeUndefined();
    expect(r.status).toBe("partial");
    expect(r.notChecked).toContain("NC-COUNTERPARTY-SIGNALS");
    expect(r.findings).toEqual([]);
  });

  it("accepts a matching-network snapshot and reports its findings", () => {
    const r = run("benign/payment_native.json", withSnapshot(snapshot("public", [["account", OTHER]])));
    expect(r.snapshotStatus).toBe("verified");
    expect(r.snapshotVersion).toBe(1);
    expect(r.findings.map((f) => f.code)).toEqual(["G-DEST-FLAGGED"]);
  });

  it("unknown network: not_applicable", () => {
    const r = run("hostile/unknown_network.json", withSnapshot(snapshot("public", [])));
    expect(r.snapshotStatus).toBe("not_applicable");
    expect(r.status).toBe("partial");
  });

  it("a tampered snapshot with a matching hit is rejected before lookup", () => {
    const s = snapshot("public", []);
    const forged = { ...s, entries: [snapshotHash(canonicalKey("public", "account", OTHER))] };
    const r = run("benign/payment_native.json", withSnapshot(forged));
    expect(r.snapshotStatus).toBe("bad_signature");
    expect(r.findings).toEqual([]);
  });
});

describe("snapshot-first privacy (#181)", () => {
  it("a verified snapshot miss sends nothing to the configured Intel API", async () => {
    const { config, fetch, calls } = mockIntel({ [`account|${OTHER}`]: "high_caution" });
    const r = await runAsync("benign/memo_id.json", withSnapshot(snapshot("public", []), { intel: config }));
    expect(fetch).not.toHaveBeenCalled();
    expect(calls).toHaveLength(0);
    expect(r.snapshotStatus).toBe("verified");
    // Intel has no data about accounts, and asking would not change that.
    expect(r.status).toBe("partial");
    expect(r.findings).toEqual([]);
    expect(r.notChecked).toEqual(["NC-COUNTERPARTY-SIGNALS", "NC-EXECUTION-TIME"]);
  });

  it("a verified snapshot hit is answered locally, with zero Intel API calls", async () => {
    const { config, fetch, calls } = mockIntel({ [`account|${OTHER}`]: "caution" });
    const r = await runAsync("benign/memo_id.json", withSnapshot(snapshot("public", [["account", OTHER]]), { intel: config }));
    expect(fetch).not.toHaveBeenCalled();
    expect(calls).toHaveLength(0);
    expect(r.snapshotStatus).toBe("verified");
    expect(r.status).toBe("findings_present");
    expect(r.findings).toEqual([
      {
        code: "G-DEST-FLAGGED",
        severity: "high",
        operationIndex: null,
        facts: { entity_type: "account", key: OTHER, roles: "balance" },
        statement: null,
      },
    ]);
  });

  it("without a configured fallback a snapshot miss stays local and clean", async () => {
    const offer = "benign/decode_only_manage_sell_offer.json";
    const miss = await runAsync(offer, withSnapshot(snapshot("public", [])));
    expect(miss.snapshotStatus).toBe("verified");
    expect(miss.status).toBe("no_issues_found");
    expect(miss.findings).toEqual([]);

    const stale = await runAsync(offer, withSnapshot(staleSnapshot("public")));
    expect(stale.snapshotStatus).toBe("stale");
    expect(stale.status).toBe("partial");
    expect(stale.notChecked).toContain("NC-COUNTERPARTY-SIGNALS");
    expect(stale.findings).toEqual([]);
  });

  it("a configured fallback is asked only when the snapshot did not settle", async () => {
    const { config, fetch, calls } = mockIntel({ [`account|${OTHER}`]: "caution" });
    const r = await runAsync("benign/memo_id.json", withSnapshot(staleSnapshot("public"), { intel: config }));
    expect(fetch).toHaveBeenCalledTimes(1);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe(`${INTEL_URL}/v1/entities:batchGet`);
    expect(calls[0]?.body.entities).toEqual(
      [S, OTHER].sort().map((k) => ({ network: "public", type: "account", key: k })),
    );
    expect(r.snapshotStatus).toBe("stale");
    expect(r.status).toBe("findings_present");
    expect(r.findings.map((f) => [f.code, f.facts["key"]])).toEqual([["G-DEST-FLAGGED", OTHER]]);
  });

  it("zero leakage: benign source and destination addresses never reach Intel on a snapshot miss", async () => {
    const unrelated = key(9).publicKey();
    const { config, fetch, calls } = mockIntel({ [`account|${OTHER}`]: "high_caution" });
    const r = await runAsync(
      "benign/memo_id.json",
      withSnapshot(snapshot("public", [["account", unrelated]]), { intel: config }),
    );
    expect(fetch).not.toHaveBeenCalled();
    expect(calls).toEqual([]);
    const sent = JSON.stringify(calls);
    expect(sent).not.toContain(S);
    expect(sent).not.toContain(OTHER);
    expect(r.snapshotStatus).toBe("verified");
    expect(r.status).toBe("partial");
    expect(r.findings).toEqual([]);
  });

  it("a verified snapshot with a structural gap still sends nothing to Intel", async () => {
    const tx = new TransactionBuilder(new Account(S, "1"), { fee: "100", networkPassphrase: Networks.TESTNET })
      .setTimebounds(MIN_TIME, MIN_TIME + 300)
      .addOperation(
        Operation.createCustomContract({
          address: new Address(S),
          wasmHash: new Uint8Array(32).fill(8),
          salt: new Uint8Array(32).fill(9),
        }),
      )
      .build();
    const { config, fetch, calls } = mockIntel({ [`account|${S}`]: "caution" });
    const r = await analyzeAsync(tx.toXDR(), {
      networkPassphrase: Networks.TESTNET,
      asOf: AS_OF,
      snapshot: { data: snapshot("testnet", []), pinnedKeys: PINNED },
      intel: config,
    });
    expect(fetch).not.toHaveBeenCalled();
    expect(calls).toHaveLength(0);
    expect(r.snapshotStatus).toBe("verified");
    expect(r.notChecked).toContain("NC-COUNTERPARTY-SIGNALS");
    expect(r.status).toBe("partial");
  });
});
