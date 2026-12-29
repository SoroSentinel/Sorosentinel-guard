import { readFileSync } from "node:fs";

import { Contract, Keypair, Networks, SorobanDataBuilder, StrKey, xdr } from "@stellar/stellar-sdk/base";
import { describe, expect, it } from "vitest";

import { MAX_SIMULATION_RESPONSE_BYTES, analyzeAsync, simulateTransaction } from "../src/index.ts";
import type { AnalyzeContext } from "../src/index.ts";
import { MEMO_REQUIRED_DATA_NAME } from "../src/memo/memo-required.ts";

const FIXTURES = new URL("../../../fixtures/tx/", import.meta.url);
const URL_ = "https://rpc.example.test/";
const key = (b: number) => Keypair.fromRawEd25519Seed(new Uint8Array(32).fill(b)).publicKey();
const OTHER = key(2);
const CUSTODIAN = key(5);

function load(name: string): { xdr: string; network_passphrase: string } {
  return JSON.parse(readFileSync(new URL(name, FIXTURES), "utf8")) as { xdr: string; network_passphrase: string };
}

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
const ok = (result: unknown) => json({ jsonrpc: "2.0", id: 1, result });

function dataKey(account: string): string {
  return xdr.LedgerKey.data(new xdr.LedgerKeyData({ accountId: xdr.PublicKey.publicKeyTypeEd25519(StrKey.decodeEd25519PublicKey(account)), dataName: MEMO_REQUIRED_DATA_NAME })).toXdr("base64");
}

function dataEntry(account: string, value: string): string {
  return xdr.LedgerEntryData.data(new xdr.DataEntry({
    accountId: xdr.PublicKey.publicKeyTypeEd25519(StrKey.decodeEd25519PublicKey(account)),
    dataName: MEMO_REQUIRED_DATA_NAME,
    dataValue: new TextEncoder().encode(value),
    ext: xdr.DataEntryExt.v0(),
  })).toXdr("base64");
}

function memoLedger(state: Record<string, string>): typeof fetch {
  return async (_input, init) => {
    const body = JSON.parse(String(init?.body)) as { method: string; params: Record<string, unknown> };
    if (body.method === "getNetwork") return ok({ passphrase: Networks.PUBLIC, protocolVersion: 23 });
    if (body.method === "getLedgerEntries") {
      const keys = body.params["keys"] as string[];
      const entries = Object.entries(state).filter(([a]) => keys.includes(dataKey(a))).map(([a, v]) => ({ key: dataKey(a), xdr: dataEntry(a, v), lastModifiedLedgerSeq: 900 }));
      return ok(entries.length === 0 ? { latestLedger: 1000 } : { entries, latestLedger: 1000 });
    }
    return json({ jsonrpc: "2.0", id: 1, error: { code: -32601, message: "not found" } });
  };
}

function ctx(f: typeof fetch, passphrase: string, timeoutMs?: number): AnalyzeContext {
  return { networkPassphrase: passphrase, rpc: { url: URL_, fetch: f, ...(timeoutMs === undefined ? {} : { timeoutMs }) } };
}

describe("drips: achiever2110", () => {
  it("#176 fires G-MEMO-REQUIRED for an unmemoed payment to a SEP-29 destination", async () => {
    const tx = load("hostile/memo_required_destination.json");
    const r = await analyzeAsync(tx.xdr, ctx(memoLedger({ [CUSTODIAN]: "1" }), tx.network_passphrase));
    expect(r.findings.some((f) => f.code === "G-MEMO-REQUIRED")).toBe(true);
    const withMemo = load("benign/memo_id.json");
    const r2 = await analyzeAsync(withMemo.xdr, ctx(memoLedger({ [OTHER]: "1" }), withMemo.network_passphrase));
    expect(r2.findings.some((f) => f.code === "G-MEMO-REQUIRED")).toBe(false);
  });

  it("#177 returns partial with NC-MEMO-REQUIRED when the SEP-29 lookup fails", async () => {
    const tx = load("hostile/memo_required_destination.json");
    const failing = (async () => json({}, 500)) as unknown as typeof fetch;
    const r = await analyzeAsync(tx.xdr, ctx(failing, tx.network_passphrase));
    expect(r.status).toBe("partial");
    expect(r.notChecked).toContain("NC-MEMO-REQUIRED");
  });

  it("#179 treats malformed simulation XDR events as partial instead of crashing", async () => {
    const invoke = load("benign/invoke_contract.json");
    const contract = new Contract(StrKey.encodeContract(new Uint8Array(32).fill(7)));
    const txData = new SorobanDataBuilder().setFootprint([contract.getFootprint()], []).setResourceFee("1").build().toXdr("base64");
    const f = (async (_url: unknown, init?: RequestInit) =>
      String(init?.body).includes('"getNetwork"')
        ? ok({ passphrase: invoke.network_passphrase })
        : ok({
            latestLedger: 1000,
            minResourceFee: "1",
            transactionData: txData,
            results: [{ xdr: xdr.ScVal.scvVoid().toXdr("base64") }],
            events: ["not-valid-xdr"],
          })) as unknown as typeof fetch;
    const r = await analyzeAsync(invoke.xdr, ctx(f, invoke.network_passphrase));
    expect(r.status).toBe("partial");
    expect(r.notChecked.some((c) => c === "NC-SIMULATION" || c === "NC-OPERATION-EFFECTS")).toBe(true);
    expect(r.simulation?.status).toBe("ok");
  });

  it("#180 enforces RPC timeout, HTTPS scheme and response size cap", async () => {
    const invoke = load("benign/invoke_contract.json");
    const hanging = (() => new Promise<Response>(() => undefined)) as unknown as typeof fetch;
    expect(await simulateTransaction(invoke.xdr, { url: URL_, fetch: hanging, timeoutMs: 10 })).toEqual({ status: "timeout", timeoutMs: 10 });
    expect(await simulateTransaction(invoke.xdr, { url: "http://rpc.example.test", fetch: hanging })).toEqual({ status: "error", reason: "invalid_config" });
    const huge = (async () => new Response("x", { status: 200, headers: { "content-length": String(MAX_SIMULATION_RESPONSE_BYTES + 1) } })) as unknown as typeof fetch;
    expect(await simulateTransaction(invoke.xdr, { url: URL_, fetch: huge })).toEqual({ status: "malformed", reason: "too_large" });
  });
});
