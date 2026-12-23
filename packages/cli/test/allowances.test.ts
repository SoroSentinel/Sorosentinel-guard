import { readFileSync } from "node:fs";

import { Address, Keypair, Networks, StrKey, TransactionBuilder, xdr } from "@stellar/stellar-sdk/base";
import { describe, expect, it } from "vitest";

import { compileBlocklist, findBlockedTerms, parseBlocklistYaml } from "../../core/src/wording/blocklist.ts";
import { EXIT } from "../src/main.ts";
import { run } from "./helpers.ts";

const BLOCKED = compileBlocklist(
  parseBlocklistYaml(readFileSync(new URL("../../../intel-schemas/blocklist.yaml", import.meta.url), "utf8")),
);

function lint(text: string): void {
  expect(findBlockedTerms(BLOCKED, text)).toEqual([]);
  expect(text).not.toMatch(/\bsafe(ly|ty)?\b/i);
}

const key = (b: number) => Keypair.fromRawEd25519Seed(new Uint8Array(32).fill(b));
const ACCOUNT = key(1).publicKey();
const SPENDER = key(2).publicKey();
const SPENDER2 = key(3).publicKey();
const TOKEN = StrKey.encodeContract(new Uint8Array(32).fill(9));
const TOKEN2 = StrKey.encodeContract(new Uint8Array(32).fill(8));
const RPC = "https://rpc.example";
const INTEL = "https://intel.example";

const publicKey = (g: string) => xdr.PublicKey.publicKeyTypeEd25519(StrKey.decodeEd25519PublicKey(g));

function accountKeyB64(g: string): string {
  return xdr.LedgerKey.account(new xdr.LedgerKeyAccount({ accountId: publicKey(g) })).toXdr("base64");
}

function accountEntries(g: string): { key: string; xdr: string; lastModifiedLedgerSeq: number }[] {
  const entry = new xdr.AccountEntry({
    accountId: publicKey(g),
    balance: 1000n,
    seqNum: 42n,
    numSubEntries: 0,
    inflationDest: null,
    flags: 0,
    homeDomain: "",
    thresholds: new Uint8Array([1, 0, 0, 1]),
    signers: [],
    ext: xdr.AccountEntryExt.v0(),
  });
  return [{ key: accountKeyB64(g), xdr: xdr.LedgerEntryData.account(entry).toXdr("base64"), lastModifiedLedgerSeq: 41 }];
}

function i128Val(n: bigint): xdr.ScVal {
  return xdr.ScVal.scvI128(new xdr.Int128Parts({ hi: xdr.Int64.fromString((n >> 64n).toString()), lo: xdr.Uint64.fromString((n & ((1n << 64n) - 1n)).toString()) }));
}

function simAmount(n: bigint): unknown {
  return { latestLedger: 42, results: [{ xdr: i128Val(n).toXDR("base64") }] };
}

const simError = { error: "HostError: Error(Contract, #1)", latestLedger: 42 };

interface DecodedCall {
  token: string;
  fn: string;
  args: xdr.ScVal[];
}

interface InvokeOp {
  type: string;
  func: xdr.HostFunction;
}

function decodeCall(envelope: string): DecodedCall {
  const tx = TransactionBuilder.fromXdr(envelope, Networks.PUBLIC);
  const op = tx.operations[0] as unknown as InvokeOp;
  if (op.func.type !== "hostFunctionTypeInvokeContract") throw new Error("not an invoke");
  const inv = op.func.invokeContract;
  if (inv.contractAddress.type !== "scAddressTypeContract") throw new Error("not a contract address");
  return {
    token: StrKey.encodeContract(inv.contractAddress.contractId.toBytes()),
    fn: inv.functionName.toString(),
    args: inv.args,
  };
}

interface RpcOptions {
  sim?: (token: string) => unknown;
  events?: unknown[] | ((params: Record<string, unknown>) => unknown);
  health?: Record<string, unknown>;
  calls?: { method: string; params: Record<string, unknown> }[];
}

function rpc(o: RpcOptions): (url: string, body: string) => Promise<Response> {
  return (url, body) => {
    const req = JSON.parse(body) as { method: string; params: Record<string, unknown> };
    o.calls?.push({ method: req.method, params: req.params });
    let result: unknown;
    switch (req.method) {
      case "getNetwork":
        result = { passphrase: Networks.PUBLIC };
        break;
      case "getHealth":
        result = o.health ?? { status: "healthy", latestLedger: 42, oldestLedger: 1, ledgerRetentionWindow: 42 };
        break;
      case "getLedgerEntries":
        result = { latestLedger: 42, entries: accountEntries(ACCOUNT) };
        break;
      case "simulateTransaction": {
        const call = decodeCall(String(req.params["transaction"]));
        if (call.fn !== "allowance") throw new Error(`unexpected ${call.fn}`);
        result = o.sim === undefined ? simAmount(0n) : o.sim(call.token);
        if (result instanceof Error) throw result;
        break;
      }
      case "getEvents":
        result =
          typeof o.events === "function" ? o.events(req.params) : { events: o.events ?? [], latestLedger: 42 };
        break;
      default:
        throw new Error(`unexpected method ${req.method} to ${url}${body === "" ? "" : ""}`);
    }
    return Promise.resolve(new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result }), { status: 200 }));
  };
}

function indexRow(token: string, spender: string, amount: string, expirationLedger = 0, lastEventLedger = 40): Record<string, unknown> {
  return { token, spender, amount, expiration_ledger: expirationLedger, expired: false, last_event_ledger: lastEventLedger };
}

function indexDoc(rows: Record<string, unknown>[]): unknown {
  return {
    schema: "sorosentinel.allowances/1",
    account: ACCOUNT,
    network: "public",
    latest_ledger: 42,
    covered_from_ledger: 1,
    covered_to_ledger: 42,
    allowances: rows,
  };
}

interface EnvOptions {
  intel?: unknown | "down" | "404" | "500";
  rpc: RpcOptions;
}

function env(o: EnvOptions): (url: string, body: string) => Promise<Response> {
  const callRpc = rpc(o.rpc);
  return (url, body) => {
    if (new URL(url).origin === INTEL) {
      if (o.intel === "down") return Promise.reject(new TypeError("fetch failed"));
      if (o.intel === "404") return Promise.resolve(new Response("{}", { status: 404 }));
      if (o.intel === "500") return Promise.resolve(new Response("internal error", { status: 500 }));
      if (o.intel === undefined) throw new Error(`unexpected request to ${url}`);
      return Promise.resolve(new Response(JSON.stringify(o.intel), { status: 200 }));
    }
    return callRpc(url, body);
  };
}

function event(contractId: string, ledger: number, spender: string, amount: bigint, expiration: number): unknown {
  return {
    contractId,
    type: "contract",
    ledger,
    topic: [
      xdr.ScVal.scvSymbol("approve").toXDR("base64"),
      new Address(ACCOUNT).toScVal().toXDR("base64"),
      new Address(spender).toScVal().toXDR("base64"),
    ],
    value: xdr.ScVal.scvVec([i128Val(amount), xdr.ScVal.scvU32(expiration)]).toXDR("base64"),
  };
}

/** SEP-41 also permits the map form `{ amount, live_until_ledger }` for approve data. */
function mapEvent(contractId: string, ledger: number, spender: string, amount: bigint, expiration: number): unknown {
  return {
    contractId,
    type: "contract",
    ledger,
    topic: [
      xdr.ScVal.scvSymbol("approve").toXDR("base64"),
      new Address(ACCOUNT).toScVal().toXDR("base64"),
      new Address(spender).toScVal().toXDR("base64"),
    ],
    value: xdr.ScVal
      .scvMap([
        new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("amount"), val: i128Val(amount) }),
        new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("live_until_ledger"), val: xdr.ScVal.scvU32(expiration) }),
      ])
      .toXDR("base64"),
  };
}

/** A well-formed event that is not an approve; it must be skipped without failing the scan. */
function otherEvent(ledger: number): unknown {
  return {
    contractId: TOKEN,
    type: "contract",
    ledger,
    topic: [xdr.ScVal.scvSymbol("transfer").toXDR("base64"), new Address(SPENDER).toScVal().toXDR("base64")],
    value: i128Val(1n).toXDR("base64"),
  };
}

const log = (r: { out: string; err: string }) => r.out + r.err;

interface Doc {
  exitCode: number;
  intel: { source: string; detail: string | null };
  coverage: { latestLedger: number; fromLedger: number | null; complete: boolean };
  rows: {
    token: string;
    spender: string;
    indexed: { amount: string; expirationLedger: number };
    live: { amount: string } | null;
    status: string;
  }[];
  notChecked: string[];
  revoke: { xdr: string; expirationLedger: number; note: string } | null;
}

describe("sorosentinel allowances", () => {
  it("lists indexed allowances, prefers the live reply, and marks a passed expiration", async () => {
    const r = await run(["allowances", ACCOUNT, "--json", "--rpc", RPC, "--intel", INTEL], {
      fetch: env({
        intel: indexDoc([indexRow(TOKEN, SPENDER, "5", 1000), indexRow(TOKEN2, SPENDER2, "3", 10)]),
        rpc: { sim: (token) => simAmount(token === TOKEN ? 7n : 3n) },
      }),
    });
    const doc = JSON.parse(r.out) as Doc;
    expect(r.code).toBe(EXIT.noIssues);
    expect(doc.exitCode).toBe(r.code);
    expect(doc.intel.source).toBe("index");
    expect(doc.coverage.fromLedger).toBe(1);
    expect(doc.rows.map((x) => x.status)).toEqual(["expired", "live"]);
    expect(doc.rows[1]?.indexed.amount).toBe("5");
    expect(doc.rows[1]?.live?.amount).toBe("7");
    expect(doc.rows[0]?.live?.amount).toBe("3");
    expect(doc.notChecked).toEqual([]);
    lint(log(r));
  });

  it("reports an empty index with its coverage window and no reassurance", async () => {
    const r = await run(["allowances", ACCOUNT, "--rpc", RPC, "--intel", INTEL], { fetch: env({ intel: indexDoc([]), rpc: {} }) });
    expect(r.code).toBe(EXIT.noIssues);
    expect(r.out).toContain("None found in indexed history since ledger 1");
    expect(r.out).toContain("Absence of data is not a guarantee");
    lint(log(r));
  });

  it("falls back to RPC events when the index is unreachable, and marks the result partial", async () => {
    const r = await run(["allowances", ACCOUNT, "--json", "--rpc", RPC, "--intel", INTEL], {
      fetch: env({ intel: "down", rpc: { sim: () => simAmount(4n), events: [event(TOKEN, 30, SPENDER, 4n, 0)] } }),
    });
    const doc = JSON.parse(r.out) as Doc;
    expect(r.code).toBe(EXIT.partial);
    expect(doc.intel.source).toBe("events");
    expect(doc.intel.detail).toContain("retained window");
    expect(doc.coverage.complete).toBe(false);
    expect(doc.rows).toHaveLength(1);
    expect(doc.rows[0]?.token).toBe(TOKEN);
    expect(doc.notChecked).toContain("NC-OLDER-HISTORY");
    expect(r.out).not.toContain("fetch failed");
    lint(log(r));
  });

  it("starts the event scan at the oldest ledger the node reports, not a hardcoded window", async () => {
    const calls: { method: string; params: Record<string, unknown> }[] = [];
    const r = await run(["allowances", ACCOUNT, "--json", "--rpc", RPC, "--intel", INTEL], {
      fetch: env({
        intel: "down",
        rpc: {
          calls,
          health: { status: "healthy", latestLedger: 42, oldestLedger: 25, ledgerRetentionWindow: 18 },
          events: [event(TOKEN, 30, SPENDER, 4n, 0)],
        },
      }),
    });
    const doc = JSON.parse(r.out) as Doc;
    expect(doc.coverage.fromLedger).toBe(25);
    const first = calls.find((c) => c.method === "getEvents");
    expect(first?.params["startLedger"]).toBe(25);
    lint(log(r));
  });

  it("pages with the reply cursor and never sends startLedger alongside it", async () => {
    const calls: { method: string; params: Record<string, unknown> }[] = [];
    const page = Array.from({ length: 200 }, (_, i) => otherEvent(10 + (i % 5)));
    const r = await run(["allowances", ACCOUNT, "--json", "--rpc", RPC, "--intel", INTEL], {
      fetch: env({
        intel: "down",
        rpc: {
          calls,
          events: (params) =>
            params["startLedger"] === undefined
              ? { events: [], latestLedger: 42 }
              : { events: page, latestLedger: 42, cursor: "c1" },
        },
      }),
    });
    expect(r.code).toBe(EXIT.partial);
    const pages = calls.filter((c) => c.method === "getEvents");
    expect(pages).toHaveLength(2);
    const firstPage = pages[0]?.params["pagination"] as Record<string, unknown>;
    expect(pages[0]?.params["startLedger"]).toBe(1);
    expect(firstPage["cursor"]).toBeUndefined();
    const secondPage = pages[1]?.params["pagination"] as Record<string, unknown>;
    expect(pages[1]?.params["startLedger"]).toBeUndefined();
    expect(secondPage["cursor"]).toBe("c1");
    lint(log(r));
  });

  it("asks for three-topic and Stellar Asset Contract four-topic approve events", async () => {
    const calls: { method: string; params: Record<string, unknown> }[] = [];
    const sac = event(TOKEN, 30, SPENDER, 4n, 0) as { topic: string[] };
    sac.topic.push(xdr.ScVal.scvString("USDC:G").toXDR("base64"));
    const r = await run(["allowances", ACCOUNT, "--json", "--rpc", RPC], {
      fetch: env({ rpc: { calls, sim: () => simAmount(4n), events: [sac] } }),
    });
    const doc = JSON.parse(r.out) as Doc;
    expect(doc.rows.map((x) => x.token)).toEqual([TOKEN]);
    const filters = calls.find((c) => c.method === "getEvents")?.params["filters"] as { topics: string[][] }[];
    const approve = xdr.ScVal.scvSymbol("approve").toXDR("base64");
    const owner = new Address(ACCOUNT).toScVal().toXDR("base64");
    expect(filters[0]?.topics).toEqual([[approve, owner, "*"], [approve, owner, "*", "*"]]);
  });

  it("keeps paging past empty pages until the cursor reaches the latest ledger", async () => {
    const cursorAt = (ledger: number): string => `${String((BigInt(ledger) << 32n) | 4294967295n).padStart(19, "0")}-4294967295`;
    const cursors: unknown[] = [];
    const r = await run(["allowances", ACCOUNT, "--json", "--rpc", RPC], {
      fetch: env({
        rpc: {
          sim: () => simAmount(4n),
          events: (params) => {
            const cursor = (params["pagination"] as Record<string, unknown>)["cursor"];
            cursors.push(cursor);
            if (cursor === undefined) return { events: [], latestLedger: 42, cursor: cursorAt(15) };
            if (cursor === cursorAt(15)) return { events: [], latestLedger: 42, cursor: cursorAt(30) };
            return { events: [event(TOKEN, 40, SPENDER, 4n, 0)], latestLedger: 42, cursor: cursorAt(42) };
          },
        },
      }),
    });
    const doc = JSON.parse(r.out) as Doc;
    expect(cursors).toEqual([undefined, cursorAt(15), cursorAt(30)]);
    expect(doc.rows).toHaveLength(1);
    expect(doc.coverage).toMatchObject({ toLedger: 42 });
    expect(doc.notChecked).not.toContain("NC-EVENT-CAP");
  });

  it("restarts from the new oldest ledger when the node's window moved between calls", async () => {
    let oldest = 5;
    const health = { status: "healthy", latestLedger: 42, get oldestLedger() { return oldest++; }, ledgerRetentionWindow: 37 };
    const starts: unknown[] = [];
    const r = await run(["allowances", ACCOUNT, "--json", "--rpc", RPC], {
      fetch: env({
        rpc: {
          health,
          events: (params) => {
            starts.push(params["startLedger"]);
            if (params["startLedger"] === 5) throw new Error("startLedger must be within the ledger range");
            return { events: [], latestLedger: 42 };
          },
        },
      }),
    });
    const doc = JSON.parse(r.out) as Doc;
    expect(starts).toEqual([5, 6]);
    expect(doc.coverage.fromLedger).toBe(6);
  });

  it("reports how far it got when the cursor stops moving", async () => {
    const stuck = `${String(BigInt(15) << 32n)}-1`;
    const r = await run(["allowances", ACCOUNT, "--json", "--rpc", RPC], {
      fetch: env({ rpc: { events: () => ({ events: [], latestLedger: 42, cursor: stuck }) } }),
    });
    const doc = JSON.parse(r.out) as Doc;
    expect(doc.coverage).toMatchObject({ toLedger: 15, complete: false });
    expect(doc.notChecked).toContain("NC-EVENT-CAP");
  });

  it("reads approve events whose data uses the SEP-41 map form", async () => {
    const r = await run(["allowances", ACCOUNT, "--json", "--rpc", RPC, "--intel", INTEL], {
      fetch: env({ intel: "down", rpc: { events: [mapEvent(TOKEN, 30, SPENDER, 7n, 0)] } }),
    });
    const doc = JSON.parse(r.out) as Doc;
    expect(doc.rows).toHaveLength(1);
    expect(doc.rows[0]?.token).toBe(TOKEN);
    expect(doc.rows[0]?.indexed.amount).toBe("7");
    lint(log(r));
  });

  it("keeps the indexed value when the live check cannot run", async () => {
    const r = await run(["allowances", ACCOUNT, "--json", "--rpc", RPC, "--intel", INTEL], {
      fetch: env({
        intel: indexDoc([indexRow(TOKEN, SPENDER, "5")]),
        rpc: {
          sim: () => {
            throw new Error("rpc down");
          },
        },
      }),
    });
    const doc = JSON.parse(r.out) as Doc;
    expect(r.code).toBe(EXIT.partial);
    expect(doc.rows[0]?.status).toBe("not_verified");
    expect(doc.rows[0]?.indexed.amount).toBe("5");
    expect(doc.rows[0]?.live).toBeNull();
    expect(doc.notChecked).toContain("NC-LIVE-CHECK");
    lint(log(r));
  });

  it("marks a token that does not answer allowance as unanalyzable", async () => {
    const r = await run(["allowances", ACCOUNT, "--json", "--rpc", RPC, "--intel", INTEL], {
      fetch: env({ intel: indexDoc([indexRow(TOKEN, SPENDER, "5")]), rpc: { sim: () => simError } }),
    });
    const doc = JSON.parse(r.out) as Doc;
    expect(r.code).toBe(EXIT.partial);
    expect(doc.rows[0]?.status).toBe("unanalyzable");
    expect(doc.notChecked).toContain("NC-TOKEN-ALLOWANCE");
    lint(log(r));
  });

  it("marks a live amount of zero as not live", async () => {
    const r = await run(["allowances", ACCOUNT, "--json", "--rpc", RPC, "--intel", INTEL], {
      fetch: env({ intel: indexDoc([indexRow(TOKEN, SPENDER, "5")]), rpc: { sim: () => simAmount(0n) } }),
    });
    const doc = JSON.parse(r.out) as Doc;
    expect(r.code).toBe(EXIT.noIssues);
    expect(doc.rows[0]?.status).toBe("not_live");
    lint(log(r));
  });

  it("builds an unsigned approve(from, spender, 0, 0) envelope that cannot go stale", async () => {
    const r = await run(["allowances", ACCOUNT, "--json", "--rpc", RPC, "--intel", INTEL, "--build-revoke", `${TOKEN}:${SPENDER}`], {
      fetch: env({ intel: indexDoc([indexRow(TOKEN, SPENDER, "5")]), rpc: { sim: () => simAmount(5n) } }),
    });
    const doc = JSON.parse(r.out) as Doc;
    expect(r.code).toBe(EXIT.noIssues);
    expect(doc.revoke).not.toBeNull();
    const tx = TransactionBuilder.fromXdr(doc.revoke?.xdr ?? "", Networks.PUBLIC);
    expect(tx.signatures).toHaveLength(0);
    const op = tx.operations[0] as unknown as InvokeOp;
    if (op.func.type !== "hostFunctionTypeInvokeContract") throw new Error("not an invoke");
    const inv = op.func.invokeContract;
    expect(inv.functionName.toString()).toBe("approve");
    expect(inv.args).toHaveLength(4);
    const amount = inv.args[2];
    const expiration = inv.args[3];
    if (amount?.type !== "scvI128" || expiration?.type !== "scvU32") throw new Error("wrong argument types");
    expect(amount.i128.lo.toString()).toBe("0");
    expect(amount.i128.hi.toString()).toBe("0");
    // SEP-41 allows live_until_ledger below the current ledger when amount is 0.
    expect(expiration.u32).toBe(0);
    expect(doc.revoke?.expirationLedger).toBe(0);
    lint(log(r));
  });

  it("refuses a revoke spec with no matching row, and a secret seed", async () => {
    const missing = await run(["allowances", ACCOUNT, "--json", "--rpc", RPC, "--intel", INTEL, "--build-revoke", `${TOKEN}:${SPENDER}`], {
      fetch: env({ intel: indexDoc([]), rpc: {} }),
    });
    expect(missing.code).toBe(EXIT.usage);
    expect(missing.out).toContain("no_such_allowance");

    const seed = Keypair.random().secret();
    const secret = await run(["allowances", ACCOUNT, "--rpc", RPC, "--build-revoke", `${TOKEN}:${seed}`]);
    expect(secret.code).toBe(EXIT.usage);
    expect(secret.err).toContain("secret");
    expect(log(secret)).not.toContain(seed);
    expect(secret.requests).toEqual([]);
  });

  it("strips bidi characters from an indexed token and treats it as unanalyzable", async () => {
    const poisoned = `${TOKEN}\u202E\u0007`;
    const r = await run(["allowances", ACCOUNT, "--json", "--rpc", RPC, "--intel", INTEL], {
      fetch: env({ intel: indexDoc([indexRow(poisoned, SPENDER, "1")]), rpc: {} }),
    });
    const doc = JSON.parse(r.out) as Doc;
    expect(r.out).not.toContain("\u202E");
    expect(r.out).not.toContain("\u0007");
    expect(doc.rows[0]?.status).toBe("unanalyzable");
    expect(r.code).toBe(EXIT.partial);
  });

  it("falls back when an index row is malformed", async () => {
    const r = await run(["allowances", ACCOUNT, "--json", "--rpc", RPC, "--intel", INTEL], {
      fetch: env({ intel: indexDoc([{ token: TOKEN, spender: SPENDER, amount: 5 }]), rpc: { events: [] } }),
    });
    const doc = JSON.parse(r.out) as Doc;
    expect(r.code).toBe(EXIT.partial);
    expect(doc.intel.source).toBe("events");
    expect(doc.rows).toEqual([]);
    lint(log(r));
  });

  it("treats an index with no projection coverage as no coverage, not as malformed", async () => {
    const uncovered = { ...(indexDoc([]) as Record<string, unknown>), covered_from_ledger: null, covered_to_ledger: null };
    const r = await run(["allowances", ACCOUNT, "--json", "--rpc", RPC, "--intel", INTEL], {
      fetch: env({ intel: uncovered, rpc: { events: [] } }),
    });
    const doc = JSON.parse(r.out) as Doc;
    expect(r.code).toBe(EXIT.partial);
    expect(doc.intel.source).toBe("events");
    expect(doc.intel.detail).toContain("has not covered any ledger yet");
    expect(doc.coverage.complete).toBe(false);
    lint(log(r));
  });

  it("rejects an index that lists rows without coverage", async () => {
    const contradictory = {
      ...(indexDoc([indexRow(TOKEN, SPENDER, "1")]) as Record<string, unknown>),
      covered_from_ledger: null,
      covered_to_ledger: null,
    };
    const r = await run(["allowances", ACCOUNT, "--json", "--rpc", RPC, "--intel", INTEL], {
      fetch: env({ intel: contradictory, rpc: { events: [] } }),
    });
    const doc = JSON.parse(r.out) as Doc;
    expect(doc.intel.source).toBe("events");
    expect(doc.intel.detail).toContain("could not be read");
  });

  it("accepts a full-precision i128 amount from the index", async () => {
    const max = "170141183460469231731687303715884105727";
    const r = await run(["allowances", ACCOUNT, "--json", "--rpc", RPC, "--intel", INTEL], {
      fetch: env({ intel: indexDoc([indexRow(TOKEN, SPENDER, max)]), rpc: { sim: () => simAmount(5n) } }),
    });
    const doc = JSON.parse(r.out) as Doc;
    expect(r.code).toBe(EXIT.noIssues);
    expect(doc.intel.source).toBe("index");
    expect(doc.rows[0]?.indexed.amount).toBe(max);
  });

  it("refuses an index that exceeds the row cap", async () => {
    const rows = Array.from({ length: 201 }, () => indexRow(TOKEN, SPENDER, "1"));
    const r = await run(["allowances", ACCOUNT, "--rpc", RPC, "--intel", INTEL], { fetch: env({ intel: indexDoc(rows), rpc: {} }) });
    expect(r.code).toBe(EXIT.unanalyzable);
    expect(r.err).toContain("at most 200");
  });

  it("reports a missing account as unanalyzable", async () => {
    const r = await run(["allowances", ACCOUNT, "--rpc", RPC], {
      fetch: (_url, body) => {
        const req = JSON.parse(body) as { method: string };
        const result = req.method === "getNetwork" ? { passphrase: Networks.PUBLIC } : { latestLedger: 42, entries: [] };
        return Promise.resolve(new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result }), { status: 200 }));
      },
    });
    expect(r.code).toBe(EXIT.unanalyzable);
    expect(r.err).toContain("No account ledger entry");
  });

  it("exits 5 when the endpoint serves another network", async () => {
    const r = await run(["allowances", ACCOUNT, "--rpc", RPC], {
      fetch: (_url, body) => {
        const req = JSON.parse(body) as { method: string };
        const result = req.method === "getNetwork" ? { passphrase: Networks.TESTNET } : { latestLedger: 42, entries: accountEntries(ACCOUNT) };
        return Promise.resolve(new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result }), { status: 200 }));
      },
    });
    expect(r.code).toBe(EXIT.config);
    expect(r.err).toContain("serves testnet");
  });

  it("exits 5 when --rpc is missing and sends nothing", async () => {
    const r = await run(["allowances", ACCOUNT]);
    expect(r.code).toBe(EXIT.config);
    expect(r.err).toContain("--rpc is required");
    expect(r.requests).toEqual([]);
  });

  it("reports an empty index in JSON mode and empty RPC fallback without reassurance", async () => {
    const json = await run(["allowances", ACCOUNT, "--json", "--rpc", RPC, "--intel", INTEL], {
      fetch: env({ intel: indexDoc([]), rpc: {} }),
    });
    const doc = JSON.parse(json.out) as Doc;
    expect(json.code).toBe(EXIT.noIssues);
    expect(doc.rows).toEqual([]);
    expect(doc.coverage.complete).toBe(true);
    lint(log(json));

    const fallback = await run(["allowances", ACCOUNT, "--rpc", RPC], {
      fetch: env({ rpc: { events: [] } }),
    });
    expect(fallback.code).toBe(EXIT.partial);
    expect(fallback.out).toContain("None found in indexed history since ledger 1");
    expect(fallback.out).toContain("Absence of data is not a guarantee");
    expect(fallback.out).toContain("NC-OLDER-HISTORY");
    lint(log(fallback));
  });

  it("renders i128::MAX in human and JSON output without scientific notation", async () => {
    const maxBig = (1n << 127n) - 1n;
    const max = "170141183460469231731687303715884105727";
    expect(maxBig.toString()).toBe(max);

    const json = await run(["allowances", ACCOUNT, "--json", "--rpc", RPC, "--intel", INTEL], {
      fetch: env({ intel: indexDoc([indexRow(TOKEN, SPENDER, max)]), rpc: { sim: () => simAmount(maxBig) } }),
    });
    const doc = JSON.parse(json.out) as Doc;
    expect(json.code).toBe(EXIT.noIssues);
    expect(doc.rows[0]?.indexed.amount).toBe(max);
    expect(doc.rows[0]?.live?.amount).toBe(max);
    expect(json.out).not.toMatch(/\d(?:\.\d+)?e\+\d+/i);
    lint(log(json));

    const human = await run(["allowances", ACCOUNT, "--rpc", RPC, "--intel", INTEL], {
      fetch: env({ intel: indexDoc([indexRow(TOKEN, SPENDER, max)]), rpc: { sim: () => simAmount(maxBig) } }),
    });
    expect(human.code).toBe(EXIT.noIssues);
    expect(human.out).toContain(max);
    expect(human.out).not.toMatch(/\d(?:\.\d+)?e\+\d+/i);
    lint(log(human));

    const unverified = await run(["allowances", ACCOUNT, "--rpc", RPC, "--intel", INTEL], {
      fetch: env({
        intel: indexDoc([indexRow(TOKEN, SPENDER, max)]),
        rpc: {
          sim: () => {
            throw new Error("rpc down");
          },
        },
      }),
    });
    expect(unverified.code).toBe(EXIT.partial);
    expect(unverified.out).toContain(max);
    expect(unverified.out).not.toMatch(/\d(?:\.\d+)?e\+\d+/i);
    lint(log(unverified));
  });

  it("exits partial when Intel API returns 500 or 404 and falls back to RPC events", async () => {
    const err500 = await run(["allowances", ACCOUNT, "--json", "--rpc", RPC, "--intel", INTEL], {
      fetch: env({ intel: "500", rpc: { events: [] } }),
    });
    const doc500 = JSON.parse(err500.out) as Doc;
    expect(err500.code).toBe(EXIT.partial);
    expect(doc500.intel.source).toBe("events");
    expect(doc500.intel.detail).toContain("could not be read");
    expect(doc500.notChecked).toContain("NC-OLDER-HISTORY");
    lint(log(err500));

    const err404 = await run(["allowances", ACCOUNT, "--json", "--rpc", RPC, "--intel", INTEL], {
      fetch: env({ intel: "404", rpc: { events: [] } }),
    });
    const doc404 = JSON.parse(err404.out) as Doc;
    expect(err404.code).toBe(EXIT.partial);
    expect(doc404.intel.source).toBe("events");
    expect(doc404.intel.detail).toContain("has no entry for this account");
    expect(doc404.notChecked).toContain("NC-OLDER-HISTORY");
    lint(log(err404));
  });

  it("exits 5 clearly when Intel API returns 500 and RPC event fallback fails", async () => {
    const failingFallback = (url: string, body: string): Promise<Response> => {
      if (new URL(url).origin === INTEL) return Promise.resolve(new Response("server error", { status: 500 }));
      const req = JSON.parse(body) as { method: string };
      if (req.method === "getEvents") return Promise.resolve(new Response("rpc down", { status: 500 }));
      return rpc({})(url, body);
    };
    const text = await run(["allowances", ACCOUNT, "--rpc", RPC, "--intel", INTEL], { fetch: failingFallback });
    expect(text.code).toBe(EXIT.config);
    expect(text.err).toContain("did not answer the event scan");
    lint(log(text));

    const json = await run(["allowances", ACCOUNT, "--json", "--rpc", RPC, "--intel", INTEL], { fetch: failingFallback });
    expect(json.code).toBe(EXIT.config);
    const doc = JSON.parse(json.out) as { schema: string; exitCode: number; error: { code: string } };
    expect(doc.schema).toBe("sorosentinel.cli.error/1");
    expect(doc.exitCode).toBe(EXIT.config);
    expect(doc.error.code).toBe("events_unreachable");
    lint(log(json));
  });

  it("exits 5 clearly when RPC returns HTTP 500 or is unreachable", async () => {
    const http500 = await run(["allowances", ACCOUNT, "--rpc", RPC, "--intel", INTEL], {
      fetch: () => Promise.resolve(new Response("upstream error", { status: 500 })),
    });
    expect(http500.code).toBe(EXIT.config);
    expect(http500.err).toContain("could not read the ledger");
    lint(log(http500));

    const offline = await run(["allowances", ACCOUNT, "--rpc", RPC, "--intel", INTEL], {
      fetch: () => Promise.reject(new TypeError("network unreachable")),
    });
    expect(offline.code).toBe(EXIT.config);
    expect(offline.err).toContain("could not read the ledger");
    lint(log(offline));
  });
});
