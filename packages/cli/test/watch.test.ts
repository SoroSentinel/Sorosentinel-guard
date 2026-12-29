import { readFileSync } from "node:fs";

import { Keypair, Networks, StrKey, xdr } from "@stellar/stellar-sdk/base";
import { describe, expect, it } from "vitest";

import { compileBlocklist, findBlockedTerms, parseBlocklistYaml } from "../../core/src/wording/blocklist.ts";
import { EXIT } from "../src/main.ts";
import { runWatch } from "../src/watch.ts";
import { AS_OF, run } from "./helpers.ts";

const BLOCKED = compileBlocklist(
  parseBlocklistYaml(readFileSync(new URL("../../../intel-schemas/blocklist.yaml", import.meta.url), "utf8")),
);

function lint(text: string): void {
  expect(findBlockedTerms(BLOCKED, text)).toEqual([]);
  expect(text).not.toMatch(/\bsafe(ly|ty)?\b/i);
}

const key = (b: number) => Keypair.fromRawEd25519Seed(new Uint8Array(32).fill(b));
const ACCOUNT = key(1).publicKey();
const SIGNER = key(2).publicKey();
const RPC = "https://rpc.example";
/** Webhook services put the secret in the path or the query. */
const AS = "https://hooks.example/events/T0K3N?key=s3cret";
const STATE = "/state/watch.json";

const publicKey = (g: string) => xdr.PublicKey.publicKeyTypeEd25519(StrKey.decodeEd25519PublicKey(g));

function accountKey(g: string): string {
  return xdr.LedgerKey.account(new xdr.LedgerKeyAccount({ accountId: publicKey(g) })).toXdr("base64");
}

function asset4(code: string, issuer: string): xdr.Asset {
  const bytes = new Uint8Array(4);
  for (let i = 0; i < code.length; i++) bytes[i] = code.charCodeAt(i);
  return xdr.Asset.assetTypeCreditAlphanum4(new xdr.AlphaNum4({ assetCode: bytes, issuer: publicKey(issuer) }));
}

function trustlineKey(g: string, asset: xdr.Asset): string {
  return xdr.LedgerKey.trustline(
    new xdr.LedgerKeyTrustLine({ accountId: publicKey(g), asset: xdr.TrustLineAsset.fromXdrObject(asset.toXdrObject()) }),
  ).toXdr("base64");
}

interface AccountOptions {
  signers?: { key: xdr.SignerKey; weight: number }[];
  thresholds?: [number, number, number, number];
  flags?: number;
  homeDomain?: string;
}

const signer = (g: string, weight: number) => ({ key: xdr.SignerKey.signerKeyTypeEd25519(StrKey.decodeEd25519PublicKey(g)), weight });

function accountEntry(g: string, o: AccountOptions = {}): xdr.AccountEntry {
  return new xdr.AccountEntry({
    accountId: publicKey(g),
    balance: 1234567890n,
    seqNum: 42n,
    numSubEntries: 3,
    inflationDest: null,
    flags: o.flags ?? 0,
    homeDomain: o.homeDomain ?? "",
    thresholds: new Uint8Array(o.thresholds ?? [1, 0, 0, 1]),
    signers: (o.signers ?? []).map((s) => new xdr.Signer(s)),
    ext: xdr.AccountEntryExt.v0(),
  });
}

interface Entry {
  key: string;
  xdr: string;
  lastModifiedLedgerSeq: number;
}

interface TrustLineState {
  asset: xdr.Asset;
  balance: bigint;
  limit: bigint;
  flags: number;
}

function trustEntry(g: string, t: TrustLineState): Entry {
  const tl = new xdr.TrustLineEntry({
    accountId: publicKey(g),
    asset: xdr.TrustLineAsset.fromXdrObject(t.asset.toXdrObject()),
    balance: t.balance,
    limit: t.limit,
    flags: t.flags,
    ext: xdr.TrustLineEntryExt.v0(),
  });
  return { key: trustlineKey(g, t.asset), xdr: xdr.LedgerEntryData.trustline(tl).toXdr("base64"), lastModifiedLedgerSeq: 41 };
}

type Step = "fail" | { ledger: number; account?: xdr.AccountEntry; trustlines?: Entry[] };

interface Poller {
  fetch: (url: string, body: string) => Promise<Response>;
  polls: () => number;
  /** Set by stopAfter; runs inside fetch so the loop stops on the wanted poll. */
  check: (() => void) | null;
}

const reply = (result: unknown) => Promise.resolve(new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result }), { status: 200 }));

/** One entry poll per getLedgerEntries call; the last step repeats. */
function poller(steps: Step[], o: { passphrase?: string; webhook?: "ok" | "fail" } = {}): Poller {
  let n = 0;
  const p: Poller = { fetch: () => Promise.reject(new Error("unset")), polls: () => n, check: null };
  p.fetch = (url: string, body: string): Promise<Response> => {
    if (url === AS) return Promise.resolve(new Response("", { status: o.webhook === "fail" ? 500 : 200 }));
    const req = JSON.parse(body) as { method: string };
    if (req.method === "getNetwork") return reply({ passphrase: o.passphrase ?? Networks.PUBLIC });
    const step = steps[Math.min(n, steps.length - 1)];
    n++;
    p.check?.();
    if (step === undefined || step === "fail") return Promise.resolve(new Response("{}", { status: 500 }));
    const entries: Entry[] = [];
    if (step.account !== undefined) {
      entries.push({ key: accountKey(ACCOUNT), xdr: xdr.LedgerEntryData.account(step.account).toXdr("base64"), lastModifiedLedgerSeq: 41 });
    }
    entries.push(...(step.trustlines ?? []));
    return reply({ latestLedger: step.ledger, entries });
  };
  return p;
}

let stop: (() => void) | null = null;
function stopAfter(p: Poller, count: number): (handler: () => void) => void {
  stop = null;
  return (handler) => {
    stop = handler;
    p.check = () => {
      if (p.polls() >= count) stop?.();
    };
  };
}

const events = (out: string) => out.trim().split("\n").filter((l) => l !== "").map((l) => JSON.parse(l) as Record<string, unknown>);

const argv = (...extra: string[]) => ["watch", ACCOUNT, "--rpc", RPC, "--state", STATE, "--as-of", AS_OF, ...extra];

function stateWith(snapshot: unknown, o: { address?: string; passphrase?: string } = {}): string {
  return JSON.stringify({
    schema: "sorosentinel.cli.watch-state/1",
    address: { input: o.address ?? ACCOUNT, normalized: o.address ?? ACCOUNT },
    network: { name: "public", passphrase: o.passphrase ?? Networks.PUBLIC },
    updatedAt: AS_OF,
    snapshot,
  });
}

const snapshot = (o: AccountOptions = {}, ledger = 100) => {
  const e = accountEntry(ACCOUNT, o);
  return {
    ledger,
    thresholds: { master: e.thresholds.toBytes()[0] ?? 0, low: e.thresholds.toBytes()[1] ?? 0, medium: e.thresholds.toBytes()[2] ?? 0, high: e.thresholds.toBytes()[3] ?? 0 },
    flags: { authRequired: (e.flags & 1) !== 0, authRevocable: (e.flags & 2) !== 0, authImmutable: (e.flags & 4) !== 0, authClawbackEnabled: (e.flags & 8) !== 0 },
    homeDomain: e.homeDomain.toString(),
    signers: e.signers.map((s) => {
      const k = s.key;
      const subject = k.type === "signerKeyTypeEd25519" ? StrKey.encodeEd25519PublicKey(k.ed25519.toBytes()) : "";
      return { type: "ed25519", subject, weight: s.weight };
    }),
    trustlines: null,
  };
};

describe("sorosentinel watch", () => {
  it("records a baseline on the first run and writes state without alerting", async () => {
    const p = poller([{ ledger: 100, account: accountEntry(ACCOUNT) }]);
    const writes: Record<string, string> = {};
    const r = await run(argv(), {
      fetch: p.fetch,
      onStop: stopAfter(p, 1),
      writeFile: (path, text) => {
        writes[path] = text;
        return true;
      },
    });
    expect(r.code).toBe(EXIT.noIssues);
    const out = events(r.out);
    expect(out).toHaveLength(1);
    expect(out[0]?.["event"]).toBe("baseline");
    expect(out[0]?.["message"]).toBe("baseline recorded, watching");
    expect(writes[STATE]).toContain("sorosentinel.cli.watch-state/1");
    lint(r.out + r.err);
  });

  it("emits one event per change: signer, threshold, flag, home domain", async () => {
    const p = poller([
      { ledger: 100, account: accountEntry(ACCOUNT) },
      {
        ledger: 101,
        account: accountEntry(ACCOUNT, { signers: [signer(SIGNER, 1)], thresholds: [1, 0, 0, 2], flags: 1, homeDomain: "home.example" }),
      },
    ]);
    const r = await run(argv(), { fetch: p.fetch, onStop: stopAfter(p, 2), writeFile: () => true });
    expect(r.code).toBe(EXIT.noIssues);
    const out = events(r.out);
    expect(out[0]?.["event"]).toBe("baseline");
    const changes = out.filter((e) => e["event"] === "change");
    expect(changes).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ field: "signer", action: "added", subject: SIGNER, to: 1 }),
        expect.objectContaining({ field: "threshold", subject: "high", from: 1, to: 2 }),
        expect.objectContaining({ field: "flag", subject: "authRequired", from: false, to: true }),
        expect.objectContaining({ field: "home_domain", from: "", to: "home.example" }),
      ]),
    );
    expect(changes).toHaveLength(4);
    lint(r.out + r.err);
  });

  it("keeps quiet across a restart from state", async () => {
    const p = poller([{ ledger: 100, account: accountEntry(ACCOUNT) }]);
    const r = await run(argv(), {
      fetch: p.fetch,
      onStop: stopAfter(p, 1),
      files: { [STATE]: stateWith(snapshot()) },
      writeFile: () => true,
    });
    expect(r.code).toBe(EXIT.noIssues);
    expect(events(r.out)).toEqual([]);
  });

  it("refuses a corrupt state file instead of resetting it", async () => {
    const p = poller([{ ledger: 100, account: accountEntry(ACCOUNT) }]);
    const r = await run(argv(), { fetch: p.fetch, files: { [STATE]: "not json" } });
    expect(r.code).toBe(EXIT.config);
    expect(r.err).toContain("not this CLI's watch state");
    expect(p.polls()).toBe(0);
  });

  it("refuses state for a different address or network", async () => {
    const wrongAddress = await run(argv(), {
      fetch: poller([{ ledger: 100, account: accountEntry(ACCOUNT) }]).fetch,
      files: { [STATE]: stateWith(snapshot(), { address: key(3).publicKey() }) },
    });
    expect(wrongAddress.code).toBe(EXIT.config);
    expect(wrongAddress.err).toContain("different address or network");

    const wrongNetwork = await run(argv(), {
      fetch: poller([{ ledger: 100, account: accountEntry(ACCOUNT) }]).fetch,
      files: { [STATE]: stateWith(snapshot(), { passphrase: Networks.TESTNET }) },
    });
    expect(wrongNetwork.code).toBe(EXIT.config);
    expect(wrongNetwork.err).toContain("different address or network");
  });

  it("exits 5 on write failure so changes are not silently forgotten", async () => {
    const p = poller([{ ledger: 100, account: accountEntry(ACCOUNT) }]);
    const r = await run(argv(), { fetch: p.fetch, writeFile: () => false });
    expect(r.code).toBe(EXIT.config);
    expect(r.err).toContain("Could not write the state file");
  });

  it("reports degraded after repeated failures and recovers", async () => {
    const p = poller(["fail", "fail", "fail", { ledger: 103, account: accountEntry(ACCOUNT) }]);
    const r = await run(argv(), { fetch: p.fetch, onStop: stopAfter(p, 4), writeFile: () => true });
    expect(r.code).toBe(EXIT.noIssues);
    const names = events(r.out).map((e) => e["event"]);
    expect(names.filter((n) => n === "watch_degraded")).toHaveLength(1);
    expect(names).toContain("watch_recovered");
    expect(names).toContain("baseline");
    lint(r.out + r.err);
  });

  it("reports a history gap larger than retention", async () => {
    const p = poller([
      { ledger: 100, account: accountEntry(ACCOUNT) },
      { ledger: 100 + 120_961, account: accountEntry(ACCOUNT) },
    ]);
    const r = await run(argv(), { fetch: p.fetch, onStop: stopAfter(p, 2), writeFile: () => true });
    const gap = events(r.out).find((e) => e["event"] === "history_gap");
    expect(gap?.["missed"]).toBe(120_961);
    expect(gap?.["message"]).toContain("may be missed");
  });

  it("says when the account entry is gone and keeps watching", async () => {
    const p = poller([{ ledger: 100 }, { ledger: 101 }]);
    const r = await run(argv(), { fetch: p.fetch, onStop: stopAfter(p, 2), writeFile: () => true });
    const missing = events(r.out).filter((e) => e["event"] === "account_missing");
    expect(missing).toHaveLength(1);
    expect(missing[0]?.["message"]).toContain("Watching continues");
  });

  it("posts each event to an https webhook", async () => {
    const p = poller([{ ledger: 100, account: accountEntry(ACCOUNT) }], { webhook: "ok" });
    const r = await run(argv("--webhook", AS), { fetch: p.fetch, onStop: stopAfter(p, 1), writeFile: () => true });
    const posted = r.requests.filter((b) => b.includes('"event":"baseline"'));
    expect(posted).toHaveLength(1);
    expect(JSON.parse(posted[0] ?? "{}")).toMatchObject({ schema: "sorosentinel.cli.watch-event/1", event: "baseline" });
  });

  it("retries a failing webhook, reports it, and keeps polling", async () => {
    const p = poller([{ ledger: 100, account: accountEntry(ACCOUNT) }], { webhook: "fail" });
    let live = "";
    const r = await run(argv("--webhook", AS), {
      fetch: p.fetch,
      onStop: stopAfter(p, 1),
      writeFile: () => true,
      outSink: (t) => {
        live += t;
      },
    });
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(r.requests.filter((b) => b.includes('"event":"baseline"'))).toHaveLength(3);
    expect(live).toContain("webhook_failed");
    expect(live).toContain("polling continues");
    // The line names the host, never the part of the URL that is a secret.
    expect(live).toContain("hooks.example");
    for (const secret of ["T0K3N", "s3cret"]) expect(live + r.out + r.err).not.toContain(secret);
  });

  it("runs --exec with the event on stdin and no arguments", async () => {
    const calls: { command: string; args: readonly string[]; stdin: Uint8Array }[] = [];
    const p = poller([{ ledger: 100, account: accountEntry(ACCOUNT) }]);
    const r = await run(argv("--exec", "/usr/local/bin/notify"), {
      fetch: p.fetch,
      onStop: stopAfter(p, 1),
      writeFile: () => true,
      run: (req) => {
        calls.push(req);
        return Promise.resolve({ ok: true, status: 0, stdout: "" });
      },
    });
    expect(r.code).toBe(EXIT.noIssues);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.command).toBe("/usr/local/bin/notify");
    expect(calls[0]?.args).toEqual([]);
    expect(new TextDecoder().decode(calls[0]?.stdin)).toContain('"event":"baseline"');
  });

  it("reports an exec that could not start and keeps watching", async () => {
    const p = poller([{ ledger: 100, account: accountEntry(ACCOUNT) }]);
    const r = await run(argv("--exec", "/usr/local/bin/notify"), {
      fetch: p.fetch,
      onStop: stopAfter(p, 1),
      writeFile: () => true,
      run: () => Promise.resolve({ ok: false, reason: "not_found", status: null, stderr: "" }),
    });
    expect(r.out).toContain("exec_failed");
    expect(r.out).toContain("polling continues");
  });

  it("diffs the requested trustlines", async () => {
    const usdc = asset4("USDC", key(4).publicKey());
    const p = poller([
      { ledger: 100, account: accountEntry(ACCOUNT), trustlines: [trustEntry(ACCOUNT, { asset: usdc, balance: 10n, limit: 100n, flags: 1 })] },
      { ledger: 101, account: accountEntry(ACCOUNT), trustlines: [trustEntry(ACCOUNT, { asset: usdc, balance: 20n, limit: 100n, flags: 1 })] },
    ]);
    const r = await run(argv("--asset", `USDC:${key(4).publicKey()}`), { fetch: p.fetch, onStop: stopAfter(p, 2), writeFile: () => true });
    const change = events(r.out).find((e) => e["event"] === "change" && e["field"] === "trustline");
    expect(change?.["action"]).toBe("changed");
    expect(change?.["subject"]).toBe(`USDC:${key(4).publicKey()}`);
  });

  it("refuses an interval under 15 s and a non-https webhook", async () => {
    const fast = await run(argv("--every", "10s"), { fetch: poller([]).fetch });
    expect(fast.code).toBe(EXIT.usage);
    expect(fast.err).toContain("at least 15s");

    const shape = await run(argv("--every", "soon"), { fetch: poller([]).fetch });
    expect(shape.code).toBe(EXIT.usage);

    const http = await run(argv("--webhook", "http://hooks.example/events"), { fetch: poller([]).fetch });
    expect(http.code).toBe(EXIT.usage);
    expect(http.err).toContain("https");
  });

  it("refuses RPC on another network", async () => {
    const p = poller([{ ledger: 100, account: accountEntry(ACCOUNT) }], { passphrase: Networks.TESTNET });
    const r = await run(argv(), { fetch: p.fetch, writeFile: () => true });
    expect(r.code).toBe(EXIT.config);
    expect(r.err).toContain("serves testnet");
  });

  it("keeps JSON errors on stdout for a bad address", async () => {
    const r = await run(["watch", "GNOTANADDRESS", "--json"]);
    const doc = JSON.parse(r.out) as { schema: string; error: { code: string } };
    expect(doc.schema).toBe("sorosentinel.cli.error/1");
    expect(doc.error.code).toBe("invalid_address");
  });

  it("backs off on transient RPC errors and resets interval on recovery", async () => {
    const sleeps: number[] = [];
    let n = 0;
    const controller = new AbortController();
    const fetchImpl = (async (_url: string, init?: RequestInit): Promise<Response> => {
      const req = JSON.parse(String(init?.body ?? "{}")) as { method: string };
      if (req.method === "getNetwork") return reply({ passphrase: Networks.PUBLIC });
      n++;
      if (n <= 3) throw new Error("ECONNRESET");
      controller.abort();
      return reply({
        latestLedger: 200,
        entries: [{ key: accountKey(ACCOUNT), xdr: xdr.LedgerEntryData.account(accountEntry(ACCOUNT)).toXdr("base64"), lastModifiedLedgerSeq: 41 }],
      });
    }) as typeof fetch;

    let out = "";
    const code = await runWatch({
      address: ACCOUNT,
      networkPassphrase: Networks.PUBLIC,
      networkSource: "flag",
      rpc: { url: RPC, display: RPC },
      assets: [],
      everyMs: 15_000,
      statePath: STATE,
      webhook: null,
      exec: null,
      timeoutMs: 1_000,
      fetch: fetchImpl,
      readFile: () => ({ ok: false, reason: "not_found" }),
      writeFile: () => true,
      run: null,
      sleep: (ms) => {
        sleeps.push(ms);
        return Promise.resolve();
      },
      now: () => new Date(AS_OF),
      out: (t) => {
        out += t;
      },
      control: { stopped: false },
      signal: controller.signal,
    });

    expect(code).toBe(EXIT.noIssues);
    expect(sleeps).toEqual([30_000, 60_000, 120_000]);
    const names = events(out).map((e) => e["event"]);
    expect(names).toEqual(["watch_degraded", "watch_recovered", "baseline"]);
    lint(out);
  });

  it("stops during the wait between polls when the process is told to stop", async () => {
    const p = poller([{ ledger: 100, account: accountEntry(ACCOUNT) }]);
    let stop = (): void => undefined;
    const r = await run(argv(), {
      fetch: p.fetch,
      onStop: (handler) => {
        stop = handler;
      },
      writeFile: () => true,
      sleep: () => {
        queueMicrotask(stop);
        return new Promise<void>(() => undefined);
      },
    });
    expect(r.code).toBe(EXIT.noIssues);
    expect(p.polls()).toBe(1);
  });

  it("stops cleanly on AbortSignal even while sleeping between polls", async () => {
    const controller = new AbortController();
    const p = poller([{ ledger: 100, account: accountEntry(ACCOUNT) }]);
    let out = "";
    const code = await runWatch({
      address: ACCOUNT,
      networkPassphrase: Networks.PUBLIC,
      networkSource: "flag",
      rpc: { url: RPC, display: RPC },
      assets: [],
      everyMs: 60_000,
      statePath: STATE,
      webhook: null,
      exec: null,
      timeoutMs: 1_000,
      fetch: ((url: string, init?: RequestInit) => p.fetch(url, String(init?.body ?? ""))) as typeof fetch,
      readFile: () => ({ ok: false, reason: "not_found" }),
      writeFile: () => true,
      run: null,
      sleep: () =>
        new Promise<void>(() => {
          queueMicrotask(() => controller.abort());
        }),
      now: () => new Date(AS_OF),
      out: (t) => {
        out += t;
      },
      control: { stopped: false },
      signal: controller.signal,
    });

    expect(code).toBe(EXIT.noIssues);
    expect(p.polls()).toBe(1);
    expect(events(out).map((e) => e["event"])).toEqual(["baseline"]);
  });

  it("handles malformed ledger payloads without crashing and recovers on valid data", async () => {
    let n = 0;
    const controller = new AbortController();
    const fetchImpl = (async (_url: string, init?: RequestInit): Promise<Response> => {
      const req = JSON.parse(String(init?.body ?? "{}")) as { method: string };
      if (req.method === "getNetwork") return reply({ passphrase: Networks.PUBLIC });
      n++;
      if (n === 1) return reply({ latestLedger: "not-a-number", entries: [] });
      if (n === 2) return reply({ latestLedger: 101, entries: [{ key: accountKey(ACCOUNT), xdr: "not-valid-xdr!!!" }] });
      if (n === 3) {
        const trustXdr = trustEntry(ACCOUNT, { asset: asset4("USDC", key(4).publicKey()), balance: 1n, limit: 10n, flags: 1 }).xdr;
        return reply({ latestLedger: 102, entries: [{ key: accountKey(ACCOUNT), xdr: trustXdr }] });
      }
      controller.abort();
      return reply({
        latestLedger: 103,
        entries: [{ key: accountKey(ACCOUNT), xdr: xdr.LedgerEntryData.account(accountEntry(ACCOUNT)).toXdr("base64"), lastModifiedLedgerSeq: 41 }],
      });
    }) as typeof fetch;

    let out = "";
    const code = await runWatch({
      address: ACCOUNT,
      networkPassphrase: Networks.PUBLIC,
      networkSource: "flag",
      rpc: { url: RPC, display: RPC },
      assets: [],
      everyMs: 15_000,
      statePath: STATE,
      webhook: null,
      exec: null,
      timeoutMs: 1_000,
      fetch: fetchImpl,
      readFile: () => ({ ok: false, reason: "not_found" }),
      writeFile: () => true,
      run: null,
      sleep: () => Promise.resolve(),
      now: () => new Date(AS_OF),
      out: (t) => {
        out += t;
      },
      control: { stopped: false },
      signal: controller.signal,
    });

    expect(code).toBe(EXIT.noIssues);
    expect(events(out).map((e) => e["event"])).toEqual(["watch_degraded", "watch_recovered", "baseline"]);
    lint(out);
  });
});
