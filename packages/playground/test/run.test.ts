import { readFileSync, readdirSync } from "node:fs";

import { Account, Asset, Keypair, Networks, Operation, TransactionBuilder } from "@stellar/stellar-sdk/base";
import { snapshotPayload, type Snapshot } from "@sorosentinel/guard-core";
import { describe, expect, it } from "vitest";

import { EXAMPLES, LOOKALIKE_OF_DESTINATION, PAYMENT_DESTINATION, exampleById } from "../src/examples.ts";
import { announceResult, buildTechnicalDetails, decodeShare, describeSnapshot, detectSecretKey, encodeShare, runPlayground, snapshotUi, type PlaygroundOutcome, type SnapshotUi } from "../src/run.ts";
import { PLAYGROUND_SNAPSHOT, isConfigured, type PlaygroundSnapshot } from "../src/snapshot-config.ts";
import { P } from "../src/strings.ts";

const NOW = new Date("2026-12-03T12:00:00Z");
const run = (text: string, bookText = "") => runPlayground({ text, network: "input", bookText, now: NOW });

function example(id: string) {
  const ex = exampleById(id);
  if (ex === undefined) throw new Error(`no example ${id}`);
  return ex;
}

describe("every example renders a state, never a blank page", () => {
  it.each(EXAMPLES.map((e) => [e.id, e] as const))("%s", async (_id, ex) => {
    const out = await run(ex.text(), ex.book ?? "");
    if (out.kind === "result") {
      expect(out.view.statusLabel.length).toBeGreaterThan(0);
      // Offline: counterparty checks are listed as not checked, never silently passed.
      expect(out.view.notChecked.length).toBeGreaterThan(0);
      expect(out.view.status).not.toBe("no_issues_found");
    } else {
      expect(out.view.message.length).toBeGreaterThan(0);
    }
  });
});

describe("examples show what they claim", () => {
  it("the buried signer change is found at its real operation", async () => {
    const out = await run(example("buried").text());
    expect(out.kind).toBe("result");
    if (out.kind !== "result") return;
    // Offline the status stays partial; the findings are what matter, at the 50th operation (index 49).
    expect(out.view.findings.map((f) => [f.code, f.operationLabel])).toContainEqual(["G-SIGNER-ADDED", "operation 49"]);
  });

  it("spending another account shows that account's balance change", async () => {
    const out = await run(example("otherSource").text());
    expect(out.kind).toBe("result");
    if (out.kind === "result") expect(new Set(out.view.effects.map((e) => e.account)).size).toBeGreaterThanOrEqual(2);
  });

  it("the account merge example shows the merge and the account that receives the balance", async () => {
    const out = await run(example("merge").text());
    expect(out.kind).toBe("result");
    if (out.kind !== "result") return;
    expect(out.view.accountChanges.map((c) => [c.kind, c.operationLabel])).toContainEqual(["merge", "operation 0"]);
    const destination = out.view.accountChanges.flatMap((c) => c.fields).find((f) => f.name === "destination");
    expect(destination?.value).toBe(PAYMENT_DESTINATION);
    expect(out.view.status).toBe("partial");
  });

  it("the missing-memo example says the memo requirement was not checked, never that it passed", async () => {
    const out = await run(example("noMemo").text());
    expect(out.kind).toBe("result");
    if (out.kind !== "result") return;
    // The page makes no RPC call, so the destination's data entries are never read.
    expect(out.view.findings.map((f) => f.code)).not.toContain("G-MEMO-REQUIRED");
    const memo = out.view.notChecked.find((n) => n.code === "NC-MEMO-REQUIRED");
    expect(memo?.hint).toContain("--rpc");
    expect(out.view.status).toBe("partial");
    // The payment itself is still analysed: 100 XLM leaves the sender and reaches the destination.
    expect(out.view.effects.map((e) => e.worst)).toEqual(["-100.00001 XLM", "+100 XLM"]);
  });

  it("a fee bump lists the outer fee payer, the inner sender and the receiver as separate accounts", async () => {
    const out = await run(example("feeBump").text());
    expect(out.kind).toBe("result");
    if (out.kind !== "result") return;
    const byAccount = new Map(out.view.effects.map((e) => [e.account, e]));
    expect(byAccount.size).toBe(3);
    // Outer fee source, inner transaction source, and the payment destination (fee_bump fixture).
    expect(byAccount.get("GDFJHLAXAUMHA4OWPOB4P7YO72AQR2HMIUYFOXLXE2DZGM633K7HZDQP")?.worst).toBe("-0.00004 XLM");
    expect(byAccount.get("GCFIRY65OQE7DFP5KLNS2PF2LVZMUZYJX4OZIEQ36N2IQANUB5XVYOJR")?.worst).toBe("-1 XLM");
    expect(byAccount.get(PAYMENT_DESTINATION)?.worst).toBe("+1 XLM");
    // The hash shown is the fee bump envelope's, not the inner transaction's.
    expect(out.view.txHash).toBe("0cbdf0dc6ac1b06c17b28690ab446b5405a077a8e4c88da4f224ff843bc505ee");
  });

  it("the unknown-network example fails loud: partial, G-NETWORK-UNKNOWN, network not covered", async () => {
    const out = await run(example("unknownNetwork").text());
    expect(out.kind).toBe("result");
    if (out.kind !== "result") return;
    expect(out.view.status).toBe("partial");
    expect(out.view.findings.map((f) => f.code)).toContain("G-NETWORK-UNKNOWN");
    expect(out.view.notChecked.map((n) => n.code)).toContain("NC-NETWORK-COVERAGE");
    expect(out.view.network).toBe("standalone");
  });

  it("an unknown network is never reported as a clean result, with or without its passphrase", async () => {
    const bare = await run(JSON.parse(example("unknownNetwork").text()).xdr as string);
    expect(bare.kind === "result" && bare.view.status).not.toBe("no_issues_found");
    const withPassphrase = await run(example("unknownNetwork").text());
    expect(withPassphrase.kind === "result" && withPassphrase.view.status).not.toBe("no_issues_found");
  });

  it("a cut-off paste is unanalyzable, never a clean result", async () => {
    const out = await run(example("truncated").text());
    expect(out.kind === "result" && out.view.status).toBe("unanalyzable");
  });

  it("the lookalike example marks the destination as a lookalike of the saved address", async () => {
    const ex = example("lookalike");
    const out = await run(ex.text(), ex.book ?? "");
    expect(out.kind).toBe("result");
    if (out.kind !== "result") return;
    expect(out.view.book?.lookalikes).toBe(1);
    const line = out.view.book?.lines.find((l) => l.address === PAYMENT_DESTINATION);
    expect(line?.statusLabel).toBe("LOOKALIKE");
    expect(line?.matchNote).toContain("first 20 and last 3 characters match");
    expect(PAYMENT_DESTINATION).not.toBe(LOOKALIKE_OF_DESTINATION);
  });

  it("a plain payment has no findings and is partial offline", async () => {
    const out = await run(example("payment").text());
    expect(out.kind === "result" && out.view.findings.length === 0 && out.view.status === "partial").toBe(true);
  });

  it("the SEP-7 example shows the link's origin domain, marked unverified", async () => {
    const out = await run(example("sep7").text());
    expect(out.kind === "result" && out.view.sep7?.originDomain).toContain("example.org");
  });
});

describe("input mistakes are failures with a message, and never shareable", () => {
  it.each(["secret", "address"])("%s", async (id) => {
    const text = example(id).text();
    const out = await run(text);
    expect(out.kind).toBe("failure");
    expect(out.shareable).toBe(false);
    expect(encodeShare(text, "input")).toBeNull();
  });

  it("a secret key is never echoed", async () => {
    const seed = example("secret").text();
    const out = await run(seed);
    expect(JSON.stringify(out)).not.toContain(seed);
  });

  it("detects a pasted 56-char S... secret key immediately with zero network calls", async () => {
    const seed = Keypair.random().secret();
    expect(seed).toMatch(/^S[A-Z2-7]{55}$/);

    const immediate = detectSecretKey(seed);
    expect(immediate).not.toBeNull();
    expect(immediate?.message).toContain("secret key (S...)");
    expect(JSON.stringify(immediate)).not.toContain(seed);

    let fetched = false;
    const out = await runPlayground(
      { text: seed, network: "input", bookText: "", now: NOW, useSnapshot: true },
      {
        config: CONFIG,
        fetch: (() => {
          fetched = true;
          return Promise.reject(new Error("should not fetch"));
        }) as unknown as typeof fetch,
      },
    );
    expect(fetched).toBe(false);
    expect(out.kind).toBe("failure");
    expect(out.shareable).toBe(false);
    if (out.kind === "failure") {
      expect(out.view.message).toContain("secret key (S...)");
    }
    expect(JSON.stringify(out)).not.toContain(seed);
  });

  it("empty input is a failure, not a result", async () => {
    expect((await run("   ")).kind).toBe("failure");
  });

  it("a malformed address book is reported, and the check still runs", async () => {
    const out = await run(example("payment").text(), "not-an-address\n");
    expect(out.kind).toBe("result");
    if (out.kind === "result") expect(out.view.bookUnavailable || out.view.book === null).toBe(true);
  });
});

describe("wording fits the page", () => {
  it.each(EXAMPLES.map((e) => [e.id, e] as const))("%s never points at the extension's Settings", async (_id, ex) => {
    const out = await run(ex.text(), ex.book ?? "");
    const text = JSON.stringify(out.view);
    expect(text).not.toMatch(/\bSettings\b|This extension/);
  });

  it("an empty address book is not reported as unreadable", async () => {
    const out = await run(example("buried").text(), "");
    expect(out.kind === "result" && out.view.bookUnavailable).toBe(false);
  });

  it("a malformed address book is still reported", async () => {
    const out = await run(example("payment").text(), "not-an-address");
    expect(out.kind === "result" && out.view.bookUnavailable).toBe(true);
  });
});

// Intel's test snapshot key (seed 0x07 x32), the same one the CLI's tests use.
const SNAPSHOT_KEY = Keypair.fromRawEd25519Seed(new Uint8Array(32).fill(7));
const hex = (bytes: Uint8Array) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
const CONFIG: PlaygroundSnapshot = {
  url: "https://snapshots.example.org/snapshot-public-latest.json",
  keyId: "playground-test",
  keyHex: hex(SNAPSHOT_KEY.rawPublicKey()),
};

function signedSnapshot(overrides: Partial<Snapshot> = {}): string {
  const s: Snapshot = {
    format_version: 1,
    network: "public",
    version: 7,
    generated_at: "2026-12-03T11:59:00Z",
    ruleset_version: "2026.12.1",
    key_id: "playground-test",
    entries: [],
    signature: "",
    ...overrides,
  };
  s.signature = btoa(String.fromCharCode(...SNAPSHOT_KEY.sign(snapshotPayload(s))));
  return JSON.stringify(s);
}

describe("signed snapshot toggle", () => {
  let calls: string[] = [];
  const serve = (body: string | (() => Promise<Response>)) =>
    ((input: RequestInfo | URL) => {
      calls.push(String(input));
      return typeof body === "string"
        ? Promise.resolve(new Response(body, { status: 200 }))
        : body();
    }) as unknown as typeof fetch;
  const withToggle = (useSnapshot: boolean, config: PlaygroundSnapshot | null, fetchImpl: typeof fetch) =>
    runPlayground(
      { text: example("payment").text(), network: "input", bookText: "", now: NOW, useSnapshot },
      { fetch: fetchImpl, config },
    );

  it("off by default: makes no request at all", async () => {
    calls = [];
    const out = await withToggle(false, CONFIG, serve(signedSnapshot()));
    expect(calls).toEqual([]);
    expect(out.kind === "result" && out.view.snapshotLabel).toBe("not provided");
  });

  it("on with a pinned key: downloads once from the configured URL and verifies it", async () => {
    calls = [];
    const out = await withToggle(true, CONFIG, serve(signedSnapshot()));
    expect(calls).toEqual([CONFIG.url]);
    expect(out.kind === "result" && out.view.snapshotLabel).toBe("verified");
  });

  it("on without a configured pin: still makes no request", async () => {
    calls = [];
    const out = await withToggle(true, null, serve(signedSnapshot()));
    expect(calls).toEqual([]);
    expect(out.kind).toBe("result");
  });

  it("a malformed pin leaves the toggle inert rather than failing the check", async () => {
    calls = [];
    const out = await withToggle(true, { ...CONFIG, keyHex: "zz".repeat(32) }, serve(signedSnapshot()));
    expect(calls).toEqual([]);
    expect(out.kind).toBe("result");
  });

  it("a failed download is partial with a fetch banner, never a clean result", async () => {
    const out = await withToggle(true, CONFIG, serve(() => Promise.resolve(new Response("nope", { status: 503 }))));
    expect(out.kind).toBe("result");
    if (out.kind !== "result") return;
    expect(out.view.banners.map((b) => b.kind)).toContain("fetch_failed");
    expect(out.view.snapshotLabel).toBe("not provided");
    expect(out.view.status).not.toBe("no_issues_found");
  });

  it("a tampered body is rejected by the pinned key", async () => {
    const tampered = signedSnapshot().replace('"version":7', '"version":8');
    const out = await withToggle(true, CONFIG, serve(tampered));
    expect(out.kind).toBe("result");
    if (out.kind !== "result") return;
    expect(out.view.banners.map((b) => b.kind)).toContain("snapshot_rejected");
    expect(out.view.snapshotLabel).not.toBe("verified");
  });
});

describe("snapshot UI states (off, verified, stale, error)", () => {
  const ENTRIES = ["00000000000000000000000000000001", "00000000000000000000000000000002", "ffffffffffffffffffffffffffffffff"];
  let calls: string[] = [];
  const serve = (body: string | (() => Promise<Response>)) =>
    ((input: RequestInfo | URL) => {
      calls.push(String(input));
      return typeof body === "string" ? Promise.resolve(new Response(body, { status: 200 })) : body();
    }) as unknown as typeof fetch;
  const check = (useSnapshot: boolean, config: PlaygroundSnapshot | null, fetchImpl: typeof fetch) =>
    runPlayground({ text: example("payment").text(), network: "input", bookText: "", now: NOW, useSnapshot }, { fetch: fetchImpl, config });
  const stateOf = async (useSnapshot: boolean, config: PlaygroundSnapshot | null, fetchImpl: typeof fetch): Promise<SnapshotUi> => {
    const out = await check(useSnapshot, config, fetchImpl);
    if (out.kind !== "result") throw new Error("expected a result");
    return out.snapshot;
  };

  it("ships unconfigured, so the real page can only ever be off", async () => {
    expect(PLAYGROUND_SNAPSHOT).toBeNull();
    expect(isConfigured(PLAYGROUND_SNAPSHOT)).toBe(false);
    // The default deps (no config override) with the toggle on: still no request, still off.
    const realFetch = globalThis.fetch;
    let touched = 0;
    globalThis.fetch = (() => {
      touched++;
      return Promise.reject(new Error("no network"));
    }) as typeof fetch;
    try {
      const out = await runPlayground({ text: example("payment").text(), network: "input", bookText: "", now: NOW, useSnapshot: true });
      expect(touched).toBe(0);
      expect(out.kind === "result" && out.snapshot).toEqual({ state: "off" });
    } finally {
      globalThis.fetch = realFetch;
    }
  });

  it("off: the toggle is off, nothing is requested, and the line says nothing was looked up", async () => {
    calls = [];
    const state = await stateOf(false, CONFIG, serve(signedSnapshot()));
    expect(calls).toEqual([]);
    expect(state).toEqual({ state: "off" });
    expect(describeSnapshot(state)).toBe(P.snapshotState.off);
    expect(describeSnapshot(state)).toContain("not looked up");
  });

  it("off: a toggle with no usable pin is also off", async () => {
    calls = [];
    expect(await stateOf(true, null, serve(signedSnapshot()))).toEqual({ state: "off" });
    expect(await stateOf(true, { ...CONFIG, keyHex: "zz".repeat(32) }, serve(signedSnapshot()))).toEqual({ state: "off" });
    expect(calls).toEqual([]);
  });

  it("verified: carries the entry count and the generation time from the verified file", async () => {
    calls = [];
    const state = await stateOf(true, CONFIG, serve(signedSnapshot({ entries: ENTRIES, generated_at: "2026-12-03T11:58:30Z" })));
    expect(calls).toEqual([CONFIG.url]);
    expect(state).toEqual({ state: "verified", entries: 3, generatedAt: "2026-12-03T11:58:30Z" });
    const line = describeSnapshot(state);
    expect(line).toContain("3 entries");
    expect(line).toContain("2026-12-03T11:58:30Z");
    expect(line).not.toContain("{");
  });

  it("verified: an empty snapshot is verified with a count of zero, not an error", async () => {
    const state = await stateOf(true, CONFIG, serve(signedSnapshot({ entries: [] })));
    expect(state).toEqual({ state: "verified", entries: 0, generatedAt: "2026-12-03T11:59:00Z" });
    expect(describeSnapshot(state)).toContain("0 entries");
  });

  it("stale: a validly signed file older than the maximum age is stale, not verified", async () => {
    const state = await stateOf(true, CONFIG, serve(signedSnapshot({ generated_at: "2026-12-03T11:00:00Z" })));
    expect(state).toEqual({ state: "stale" });
    expect(describeSnapshot(state)).toBe(P.snapshotState.stale);
  });

  it("error: a failed download", async () => {
    const state = await stateOf(true, CONFIG, serve(() => Promise.resolve(new Response("nope", { status: 503 }))));
    expect(state).toEqual({ state: "error", reason: "download" });
    expect(describeSnapshot(state)).toBe(P.snapshotState.error.download);
  });

  it("error: a download that throws", async () => {
    const state = await stateOf(true, CONFIG, serve(() => Promise.reject(new TypeError("network down"))));
    expect(state.state).toBe("error");
  });

  it("error: a tampered file and an unknown key fail verification", async () => {
    const tampered = signedSnapshot().replace('"version":7', '"version":8');
    expect(await stateOf(true, CONFIG, serve(tampered))).toEqual({ state: "error", reason: "verification" });
    const unknownKey = signedSnapshot({ key_id: "someone-else" });
    expect(await stateOf(true, CONFIG, serve(unknownKey))).toEqual({ state: "error", reason: "verification" });
    expect(describeSnapshot({ state: "error", reason: "verification" })).toBe(P.snapshotState.error.verification);
  });

  it("error: a file that is not a snapshot at all", async () => {
    expect((await stateOf(true, CONFIG, serve("{}"))).state).toBe("error");
    expect((await stateOf(true, CONFIG, serve("not json"))).state).toBe("error");
  });

  it("an error or stale state is never reported alongside a clean status", async () => {
    for (const body of [signedSnapshot({ generated_at: "2026-12-03T11:00:00Z" }), signedSnapshot().replace('"version":7', '"version":8')]) {
      const out = await check(true, CONFIG, serve(body));
      expect(out.kind === "result" && out.view.status).not.toBe("no_issues_found");
    }
  });

  it("unavailable: a view with no banner and no verified label never reads as verified", async () => {
    const out = await check(false, CONFIG, serve(signedSnapshot()));
    if (out.kind !== "result") throw new Error("expected a result");
    const base = out.view;
    expect(snapshotUi({ ...base, banners: [], snapshotLabel: "not provided" }, null)).toEqual({ state: "error", reason: "unavailable" });
    expect(snapshotUi({ ...base, banners: [], snapshotLabel: "verified" }, null)).toEqual({ state: "error", reason: "unavailable" });
    expect(snapshotUi({ ...base, banners: [], snapshotLabel: "verified" }, '{"entries":"x","generated_at":"2026-12-03T11:59:00Z"}')).toEqual({ state: "error", reason: "unavailable" });
    expect(snapshotUi({ ...base, banners: [], snapshotLabel: "verified" }, '{"entries":[],"generated_at":"<script>"}')).toEqual({ state: "error", reason: "unavailable" });
    const banner = (kind: (typeof base.banners)[number]["kind"]) => ({ ...base, banners: [{ kind, title: "t", detail: "d" }] });
    expect(snapshotUi(banner("snapshot_missing"), null)).toEqual({ state: "error", reason: "unavailable" });
    expect(snapshotUi(banner("offline"), null)).toEqual({ state: "error", reason: "download" });
    expect(snapshotUi(banner("permission"), null)).toEqual({ state: "error", reason: "download" });
  });

  it("every state has a line, and none of them says the word safe", () => {
    const all: SnapshotUi[] = [
      { state: "off" },
      { state: "verified", entries: 12, generatedAt: "2026-12-03T11:59:00Z" },
      { state: "stale" },
      { state: "error", reason: "download" },
      { state: "error", reason: "verification" },
      { state: "error", reason: "unavailable" },
    ];
    const lines = all.map(describeSnapshot);
    expect(new Set(lines).size).toBe(all.length);
    for (const line of lines) expect(line).not.toMatch(/\bsafe(ly|ty)?\b/i);
  });
});

describe("share links", () => {
  it("round-trips an envelope and a network", () => {
    const text = example("payment").text();
    const hash = encodeShare(text, "testnet");
    expect(hash).not.toBeNull();
    expect(decodeShare(hash ?? "")).toEqual({ text, network: "testnet" });
  });

  it("round-trips a SEP-7 link", () => {
    const text = example("sep7").text();
    expect(decodeShare(encodeShare(text, "input") ?? "")?.text).toBe(text);
  });

  it("refuses to decode a secret key, garbage, or an unknown network", () => {
    const seed = example("secret").text();
    expect(decodeShare(`#tx=${encodeURIComponent(seed)}`)).toBeNull();
    expect(decodeShare("#tx=%%%")).toBeNull();
    expect(decodeShare("#nothing")).toBeNull();
    expect(decodeShare("")).toBeNull();
    const text = example("payment").text();
    expect(decodeShare(`#tx=${encodeURIComponent(text)}&network=mainnet-ish`)?.network).toBe("input");
  });
});

type ResultOutcome = Extract<PlaygroundOutcome, { kind: "result" }>;

async function runResult(text: string, bookText = ""): Promise<ResultOutcome> {
  const out = await run(text, bookText);
  if (out.kind !== "result") throw new Error("expected a result");
  return out;
}

function nonNull<T>(value: T | null): T {
  if (value === null) throw new Error("expected a value");
  return value;
}

describe("raw technical details panel", () => {
  it("a plain payment exposes its hash, sequence, fee and single operation", async () => {
    const out = await runResult(example("payment").text());
    const d = nonNull(out.rawDetails);
    expect(nonNull(d.txHash)).toMatch(/^[0-9a-f]{64}$/);
    expect(d.txHash).toBe(out.view.txHash);
    expect(nonNull(d.sequence)).toMatch(/^\d+$/);
    expect(typeof d.feeStroops).toBe("bigint");
    expect(d.feeStroops !== null && d.feeStroops > 0n).toBe(true);
    expect(nonNull(d.feeDisplay)).toContain("stroops");
    expect(d.opCount).toBe(1);
    expect(d.opCount).toBe(out.view.operations);
    expect(d.envelope).toBe("tx");
    expect(d.envelopeLabel).toBe("Transaction v1");
  });

  it("a 50-operation transaction counts every operation and still has a hash", async () => {
    const out = await runResult(example("buried").text());
    expect(nonNull(out.rawDetails).opCount).toBe(50);
    expect(nonNull(out.rawDetails).txHash).toMatch(/^[0-9a-f]{64}$/);
  });

  it("a fee bump shows the outer and inner fees as exact integer stroops", async () => {
    const innerSource = Keypair.random();
    const feePayer = Keypair.random();
    const inner = new TransactionBuilder(new Account(innerSource.publicKey(), "123456789"), {
      fee: "500",
      networkPassphrase: Networks.PUBLIC,
    })
      .addOperation(Operation.payment({ destination: Keypair.random().publicKey(), asset: Asset.native(), amount: "1" }))
      .setTimeout(0)
      .build();
    inner.sign(innerSource);
    const feeBump = TransactionBuilder.buildFeeBumpTransaction(feePayer, "500", inner, Networks.PUBLIC);
    feeBump.sign(feePayer);

    const out = await runResult(feeBump.toXDR());
    const d = nonNull(out.rawDetails);
    expect(d.envelope).toBe("fee_bump");
    expect(d.envelopeLabel).toBe("Fee bump");
    expect(nonNull(d.txHash)).toMatch(/^[0-9a-f]{64}$/);
    expect(nonNull(d.innerTxHash)).toMatch(/^[0-9a-f]{64}$/);
    expect(d.innerTxHash).not.toBe(d.txHash);
    expect(typeof d.feeStroops).toBe("bigint");
    expect(typeof d.innerFeeStroops).toBe("bigint");
    expect(d.feeStroops).toBe(BigInt(feeBump.fee));
    expect(d.innerFeeStroops).toBe(BigInt(inner.fee));
    expect(d.feeDisplay).toBe(`${feeBump.fee} stroops (inner ${inner.fee} stroops)`);
    expect(nonNull(d.feeDisplay)).not.toContain(".");
    expect(d.opCount).toBe(1);
  });

  it("a truncated envelope is unanalyzable with no technical fields", async () => {
    const out = await runResult(example("truncated").text());
    expect(out.view.status).toBe("unanalyzable");
    expect(out.view.statusLabel).toBe("Unanalyzable");
    expect(out.view.status).not.toBe("no_issues_found");
    expect(`${out.view.statusLabel} ${out.view.statusNote}`).not.toMatch(/\bsafe\b/i);
    const d = nonNull(out.rawDetails);
    expect(d.txHash).toBeNull();
    expect(d.innerTxHash).toBeNull();
    expect(d.sequence).toBeNull();
    expect(d.feeStroops).toBeNull();
    expect(d.innerFeeStroops).toBeNull();
    expect(d.feeDisplay).toBeNull();
    expect(d.opCount).toBe(0);
    expect(d.envelope).toBeNull();
    expect(d.envelopeLabel).toBeNull();
  });

  it("a failed decode falls back to the result view's hash and operation count", async () => {
    const out = await runResult(example("payment").text());
    const fallback = nonNull(buildTechnicalDetails(null, out.view));
    expect(fallback.txHash).toBe(out.view.txHash);
    expect(fallback.opCount).toBe(out.view.operations);
    expect(fallback.innerTxHash).toBeNull();
    expect(fallback.sequence).toBeNull();
    expect(fallback.feeStroops).toBeNull();
    expect(fallback.innerFeeStroops).toBeNull();
    expect(fallback.feeDisplay).toBeNull();
    expect(fallback.envelope).toBeNull();
    expect(fallback.envelopeLabel).toBeNull();
  });

  it.each(EXAMPLES.map((e) => [e.id, e] as const))("%s yields a total, well-typed technical view", async (_id, ex) => {
    const out = await run(ex.text(), ex.book ?? "");
    if (out.kind !== "result") return;
    const d = nonNull(out.rawDetails);
    if (d.txHash !== null) expect(d.txHash).toMatch(/^[0-9a-f]{64}$/);
    if (d.innerTxHash !== null) expect(d.innerTxHash).toMatch(/^[0-9a-f]{64}$/);
    if (d.sequence !== null) expect(d.sequence).toMatch(/^\d+$/);
    expect(Number.isInteger(d.opCount)).toBe(true);
    expect(d.opCount).toBeGreaterThanOrEqual(0);
    if (d.feeStroops !== null) expect(typeof d.feeStroops).toBe("bigint");
    if (d.innerFeeStroops !== null) expect(typeof d.innerFeeStroops).toBe("bigint");
    expect(d.feeDisplay === null).toBe(d.feeStroops === null);
    expect(d.envelopeLabel === null).toBe(d.envelope === null);
  });

  it("the page builds a semantic <details>/<summary> panel from the catalog's words", () => {
    const page = readFileSync(new URL("../src/page.ts", import.meta.url), "utf8");
    expect(page).toContain('node("details"');
    expect(page).toContain('node("summary", P.technicalDetails.summary)');
    expect(page).toContain("P.technicalDetails.txHash");
    expect(page).toContain("P.technicalDetails.innerTxHash");
    expect(page).toContain("P.technicalDetails.sequence");
    expect(page).toContain("P.technicalDetails.fee");
    expect(page).toContain("P.technicalDetails.opCount");
    expect(page).toContain("P.technicalDetails.envelope");
    expect(page).toContain("buildTechnicalDetailsElement(outcome.rawDetails)");
    expect(page).toContain('querySelector(".attribution")');
    expect(page).not.toMatch(/innerHTML|outerHTML|insertAdjacentHTML/);
  });
});
describe("status announcements (#234)", () => {
  it.each(EXAMPLES.map((e) => [e.id, e] as const))("%s announces one short sentence per check", async (_id, ex) => {
    const out = await run(ex.text(), ex.book ?? "");

    expect(out.announcement.length).toBeGreaterThan(0);
    expect(out.announcement.length).toBeLessThan(160);
    expect(out.announcement).not.toMatch(/\bsafe\b/i);
    expect(out.announcement).not.toMatch(/[{}]/);
  });

  it("names the status the result shows, and the counts", async () => {
    const out = await run(example("buried").text());
    if (out.kind !== "result") throw new Error("expected a result");

    expect(out.announcement).toContain(out.view.statusLabel);
    expect(out.announcement).toContain(`Findings: ${out.view.findings.length}`);
    expect(out.announcement).toContain("Operations: 50");
    expect(announceResult(out.view)).toBe(out.announcement);
  });

  it("an input that could not be checked announces that, not a status", async () => {
    const out = await run(example("address").text());

    expect(out.kind).toBe("failure");
    expect(out.announcement).toBe(P.announce.failure);
  });

  it("a refused secret key announces the same, and never repeats the key", async () => {
    const out = await run(example("secret").text());

    expect(out.kind).toBe("failure");
    expect(out.announcement).toBe(P.announce.failure);
    expect(out.announcement).not.toContain(example("secret").text());
  });
});

describe("authorization entry mode (#237)", () => {
  const choice = (passphrase: string) =>
    passphrase === "Public Global Stellar Network ; September 2015" ? "public" : passphrase === "Test SDF Network ; September 2015" ? "testnet" : "input";

  it("accepts a benign entry, found automatically, with its signer, nonce and expiry", async () => {
    const f = authEntryFixture("benign/credential_address");
    const out = await runPlayground({ text: f.xdr, network: choice(f.network_passphrase), bookText: "", now: NOW });

    expect(out.kind).toBe("result");
    if (out.kind !== "result") return;
    expect(out.view.kind).toBe("auth_entry");
    expect(out.view.status).not.toBe("unanalyzable");
    expect(out.view.status).not.toBe("no_issues_found");
    expect(out.view.findings).toEqual([]);
    expect(out.view.authEntry).toMatchObject({ credential: "sorobanCredentialsAddress", nonce: "7" });
  });

  it("gives the same result when the toggle is on", async () => {
    const f = authEntryFixture("benign/credential_address");
    const request = { text: f.xdr, network: choice(f.network_passphrase), bookText: "", now: NOW } as const;
    const auto = await runPlayground(request);
    const forced = await runPlayground({ ...request, authEntry: true });

    expect(forced.kind).toBe("result");
    if (auto.kind === "result" && forced.kind === "result") expect(forced.view).toEqual(auto.view);
  });

  it("every benign fixture is read as an entry with the toggle on, none as a transaction", async () => {
    for (const name of readdirSync(new URL("../../../fixtures/auth_entry/benign/", import.meta.url))) {
      const f = authEntryFixture(`benign/${name.replace(/\.json$/, "")}`);
      const out = await runPlayground({ text: f.xdr, network: choice(f.network_passphrase), bookText: "", now: NOW, authEntry: true });

      expect(out.kind, name).toBe("result");
      if (out.kind === "result") expect(out.view.kind, name).toBe("auth_entry");
    }
  });

  it("a truncated entry is unanalyzable, read as an entry, with the toggle on", async () => {
    const f = authEntryFixture("hostile/truncated_xdr");
    const out = await runPlayground({ text: f.xdr, network: choice(f.network_passphrase), bookText: "", now: NOW, authEntry: true });

    expect(out.kind).toBe("result");
    if (out.kind !== "result") return;
    expect(out.view.kind).toBe("auth_entry");
    expect(out.view.status).toBe("unanalyzable");
  });

  it("no hostile fixture ever comes back clean, with the toggle on or off", async () => {
    for (const name of readdirSync(new URL("../../../fixtures/auth_entry/hostile/", import.meta.url))) {
      const f = authEntryFixture(`hostile/${name.replace(/\.json$/, "")}`);
      for (const authEntry of [false, true]) {
        const out = await runPlayground({ text: f.xdr, network: choice(f.network_passphrase), bookText: "", now: NOW, authEntry });

        if (out.kind === "result") expect(["unanalyzable", "partial", "findings_present"], `${name} authEntry=${authEntry}`).toContain(out.view.status);
        else expect(out.view.message.length, name).toBeGreaterThan(0);
      }
    }
  });

  it("a transaction envelope read as an authorization entry is unanalyzable, not analysed as a transaction", async () => {
    const out = await runPlayground({ text: example("payment").text(), network: "input", bookText: "", now: NOW, authEntry: true });

    expect(out.kind).toBe("result");
    if (out.kind !== "result") return;
    expect(out.view.kind).toBe("auth_entry");
    expect(out.view.status).toBe("unanalyzable");
    expect(out.rawDetails).toBeNull();
  });

  it("the toggle does not make an empty or secret-key input pass", async () => {
    for (const text of ["", example("secret").text()]) {
      const out = await runPlayground({ text, network: "input", bookText: "", now: NOW, authEntry: true });

      expect(out.kind).toBe("failure");
    }
  });
});

interface AuthEntryFixture {
  readonly xdr: string;
  readonly network_passphrase: string;
}

function authEntryFixture(path: string): AuthEntryFixture {
  const file = new URL(`../../../fixtures/auth_entry/${path}.json`, import.meta.url);
  return JSON.parse(readFileSync(file, "utf8")) as AuthEntryFixture;
}
