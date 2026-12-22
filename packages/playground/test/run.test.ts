import { readFileSync, readdirSync } from "node:fs";

import { Keypair } from "@stellar/stellar-sdk/base";
import { snapshotPayload, type Snapshot } from "@sorosentinel/guard-core";
import { describe, expect, it } from "vitest";

import { EXAMPLES, LOOKALIKE_OF_DESTINATION, PAYMENT_DESTINATION, exampleById } from "../src/examples.ts";
import { announceResult, decodeShare, detectSecretKey, encodeShare, runPlayground } from "../src/run.ts";
import { P } from "../src/strings.ts";
import type { PlaygroundSnapshot } from "../src/snapshot-config.ts";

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

describe("raw technical details (#236)", () => {
  const HEX64 = /^[0-9a-f]{64}$/;
  const valueOf = (rows: readonly { label: string; value: string }[], label: string) => rows.find((r) => r.label === label)?.value;

  async function details(id: string) {
    const out = await run(example(id).text());
    if (out.kind !== "result" || out.technical === null) throw new Error(`no technical details for ${id}`);
    return { view: out.view, technical: out.technical };
  }

  it("always lists the transaction hash and the operation count", async () => {
    const { view, technical } = await details("payment");

    expect(valueOf(technical.rows, P.technicalDetails.txHash)).toBe(view.txHash);
    expect(valueOf(technical.rows, P.technicalDetails.txHash)).toMatch(HEX64);
    expect(valueOf(technical.rows, P.technicalDetails.operations)).toBe("1");
    expect(technical.summary).toBe(P.technicalDetails.summary);
  });

  it("counts every operation, including the 50th that the summary is about", async () => {
    const { technical } = await details("buried");

    expect(valueOf(technical.rows, P.technicalDetails.operations)).toBe("50");
  });

  it("shows the sequence number and the fee as integers, the fee in stroops", async () => {
    const { technical } = await details("payment");

    expect(valueOf(technical.rows, P.technicalDetails.sequence)).toMatch(/^\d+$/);
    expect(valueOf(technical.rows, P.technicalDetails.fee)).toMatch(new RegExp(`^\\d+ ${P.technicalDetails.stroops}$`));
  });

  it("a fee bump shows the outer hash, the inner hash, and both fees", async () => {
    const { view, technical } = await details("feeBump");
    const inner = valueOf(technical.rows, P.technicalDetails.innerTxHash);

    expect(valueOf(technical.rows, P.technicalDetails.txHash)).toBe(view.txHash);
    expect(inner).toMatch(HEX64);
    expect(inner).not.toBe(view.txHash);
    expect(valueOf(technical.rows, P.technicalDetails.envelope)).toBe(P.technicalDetails.envelopeTypes.fee_bump);
    expect(valueOf(technical.rows, P.technicalDetails.outerFee)).toMatch(/ stroops$/);
    expect(valueOf(technical.rows, P.technicalDetails.innerFee)).toMatch(/ stroops$/);
    expect(valueOf(technical.rows, P.technicalDetails.fee)).toBeUndefined();
  });

  it("an input that did not decode says so instead of showing zero", async () => {
    const { technical } = await details("truncated");

    for (const label of [P.technicalDetails.txHash, P.technicalDetails.sequence, P.technicalDetails.fee, P.technicalDetails.operations]) {
      expect(valueOf(technical.rows, label), label).toBe(P.technicalDetails.notAvailable);
    }
  });

  it("is absent for an authorization entry, which has no hash, sequence, fee or operations", async () => {
    const out = await run(authEntryFixture("benign/credential_address").xdr);

    expect(out.kind).toBe("result");
    if (out.kind === "result") expect(out.technical).toBeNull();
  });

  it("holds no control or bidirectional characters, whatever the input", async () => {
    for (const ex of EXAMPLES) {
      const out = await run(ex.text(), ex.book ?? "");
      if (out.kind !== "result" || out.technical === null) continue;
      for (const row of out.technical.rows) expect(`${row.label}${row.value}`, `${ex.id}: ${row.label}`).not.toMatch(/[\u0000-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069]/);
    }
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
    expect(out.technical).toBeNull();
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
