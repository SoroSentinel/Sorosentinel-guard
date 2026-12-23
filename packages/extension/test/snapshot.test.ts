import { Keypair } from "@stellar/stellar-sdk";
import { DEFAULT_MAX_AGE_SECONDS, MAX_SNAPSHOT_BYTES, checkSnapshot } from "@sorosentinel/guard-core";
import { describe, expect, it } from "vitest";

import { loadSnapshot } from "../src/snapshot.ts";
import { inspect } from "../src/inspect.ts";
import { T } from "../src/strings.ts";
import { asOf, countingFetch, envelope, hangingFetch, jsonResponse, noFetch, settings, signedSnapshot } from "./helpers.ts";

/**
 * Snapshot states, both raw (loader) and as the user sees them (banners). The
 * rule under test throughout: a snapshot that was not fetched, not verifiable,
 * or too old never improves the result, and the reason is always on screen.
 */

const TX = envelope("benign", "payment_native");
const URL_ = "https://intel.example/snapshot.json";
const fresh = signedSnapshot({ generatedAt: new Date(asOf().getTime() - 60_000) });

function req(overrides: Parameters<typeof settings>[0], pins: Record<string, Uint8Array> = {}) {
  return {
    text: TX,
    settings: settings(overrides),
    pins,
    book: { ok: true as const, entries: [], duplicates: 0 },
    now: asOf(),
  };
}

describe("loadSnapshot", () => {
  it("prefers a pasted snapshot and makes no request", async () => {
    const load = await loadSnapshot(settings({ snapshotPasted: fresh.text, fetchSnapshot: true, snapshotUrl: URL_ }), {
      fetch: noFetch(),
      online: true,
      permitted: true,
    });
    expect(load.state).toBe("pasted");
    expect(load.snapshot?.source).toBe("pasted");
  });

  it("refuses a pasted snapshot over the size cap", async () => {
    const load = await loadSnapshot(settings({ snapshotPasted: "x".repeat(MAX_SNAPSHOT_BYTES + 1) }), {
      fetch: noFetch(),
      online: true,
      permitted: true,
    });
    expect(load.state).toBe("too_large");
    expect(load.snapshot).toBeNull();
  });

  it("reports no_url when nothing is configured", async () => {
    expect((await loadSnapshot(settings(), { fetch: noFetch(), online: true, permitted: true })).state).toBe("no_url");
  });

  it("reports disabled when a URL exists but fetching is off", async () => {
    const load = await loadSnapshot(settings({ snapshotUrl: URL_ }), { fetch: noFetch(), online: true, permitted: true });
    expect(load.state).toBe("disabled");
  });

  it("rejects an http URL before any request", async () => {
    const load = await loadSnapshot(settings({ snapshotUrl: "http://intel.example/s.json", fetchSnapshot: true }), {
      fetch: noFetch(),
      online: true,
      permitted: true,
    });
    expect(load.state).toBe("invalid_url");
  });

  it("does not fetch while offline", async () => {
    const load = await loadSnapshot(settings({ snapshotUrl: URL_, fetchSnapshot: true }), {
      fetch: noFetch(),
      online: false,
      permitted: true,
    });
    expect(load.state).toBe("offline");
  });

  it("does not fetch without host permission", async () => {
    const counted = countingFetch(() => jsonResponse(fresh.text));
    const load = await loadSnapshot(settings({ snapshotUrl: URL_, fetchSnapshot: true }), {
      fetch: counted.fetch,
      online: true,
      permitted: false,
    });
    expect(load.state).toBe("permission_denied");
    expect(counted.calls).toEqual([]);
  });

  it("surfaces an HTTP error with its status", async () => {
    const load = await loadSnapshot(settings({ snapshotUrl: URL_, fetchSnapshot: true }), {
      fetch: countingFetch(() => jsonResponse("nope", { status: 503 })).fetch,
      online: true,
      permitted: true,
    });
    expect(load.state).toBe("http_error");
    expect(load.detail).toBe(T.snapshotReason.http(503));
  });

  it("refuses a declared length over the cap", async () => {
    const load = await loadSnapshot(settings({ snapshotUrl: URL_, fetchSnapshot: true }), {
      fetch: countingFetch(() =>
        jsonResponse("{}", { headers: { "content-length": String(MAX_SNAPSHOT_BYTES + 1) } }),
      ).fetch,
      online: true,
      permitted: true,
    });
    expect(load.state).toBe("too_large");
  });

  it("caps a streamed body with no length header", async () => {
    const chunk = new Uint8Array(Math.ceil(MAX_SNAPSHOT_BYTES / 2) + 1).fill(120);
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(chunk);
        controller.enqueue(chunk);
        controller.close();
      },
    });
    const load = await loadSnapshot(settings({ snapshotUrl: URL_, fetchSnapshot: true }), {
      fetch: (async () => new Response(body)) as typeof fetch,
      online: true,
      permitted: true,
    });
    expect(load.state).toBe("too_large");
  });

  it("times out instead of waiting forever", async () => {
    const load = await loadSnapshot(settings({ snapshotUrl: URL_, fetchSnapshot: true }), {
      fetch: hangingFetch(),
      online: true,
      permitted: true,
      timeoutMs: 5,
    });
    expect(load.state).toBe("timeout");
  });

  it("reports a failed download as read_error", async () => {
    const load = await loadSnapshot(settings({ snapshotUrl: URL_, fetchSnapshot: true }), {
      fetch: (async () => {
        throw new TypeError("network down");
      }) as typeof fetch,
      online: true,
      permitted: true,
    });
    expect(load.state).toBe("read_error");
  });

  it("returns fetched bytes unchanged", async () => {
    const load = await loadSnapshot(settings({ snapshotUrl: URL_, fetchSnapshot: true }), {
      fetch: countingFetch(() => jsonResponse(fresh.text)).fetch,
      online: true,
      permitted: true,
    });
    expect(load.state).toBe("fetched");
    expect(load.snapshot?.text).toBe(fresh.text);
  });
});

describe("inspect: how the snapshot state reads on screen", () => {
  it("a verified snapshot shows no banner and is labelled verified", async () => {
    const outcome = await inspect(req({ snapshotPasted: fresh.text }, fresh.pins), {
      fetch: noFetch(),
      online: true,
      permitted: true,
    });
    expect(outcome.run?.result.snapshotStatus).toBe("verified");
    expect(outcome.view?.banners).toEqual([]);
  });

  it("a stale snapshot shows the protection-data-stale banner and stays partial", async () => {
    const old = signedSnapshot({ generatedAt: new Date(asOf().getTime() - 2 * 60 * 60 * 1000) });
    const outcome = await inspect(req({ snapshotPasted: old.text }, old.pins), {
      fetch: noFetch(),
      online: true,
      permitted: true,
    });
    expect(outcome.view?.banners[0]?.kind).toBe("stale");
    expect(outcome.view?.banners[0]?.title).toBe("Protection data stale");
    expect(outcome.view?.status).toBe("partial");
    expect(outcome.view?.notChecked.map((n) => n.code)).toContain("NC-COUNTERPARTY-SIGNALS");
  });

  it("a snapshot signed by an unpinned key is rejected, never trusted", async () => {
    const outcome = await inspect(req({ snapshotPasted: fresh.text }), { fetch: noFetch(), online: true, permitted: true });
    expect(outcome.run?.result.snapshotStatus).toBe("unknown_key");
    expect(outcome.view?.banners[0]?.kind).toBe("snapshot_rejected");
    expect(outcome.view?.status).toBe("partial");
  });

  it("denied host permission falls back to paste mode and says so", async () => {
    const counted = countingFetch(() => jsonResponse(fresh.text));
    const outcome = await inspect(req({ snapshotUrl: URL_, fetchSnapshot: true }), {
      fetch: counted.fetch,
      online: true,
      permitted: false,
    });
    expect(counted.calls).toEqual([]);
    expect(outcome.view?.banners[0]?.kind).toBe("permission");
    expect(outcome.view?.banners[0]?.detail).toContain("Paste the snapshot JSON");
    expect(outcome.view?.status).toBe("partial");
  });

  it("offline analyzes the envelope alone, partial, and names what was not checked", async () => {
    const outcome = await inspect(req({ snapshotUrl: URL_, fetchSnapshot: true }), {
      fetch: noFetch(),
      online: false,
      permitted: true,
    });
    expect(outcome.view?.banners[0]?.kind).toBe("offline");
    expect(outcome.view?.status).toBe("partial");
    expect(outcome.view?.notChecked.map((n) => n.code)).toContain("NC-COUNTERPARTY-SIGNALS");
    expect(outcome.view?.notChecked[0]?.hint).toBe(T.notCheckedHint["NC-COUNTERPARTY-SIGNALS"]);
  });

  it("a failed fetch is not a clean result", async () => {
    const outcome = await inspect(req({ snapshotUrl: URL_, fetchSnapshot: true }), {
      fetch: (async () => {
        throw new TypeError("offline");
      }) as typeof fetch,
      online: true,
      permitted: true,
    });
    expect(outcome.view?.banners[0]?.kind).toBe("fetch_failed");
    expect(outcome.view?.status).toBe("partial");
  });
});

describe("the extension enforces the same pin, maxAge and network rules as core", () => {
  const deps = { fetch: noFetch(), online: true, permitted: true };
  const asOfNow = asOf();

  /** Runs the snapshot through the extension and through core directly. */
  async function both(text: string, pins: Record<string, Uint8Array>) {
    const outcome = await inspect(req({ snapshotPasted: text }, pins), deps);
    const core = checkSnapshot(JSON.parse(text) as unknown, {
      network: "public",
      asOf: asOfNow,
      pinnedKeys: pins,
      maxAgeSeconds: DEFAULT_MAX_AGE_SECONDS,
    });
    return { outcome, core };
  }

  function expectRejected(outcome: Awaited<ReturnType<typeof inspect>>) {
    // Whatever the reason, a rejected snapshot is partial, says so on screen,
    // and can never read as a clean result (AGENTS.md invariants 2 and 9).
    expect(outcome.view?.status).toBe("partial");
    expect(outcome.view?.status).not.toBe("no_issues_found");
    expect(outcome.view?.banners.length).toBeGreaterThan(0);
  }

  it("accepts a snapshot exactly at the maxAge limit and rejects one second past it", async () => {
    const atLimit = signedSnapshot({ generatedAt: new Date(asOfNow.getTime() - DEFAULT_MAX_AGE_SECONDS * 1000) });
    const a = await both(atLimit.text, atLimit.pins);
    expect(a.outcome.run?.result.snapshotStatus).toBe("verified");
    expect(a.core.ok).toBe(true);

    const pastLimit = signedSnapshot({ generatedAt: new Date(asOfNow.getTime() - (DEFAULT_MAX_AGE_SECONDS + 1) * 1000) });
    const b = await both(pastLimit.text, pastLimit.pins);
    expect(b.outcome.run?.result.snapshotStatus).toBe("stale");
    expect(b.core).toEqual({ ok: false, reason: "stale" });
    expectRejected(b.outcome);
  });

  it("rejects a snapshot whose body was changed after it was signed", async () => {
    const good = signedSnapshot({ generatedAt: new Date(asOfNow.getTime() - 60_000) });
    const tampered = JSON.stringify({ ...(JSON.parse(good.text) as object), ruleset_version: "2026.10.2" });
    const { outcome, core } = await both(tampered, good.pins);
    expect(outcome.run?.result.snapshotStatus).toBe("bad_signature");
    expect(core).toEqual({ ok: false, reason: "bad_signature" });
    expect(outcome.view?.banners[0]?.kind).toBe("snapshot_rejected");
    expectRejected(outcome);
  });

  it("rejects a snapshot signed by another key under a pinned key id", async () => {
    const good = signedSnapshot({ generatedAt: new Date(asOfNow.getTime() - 60_000) });
    const impostor = Keypair.fromRawEd25519Seed(new Uint8Array(32).fill(9));
    const pins = { "test-key-1": Uint8Array.from(impostor.rawPublicKey()) };
    const { outcome, core } = await both(good.text, pins);
    expect(outcome.run?.result.snapshotStatus).toBe("bad_signature");
    expect(core).toEqual({ ok: false, reason: "bad_signature" });
    expectRejected(outcome);
  });

  it("rejects a snapshot for the wrong network even when its signature is valid", async () => {
    const testnet = signedSnapshot({ generatedAt: new Date(asOfNow.getTime() - 60_000), network: "testnet" });
    const { outcome, core } = await both(testnet.text, testnet.pins);
    expect(outcome.run?.result.snapshotStatus).toBe("network_mismatch");
    expect(core).toEqual({ ok: false, reason: "network_mismatch" });
    expectRejected(outcome);
  });

  it("rejects a snapshot dated in the future", async () => {
    const future = signedSnapshot({ generatedAt: new Date(asOfNow.getTime() + 60 * 60 * 1000) });
    const { outcome, core } = await both(future.text, future.pins);
    expect(outcome.run?.result.snapshotStatus).toBe("from_future");
    expect(core).toEqual({ ok: false, reason: "from_future" });
    expectRejected(outcome);
  });

  it("rejects malformed snapshot text rather than guessing", async () => {
    for (const text of ["{", "[]", "null", JSON.stringify({ format_version: 1 })]) {
      const outcome = await inspect(req({ snapshotPasted: text }, fresh.pins), deps);
      expect(outcome.run?.result.snapshotStatus).toBe("malformed");
      expectRejected(outcome);
    }
  });

  it("refuses an oversized payload before verifying it, and says so", async () => {
    // Pasted: one byte over the cap never reaches signature verification.
    const pastedOutcome = await inspect(req({ snapshotPasted: "x".repeat(MAX_SNAPSHOT_BYTES + 1) }, fresh.pins), deps);
    expect(pastedOutcome.run?.result.snapshotStatus).not.toBe("verified");
    expectRejected(pastedOutcome);

    // Fetched with a declared length over the cap: refused from the header alone.
    const hugeDeclared = (async () =>
      new Response("{}", { headers: { "content-length": String(MAX_SNAPSHOT_BYTES + 1) } })) as typeof fetch;
    const fetched = await inspect(req({ snapshotUrl: URL_, fetchSnapshot: true }, fresh.pins), {
      fetch: hugeDeclared,
      online: true,
      permitted: true,
    });
    expect(fetched.run?.result.snapshotStatus).not.toBe("verified");
    expectRejected(fetched);
    expect(fetched.view?.banners[0]?.kind).toBe("fetch_failed");
  });

  it("a snapshot at the size limit is not refused for its size", async () => {
    const load = await loadSnapshot(settings({ snapshotPasted: "x".repeat(MAX_SNAPSHOT_BYTES) }), deps);
    expect(load.state).toBe("pasted");
  });

  it("a snapshot signed by a key with no pin is rejected as unknown_key in both", async () => {
    const { outcome, core } = await both(fresh.text, {});
    expect(outcome.run?.result.snapshotStatus).toBe("unknown_key");
    expect(core).toEqual({ ok: false, reason: "unknown_key" });
    expectRejected(outcome);
  });
});
