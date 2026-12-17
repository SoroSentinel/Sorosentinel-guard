import { MAX_SNAPSHOT_BYTES } from "@sorosentinel/guard-core";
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
