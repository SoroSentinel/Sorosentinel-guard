import { Keypair } from "@stellar/stellar-sdk/base";
import { MAX_SNAPSHOT_BYTES, snapshotPayload, type Snapshot } from "@sorosentinel/guard-core";
import { describe, expect, it } from "vitest";

import { EXIT } from "../src/main.ts";
import { fetchSnapshot, snapshotUrl } from "../src/snapshot.ts";
import { AS_OF, fixture, run } from "./helpers.ts";

// Intel's test snapshot key (seed 0x07 x32), the same one core's tests use.
const key = Keypair.fromRawEd25519Seed(new Uint8Array(32).fill(7));
const hex = (bytes: Uint8Array) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
const PIN = `test-key-1=${hex(key.rawPublicKey())}`;

function signedSnapshot(overrides: Partial<Snapshot> = {}): Snapshot {
  const s: Snapshot = {
    format_version: 1,
    network: "public",
    version: 3,
    generated_at: "2026-10-27T00:00:30Z",
    ruleset_version: "2026.10.1",
    key_id: "test-key-1",
    entries: [],
    signature: "",
    ...overrides,
  };
  s.signature = btoa(String.fromCharCode(...key.sign(snapshotPayload(s))));
  return s;
}

const json = (s: Snapshot): Response => new Response(JSON.stringify(s), { status: 200 });

function fakeFetch(impl: (url: string) => Promise<Response>): typeof fetch {
  return impl as unknown as typeof fetch;
}

describe("fetchSnapshot", () => {
  it("returns the body and origin, following https", async () => {
    const r = await fetchSnapshot("https://example.com/s.json", fakeFetch(async () => json(signedSnapshot())), 1_000);
    expect(r).toMatchObject({ ok: true, url: "https://example.com" });
    if (r.ok) expect(JSON.parse(r.data).key_id).toBe("test-key-1");
  });

  it("refuses a non-https URL before any request", async () => {
    let called = false;
    const r = await fetchSnapshot("http://example.com/s.json", fakeFetch(async () => {
      called = true;
      return json(signedSnapshot());
    }), 1_000);
    expect(r).toEqual({ ok: false, reason: "insecure" });
    expect(called).toBe(false);
  });

  it("allows http only on loopback, like every other endpoint", async () => {
    const r = await fetchSnapshot("http://localhost:8000/s.json", fakeFetch(async () => json(signedSnapshot())), 1_000);
    expect(r.ok).toBe(true);
  });

  it("rejects a redirect that lands on http", async () => {
    const res = json(signedSnapshot());
    Object.defineProperty(res, "url", { value: "http://mirror.example/s.json" });
    const r = await fetchSnapshot("https://example.com/s.json", fakeFetch(async () => res), 1_000);
    expect(r).toEqual({ ok: false, reason: "insecure" });
  });

  it("reports the status of a non-2xx answer", async () => {
    const r = await fetchSnapshot("https://example.com/s.json", fakeFetch(async () => new Response("nope", { status: 404 })), 1_000);
    expect(r).toEqual({ ok: false, reason: "http", detail: "404" });
  });

  it("refuses an oversized body by its declared length", async () => {
    const r = await fetchSnapshot(
      "https://example.com/s.json",
      fakeFetch(async () => new Response("{}", { status: 200, headers: { "content-length": String(MAX_SNAPSHOT_BYTES + 1) } })),
      1_000,
    );
    expect(r).toEqual({ ok: false, reason: "too_large" });
  });

  it("stops reading a body that passes the cap even when no length was declared", async () => {
    const chunk = new Uint8Array(1024 * 1024);
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        controller.enqueue(chunk);
      },
    });
    const r = await fetchSnapshot("https://example.com/s.json", fakeFetch(async () => new Response(stream)), 1_000);
    expect(r).toEqual({ ok: false, reason: "too_large" });
  });

  it("rejects a body that is not UTF-8", async () => {
    const r = await fetchSnapshot(
      "https://example.com/s.json",
      fakeFetch(async () => new Response(new Uint8Array([0xff, 0xfe, 0xfd]))),
      1_000,
    );
    expect(r).toEqual({ ok: false, reason: "decoding" });
  });

  it("times out instead of waiting forever", async () => {
    const r = await fetchSnapshot(
      "https://example.com/s.json",
      fakeFetch(() => new Promise<Response>(() => undefined)),
      20,
    );
    expect(r).toEqual({ ok: false, reason: "timeout" });
  });

  it("builds the published URL per network", () => {
    expect(snapshotUrl("public")).toBe(
      "https://github.com/SoroSentinel/Sorosentinel-intel/releases/download/snapshot/snapshot-public-latest.json",
    );
    expect(snapshotUrl("testnet")).toContain("snapshot-testnet-latest.json");
  });
});

describe("snapshot fetch", () => {
  it("verifies against the pinned key before saving", async () => {
    const writes: [string, string][] = [];
    const r = await run(["snapshot", "fetch", "--pin", PIN, "--json"], {
      fetch: async () => json(signedSnapshot()),
      writeFile: (path, text) => {
        writes.push([path, text]);
        return true;
      },
    });
    expect(r.code).toBe(EXIT.noIssues);
    const doc = JSON.parse(r.out) as { version: number; key_id: string; entries: number; path: string };
    expect(doc).toMatchObject({ version: 3, key_id: "test-key-1", entries: 0, path: "snapshot-public-latest.json" });
    expect(writes.map(([p]) => p)).toEqual(["snapshot-public-latest.json"]);
  });

  it("prints to stdout with --out -", async () => {
    const r = await run(["snapshot", "fetch", "--pin", PIN, "--out", "-"], { fetch: async () => json(signedSnapshot()) });
    expect(r.code).toBe(EXIT.noIssues);
    expect(JSON.parse(r.out).version).toBe(3);
  });

  it("refuses without a pinned key", async () => {
    const r = await run(["snapshot", "fetch"], {});
    expect(r.code).toBe(EXIT.usage);
    expect(r.err).toContain("Pinning a key is required");
  });

  it("refuses a snapshot signed by an unpinned key, without saving it", async () => {
    let wrote = false;
    const r = await run(["snapshot", "fetch", "--pin", `other=${"a".repeat(64)}`], {
      fetch: async () => json(signedSnapshot()),
      writeFile: () => {
        wrote = true;
        return true;
      },
    });
    expect(r.code).toBe(EXIT.config);
    expect(r.err).toContain("not used");
    expect(wrote).toBe(false);
  });

  it("refuses a stale snapshot", async () => {
    const r = await run(["snapshot", "fetch", "--pin", PIN], { fetch: async () => json(signedSnapshot({ generated_at: "2026-10-26T00:00:00Z" })) });
    expect(r.code).toBe(EXIT.config);
    expect(r.err).toContain("older than the maximum age");
  });

  it("refuses a version below --min-version", async () => {
    const r = await run(["snapshot", "fetch", "--pin", PIN, "--min-version", "5"], { fetch: async () => json(signedSnapshot()) });
    expect(r.code).toBe(EXIT.config);
    expect(r.err).toContain("lower than --min-version");
  });

  it("reports an unreachable publisher as a configuration error", async () => {
    const r = await run(["snapshot", "fetch", "--pin", PIN], {
      fetch: async () => new Response("gone", { status: 503 }),
    });
    expect(r.code).toBe(EXIT.config);
    expect(r.err).toContain("server answered 503");
  });

  it("says that a snapshot exists only for public and testnet", async () => {
    const r = await run(["snapshot", "fetch", "--pin", PIN, "-n", "futurenet"], {});
    expect(r.code).toBe(EXIT.config);
    expect(r.err).toContain("public and testnet only");
  });

  it("reports a write failure instead of claiming success", async () => {
    const r = await run(["snapshot", "fetch", "--pin", PIN], {
      fetch: async () => json(signedSnapshot()),
      writeFile: () => false,
    });
    expect(r.code).toBe(EXIT.config);
    expect(r.err).toContain("Cannot read snapshot-public-latest.json");
  });

  it("rejects an unknown subcommand", async () => {
    const r = await run(["snapshot", "pull"], {});
    expect(r.code).toBe(EXIT.usage);
    expect(r.err).toContain('Unknown "snapshot" subcommand');
  });
});

describe("check --snapshot-url", () => {
  const payment = fixture("tx/benign", "payment_native");
  const pinned = ["--snapshot-url", "https://example.com/s.json", "--pin", PIN];

  it("downloads, verifies and uses the snapshot", async () => {
    const r = await run(["check", "--json", "--as-of", AS_OF, payment.xdr, ...pinned], {
      fetch: async () => json(signedSnapshot()),
    });
    const doc = JSON.parse(r.out) as { result: { snapshotStatus: string; snapshotVersion?: number } };
    expect(doc.result.snapshotStatus).toBe("verified");
    expect(doc.result.snapshotVersion).toBe(3);
  });

  it("carries a rejected snapshot into the result as the stale client state", async () => {
    const r = await run(["check", "--json", "--as-of", AS_OF, payment.xdr, ...pinned], {
      fetch: async () => json(signedSnapshot({ generated_at: "2026-10-26T00:00:00Z" })),
    });
    expect(r.code).toBe(EXIT.partial);
    const doc = JSON.parse(r.out) as { result: { snapshotStatus: string } };
    expect(doc.result.snapshotStatus).toBe("stale");
  });

  it("stops with a configuration error when the download fails", async () => {
    const r = await run(["check", "--as-of", AS_OF, payment.xdr, ...pinned], { fetch: async () => new Response("", { status: 500 }) });
    expect(r.code).toBe(EXIT.config);
    expect(r.err).toContain("Could not download the signed snapshot");
  });

  it("needs a pinned key and refuses to pair with --snapshot", async () => {
    expect((await run(["check", payment.xdr, "--snapshot-url", "https://example.com/s.json"], {})).code).toBe(EXIT.usage);
    const both = await run(["check", payment.xdr, ...pinned, "--snapshot", "s.json"], {});
    expect(both.code).toBe(EXIT.usage);
    expect(both.err).toContain("not both");
  });

  it("refuses an http snapshot URL", async () => {
    const r = await run(["check", payment.xdr, "--snapshot-url", "http://example.com/s.json", "--pin", PIN], {});
    expect(r.code).toBe(EXIT.usage);
    expect(r.err).toContain("must be an https URL");
  });

  it("exits 5 on bad signature and never falls back to an unverified check", async () => {
    const tampered = signedSnapshot({ version: 4 });
    tampered.signature = btoa(String.fromCharCode(...new Uint8Array(64).fill(1)));
    const r = await run(["check", "--as-of", AS_OF, payment.xdr, ...pinned], {
      fetch: async () => json(tampered),
    });
    expect(r.code).toBe(EXIT.config);
    expect(r.out).toBe("");
    expect(r.err).toContain("signature does not verify");
  });

  it("exits 5 on unpinned key mismatch", async () => {
    const r = await run(["check", "--as-of", AS_OF, payment.xdr, "--snapshot-url", "https://example.com/s.json", "--pin", `other=${"a".repeat(64)}`], {
      fetch: async () => json(signedSnapshot()),
    });
    expect(r.code).toBe(EXIT.config);
    expect(r.out).toBe("");
    expect(r.err).toContain("not pinned");
  });

  it("exits 5 on rollback below --min-version", async () => {
    const r = await run(["check", "--as-of", AS_OF, payment.xdr, ...pinned, "--min-version", "5"], {
      fetch: async () => json(signedSnapshot({ version: 3 })),
    });
    expect(r.code).toBe(EXIT.config);
    expect(r.out).toBe("");
    expect(r.err).toContain("lower than --min-version");
  });

  it("exits 5 on snapshot network mismatch", async () => {
    const r = await run(["check", "--as-of", AS_OF, payment.xdr, ...pinned], {
      fetch: async () => json(signedSnapshot({ network: "testnet" })),
    });
    expect(r.code).toBe(EXIT.config);
    expect(r.out).toBe("");
    expect(r.err).toContain("another network");
  });

  it("exits 5 on download timeout or network error", async () => {
    const timedOut = await run(["check", "--as-of", AS_OF, "--timeout", "20", payment.xdr, ...pinned], {
      fetch: () => new Promise<Response>(() => undefined),
    });
    expect(timedOut.code).toBe(EXIT.config);
    expect(timedOut.out).toBe("");
    expect(timedOut.err).toContain("timed out");

    const offline = await run(["check", "--as-of", AS_OF, payment.xdr, ...pinned], {
      fetch: () => Promise.reject(new Error("ECONNREFUSED")),
    });
    expect(offline.code).toBe(EXIT.config);
    expect(offline.out).toBe("");
    expect(offline.err).toContain("network error");
  });
});

describe("snapshot verify", () => {
  it("exits 0 and prints version and entry count for a valid local snapshot", async () => {
    const valid = signedSnapshot({ version: 7 });
    const r = await run(["snapshot", "verify", "snap.json", "--pin", PIN, "--as-of", AS_OF], {
      files: { "snap.json": JSON.stringify(valid) },
    });
    expect(r.code).toBe(EXIT.noIssues);
    expect(r.err).toBe("");
    expect(r.out).toContain("version 7");
    expect(r.out).toContain("0 entries");
    expect(r.out).toContain("test-key-1");

    const j = await run(["snapshot", "verify", "snap.json", "--pin", PIN, "--as-of", AS_OF, "--json"], {
      files: { "snap.json": JSON.stringify(valid) },
    });
    expect(j.code).toBe(EXIT.noIssues);
    const doc = JSON.parse(j.out) as { exitCode: number; version: number; entries: number; key_id: string; path: string };
    expect(doc).toMatchObject({ exitCode: 0, version: 7, entries: 0, key_id: "test-key-1", path: "snap.json" });
  });

  it("exits 5 on bad signature", async () => {
    const tampered = signedSnapshot({ version: 4 });
    tampered.signature = btoa(String.fromCharCode(...new Uint8Array(64).fill(1)));
    const r = await run(["snapshot", "verify", "snap.json", "--pin", PIN, "--as-of", AS_OF], {
      files: { "snap.json": JSON.stringify(tampered) },
    });
    expect(r.code).toBe(EXIT.config);
    expect(r.out).toBe("");
    expect(r.err).toContain("signature does not verify");
  });

  it("exits 5 on wrong pin", async () => {
    const r = await run(["snapshot", "verify", "snap.json", "--pin", `other=${"a".repeat(64)}`, "--as-of", AS_OF], {
      files: { "snap.json": JSON.stringify(signedSnapshot()) },
    });
    expect(r.code).toBe(EXIT.config);
    expect(r.out).toBe("");
    expect(r.err).toContain("not pinned");
  });

  it("exits 5 on stale timestamp", async () => {
    const r = await run(["snapshot", "verify", "snap.json", "--pin", PIN, "--as-of", AS_OF], {
      files: { "snap.json": JSON.stringify(signedSnapshot({ generated_at: "2026-10-26T00:00:00Z" })) },
    });
    expect(r.code).toBe(EXIT.config);
    expect(r.out).toBe("");
    expect(r.err).toContain("older than the maximum age");
  });

  it("exits 5 on malformed JSON or non-snapshot JSON", async () => {
    const badJson = await run(["snapshot", "verify", "snap.json", "--pin", PIN, "--as-of", AS_OF], {
      files: { "snap.json": "{not valid json" },
    });
    expect(badJson.code).toBe(EXIT.config);
    expect(badJson.out).toBe("");
    expect(badJson.err).toContain("not a SoroSentinel snapshot file");

    const notSnapshot = await run(["snapshot", "verify", "snap.json", "--pin", PIN, "--as-of", AS_OF], {
      files: { "snap.json": '{"entries": []}' },
    });
    expect(notSnapshot.code).toBe(EXIT.config);
    expect(notSnapshot.out).toBe("");
    expect(notSnapshot.err).toContain("not a SoroSentinel snapshot file");
  });

  it("exits 5 on missing file, rollback, or network mismatch", async () => {
    const missing = await run(["snapshot", "verify", "nope.json", "--pin", PIN], {});
    expect(missing.code).toBe(EXIT.config);
    expect(missing.err).toContain("File not found");

    const rollback = await run(["snapshot", "verify", "snap.json", "--pin", PIN, "--as-of", AS_OF, "--min-version", "5"], {
      files: { "snap.json": JSON.stringify(signedSnapshot({ version: 3 })) },
    });
    expect(rollback.code).toBe(EXIT.config);
    expect(rollback.err).toContain("lower than --min-version");

    const wrongNet = await run(["snapshot", "verify", "snap.json", "--pin", PIN, "--as-of", AS_OF], {
      files: { "snap.json": JSON.stringify(signedSnapshot({ network: "testnet" })) },
    });
    expect(wrongNet.code).toBe(EXIT.config);
    expect(wrongNet.err).toContain("another network");
  });

  it("exits 2 when file or pin is missing", async () => {
    const noFile = await run(["snapshot", "verify", "--pin", PIN], {});
    expect(noFile.code).toBe(EXIT.usage);
    const noPin = await run(["snapshot", "verify", "snap.json"], { files: { "snap.json": "{}" } });
    expect(noPin.code).toBe(EXIT.usage);
    expect(noPin.err).toContain("Pinning a key is required");
  });
});
