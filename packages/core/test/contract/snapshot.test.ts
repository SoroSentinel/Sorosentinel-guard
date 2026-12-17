import { readFileSync } from "node:fs";

import { Keypair, hash } from "@stellar/stellar-sdk/base";
import { describe, expect, it } from "vitest";

import { checkSnapshot, snapshotPayload, type Snapshot } from "../../src/intel/snapshot.ts";

// Pinned from sorosentinel-intel (intel-schemas/PINNED); never edited here.
const vector = JSON.parse(readFileSync(new URL("../../../../intel-schemas/snapshot_signing.json", import.meta.url), "utf8")) as {
  public_key_hex: string;
  seed_hex: string;
  payload_sha256: string;
  snapshot: Snapshot;
};

const bytes = (hex: string) => Uint8Array.from(hex.match(/../g) ?? [], (b) => Number.parseInt(b, 16));
const toHex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const pinned = { "test-key-1": bytes(vector.public_key_hex) };
const generated = Date.parse(vector.snapshot.generated_at);
const opts = (over: Partial<{ asOf: Date; network: "public" | "testnet"; maxAgeSeconds: number; minVersion: number }> = {}) => ({
  pinnedKeys: pinned,
  network: "public" as const,
  asOf: new Date(generated + 60_000),
  ...over,
});
const clone = (): Snapshot => JSON.parse(JSON.stringify(vector.snapshot)) as Snapshot;
const testKey = Keypair.fromRawEd25519Seed(bytes(vector.seed_hex));
const otherKey = Keypair.fromRawEd25519Seed(new Uint8Array(32).fill(8));
const signedBy = (s: Snapshot, signer: Keypair): Snapshot => {
  const unsigned: Snapshot = { ...s, signature: "" };
  return { ...unsigned, signature: btoa(String.fromCharCode(...signer.sign(snapshotPayload(unsigned)))) };
};

describe("snapshot verification matches Intel's vector", () => {
  it("rebuilds exactly the signed bytes", () => {
    expect(toHex(hash(snapshotPayload(vector.snapshot)))).toBe(vector.payload_sha256);
  });

  it("accepts the vector with the pinned key", () => {
    const r = checkSnapshot(vector.snapshot, opts());
    expect(r.ok).toBe(true);
    if (r.ok) expect([...r.entries]).toEqual(vector.snapshot.entries);
  });
});

describe("snapshot rejection", () => {
  const tampered: [string, (s: Snapshot) => void, string][] = [
    ["entry removed", (s) => s.entries.shift(), "bad_signature"],
    ["entry changed", (s) => (s.entries[0] = "8b079656a7f799dc45e331128db881e3"), "bad_signature"],
    ["entry added", (s) => s.entries.push("ffffffffffffffffffffffffffffffff"), "bad_signature"],
    ["version", (s) => (s.version = 2), "bad_signature"],
    ["generated_at", (s) => (s.generated_at = "2026-10-27T00:00:01Z"), "bad_signature"],
    ["ruleset", (s) => (s.ruleset_version = "2026.10.2"), "bad_signature"],
    ["network relabel", (s) => (s.network = "testnet"), "bad_signature"],
    ["unsorted", (s) => s.entries.reverse(), "malformed"],
    ["duplicate", (s) => (s.entries[1] = s.entries[0] ?? ""), "malformed"],
    ["uppercase entry", (s) => (s.entries[0] = (s.entries[0] ?? "").toUpperCase()), "malformed"],
    ["newline in key id", (s) => (s.key_id = "test-key-1\nentries:0"), "malformed"],
    ["non-UTC time", (s) => (s.generated_at = "2026-10-27T01:00:00+01:00"), "malformed"],
    ["format version", (s) => ((s as { format_version: number }).format_version = 2), "malformed"],
    ["unknown key id", (s) => (s.key_id = "other-key"), "unknown_key"],
    ["bad base64", (s) => (s.signature = "!!!!"), "bad_signature"],
    ["short signature", (s) => (s.signature = s.signature.slice(0, 20)), "bad_signature"],
    ["signature byte flipped", (s) => (s.signature = (s.signature.charAt(0) === "A" ? "B" : "A") + s.signature.slice(1)), "bad_signature"],
  ];
  it.each(tampered)("%s", (_n, mutate, reason) => {
    const s = clone();
    mutate(s);
    expect(checkSnapshot(s, opts())).toEqual({ ok: false, reason });
  });

  it.each([
    ["extra field", { ...vector.snapshot, note: "x" }],
    ["missing field", { ...vector.snapshot, signature: undefined }],
    ["array", []],
    ["null", null],
    ["string", "snapshot"],
    ["version as string", { ...vector.snapshot, version: "1" }],
  ])("%s is malformed", (_n, raw) => {
    expect(checkSnapshot(JSON.parse(JSON.stringify(raw) ?? "null"), opts())).toEqual({ ok: false, reason: "malformed" });
  });

  it("rejects a snapshot for another network", () => {
    expect(checkSnapshot(vector.snapshot, opts({ network: "testnet" }))).toEqual({ ok: false, reason: "network_mismatch" });
  });

  it("verifies the Ed25519 signature against the pinned key", () => {
    const wrongSigner = signedBy(clone(), otherKey);
    expect(checkSnapshot(wrongSigner, opts())).toEqual({ ok: false, reason: "bad_signature" });

    const signedAgain = signedBy(clone(), testKey);
    expect(signedAgain.signature).toBe(vector.snapshot.signature);
    expect(checkSnapshot(signedAgain, opts()).ok).toBe(true);
  });

  it("rejects an unknown key id even when the signature is valid for that key", () => {
    const s = clone();
    s.key_id = "other-key";
    const signedByUnknown = signedBy(s, otherKey);
    expect(checkSnapshot(signedByUnknown, opts())).toEqual({ ok: false, reason: "unknown_key" });
  });

  it("accepts a valid testnet snapshot and checks the network after the signature", () => {
    const s = clone();
    s.network = "testnet";
    const signedTestnet = signedBy(s, testKey);
    expect(checkSnapshot(signedTestnet, opts())).toEqual({ ok: false, reason: "network_mismatch" });
    const accepted = checkSnapshot(signedTestnet, opts({ network: "testnet" }));
    expect(accepted.ok).toBe(true);
    if (accepted.ok) expect([...accepted.entries]).toEqual(s.entries);
  });

  it("accepts a freshly signed snapshot with another valid generated_at", () => {
    const s = clone();
    s.generated_at = "2026-10-27T00:00:01Z";
    const resigned = signedBy(s, testKey);
    const accepted = checkSnapshot(resigned, opts({ asOf: new Date(Date.parse(s.generated_at) + 60_000) }));
    expect(accepted.ok).toBe(true);
  });

  it("rejects stale and future-dated snapshots", () => {
    expect(checkSnapshot(vector.snapshot, opts({ asOf: new Date(generated + 901_000) }))).toEqual({ ok: false, reason: "stale" });
    expect(checkSnapshot(vector.snapshot, opts({ asOf: new Date(generated + 900_000) })).ok).toBe(true);
    expect(checkSnapshot(vector.snapshot, opts({ asOf: new Date(generated - 301_000) }))).toEqual({ ok: false, reason: "from_future" });
    expect(checkSnapshot(vector.snapshot, opts({ asOf: new Date(Number.NaN) }))).toEqual({ ok: false, reason: "stale" });
  });

  it("rejects rolled-back snapshot versions below minVersion", () => {
    expect(checkSnapshot(vector.snapshot, opts({ minVersion: 2 }))).toEqual({ ok: false, reason: "rollback" });
    expect(checkSnapshot(vector.snapshot, opts({ minVersion: 1 })).ok).toBe(true);
  });

  it("rejects a re-signed older snapshot and accepts one at or above the floor", () => {
    const atFloor = signedBy({ ...clone(), version: 2 }, testKey);
    const newer = signedBy({ ...clone(), version: 3 }, testKey);
    const older = signedBy({ ...clone(), version: 1 }, testKey);

    expect(checkSnapshot(older, opts({ minVersion: 2 }))).toEqual({ ok: false, reason: "rollback" });
    expect(checkSnapshot(atFloor, opts({ minVersion: 2 })).ok).toBe(true);
    const accepted = checkSnapshot(newer, opts({ minVersion: 2 }));
    expect(accepted.ok).toBe(true);
    if (accepted.ok) expect(accepted.snapshot.version).toBe(3);
  });

  it.each([
    ["fractional version", { ...vector.snapshot, version: 1.5 }],
    ["zero version", { ...vector.snapshot, version: 0 }],
    ["negative version", { ...vector.snapshot, version: -1 }],
    ["numeric string version", { ...vector.snapshot, version: "1" }],
    ["null version", { ...vector.snapshot, version: null }],
  ])("rejects a malformed version (%s) even with a version floor", (_n, raw) => {
    expect(checkSnapshot(raw, opts({ minVersion: 2 }))).toEqual({ ok: false, reason: "malformed" });
  });

  it("checks the network before the version floor", () => {
    expect(checkSnapshot(vector.snapshot, opts({ network: "testnet", minVersion: 99 }))).toEqual({ ok: false, reason: "network_mismatch" });
  });

  it("supports dual-pinned keys and selects the key by key_id", () => {
    const keyA = Keypair.fromRawEd25519Seed(new Uint8Array(32).fill(9));
    const keyB = Keypair.fromRawEd25519Seed(new Uint8Array(32).fill(10));
    const keyC = Keypair.fromRawEd25519Seed(new Uint8Array(32).fill(11));
    const pinnedKeys = {
      "key-a": keyA.rawPublicKey(),
      "key-b": keyB.rawPublicKey(),
    };
    const dualOpts = { ...opts(), pinnedKeys };

    const byA = signedBy({ ...clone(), key_id: "key-a" }, keyA);
    const byB = signedBy({ ...clone(), key_id: "key-b" }, keyB);
    expect(checkSnapshot(byA, dualOpts).ok).toBe(true);
    expect(checkSnapshot(byB, dualOpts).ok).toBe(true);

    // A valid signature does not help when key_id names an unpinned key.
    const byC = signedBy({ ...clone(), key_id: "key-c" }, keyC);
    expect(checkSnapshot(byC, dualOpts)).toEqual({ ok: false, reason: "unknown_key" });

    // key_id selects the key: a signature by the other pinned key must not pass.
    expect(checkSnapshot(signedBy({ ...clone(), key_id: "key-a" }, keyB), dualOpts)).toEqual({
      ok: false,
      reason: "bad_signature",
    });
    expect(checkSnapshot(signedBy({ ...clone(), key_id: "key-b" }, keyA), dualOpts)).toEqual({
      ok: false,
      reason: "bad_signature",
    });
  });

  it.each([
    ["NaN minVersion", { minVersion: Number.NaN }],
    ["fractional minVersion", { minVersion: 1.5 }],
    ["zero minVersion", { minVersion: 0 }],
    ["negative maxAgeSeconds", { maxAgeSeconds: -1 }],
    ["NaN maxAgeSeconds", { maxAgeSeconds: Number.NaN }],
  ])("refuses %s instead of silently disabling the check", (_n, over) => {
    expect(checkSnapshot(vector.snapshot, opts(over))).toEqual({ ok: false, reason: "invalid_options" });
  });

  it("rejects a wrong-length pinned key", () => {
    expect(checkSnapshot(vector.snapshot, { ...opts(), pinnedKeys: { "test-key-1": new Uint8Array(31) } })).toEqual({
      ok: false,
      reason: "unknown_key",
    });
  });

  it("enforces byte limits and declaredLength ceiling", () => {
    expect(checkSnapshot(vector.snapshot, { ...opts(), declaredLength: 45 * 1024 * 1024 })).toEqual({
      ok: false,
      reason: "malformed",
    });

    const rawStr = JSON.stringify(vector.snapshot);
    expect(checkSnapshot(rawStr, { ...opts(), maxBytes: 10 })).toEqual({ ok: false, reason: "malformed" });
    expect(checkSnapshot(rawStr, opts()).ok).toBe(true);

    const rawBytes = new TextEncoder().encode(rawStr);
    expect(checkSnapshot(rawBytes, { ...opts(), maxBytes: 10 })).toEqual({ ok: false, reason: "malformed" });
    expect(checkSnapshot(rawBytes, opts()).ok).toBe(true);
  });

  it("rejects entries array exceeding MAX_ENTRIES ceiling", () => {
    const oversized = { ...vector.snapshot, entries: new Array(1_000_001) };
    expect(checkSnapshot(oversized, opts())).toEqual({ ok: false, reason: "malformed" });
  });

  it("rejects snapshots signed by a revoked key", () => {
    expect(
      checkSnapshot(vector.snapshot, { ...opts(), revokedKeyIds: new Set(["test-key-1"]) }),
    ).toEqual({
      ok: false,
      reason: "revoked_key",
    });

    expect(
      checkSnapshot(vector.snapshot, { ...opts(), revokedKeyIds: ["test-key-1"] }),
    ).toEqual({
      ok: false,
      reason: "revoked_key",
    });

    expect(
      checkSnapshot(vector.snapshot, { ...opts(), revokedKeyIds: new Set(["other-key"]) }).ok,
    ).toBe(true);
  });
});
