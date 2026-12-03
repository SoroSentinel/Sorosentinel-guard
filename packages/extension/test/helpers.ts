import { readFileSync } from "node:fs";

import { Keypair } from "@stellar/stellar-sdk/base";
import { canonicalKey, snapshotHash, snapshotPayload, type Snapshot } from "@sorosentinel/guard-core";

import { DEFAULT_SETTINGS, type Settings } from "../src/config.ts";

/**
 * Shared fixtures for the extension tests. The envelopes are the repository's
 * own generated fixtures, so the analysis under test is the one the CLI and the
 * SDK contract tests use; the snapshot is signed with the same key id those
 * tests use (`test-key-1`, a throwaway seed, no real key material).
 */

/** The fixture's time bounds open here; every `asOf` stays close to it. */
export const MIN_TIME = 1_793_059_200;

export function asOf(offsetSeconds = 60): Date {
  return new Date((MIN_TIME + offsetSeconds) * 1000);
}

export function envelope(dir: "benign" | "hostile", name: string): string {
  const path = new URL(`../../../fixtures/tx/${dir}/${name}.json`, import.meta.url);
  const parsed = JSON.parse(readFileSync(path, "utf8")) as { xdr: string };
  return parsed.xdr;
}

/** A base64 authorization entry (the other thing a wallet is asked to sign). */
export function authEntry(name: string): string {
  const path = new URL(`../../../fixtures/auth_entry/benign/${name}.json`, import.meta.url);
  const parsed = JSON.parse(readFileSync(path, "utf8")) as { xdr: string };
  return parsed.xdr;
}

export function settings(overrides: Partial<Settings> = {}): Settings {
  return { ...DEFAULT_SETTINGS, ...overrides };
}

export const SNAPSHOT_KEY = Keypair.fromRawEd25519Seed(new Uint8Array(32).fill(7));

export function hexKey(kp: Keypair): string {
  return Array.from(kp.rawPublicKey(), (b) => b.toString(16).padStart(2, "0")).join("");
}

export interface SignedSnapshot {
  readonly text: string;
  readonly pins: Record<string, Uint8Array>;
  readonly publicKeyHex: string;
}

/** A validly signed snapshot; freshness is decided by `generatedAt` against the check's `asOf`. */
export function signedSnapshot(options: {
  generatedAt: Date;
  network?: "public" | "testnet";
  entries?: string[];
}): SignedSnapshot {
  const body: Snapshot = {
    format_version: 1,
    network: options.network ?? "public",
    version: 1,
    generated_at: options.generatedAt.toISOString().replace(".000Z", "Z"),
    ruleset_version: "2026.10.1",
    key_id: "test-key-1",
    entries: options.entries ?? [],
    signature: "",
  };
  body.signature = btoa(String.fromCharCode(...SNAPSHOT_KEY.sign(snapshotPayload(body))));
  return {
    text: JSON.stringify(body),
    pins: { "test-key-1": Uint8Array.from(SNAPSHOT_KEY.rawPublicKey()) },
    publicKeyHex: hexKey(SNAPSHOT_KEY),
  };
}

/** A snapshot whose entries flag one canonical key, for the findings path. */
export function flaggedEntry(network: string, asset: string): string {
  return snapshotHash(canonicalKey(network, "asset", asset));
}

export function jsonResponse(body: string, init: { status?: number; headers?: Record<string, string> } = {}): Response {
  return new Response(body, {
    status: init.status ?? 200,
    headers: { "content-type": "application/json", ...init.headers },
  });
}

/** A fetch that fails the test if anything is requested. */
export function noFetch(): typeof fetch {
  return (async (input: RequestInfo | URL) => {
    throw new Error(`unexpected network call to ${String(input)}`);
  }) as typeof fetch;
}

/** Counts requests and answers with a fixed response. */
export function countingFetch(response: () => Response): { fetch: typeof fetch; calls: string[] } {
  const calls: string[] = [];
  const impl = (async (input: RequestInfo | URL) => {
    calls.push(String(input));
    return response();
  }) as typeof fetch;
  return { fetch: impl, calls };
}

/** A fetch that never resolves until its signal aborts, for the timeout state. */
export function hangingFetch(): typeof fetch {
  return ((_input: RequestInfo | URL, init?: RequestInit) =>
    new Promise<Response>((_resolve, reject) => {
      init?.signal?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")));
    })) as typeof fetch;
}
