import { StrKey } from "@stellar/stellar-sdk/base";
import { MAX_SNAPSHOT_BYTES } from "@sorosentinel/guard-core";

import { checkEndpoint } from "./endpoint.ts";
import type { Io, ReadFailure } from "./io.ts";

const KEY_ID = /^[a-z0-9-]{1,64}$/;

export type PinParse = { ok: true; pins: Record<string, Uint8Array> } | { ok: false; error: "bad_pin" | "duplicate_pin"; value: string };

/** Parses repeated `--pin <id>=<G… or 64 hex>` values into raw 32-byte keys. */
export function parsePins(values: readonly string[]): PinParse {
  const pins: Record<string, Uint8Array> = {};
  for (const value of values) {
    const eq = value.indexOf("=");
    const id = eq === -1 ? "" : value.slice(0, eq).trim();
    const key = eq === -1 ? "" : value.slice(eq + 1).trim();
    const bytes = keyBytes(key);
    if (!KEY_ID.test(id) || bytes === null) return { ok: false, error: "bad_pin", value: id === "" ? "?" : id };
    if (Object.hasOwn(pins, id)) return { ok: false, error: "duplicate_pin", value: id };
    pins[id] = bytes;
  }
  return { ok: true, pins };
}

function keyBytes(key: string): Uint8Array | null {
  if (StrKey.isValidEd25519PublicKey(key)) return Uint8Array.from(StrKey.decodeEd25519PublicKey(key));
  if (!/^[0-9a-fA-F]{64}$/.test(key)) return null;
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = Number.parseInt(key.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export type SnapshotFile = { ok: true; data: string; bytes: number } | { ok: false; reason: ReadFailure };

/** Reads the snapshot as text; Guard's `checkSnapshot` does all parsing and verification. */
export function readSnapshot(io: Io, path: string): SnapshotFile {
  const r = io.readFile(path, MAX_SNAPSHOT_BYTES);
  return r.ok ? { ok: true, data: r.text, bytes: r.bytes } : r;
}

/** Where the signed snapshot for a network is published (runbook: snapshot-publishing.md §2). */
export function snapshotUrl(network: "public" | "testnet"): string {
  return `https://github.com/SoroSentinel/Sorosentinel-intel/releases/download/snapshot/snapshot-${network}-latest.json`;
}

export type FetchFailure = "bad_url" | "insecure" | "timeout" | "network" | "http" | "too_large" | "decoding";

export type SnapshotFetch =
  | { ok: true; data: string; bytes: number; url: string }
  | { ok: false; reason: FetchFailure; detail?: string };

/**
 * Downloads a snapshot over https with a timeout and a streaming size cap, and
 * decodes it strictly. It verifies nothing: `checkSnapshot` does that with the
 * caller's pinned keys, so bytes are never trusted just because they arrived.
 *
 * Redirects are followed (the GitHub release assets redirect to another https
 * host) but the final URL must still be https.
 */
export async function fetchSnapshot(rawUrl: string, fetchImpl: typeof fetch, timeoutMs: number): Promise<SnapshotFetch> {
  const endpoint = checkEndpoint(rawUrl);
  if (!endpoint.ok) return { ok: false, reason: endpoint.reason === "insecure" ? "insecure" : "bad_url" };

  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<SnapshotFetch>((resolve) => {
    timer = setTimeout(() => {
      controller.abort();
      resolve({ ok: false, reason: "timeout" });
    }, timeoutMs);
  });

  const exchange = (async (): Promise<SnapshotFetch> => {
    let res: Response;
    try {
      res = await fetchImpl(endpoint.url, {
        method: "GET",
        headers: { accept: "application/json" },
        redirect: "follow",
        signal: controller.signal,
      });
    } catch {
      return { ok: false, reason: "network" };
    }
    if (!res.ok) return { ok: false, reason: "http", detail: String(res.status) };
    if (res.url !== "" && !res.url.startsWith("https://")) return { ok: false, reason: "insecure" };

    const declared = res.headers.get("content-length");
    if (declared !== null && Number(declared) > MAX_SNAPSHOT_BYTES) return { ok: false, reason: "too_large" };

    const bytes = await readCapped(res, controller);
    if (bytes === null) return { ok: false, reason: "too_large" };
    let data: string;
    try {
      data = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    } catch {
      return { ok: false, reason: "decoding" };
    }
    return { ok: true, data, bytes: bytes.byteLength, url: endpoint.display };
  })();

  try {
    // The deadline aborts the request, which can reject the exchange; the race
    // has already settled by then, so its rejection must not escape.
    return await Promise.race([exchange.catch((): SnapshotFetch => ({ ok: false, reason: "network" })), deadline]);
  } finally {
    clearTimeout(timer);
  }
}

/** Reads the body while counting bytes; null as soon as the cap is passed. */
async function readCapped(res: Response, controller: AbortController): Promise<Uint8Array | null> {
  if (res.body === null) {
    const buf = new Uint8Array(await res.arrayBuffer());
    return buf.byteLength > MAX_SNAPSHOT_BYTES ? null : buf;
  }
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > MAX_SNAPSHOT_BYTES) {
      controller.abort();
      await reader.cancel().catch(() => undefined);
      return null;
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return out;
}
