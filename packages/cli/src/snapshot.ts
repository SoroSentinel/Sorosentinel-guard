import { StrKey } from "@stellar/stellar-sdk/base";
import { MAX_SNAPSHOT_BYTES } from "@sorosentinel/guard-core";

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
