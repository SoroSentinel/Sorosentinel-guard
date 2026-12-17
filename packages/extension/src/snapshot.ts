import { MAX_SNAPSHOT_BYTES } from "@sorosentinel/guard-core";

import { checkIntelUrl, type Settings } from "./config.ts";
import { T } from "./strings.ts";

/**
 * Loads the signed snapshot: a pasted one always wins, then an opt-in fetch of
 * the configured https host, and only when the user has granted access to that
 * host and the browser reports a connection. Verification is not done here:
 * `checkSnapshot` inside Guard decides whether the bytes are trusted, so this
 * module never treats a download as an accepted snapshot.
 */

export const SNAPSHOT_TIMEOUT_MS = 10_000;

export type SnapshotState =
  | "pasted"
  | "fetched"
  | "disabled"
  | "no_url"
  | "invalid_url"
  | "permission_denied"
  | "offline"
  | "timeout"
  | "http_error"
  | "too_large"
  | "read_error";

export interface LoadedSnapshot {
  readonly text: string;
  readonly bytes: number;
  readonly source: "pasted" | "fetched";
}

export interface SnapshotLoad {
  readonly snapshot: LoadedSnapshot | null;
  readonly state: SnapshotState;
  /** Human detail for a failed download; null when the state explains itself. */
  readonly detail: string | null;
}

export interface SnapshotDeps {
  readonly fetch: typeof fetch;
  readonly online: boolean;
  readonly permitted: boolean;
  /** Test seam; the extension uses `SNAPSHOT_TIMEOUT_MS`. */
  readonly timeoutMs?: number;
}

function pasted(text: string): SnapshotLoad {
  const bytes = new TextEncoder().encode(text).byteLength;
  if (bytes > MAX_SNAPSHOT_BYTES) {
    return { snapshot: null, state: "too_large", detail: T.snapshotReason.tooLarge };
  }
  return { snapshot: { text, bytes, source: "pasted" }, state: "pasted", detail: null };
}

export async function loadSnapshot(settings: Settings, deps: SnapshotDeps): Promise<SnapshotLoad> {
  const pastedText = settings.snapshotPasted.trim();
  if (pastedText !== "") return pasted(pastedText);
  if (!settings.fetchSnapshot) {
    return { snapshot: null, state: settings.snapshotUrl.trim() === "" ? "no_url" : "disabled", detail: null };
  }
  if (settings.snapshotUrl.trim() === "") return { snapshot: null, state: "no_url", detail: null };
  const url = checkIntelUrl(settings.snapshotUrl);
  if (!url.ok) return { snapshot: null, state: "invalid_url", detail: T.snapshotReason.invalidUrl };
  if (!deps.online) return { snapshot: null, state: "offline", detail: null };
  if (!deps.permitted) return { snapshot: null, state: "permission_denied", detail: null };

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), deps.timeoutMs ?? SNAPSHOT_TIMEOUT_MS);
  try {
    let res: Response;
    try {
      res = await deps.fetch(url.url, {
        method: "GET",
        headers: { accept: "application/json" },
        signal: controller.signal,
        credentials: "omit",
        redirect: "error",
      });
    } catch {
      return controller.signal.aborted
        ? { snapshot: null, state: "timeout", detail: T.snapshotReason.timeout }
        : { snapshot: null, state: "read_error", detail: T.snapshotReason.readError };
    }
    if (!res.ok) return { snapshot: null, state: "http_error", detail: T.snapshotReason.http(res.status) };
    const declared = Number(res.headers.get("content-length") ?? "");
    if (Number.isFinite(declared) && declared > MAX_SNAPSHOT_BYTES) {
      return { snapshot: null, state: "too_large", detail: T.snapshotReason.tooLarge };
    }
    let body: CappedRead;
    try {
      body = await readCapped(res, MAX_SNAPSHOT_BYTES);
    } catch {
      return { snapshot: null, state: "read_error", detail: T.snapshotReason.readError };
    }
    if (!body.ok) return { snapshot: null, state: body.reason, detail: T.snapshotReason.tooLarge };
    const bytes = new TextEncoder().encode(body.text).byteLength;
    return { snapshot: { text: body.text, bytes, source: "fetched" }, state: "fetched", detail: null };
  } finally {
    clearTimeout(timer);
  }
}

type CappedRead = { ok: true; text: string } | { ok: false; reason: "too_large" };

/** Streams the reply so a body with no length header still cannot exceed the cap. */
async function readCapped(res: Response, max: number): Promise<CappedRead> {
  if (res.body === null) {
    const text = await res.text();
    return new TextEncoder().encode(text).byteLength > max ? { ok: false, reason: "too_large" } : { ok: true, text };
  }
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > max) {
      await reader.cancel();
      return { ok: false, reason: "too_large" };
    }
    chunks.push(value);
  }
  const all = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    all.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { ok: true, text: new TextDecoder("utf-8", { fatal: false }).decode(all) };
}
