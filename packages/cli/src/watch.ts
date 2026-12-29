import { xdr } from "@stellar/stellar-sdk/base";

import { MAX_SIMULATION_RESPONSE_BYTES, callRpc, sanitizeUntrusted, type RpcConfig } from "@sorosentinel/guard-core";

import {
  accountKey,
  assetLabel,
  parseAsset,
  parseAuditAddress,
  signerOf,
  thresholdsOf,
  trustlineKey,
  type AuditSigner,
  type ParsedAsset,
} from "./audit.ts";
import { CliError, EXIT } from "./check.ts";
import type { ReadResult, RunOutcome } from "./io.ts";
import { networkName, type NetworkSource } from "./network.ts";
import { WATCH } from "./text.ts";

/**
 * `sorosentinel watch <G...>`: polls one account's ledger entry and prints a
 * JSON event line per change. State is a local file so restarts do not repeat
 * alerts. Everything here is an observation about the entry, never a verdict.
 */

export const MIN_EVERY_MS = 15_000;
export const DEFAULT_EVERY_MS = 60_000;
const FAILURES_BEFORE_DEGRADED = 3;
// ~7 days at 5 s per ledger: RPC keeps about this much history.
const HISTORY_GAP_LEDGERS = 120_960;
const MAX_STATE_BYTES = 256 * 1024;
const MAX_BACKOFF_MS = 5 * 60_000;
const WEBHOOK_ATTEMPTS = 3;

export interface WatchThresholds {
  master: number;
  low: number;
  medium: number;
  high: number;
}

export interface WatchFlags {
  authRequired: boolean;
  authRevocable: boolean;
  authImmutable: boolean;
  authClawbackEnabled: boolean;
}

export interface WatchSigner {
  type: AuditSigner["type"];
  subject: string;
  weight: number;
}

export interface WatchTrustline {
  asset: string;
  status: "present" | "not_found";
  balance: string;
  limit: string;
  flags: number;
}

export interface WatchSnapshot {
  ledger: number;
  thresholds: WatchThresholds;
  flags: WatchFlags;
  homeDomain: string;
  signers: WatchSigner[];
  trustlines: WatchTrustline[] | null;
}

export type WatchChange =
  | { field: "signer"; action: "added" | "removed" | "weight_changed"; subject: string; from: number | null; to: number | null }
  | { field: "threshold"; action: "changed"; subject: string; from: number; to: number }
  | { field: "flag"; action: "changed"; subject: string; from: boolean; to: boolean }
  | { field: "home_domain"; action: "changed"; subject: string; from: string; to: string }
  | { field: "trustline"; action: "added" | "removed" | "changed"; subject: string; from: WatchTrustline | null; to: WatchTrustline | null };

export type WatchEventName =
  | "baseline"
  | "change"
  | "watch_degraded"
  | "watch_recovered"
  | "history_gap"
  | "account_missing"
  | "webhook_failed"
  | "exec_failed";

export interface WatchEvent {
  schema: "sorosentinel.cli.watch-event/1";
  at: string;
  address: string;
  network: { name: string; passphrase: string };
  ledger: number | null;
  event: WatchEventName;
  message?: string;
  field?: WatchChange["field"];
  action?: string;
  subject?: string;
  from?: unknown;
  to?: unknown;
  missed?: number;
}

export interface WatchState {
  schema: "sorosentinel.cli.watch-state/1";
  address: { input: string; normalized: string };
  network: { name: string; passphrase: string };
  updatedAt: string;
  snapshot: WatchSnapshot;
}

export interface WatchRequest {
  address: string;
  networkPassphrase: string;
  networkSource: NetworkSource;
  rpc: { url: string; display: string };
  assets: readonly string[];
  everyMs: number;
  statePath: string;
  webhook: string | null;
  exec: string | null;
  timeoutMs: number;
  fetch: typeof fetch;
  readFile: (path: string, maxBytes: number) => ReadResult;
  writeFile: ((path: string, text: string) => boolean) | null;
  run: ((req: { command: string; args: readonly string[]; stdin: Uint8Array; timeoutMs: number }) => Promise<RunOutcome>) | null;
  sleep: (ms: number, signal?: AbortSignal) => Promise<void>;
  now: () => Date;
  out: (text: string) => void;
  control: { stopped: boolean };
  signal?: AbortSignal;
}

export async function runWatch(req: WatchRequest): Promise<number> {
  const address = parseAuditAddress(req.address);
  const stored = loadState(req, address.normalized);
  if (req.writeFile === null) throw new CliError(EXIT.config, "state_unwritable", WATCH.needsWriter);
  const write = req.writeFile;
  const assets = [...new Map(req.assets.map(parseAsset).map((a) => [a.label, a])).values()];
  let snapshot: WatchSnapshot | null = stored;
  let lastLedger: number | null = stored?.ledger ?? null;
  let failures = 0;
  let degraded = false;
  let missing = false;

  const base = { schema: "sorosentinel.cli.watch-event/1" as const, address: address.normalized, network: { name: networkName(req.networkPassphrase), passphrase: req.networkPassphrase } };
  const emit = async (event: WatchEvent): Promise<void> => {
    const line = JSON.stringify(event);
    req.out(line + "\n");
    if (req.webhook !== null) void deliver(req, line, event);
    await runAction(req, line + "\n", base);
  };

  const stopped = (): boolean => req.control.stopped || req.signal?.aborted === true;

  while (!stopped()) {
    const poll = await readSnapshot(req, address.normalized, assets);
    if (!poll.ok) {
      failures++;
      if (poll.missing) {
        if (!missing) {
          missing = true;
          await emit({ ...base, at: req.now().toISOString(), ledger: lastLedger, event: "account_missing", message: WATCH.accountMissing });
        }
      }
      if (failures >= FAILURES_BEFORE_DEGRADED && !degraded) {
        degraded = true;
        await emit({ ...base, at: req.now().toISOString(), ledger: lastLedger, event: "watch_degraded", message: WATCH.degraded(failures) });
      }
    } else {
      const next = poll.snapshot;
      if (missing) missing = false;
      if (degraded) {
        degraded = false;
        await emit({ ...base, at: req.now().toISOString(), ledger: next.ledger, event: "watch_recovered", message: WATCH.recovered });
      }
      if (snapshot === null) {
        writeState(req, write, address, next);
        snapshot = next;
        await emit({ ...base, at: req.now().toISOString(), ledger: next.ledger, event: "baseline", message: WATCH.baseline });
      } else {
        const gap = lastLedger === null ? 0 : next.ledger - lastLedger;
        if (gap > HISTORY_GAP_LEDGERS) {
          await emit({ ...base, at: req.now().toISOString(), ledger: next.ledger, event: "history_gap", message: WATCH.historyGap(gap), missed: gap });
        }
        for (const change of diff(snapshot, next)) {
          await emit({ ...base, at: req.now().toISOString(), ledger: next.ledger, event: "change", ...change });
        }
        writeState(req, write, address, next);
        snapshot = next;
      }
      failures = 0;
      lastLedger = next.ledger;
    }
    if (stopped()) break;
    const waitMs = failures === 0 ? req.everyMs : Math.min(req.everyMs * 2 ** Math.min(failures, 4), Math.max(req.everyMs, MAX_BACKOFF_MS));
    await sleepUntilStopped(req.sleep, waitMs, req.signal);
  }
  return EXIT.noIssues;
}

function sleepUntilStopped(sleep: WatchRequest["sleep"], ms: number, signal?: AbortSignal): Promise<void> {
  if (signal === undefined) return sleep(ms);
  if (signal.aborted) return Promise.resolve();
  return new Promise<void>((resolve) => {
    const onAbort = (): void => resolve();
    signal.addEventListener("abort", onAbort, { once: true });
    void sleep(ms, signal).then(() => {
      signal.removeEventListener("abort", onAbort);
      resolve();
    });
  });
}

// ---------------------------------------------------------------- state

function loadState(req: WatchRequest, normalized: string): WatchSnapshot | null {
  const file = req.readFile(req.statePath, MAX_STATE_BYTES);
  if (!file.ok) {
    if (file.reason === "not_found") return null;
    throw new CliError(EXIT.config, "state_unreadable", WATCH.stateUnreadable(req.statePath));
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(file.text);
  } catch {
    throw new CliError(EXIT.config, "state_corrupt", WATCH.stateCorrupt(req.statePath));
  }
  if (!isRecord(parsed) || parsed["schema"] !== "sorosentinel.cli.watch-state/1") {
    throw new CliError(EXIT.config, "state_corrupt", WATCH.stateCorrupt(req.statePath));
  }
  const address = parsed["address"];
  const network = parsed["network"];
  if (!isRecord(address) || !isRecord(network) || typeof network["passphrase"] !== "string") {
    throw new CliError(EXIT.config, "state_corrupt", WATCH.stateCorrupt(req.statePath));
  }
  if (address["normalized"] !== normalized || network["passphrase"] !== req.networkPassphrase) {
    throw new CliError(EXIT.config, "state_mismatch", WATCH.stateMismatch(req.statePath));
  }
  const snapshot = parsed["snapshot"];
  if (!isSnapshot(snapshot)) throw new CliError(EXIT.config, "state_corrupt", WATCH.stateCorrupt(req.statePath));
  return snapshot;
}

function writeState(req: WatchRequest, write: (path: string, text: string) => boolean, address: { input: string; normalized: string }, snapshot: WatchSnapshot): void {
  const state: WatchState = {
    schema: "sorosentinel.cli.watch-state/1",
    address: { input: address.input, normalized: address.normalized },
    network: { name: networkName(req.networkPassphrase), passphrase: req.networkPassphrase },
    updatedAt: req.now().toISOString(),
    snapshot,
  };
  if (!write(req.statePath, JSON.stringify(state))) {
    throw new CliError(EXIT.config, "state_write_failed", WATCH.stateWriteFailed(req.statePath));
  }
}

function isSnapshot(v: unknown): v is WatchSnapshot {
  if (!isRecord(v)) return false;
  if (typeof v["ledger"] !== "number" || !Number.isSafeInteger(v["ledger"])) return false;
  if (typeof v["homeDomain"] !== "string") return false;
  const t = v["thresholds"];
  if (!isRecord(t) || !["master", "low", "medium", "high"].every((k) => typeof t[k] === "number")) return false;
  const f = v["flags"];
  if (!isRecord(f) || !["authRequired", "authRevocable", "authImmutable", "authClawbackEnabled"].every((k) => typeof f[k] === "boolean")) return false;
  const signers = v["signers"];
  if (!Array.isArray(signers) || !signers.every((s) => isRecord(s) && typeof s["subject"] === "string" && typeof s["weight"] === "number")) return false;
  const trustlines = v["trustlines"];
  if (trustlines !== null && (!Array.isArray(trustlines) || !trustlines.every((t2) => isRecord(t2) && typeof t2["asset"] === "string"))) return false;
  return true;
}

// ---------------------------------------------------------------- polling

type Poll = { ok: true; snapshot: WatchSnapshot } | { ok: false; missing?: boolean };

async function readSnapshot(req: WatchRequest, account: string, assets: readonly ParsedAsset[]): Promise<Poll> {
  const rpc: RpcConfig = { url: req.rpc.url, timeoutMs: req.timeoutMs, fetch: req.fetch };
  const keys = new Map<string, "account" | string>();
  keys.set(accountKey(account).toXdr("base64"), "account");
  for (const a of assets) keys.set(trustlineKey(account, a.asset).toXdr("base64"), a.label);

  const [entries, network] = await Promise.all([
    callRpc(rpc, "getLedgerEntries", { keys: [...keys.keys()] }, MAX_SIMULATION_RESPONSE_BYTES),
    callRpc(rpc, "getNetwork", {}, MAX_SIMULATION_RESPONSE_BYTES),
  ]);
  if (!entries.ok || !network.ok) return { ok: false };
  if (stringField(network.result, "passphrase") !== req.networkPassphrase) {
    const got = stringField(network.result, "passphrase");
    throw new CliError(EXIT.config, "rpc_network_mismatch", WATCH.rpcMismatch(got === null ? "an unknown network" : networkName(got), networkName(req.networkPassphrase)));
  }
  const latest = numberField(entries.result, "latestLedger");
  const raw = entries.result["entries"];
  if (latest === null || !Array.isArray(raw)) return { ok: false };

  let accountEntry: xdr.AccountEntry | null = null;
  const trustEntries = new Map<string, xdr.LedgerEntryData>();
  for (const e of raw) {
    if (!isRecord(e) || typeof e["key"] !== "string" || typeof e["xdr"] !== "string") return { ok: false };
    const label = keys.get(e["key"]);
    if (label === undefined) return { ok: false };
    let data: xdr.LedgerEntryData;
    try {
      data = xdr.LedgerEntryData.fromXdr(e["xdr"], "base64");
    } catch {
      return { ok: false };
    }
    if (label === "account") {
      if (data.type !== "account") return { ok: false };
      accountEntry = data.account;
    } else {
      if (data.type !== "trustline") return { ok: false };
      trustEntries.set(label, data);
    }
  }
  if (accountEntry === null) return { ok: false, missing: true };

  const entry = accountEntry;
  const thresholds = thresholdsOf(entry);
  const signers = entry.signers.map((s) => {
    const parsed = signerOf(s);
    return { type: parsed.type, subject: signerSubject(parsed), weight: parsed.weight };
  });
  const snapshot: WatchSnapshot = {
    ledger: latest,
    thresholds,
    flags: {
      authRequired: (entry.flags & 1) !== 0,
      authRevocable: (entry.flags & 2) !== 0,
      authImmutable: (entry.flags & 4) !== 0,
      authClawbackEnabled: (entry.flags & 8) !== 0,
    },
    homeDomain: sanitizeUntrusted(lenient(entry.homeDomain)),
    signers,
    trustlines:
      assets.length === 0
        ? null
        : assets.map((a) => {
            const data = trustEntries.get(a.label);
            if (data === undefined || data.type !== "trustline") {
              return { asset: a.label, status: "not_found" as const, balance: "", limit: "", flags: 0 };
            }
            const tl = data.trustLine;
            return {
              asset: assetLabel(tl.asset),
              status: "present" as const,
              balance: tl.balance.toString(),
              limit: tl.limit.toString(),
              flags: tl.flags,
            };
          }),
  };
  return { ok: true, snapshot };
}

// ---------------------------------------------------------------- diffing

function diff(prev: WatchSnapshot, next: WatchSnapshot): WatchChange[] {
  const out: WatchChange[] = [];

  const before = new Map(prev.signers.map((s) => [s.subject, s.weight]));
  const after = new Map(next.signers.map((s) => [s.subject, s.weight]));
  for (const [subject, weight] of after) {
    const was = before.get(subject);
    if (was === undefined) out.push({ field: "signer", action: "added", subject, from: null, to: weight });
    else if (was !== weight) out.push({ field: "signer", action: "weight_changed", subject, from: was, to: weight });
  }
  for (const [subject, weight] of before) {
    if (!after.has(subject)) out.push({ field: "signer", action: "removed", subject, from: weight, to: null });
  }

  for (const name of ["master", "low", "medium", "high"] as const) {
    if (prev.thresholds[name] !== next.thresholds[name]) {
      out.push({ field: "threshold", action: "changed", subject: name, from: prev.thresholds[name], to: next.thresholds[name] });
    }
  }
  for (const name of ["authRequired", "authRevocable", "authImmutable", "authClawbackEnabled"] as const) {
    if (prev.flags[name] !== next.flags[name]) {
      out.push({ field: "flag", action: "changed", subject: name, from: prev.flags[name], to: next.flags[name] });
    }
  }
  if (prev.homeDomain !== next.homeDomain) {
    out.push({ field: "home_domain", action: "changed", subject: "", from: prev.homeDomain, to: next.homeDomain });
  }

  if (prev.trustlines !== null && next.trustlines !== null) {
    const beforeTl = new Map(prev.trustlines.map((t) => [t.asset, t]));
    const afterTl = new Map(next.trustlines.map((t) => [t.asset, t]));
    for (const [asset, tl] of afterTl) {
      const was = beforeTl.get(asset);
      if (was === undefined || was.status === "not_found") {
        if (tl.status === "present") out.push({ field: "trustline", action: "added", subject: asset, from: was ?? null, to: tl });
      } else if (tl.status === "not_found") {
        out.push({ field: "trustline", action: "removed", subject: asset, from: was, to: tl });
      } else if (was.balance !== tl.balance || was.limit !== tl.limit || was.flags !== tl.flags) {
        out.push({ field: "trustline", action: "changed", subject: asset, from: was, to: tl });
      }
    }
    for (const [asset, tl] of beforeTl) {
      if (!afterTl.has(asset) && tl.status === "present") out.push({ field: "trustline", action: "removed", subject: asset, from: tl, to: null });
    }
  }
  return out;
}

// ---------------------------------------------------------------- delivery

async function deliver(req: WatchRequest, line: string, event: WatchEvent): Promise<void> {
  const url = req.webhook;
  if (url === null) return;
  for (let attempt = 1; attempt <= WEBHOOK_ATTEMPTS; attempt++) {
    let ok = false;
    try {
      const res = await req.fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: line });
      ok = res.ok;
    } catch {
      ok = false;
    }
    if (ok) return;
    if (attempt < WEBHOOK_ATTEMPTS) await req.sleep(500 * 2 ** (attempt - 1));
  }
  const failed: WatchEvent = {
    ...event,
    event: "webhook_failed",
    at: req.now().toISOString(),
    // Host only: a webhook URL's path or query is often its secret, and this line goes to logs.
    message: WATCH.webhookFailed(new URL(url).host, WEBHOOK_ATTEMPTS),
  };
  req.out(JSON.stringify(failed) + "\n");
}

async function runAction(req: WatchRequest, stdin: string, base: Pick<WatchEvent, "schema" | "address" | "network">): Promise<void> {
  if (req.exec === null || req.run === null) return;
  const outcome = await req.run({ command: req.exec, args: [], stdin: new TextEncoder().encode(stdin), timeoutMs: req.timeoutMs });
  if (!outcome.ok) {
    const failed: WatchEvent = { ...base, at: req.now().toISOString(), ledger: null, event: "exec_failed", message: WATCH.execFailed(req.exec) };
    req.out(JSON.stringify(failed) + "\n");
  }
}

// ---------------------------------------------------------------- helpers

function signerSubject(s: AuditSigner): string {
  switch (s.type) {
    case "ed25519":
      return s.key;
    case "pre_auth_tx":
    case "hash_x":
      return s.hash;
    case "ed25519_signed_payload":
      return `${s.key}:${s.payload}`;
  }
}

function lenient(s: { toString(): string }): string {
  try {
    return s.toString();
  } catch {
    return "";
  }
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function stringField(obj: Record<string, unknown>, key: string): string | null {
  const v = obj[key];
  return typeof v === "string" ? v : null;
}

function numberField(obj: Record<string, unknown>, key: string): number | null {
  const v = obj[key];
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? v : null;
}
