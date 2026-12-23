import { Account, Address, BASE_FEE, Contract, StrKey, TransactionBuilder, xdr } from "@stellar/stellar-sdk/base";

import { MAX_SIMULATION_RESPONSE_BYTES, callRpc, sanitizeUntrusted, type RpcConfig } from "@sorosentinel/guard-core";

import { accountKey, parseAuditAddress } from "./audit.ts";
import { CliError, EXIT, VERSION } from "./check.ts";
import { networkName, type NetworkSource } from "./network.ts";
import { COLOR } from "./render.ts";
import { ALLOWANCES } from "./text.ts";

/**
 * `sorosentinel allowances <G...>`: lists SEP-41 allowances from Intel's index,
 * then re-checks each one live by simulating the token's `allowance` function.
 * The live reply wins over the index. Revokes are built as unsigned envelopes,
 * never signed and never submitted.
 */

// Intel's endpoint should already bound its list; this is a second bound so one
// hostile or corrupt reply cannot make the CLI simulate unbounded work.
export const MAX_ROWS = 200;
const MAX_INTEL_BYTES = 1024 * 1024;
const MAX_EVENTS = 2_000;
const EVENTS_PAGE = 200;
// RPC scans about 10,000 ledgers per getEvents call, so a full 120,960-ledger
// window takes at least 13 calls even when nothing matches.
const EVENTS_PAGES = 50;
const WINDOW_RETRIES = 3;
// Stellar RPC keeps a node-configured, ledger-denominated event window (stock
// default 120,960 ledgers). The window in force is read per run from
// getHealth's oldestLedger, never assumed from a ledger cadence.

export type RowStatus = "live" | "expired" | "not_live" | "not_verified" | "unanalyzable";

export interface AllowanceRow {
  token: string;
  spender: string;
  indexed: { amount: string; expirationLedger: number; lastEventLedger: number };
  live: { amount: string } | null;
  status: RowStatus;
}

export interface AllowancesDocument {
  schema: "sorosentinel.cli.allowances/1";
  version: string;
  exitCode: number;
  account: { input: string; normalized: string; muxed: boolean };
  network: { name: string; passphrase: string; source: NetworkSource };
  asOf: string;
  rpc: { display: string };
  intel: { configured: boolean; source: "index" | "events"; display: string | null; detail: string | null };
  coverage: { latestLedger: number; fromLedger: number | null; toLedger: number | null; complete: boolean };
  rows: AllowanceRow[];
  revoke: { xdr: string; token: string; spender: string; expirationLedger: number; note: string } | null;
  notChecked: string[];
  attribution: string;
}

export interface AllowancesRequest {
  address: string;
  networkPassphrase: string;
  networkSource: NetworkSource;
  rpc: { url: string; display: string };
  intel: { url: string; display: string } | null;
  timeoutMs: number;
  asOf: Date;
  buildRevoke: string | null;
  fetch: typeof fetch;
}

export interface AllowancesRun {
  exitCode: number;
  document: AllowancesDocument;
}

interface IndexRow {
  token: string;
  spender: string;
  amount: string;
  expirationLedger: number;
  lastEventLedger: number;
  /** The raw index value carried control or bidi characters; it is never reinterpreted. */
  hostile: boolean;
}

interface ReadIndex {
  rows: IndexRow[];
  latestLedger: number | null;
  fromLedger: number | null;
  toLedger: number | null;
}

export async function runAllowances(req: AllowancesRequest): Promise<AllowancesRun> {
  const account = parseAuditAddress(req.address);
  const rpc: RpcConfig = { url: req.rpc.url, timeoutMs: req.timeoutMs, fetch: req.fetch };

  const accountKeyB64 = accountKey(account.normalized).toXdr("base64");
  const [entries, network] = await Promise.all([
    callRpc(rpc, "getLedgerEntries", { keys: [accountKeyB64] }, MAX_SIMULATION_RESPONSE_BYTES),
    callRpc(rpc, "getNetwork", {}, MAX_SIMULATION_RESPONSE_BYTES),
  ]);
  if (!entries.ok) throw rpcFailure(req.rpc.display, entries.failure);
  if (!network.ok) throw rpcFailure(req.rpc.display, network.failure);
  const passphrase = stringField(network.result, "passphrase");
  if (passphrase !== req.networkPassphrase) {
    throw new CliError(EXIT.config, "rpc_network_mismatch", ALLOWANCES.rpcMismatch(passphrase === null ? "unknown" : networkName(passphrase), networkName(req.networkPassphrase)));
  }
  const latestLedger = numberField(entries.result, "latestLedger");
  const rawEntries = entries.result["entries"];
  if (latestLedger === null || !Array.isArray(rawEntries)) throw unanalyzable("rpc_response", req.rpc.display);
  const entry = rawEntries[0] as Record<string, unknown> | undefined;
  if (rawEntries.length === 0) {
    throw new CliError(EXIT.unanalyzable, "account_not_found", ALLOWANCES.accountNotFound(networkName(req.networkPassphrase)), ALLOWANCES.accountNotFoundHint);
  }
  if (!isRecord(entry) || entry["key"] !== accountKeyB64 || typeof entry["xdr"] !== "string") throw unanalyzable("rpc_response", req.rpc.display);
  let accountEntry: xdr.LedgerEntryData;
  try {
    accountEntry = xdr.LedgerEntryData.fromXdr(entry["xdr"], "base64");
  } catch {
    throw unanalyzable("rpc_entry", req.rpc.display);
  }
  if (accountEntry.type !== "account") throw unanalyzable("rpc_entry", req.rpc.display);
  const seq = accountEntry.account.seqNum.toString();

  // ---------------------------------------------------------------- read the index

  let source: "index" | "events" = "events";
  let detail: string | null = ALLOWANCES.noIndex;
  let index: ReadIndex | null = null;
  if (req.intel !== null) {
    const read = await fetchIndex(req, account.normalized, req.networkPassphrase);
    if (read.ok) {
      source = "index";
      detail = null;
      index = read.index;
    } else {
      detail = read.detail;
    }
  }

  let eventsLimited = false;
  if (index === null) {
    const read = await readEvents(rpc, account.normalized, latestLedger);
    if (!read.ok) throw new CliError(EXIT.config, "events_unreachable", ALLOWANCES.eventsUnavailable(req.rpc.display));
    index = { rows: read.rows, latestLedger: read.latestLedger, fromLedger: read.fromLedger, toLedger: read.toLedger };
    eventsLimited = !read.complete;
  }

  const rows = sortRows(index.rows);
  if (rows.length > MAX_ROWS) {
    throw new CliError(EXIT.unanalyzable, "too_many_rows", ALLOWANCES.tooManyRows(rows.length, MAX_ROWS));
  }

  // ---------------------------------------------------------------- live check

  const checked: AllowanceRow[] = [];
  let unverified = 0;
  let unreadable = 0;
  for (const row of rows) {
    const indexed = { amount: row.amount, expirationLedger: row.expirationLedger, lastEventLedger: row.lastEventLedger };
    if (row.hostile || !StrKey.isValidContract(row.token)) {
      checked.push({ token: row.token, spender: row.spender, indexed, live: null, status: "unanalyzable" });
      unreadable++;
      continue;
    }
    if (!StrKey.isValidEd25519PublicKey(row.spender)) {
      checked.push({ token: row.token, spender: row.spender, indexed, live: null, status: "unanalyzable" });
      unreadable++;
      continue;
    }
    const live = await liveAllowance(rpc, req.networkPassphrase, account.normalized, seq, row.token, row.spender);
    const expired = row.expirationLedger !== 0 && row.expirationLedger <= latestLedger;
    if (live.kind === "amount") {
      const amount = live.amount;
      const status: RowStatus = expired ? "expired" : amount === "0" ? "not_live" : "live";
      checked.push({ token: row.token, spender: row.spender, indexed, live: { amount }, status });
    } else if (live.kind === "contract_error" || live.kind === "unreadable") {
      checked.push({ token: row.token, spender: row.spender, indexed, live: null, status: "unanalyzable" });
      unreadable++;
    } else {
      checked.push({ token: row.token, spender: row.spender, indexed, live: null, status: "not_verified" });
      unverified++;
    }
  }

  // ---------------------------------------------------------------- revoke builder

  let revoke: AllowancesDocument["revoke"] = null;
  if (req.buildRevoke !== null) {
    revoke = buildRevoke(req.buildRevoke, checked, account.normalized, seq, req.networkPassphrase);
  }

  const partial = source === "events" || eventsLimited || unverified > 0 || unreadable > 0;
  const exitCode = partial ? EXIT.partial : EXIT.noIssues;
  const notChecked: string[] = [];
  if (source === "events") notChecked.push("NC-OLDER-HISTORY");
  if (eventsLimited) notChecked.push("NC-EVENT-CAP");
  if (unverified > 0) notChecked.push("NC-LIVE-CHECK");
  if (unreadable > 0) notChecked.push("NC-TOKEN-ALLOWANCE");

  const document: AllowancesDocument = {
    schema: "sorosentinel.cli.allowances/1",
    version: VERSION,
    exitCode,
    account,
    network: { name: networkName(req.networkPassphrase), passphrase: req.networkPassphrase, source: req.networkSource },
    asOf: req.asOf.toISOString(),
    rpc: { display: req.rpc.display },
    intel: { configured: req.intel !== null, source, display: req.intel === null ? null : req.intel.display, detail },
    coverage: { latestLedger, fromLedger: index.fromLedger, toLedger: index.toLedger, complete: source === "index" && !eventsLimited },
    rows: checked,
    revoke,
    notChecked,
    attribution: ALLOWANCES.attribution,
  };
  return { exitCode, document };
}

function sortRows(rows: IndexRow[]): IndexRow[] {
  return [...rows].sort((a, b) => (a.token === b.token ? (a.spender < b.spender ? -1 : a.spender > b.spender ? 1 : 0) : a.token < b.token ? -1 : 1));
}

// ---------------------------------------------------------------- Intel index

type IndexRead = { ok: true; index: ReadIndex } | { ok: false; detail: string };

async function fetchIndex(req: AllowancesRequest, account: string, passphrase: string): Promise<IndexRead> {
  const intel = req.intel;
  if (intel === null) return { ok: false, detail: ALLOWANCES.noIndex };
  const url = `${intel.url.replace(/\/+$/, "")}/v1/allowances/${account}?network=${encodeURIComponent(networkName(passphrase))}`;
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const failed: IndexRead = { ok: false, detail: ALLOWANCES.indexUnreadable(intel.display) };
  const deadline = new Promise<IndexRead>((resolve) => {
    timer = setTimeout(() => {
      controller.abort();
      resolve(failed);
    }, req.timeoutMs);
  });
  const exchange = (async (): Promise<IndexRead> => {
    let res: Response;
    try {
      res = await req.fetch(url, {
        method: "GET",
        headers: { accept: "application/json" },
        signal: controller.signal,
        redirect: "error",
      });
    } catch {
      return { ok: false, detail: ALLOWANCES.indexUnreachable(intel.display) };
    }
    if (res.status === 404) return { ok: false, detail: ALLOWANCES.indexNotFound(intel.display) };
    if (!res.ok) return { ok: false, detail: ALLOWANCES.indexUnreadable(intel.display) };
    let text: string;
    try {
      text = await res.text();
    } catch {
      return failed;
    }
    if (text.length > MAX_INTEL_BYTES) return { ok: false, detail: ALLOWANCES.indexUnreadable(intel.display) };
    return parseIndex(text, account, intel.display);
  })();
  try {
    return await Promise.race([exchange, deadline]);
  } finally {
    clearTimeout(timer);
  }
}

function parseIndex(text: string, account: string, display: string): IndexRead {
  const unreadable: IndexRead = { ok: false, detail: ALLOWANCES.indexUnreadable(display) };
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    return unreadable;
  }
  if (!isRecord(body) || body["account"] !== account || !Array.isArray(body["allowances"])) return unreadable;
  const latestLedger = optionalNumber(body["latest_ledger"]);
  const fromLedger = optionalNumber(body["covered_from_ledger"]);
  const toLedger = optionalNumber(body["covered_to_ledger"]);
  if (latestLedger === undefined || fromLedger === undefined || toLedger === undefined) return unreadable;
  // Intel reports null coverage until its projection has processed a ledger.
  // That is not a malformed reply and not "no allowances exist": rows without
  // coverage would contradict the contract, so only an empty one is accepted.
  if (toLedger === null) {
    if (body["allowances"].length > 0) return unreadable;
    return { ok: false, detail: ALLOWANCES.indexNoCoverage(display) };
  }
  if (latestLedger === null || fromLedger === null || fromLedger > toLedger) return unreadable;
  const rows: IndexRow[] = [];
  for (const raw of body["allowances"]) {
    if (!isRecord(raw)) return unreadable;
    const token = raw["token"];
    const spender = raw["spender"];
    const amount = raw["amount"];
    const expirationLedger = number(raw["expiration_ledger"]);
    const lastEventLedger = number(raw["last_event_ledger"]);
    if (typeof token !== "string" || typeof spender !== "string") return unreadable;
    if (typeof amount !== "string" || !/^(0|[1-9]\d{0,38})$/.test(amount)) return unreadable;
    if (expirationLedger === null || lastEventLedger === null) return unreadable;
    const cleanToken = sanitizeUntrusted(token).slice(0, 64);
    const cleanSpender = sanitizeUntrusted(spender).slice(0, 64);
    rows.push({
      token: cleanToken,
      spender: cleanSpender,
      amount,
      expirationLedger,
      lastEventLedger,
      hostile: cleanToken !== token || cleanSpender !== spender,
    });
  }
  return { ok: true, index: { rows, latestLedger, fromLedger, toLedger } };
}

// ---------------------------------------------------------------- RPC event fallback

type EventsRead =
  | { ok: true; rows: IndexRow[]; latestLedger: number; fromLedger: number; toLedger: number; complete: boolean }
  | { ok: false };

interface RawEvent {
  contractId: string;
  ledger: number;
  topic: unknown[];
  value: string;
}

async function readEvents(rpc: RpcConfig, account: string, latestLedger: number): Promise<EventsRead> {
  // getEvents errors when startLedger predates the node's retained window, so
  // ask getHealth for the oldest ledger actually held and start there.
  const oldest = await oldestLedger(rpc, latestLedger);
  if (oldest === null) return { ok: false };
  let from = oldest;
  const owner = new Address(account).toScVal().toXDR("base64");
  const approve = xdr.ScVal.scvSymbol("approve").toXDR("base64");
  // Topic 0 is the event name, topic 1 the owner, topic 2 the spender. A topic
  // filter matches only events with exactly that many topics, and a Stellar
  // Asset Contract appends the asset as a fourth, so both shapes are asked for.
  // getEvents: startLedger is inclusive and must be omitted once a cursor is
  // used; a cursor selects events strictly after the last one in the reply.
  const filters = [{ type: "contract", topics: [[approve, owner, "*"], [approve, owner, "*", "*"]] }];
  const latest = new Map<string, IndexRow>();
  let cursor: string | null = null;
  let complete = false;
  let scannedTo = from;
  let seen = 0;
  for (let page = 0; page < EVENTS_PAGES; page++) {
    const params: Record<string, unknown> = { filters, pagination: { limit: EVENTS_PAGE } };
    if (cursor === null) params["startLedger"] = from;
    else params["pagination"] = { limit: EVENTS_PAGE, cursor };
    let reply = await callRpc(rpc, "getEvents", params, MAX_SIMULATION_RESPONSE_BYTES);
    // The node drops its oldest ledger every few seconds, so `from` may have
    // left the window since getHealth. Retry only when the window really moved.
    for (let retry = 0; !reply.ok && cursor === null && retry < WINDOW_RETRIES; retry++) {
      const moved = await oldestLedger(rpc, latestLedger);
      if (moved === null || moved <= from) break;
      from = moved;
      scannedTo = moved;
      reply = await callRpc(rpc, "getEvents", { ...params, startLedger: from }, MAX_SIMULATION_RESPONSE_BYTES);
    }
    if (!reply.ok) return { ok: false };
    const rawEvents = reply.result["events"];
    if (!Array.isArray(rawEvents)) return { ok: false };
    for (const raw of rawEvents) {
      if (!isRecord(raw) || typeof raw["contractId"] !== "string" || !Array.isArray(raw["topic"]) || typeof raw["value"] !== "string") {
        return { ok: false };
      }
      const ledger = number(raw["ledger"]);
      if (ledger === null) return { ok: false };
      const decoded = decodeApprove({
        contractId: raw["contractId"],
        ledger,
        topic: raw["topic"],
        value: raw["value"],
      }, account);
      if (decoded === null) continue;
      const key = `${decoded.token}\u0000${decoded.spender}`;
      const previous = latest.get(key);
      if (previous === undefined || decoded.lastEventLedger >= previous.lastEventLedger) latest.set(key, decoded);
    }
    seen += rawEvents.length;
    const next = reply.result["cursor"];
    const previousCursor: string | null = cursor;
    cursor = typeof next === "string" && next !== "" ? next : null;
    // One call covers a bounded ledger range, so a short or empty page does not
    // mean the window is done: only the cursor's ledger says how far it got.
    const reached = cursor === null ? latestLedger : cursorLedger(cursor);
    if (reached !== null) scannedTo = Math.max(scannedTo, Math.min(reached, latestLedger));
    if (rawEvents.length < EVENTS_PAGE && reached !== null && reached >= latestLedger) {
      complete = true;
      break;
    }
    if (cursor === null || cursor === previousCursor || seen >= MAX_EVENTS) break;
  }
  return { ok: true, rows: [...latest.values()], latestLedger, fromLedger: from, toLedger: scannedTo, complete };
}

/** Oldest ledger the node still holds, or null when it does not say or it is out of range. */
async function oldestLedger(rpc: RpcConfig, latestLedger: number): Promise<number | null> {
  const health = await callRpc(rpc, "getHealth", {}, MAX_SIMULATION_RESPONSE_BYTES);
  if (!health.ok) return null;
  const oldest = numberField(health.result, "oldestLedger");
  return oldest === null || oldest < 1 || oldest > latestLedger ? null : oldest;
}

/** Ledger of a getEvents cursor (`<TOID>-<index>`, ledger in the TOID's high 32 bits); null when it has another shape. */
function cursorLedger(cursor: string): number | null {
  const m = /^(\d{1,19})-\d{1,10}$/.exec(cursor);
  return m === null ? null : Number(BigInt(m[1] ?? "0") >> 32n);
}

/** Null when the event is not a decodable SEP-41 approve; unreadable events are skipped, never guessed.
 * SEP-41 (v0.5.2, updated 2026-08-24): topics `[approve, from, spender]`; data
 * `[amount: i128, live_until_ledger: u32]` or `{ amount, live_until_ledger }`. */
function decodeApprove(raw: RawEvent, account: string): IndexRow | null {
  if (raw.topic.length < 3) return null;
  try {
    const name = xdr.ScVal.fromXdr(asBase64(raw.topic[0]), "base64");
    if (name.type !== "scvSymbol" || name.sym.toString() !== "approve") return null;
    const from = addressOf(xdr.ScVal.fromXdr(asBase64(raw.topic[1]), "base64"));
    const spender = addressOf(xdr.ScVal.fromXdr(asBase64(raw.topic[2]), "base64"));
    if (from !== account || spender === null) return null;
    if (!StrKey.isValidContract(raw.contractId)) return null;
    const data = xdr.ScVal.fromXdr(raw.value, "base64");
    const approval = approveBody(data);
    if (approval === null || approval.amount < 0n) return null;
    return {
      token: raw.contractId,
      spender,
      amount: approval.amount.toString(),
      expirationLedger: approval.expiration,
      lastEventLedger: raw.ledger,
      hostile: false,
    };
  } catch {
    return null;
  }
}

function approveBody(data: xdr.ScVal): { amount: bigint; expiration: number } | null {
  if (data.type === "scvVec") {
    const vec = data.vec;
    if (vec === null || vec.length !== 2) return null;
    const [amountVal, expirationVal] = vec;
    if (amountVal === undefined || expirationVal === undefined) return null;
    const amount = i128(amountVal);
    const expiration = u32(expirationVal);
    return amount === null || expiration === null ? null : { amount, expiration };
  }
  if (data.type === "scvMap") {
    const map = data.map;
    if (map === null) return null;
    let amount: bigint | null = null;
    let expiration: number | null = null;
    for (const entry of map) {
      if (entry.key.type !== "scvSymbol") continue;
      const name = entry.key.sym.toString();
      if (name === "amount") amount = i128(entry.val);
      else if (name === "live_until_ledger") expiration = u32(entry.val);
    }
    return amount === null || expiration === null ? null : { amount, expiration };
  }
  return null;
}

function asBase64(v: unknown): string {
  if (typeof v !== "string") throw new TypeError("topic");
  return v;
}

// ---------------------------------------------------------------- live check

type LiveResult =
  | { kind: "amount"; amount: string }
  | { kind: "contract_error" }
  | { kind: "unreadable" }
  | { kind: "rpc" };

async function liveAllowance(
  rpc: RpcConfig,
  passphrase: string,
  account: string,
  seq: string,
  token: string,
  spender: string,
): Promise<LiveResult> {
  let envelope: string;
  try {
    const call = new Contract(token).call("allowance", new Address(account).toScVal(), new Address(spender).toScVal());
    const tx = new TransactionBuilder(new Account(account, seq), { fee: BASE_FEE, networkPassphrase: passphrase })
      .addOperation(call)
      .setTimeout(0)
      .build();
    envelope = tx.toXDR();
  } catch {
    return { kind: "unreadable" };
  }
  const reply = await callRpc(rpc, "simulateTransaction", { transaction: envelope }, MAX_SIMULATION_RESPONSE_BYTES);
  if (!reply.ok) return { kind: "rpc" };
  if (Object.hasOwn(reply.result, "error")) return { kind: "contract_error" };
  const results = reply.result["results"];
  if (!Array.isArray(results) || results.length !== 1 || !isRecord(results[0]) || typeof results[0]["xdr"] !== "string") {
    return { kind: "unreadable" };
  }
  try {
    const ret = xdr.ScVal.fromXdr(results[0]["xdr"], "base64");
    if (ret.type !== "scvI128") return { kind: "unreadable" };
    const amount = i128(ret);
    if (amount === null) return { kind: "unreadable" };
    return { kind: "amount", amount: amount >= 0n ? amount.toString() : "0" };
  } catch {
    return { kind: "unreadable" };
  }
}

// ---------------------------------------------------------------- revoke builder

function buildRevoke(
  spec: string,
  rows: AllowanceRow[],
  account: string,
  seq: string,
  passphrase: string,
): AllowancesDocument["revoke"] {
  const colon = spec.indexOf(":");
  const token = colon === -1 ? "" : spec.slice(0, colon);
  const spender = colon === -1 ? "" : spec.slice(colon + 1);
  if (!StrKey.isValidContract(token) || !StrKey.isValidEd25519PublicKey(spender)) {
    throw new CliError(EXIT.usage, "bad_revoke", ALLOWANCES.badRevoke);
  }
  const row = rows.find((r) => r.token === token && r.spender === spender);
  if (row === undefined) throw new CliError(EXIT.usage, "no_such_allowance", ALLOWANCES.noSuchAllowance(`${token}:${spender}`));
  let envelope: string;
  try {
    // SEP-41: live_until_ledger cannot be less than the current ledger unless
    // amount is 0. This envelope is signed and submitted later, so a read-time
    // ledger would go stale; 0 is valid for a zero amount and cannot expire.
    const zero = xdr.ScVal.scvI128(new xdr.Int128Parts({ hi: xdr.Int64.fromString("0"), lo: xdr.Uint64.fromString("0") }));
    const call = new Contract(token).call(
      "approve",
      new Address(account).toScVal(),
      new Address(spender).toScVal(),
      zero,
      xdr.ScVal.scvU32(0),
    );
    const tx = new TransactionBuilder(new Account(account, seq), { fee: BASE_FEE, networkPassphrase: passphrase })
      .addOperation(call)
      .setTimeout(0)
      .build();
    envelope = tx.toXDR();
  } catch {
    throw new CliError(EXIT.unanalyzable, "revoke_build", ALLOWANCES.revokeBuild);
  }
  return { xdr: envelope, token, spender, expirationLedger: 0, note: ALLOWANCES.revokeNote };
}

// ---------------------------------------------------------------- ScVal helpers

function addressOf(v: xdr.ScVal): string | null {
  if (v.type !== "scvAddress") return null;
  try {
    return Address.fromScVal(v).toString();
  } catch {
    return null;
  }
}

function i128(v: xdr.ScVal): bigint | null {
  if (v.type !== "scvI128") return null;
  const parts = v.i128;
  try {
    return BigInt(parts.hi.toString()) * (1n << 64n) + BigInt(parts.lo.toString());
  } catch {
    return null;
  }
}

function u32(v: xdr.ScVal): number | null {
  if (v.type !== "scvU32") return null;
  const n = v.u32;
  return Number.isSafeInteger(n) && n >= 0 ? n : null;
}

function number(v: unknown): number | null {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? v : null;
}

function optionalNumber(v: unknown): number | null | undefined {
  if (v === null || v === undefined) return null;
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? v : undefined;
}

function stringField(obj: Record<string, unknown>, key: string): string | null {
  const v = obj[key];
  return typeof v === "string" ? v : null;
}

function numberField(obj: Record<string, unknown>, key: string): number | null {
  return number(obj[key]);
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function rpcFailure(display: string, failure: { status: string; reason?: string; httpStatus?: number }): CliError {
  const detail = sanitizeUntrusted(
    [failure.status, failure.reason, failure.httpStatus === undefined ? null : String(failure.httpStatus)].filter((p): p is string => p !== undefined && p !== null).join(" "),
  );
  return new CliError(EXIT.config, "rpc_unreachable", ALLOWANCES.rpcFailure(display, detail));
}

function unanalyzable(reason: string, detail: string): CliError {
  return new CliError(EXIT.unanalyzable, reason, ALLOWANCES.unanalyzable(sanitizeUntrusted(detail).slice(0, 64)));
}

// ---------------------------------------------------------------- human report

const STATUS_TEXT: Record<RowStatus, string> = {
  live: ALLOWANCES.statusLive,
  expired: ALLOWANCES.statusExpired,
  not_live: ALLOWANCES.statusNotLive,
  not_verified: ALLOWANCES.statusNotVerified,
  unanalyzable: ALLOWANCES.statusUnanalyzable,
};

export function renderAllowances(doc: AllowancesDocument, style: typeof COLOR): string {
  const lines: string[] = [];
  lines.push(`${ALLOWANCES.title} ${doc.account.normalized}`);
  if (doc.account.muxed) lines.push(ALLOWANCES.muxed);
  lines.push(`${ALLOWANCES.network}: ${doc.network.name} (${doc.network.source})`);
  lines.push(`${ALLOWANCES.ledger}: ${doc.coverage.latestLedger}`);
  lines.push(doc.intel.source === "index" ? `${ALLOWANCES.sourceIndex}: ${doc.intel.display ?? ""}` : `${ALLOWANCES.sourceEvents}: ${doc.intel.detail ?? ""}`);
  const coverage =
    doc.coverage.fromLedger === null
      ? ALLOWANCES.coverageUnknown
      : ALLOWANCES.coverage(doc.coverage.fromLedger, doc.coverage.toLedger ?? doc.coverage.latestLedger);
  lines.push(coverage);
  if (doc.rows.length === 0) {
    lines.push(doc.coverage.fromLedger === null ? ALLOWANCES.noneUnknown : ALLOWANCES.none(doc.coverage.fromLedger));
  } else {
    lines.push(`${ALLOWANCES.list}:`);
    for (const row of doc.rows) {
      const amount = row.live === null ? `${row.indexed.amount} (${ALLOWANCES.indexed})` : row.live.amount;
      lines.push(`  ${row.token}:${row.spender}  ${ALLOWANCES.amount} ${amount}  ${ALLOWANCES.expiration} ${row.indexed.expirationLedger === 0 ? ALLOWANCES.never : String(row.indexed.expirationLedger)}  ${STATUS_TEXT[row.status]}`);
    }
  }
  if (doc.notChecked.length > 0) lines.push(`${ALLOWANCES.notChecked}: ${doc.notChecked.join(", ")}`);
  if (doc.revoke !== null) {
    lines.push(ALLOWANCES.revokeTitle);
    lines.push(doc.revoke.xdr);
    lines.push(doc.revoke.note);
  }
  const paint = (s: string) => (style === COLOR ? `\u001b[2m${s}\u001b[0m` : s);
  lines.push(paint(ALLOWANCES.attribution));
  return lines.join("\n") + "\n";
}
