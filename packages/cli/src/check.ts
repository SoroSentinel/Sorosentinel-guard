import {
  analyze,
  analyzeAsync,
  analyzeAuthEntry,
  checkSnapshot,
  decodeEnvelope,
  type AnalysisResult,
  type AnalysisStatus,
  type AnalyzeContext,
  type AuthEntryAnalysisResult,
  type DecodedTransaction,
  type FindingCode,
  type NotChecked,
  type Severity,
} from "@sorosentinel/guard-core";

import { addressesOf, checkBook, type AddressBookReport, type BookEntry } from "./addressbook.ts";
import { probeNetwork } from "./endpoint.ts";
import { classify, identifyOtherXdr, type Classified } from "./input.ts";
import { networkName, resolveNetwork, type NetworkSource } from "./network.ts";
import { FINDING_DESCRIPTION, NOT_CHECKED_DESCRIPTION, SNAPSHOT_HINT, SNAPSHOT_LABEL, T } from "./text.ts";

/**
 * The analysis path shared by `sorosentinel check` and the MCP server. It takes
 * everything already resolved (no argv, no stdin, no files) so both callers run
 * the same rules in the same order; only the rendering differs.
 */

export const VERSION = "0.3.0";

/** Process exit codes. Documented in `sorosentinel help` and the README. */
export const EXIT = {
  noIssues: 0,
  findings: 1,
  usage: 2,
  partial: 3,
  unanalyzable: 4,
  config: 5,
} as const;

export type FailOn = Severity | "none";

export const SEVERITY_RANK: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

/** A problem reported before or instead of an analysis. */
export class CliError {
  readonly exitCode: number;
  readonly code: string;
  readonly message: string;
  readonly note: string | null;
  constructor(exitCode: number, code: string, message: string, note: string | null = null) {
    this.exitCode = exitCode;
    this.code = code;
    this.message = message;
    this.note = note;
  }
}

/** Findings at or above the threshold beat everything except an undecodable input. */
export function exitFor(status: AnalysisStatus, findings: readonly { severity: Severity }[], failOn: FailOn): number {
  if (status === "unanalyzable") return EXIT.unanalyzable;
  if (failOn !== "none" && findings.some((f) => SEVERITY_RANK[f.severity] <= SEVERITY_RANK[failOn])) return EXIT.findings;
  if (status === "partial") return EXIT.partial;
  return EXIT.noIssues;
}

/** A lookalike counts like a finding: it fails unless failOn is none, and never rescues an unanalyzable input. */
function withBook(code: number, ab: AddressBookReport | null, failOn: FailOn): number {
  if (code === EXIT.unanalyzable || ab === null || ab.lookalikes === 0 || failOn === "none") return code;
  return EXIT.findings;
}

export type XdrClassified = Extract<Classified, { kind: "xdr" }>;

export interface CheckSnapshot {
  /** Raw snapshot bytes as text; Guard caps and parses them. */
  data: string;
  bytes: number;
  pins: Readonly<Record<string, Uint8Array>>;
  minVersion: number | undefined;
  maxAge: number;
  /** True when fetched via `--snapshot-url`: non-stale verification failures exit 5 instead of falling back. */
  strict?: boolean;
}

export interface CheckBook {
  entries: BookEntry[];
  duplicates: number;
}

/** Everything `runCheck` needs, already read from argv, env or a tool call. */
export interface CheckRequest {
  /** Base64 envelope, auth entry, SEP-7 link or JSON with an `xdr` field. */
  text: string;
  /** Whether the text came from an argument; only changes the empty-input message. */
  fromArgs: boolean;
  /** `--network`, `null` to fall back to the input, the environment, then public. */
  networkFlag: string | undefined;
  /** `SOROSENTINEL_NETWORK`, if set. */
  envNetwork: string | undefined;
  asOf: Date;
  timeoutMs: number;
  failOn: FailOn;
  /** Already validated and display-formatted. */
  rpc: { url: string; display: string } | null;
  intel: { url: string; display: string } | null;
  snapshot: CheckSnapshot | null;
  book: CheckBook | null;
  fetch: typeof fetch;
  /**
   * `auto` mirrors the CLI: try a transaction envelope, then an auth entry,
   * then name other XDR. `auth_entry` analyzes only as an authorization entry.
   */
  expect?: "auto" | "auth_entry";
}

export interface CheckRun {
  exitCode: number;
  kind: "transaction" | "auth_entry";
  classified: XdrClassified;
  networkPassphrase: string;
  networkSource: NetworkSource;
  asOf: Date;
  result: AnalysisResult | AuthEntryAnalysisResult;
  addressBook: AddressBookReport | null;
  /** Decoded envelope fields for the human report; null for auth entries or failed decodes. */
  tx: DecodedTransaction | null;
  /** Human note when the RPC endpoint could not be used; null when it was or was not configured. */
  rpc: { display: string; note: string | null } | null;
}

/** Resolves the input and runs Guard. Throws `CliError` for anything that is not a result. */
export async function runCheck(req: CheckRequest): Promise<CheckRun> {
  const classified = expectXdr(classify(req.text), req.fromArgs);
  const network = resolveNetwork(req.networkFlag, classified.networkPassphrase, req.envNetwork);
  if (!network.ok) {
    throw network.error === "unknown_name"
      ? new CliError(EXIT.usage, "unknown_network", T.unknownNetwork(network.value.slice(0, 64)))
      : new CliError(EXIT.usage, "network_conflict", T.networkConflict(network.flag, network.input));
  }

  const ctx: AnalyzeContext = { networkPassphrase: network.passphrase, asOf: req.asOf };
  if (req.snapshot !== null) {
    if (req.snapshot.strict === true) {
      const net = networkName(network.passphrase);
      if (net === "public" || net === "testnet") {
        const verified = checkSnapshot(req.snapshot.data, {
          pinnedKeys: req.snapshot.pins,
          network: net,
          asOf: req.asOf,
          maxAgeSeconds: req.snapshot.maxAge,
          declaredLength: req.snapshot.bytes,
          ...(req.snapshot.minVersion === undefined ? {} : { minVersion: req.snapshot.minVersion }),
        });
        if (!verified.ok && verified.reason !== "stale") {
          throw new CliError(
            EXIT.config,
            "snapshot_rejected",
            T.snapshotRejected(SNAPSHOT_LABEL[verified.reason], SNAPSHOT_HINT[verified.reason] ?? null),
          );
        }
      }
    }
    ctx.snapshot = {
      data: req.snapshot.data,
      declaredLength: req.snapshot.bytes,
      pinnedKeys: req.snapshot.pins,
      maxAgeSeconds: req.snapshot.maxAge,
      ...(req.snapshot.minVersion === undefined ? {} : { minVersion: req.snapshot.minVersion }),
    };
  }
  if (req.intel !== null) ctx.intel = { url: req.intel.url, timeoutMs: req.timeoutMs, fetch: req.fetch };

  // Ask the RPC node which network it serves before sending it anything about the transaction.
  let rpcNote: string | null = null;
  if (req.rpc !== null) {
    const probe = await probeNetwork(req.rpc.url, req.fetch, req.timeoutMs);
    if (probe.ok && probe.passphrase !== network.passphrase) {
      throw new CliError(EXIT.config, "rpc_network_mismatch", T.rpcMismatch(networkName(probe.passphrase), networkName(network.passphrase)));
    }
    if (probe.ok) ctx.rpc = { url: req.rpc.url, timeoutMs: req.timeoutMs, fetch: req.fetch };
    else rpcNote = probe.reason === "unexpected reply" ? T.rpcUnexpected : T.rpcUnreachable(probe.reason + (probe.httpStatus === undefined ? "" : ` ${probe.httpStatus}`));
  }
  const rpc = req.rpc === null ? null : { display: req.rpc.display, note: rpcNote };
  const base = { classified, networkPassphrase: network.passphrase, networkSource: network.source, asOf: req.asOf, rpc };

  if (req.expect === "auth_entry") {
    return authEntryRun(analyzeAuthEntry(classified.base64, ctx), req, base);
  }

  const online = ctx.rpc !== undefined || ctx.intel !== undefined;
  const txResult = online ? await analyzeAsync(classified.base64, ctx) : analyze(classified.base64, ctx);
  if (!(txResult.status === "unanalyzable" && txResult.unanalyzableReason === "decode_failed")) {
    return transactionRun(txResult, req, base);
  }

  // Not an envelope: maybe the authorization entry a dApp asks a wallet to sign.
  const entry = analyzeAuthEntry(classified.base64, ctx);
  if (entry.status !== "unanalyzable") return authEntryRun(entry, req, base);

  const other = identifyOtherXdr(classified.base64);
  if (other !== null) throw new CliError(EXIT.usage, "other_xdr", T.otherXdr(other, T.otherXdrNote[other] ?? ""));

  // Undecodable: still a result, so `--json` consumers get the standard shape and exit 4.
  return transactionRun(txResult, req, base);
}

interface RunBase {
  classified: XdrClassified;
  networkPassphrase: string;
  networkSource: NetworkSource;
  asOf: Date;
  rpc: { display: string; note: string | null } | null;
}

function transactionRun(result: AnalysisResult, req: CheckRequest, base: RunBase): CheckRun {
  const decoded = decodeEnvelope(base.classified.base64, base.networkPassphrase);
  const addressBook = req.book === null ? null : checkBook(addressesOf(result), req.book.entries);
  const exitCode = withBook(exitFor(result.status, result.findings, req.failOn), addressBook, req.failOn);
  return { ...base, exitCode, kind: "transaction", result, addressBook, tx: decoded.ok ? decoded.tx : null };
}

function authEntryRun(result: AuthEntryAnalysisResult, req: CheckRequest, base: RunBase): CheckRun {
  const addressBook = req.book === null ? null : checkBook(addressesOf(result), req.book.entries);
  const exitCode = withBook(exitFor(result.status, result.findings, req.failOn), addressBook, req.failOn);
  return { ...base, exitCode, kind: "auth_entry", result, addressBook, tx: null };
}

/** Turns every non-XDR classification into the matching input error. */
export function expectXdr(input: Classified, fromArgs: boolean): XdrClassified {
  const fail = (code: string, message: string, note: string | null = null) => new CliError(EXIT.usage, code, message, note);
  switch (input.kind) {
    case "xdr":
      return input;
    case "empty":
      throw fail("empty_input", fromArgs ? T.emptyInput : T.emptyStdin);
    case "secret_key":
      throw fail("secret_key", T.secretKey, fromArgs ? T.secretKeyInArgs : null);
    case "account":
      throw fail("account_address", input.muxed ? T.accountMuxed : T.account);
    case "contract":
      throw fail("contract_address", T.contract);
    case "tx_hash":
      throw fail("transaction_hash", T.txHash);
    case "sep7_unsupported":
      throw fail("sep7_unsupported", T.sep7Unsupported(input.operation));
    case "sep7_missing_xdr":
      throw fail("sep7_missing_xdr", T.sep7MissingXdr);
    case "sep7_ambiguous":
      throw fail("sep7_ambiguous", T.sep7Ambiguous(input.param));
    case "json_invalid":
      throw fail("json_invalid", T.jsonInvalid);
    case "json_no_xdr":
      throw fail("json_no_xdr", T.jsonNoXdr);
    case "not_base64":
      throw input.reason === "character"
        ? fail("not_base64", T.notBase64Char(input.position))
        : fail("not_base64", T.notBase64Length(input.length));
    case "too_large":
      throw fail("too_large", T.tooLarge(input.length, input.max));
  }
}

/** The `--json` document for a completed check. */
export function checkDocument(run: CheckRun): Record<string, unknown> {
  return {
    schema: "sorosentinel.cli.check/1",
    version: VERSION,
    exitCode: run.exitCode,
    kind: run.kind,
    input: { source: run.classified.source, sep7: run.classified.sep7 },
    network: { name: networkName(run.networkPassphrase), passphrase: run.networkPassphrase, source: run.networkSource },
    asOf: run.asOf.toISOString(),
    rpc: run.rpc,
    result: run.result,
    addressBook: run.addressBook,
  };
}

/** The `codes --json` document, shared so the MCP tool cannot drift from the CLI. */
export function codesDocument(): Record<string, unknown> {
  return {
    schema: "sorosentinel.cli.codes/1",
    findings: Object.fromEntries(Object.entries(FINDING_DESCRIPTION) as [FindingCode, string][]),
    notChecked: Object.fromEntries(Object.entries(NOT_CHECKED_DESCRIPTION) as [NotChecked, string][]),
    exitCodes: EXIT,
  };
}

/** JSON with bigints as strings, so stroops survive every transport. */
export function jsonify(value: unknown, space = 2): string {
  return JSON.stringify(value, (_k, v: unknown) => (typeof v === "bigint" ? v.toString() : v), space);
}
