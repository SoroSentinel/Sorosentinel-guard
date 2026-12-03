import { parseArgs } from "node:util";

import {
  DEFAULT_MAX_AGE_SECONDS,
  MAX_SNAPSHOT_BYTES,
  MAX_SIMULATION_TIMEOUT_MS,
  analyze,
  analyzeAsync,
  analyzeAuthEntry,
  decodeEnvelope,
  type AnalysisResult,
  type AnalyzeContext,
  type AuthEntryAnalysisResult,
  type FindingCode,
  type NotChecked,
  type Severity,
} from "@sorosentinel/guard-core";

import { addressesOf, checkBook, parseBook, type AddressBookReport, type BookEntry } from "./addressbook.ts";
import { checkEndpoint, probeNetwork } from "./endpoint.ts";
import { classify, identifyOtherXdr, type Classified } from "./input.ts";
import { MAX_INPUT_BYTES, type Io, type ReadFailure } from "./io.ts";
import { networkName, resolveNetwork, type NetworkSource } from "./network.ts";
import { COLOR, PLAIN, renderAddressBook, renderAuthEntry, renderTransaction, type ReportContext } from "./render.ts";
import { parsePins, readSnapshot } from "./snapshot.ts";
import { COMMANDS, FINDING_DESCRIPTION, NOT_CHECKED_DESCRIPTION, T } from "./text.ts";

export const VERSION = "0.1.0";

/** Process exit codes. Documented in `sorosentinel help` and the README. */
export const EXIT = {
  noIssues: 0,
  findings: 1,
  usage: 2,
  partial: 3,
  unanalyzable: 4,
  config: 5,
} as const;

const DEFAULT_TIMEOUT_MS = 10_000;
const SEVERITY_RANK: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
type FailOn = Severity | "none";

/** A problem reported before or instead of an analysis. */
class CliError {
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

const OPTIONS = {
  network: { type: "string", short: "n" },
  rpc: { type: "string" },
  intel: { type: "string" },
  snapshot: { type: "string" },
  pin: { type: "string", multiple: true },
  "min-version": { type: "string" },
  "max-age": { type: "string" },
  "as-of": { type: "string" },
  timeout: { type: "string" },
  offline: { type: "boolean" },
  "fail-on": { type: "string" },
  json: { type: "boolean" },
  color: { type: "boolean" },
  "no-color": { type: "boolean" },
  file: { type: "string", short: "f" },
  known: { type: "string", short: "k" },
  help: { type: "boolean", short: "h" },
  version: { type: "boolean", short: "v" },
} as const;

type Values = Record<string, string | boolean | Array<string | boolean> | undefined>;

/** Runs the CLI and returns the exit code. Never throws for bad input. */
export async function main(io: Io): Promise<number> {
  const wantsJson = io.argv.includes("--json");
  try {
    return await run(io);
  } catch (e) {
    if (!(e instanceof CliError)) throw e;
    if (wantsJson) {
      io.out(JSON.stringify({ schema: "sorosentinel.cli.error/1", exitCode: e.exitCode, error: { code: e.code, message: e.message, note: e.note } }, null, 2) + "\n");
    } else {
      io.err(`sorosentinel: ${e.message}\n${e.note === null ? "" : `${e.note}\n`}`);
    }
    return e.exitCode;
  }
}

async function run(io: Io): Promise<number> {
  let parsed: { values: Values; positionals: string[] };
  try {
    parsed = parseArgs({ args: [...io.argv], options: { ...OPTIONS }, allowPositionals: true, strict: true });
  } catch (e) {
    const detail = e instanceof Error ? e.message.split("\n")[0]?.replace(/\.$/, "") ?? "Invalid arguments" : "Invalid arguments";
    throw new CliError(EXIT.usage, "bad_option", T.badOption(detail));
  }
  const { values } = parsed;
  const positionals = [...parsed.positionals];

  if (values["version"] === true) return print(io, `sorosentinel ${VERSION}\n`);
  let command = positionals[0];
  if (command !== undefined && (COMMANDS as readonly string[]).includes(command)) positionals.shift();
  else if (command !== undefined && looksLikeCommand(command)) {
    throw new CliError(EXIT.usage, "unknown_command", T.unknownCommand(command, suggest(command)));
  } else command = "check";

  if (values["help"] === true || command === "help") return print(io, T.usage + "\n");
  if (command === "version") return print(io, `sorosentinel ${VERSION}\n`);
  if (command === "codes") return codes(io, values["json"] === true);
  return check(io, values, positionals);
}

function print(io: Io, text: string): number {
  io.out(text);
  return EXIT.noIssues;
}

/** A short lowercase word is a mistyped command, never a base64 envelope (those start "AAAA"). */
function looksLikeCommand(s: string): boolean {
  return /^[a-z][a-z-]{1,14}$/.test(s);
}

function suggest(s: string): string | null {
  let best: string | null = null;
  let bestDistance = 3;
  for (const c of COMMANDS) {
    const d = distance(s, c);
    if (d < bestDistance) [best, bestDistance] = [c, d];
  }
  return best;
}

function distance(a: string, b: string): number {
  const row = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    let prev = row[0] ?? 0;
    row[0] = i;
    for (let j = 1; j <= b.length; j++) {
      const tmp = row[j] ?? 0;
      row[j] = Math.min((row[j] ?? 0) + 1, (row[j - 1] ?? 0) + 1, prev + (a[i - 1] === b[j - 1] ? 0 : 1));
      prev = tmp;
    }
  }
  return row[b.length] ?? 0;
}

// ---------------------------------------------------------------- check

interface Settings {
  json: boolean;
  color: boolean;
  failOn: FailOn;
  asOf: Date;
  timeoutMs: number;
  networkFlag: string | undefined;
  rpc: { url: string; display: string } | null;
  intel: { url: string; display: string } | null;
  snapshot: { path: string; pins: Record<string, Uint8Array>; minVersion: number | undefined; maxAge: number } | null;
  known: string | null;
}

async function check(io: Io, values: Values, positionals: string[]): Promise<number> {
  const settings = readSettings(io, values);
  const raw = await readInput(io, values, positionals);
  if (raw === null) {
    // The empty state: nothing given and nobody piping anything in.
    io.err(T.welcome + "\n");
    return EXIT.usage;
  }

  const input = classify(raw.text);
  const classified = expectXdr(input, raw.fromArgs);

  const network = resolveNetwork(settings.networkFlag, classified.networkPassphrase, io.env["SOROSENTINEL_NETWORK"]);
  if (!network.ok) {
    throw network.error === "unknown_name"
      ? new CliError(EXIT.usage, "unknown_network", T.unknownNetwork(network.value.slice(0, 64)))
      : new CliError(EXIT.usage, "network_conflict", T.networkConflict(network.flag, network.input));
  }

  const ctx: AnalyzeContext = { networkPassphrase: network.passphrase, asOf: settings.asOf };
  if (settings.snapshot !== null) {
    const file = readSnapshot(io, settings.snapshot.path);
    if (!file.ok) throw fileError(settings.snapshot.path, file.reason, MAX_SNAPSHOT_BYTES);
    ctx.snapshot = {
      data: file.data,
      declaredLength: file.bytes,
      pinnedKeys: settings.snapshot.pins,
      maxAgeSeconds: settings.snapshot.maxAge,
      ...(settings.snapshot.minVersion === undefined ? {} : { minVersion: settings.snapshot.minVersion }),
    };
  }
  const book = settings.known === null ? null : loadBook(io, settings.known);
  if (settings.intel !== null) ctx.intel = { url: settings.intel.url, timeoutMs: settings.timeoutMs, fetch: io.fetch };

  // Ask the RPC node which network it serves before sending it anything about the transaction.
  let rpcNote: string | null = null;
  if (settings.rpc !== null) {
    const probe = await probeNetwork(settings.rpc.url, io.fetch, settings.timeoutMs);
    if (probe.ok && probe.passphrase !== network.passphrase) {
      throw new CliError(EXIT.config, "rpc_network_mismatch", T.rpcMismatch(networkName(probe.passphrase), networkName(network.passphrase)));
    }
    if (probe.ok) ctx.rpc = { url: settings.rpc.url, timeoutMs: settings.timeoutMs, fetch: io.fetch };
    else rpcNote = probe.reason === "unexpected reply" ? T.rpcUnexpected : T.rpcUnreachable(probe.reason + (probe.httpStatus === undefined ? "" : ` ${probe.httpStatus}`));
  }

  const report: ReportContext = {
    networkName: networkName(network.passphrase),
    networkNote: networkNote(network.source, classified.source),
    asOf: settings.asOf,
    rpc: settings.rpc === null ? null : { display: settings.rpc.display, note: rpcNote },
    sep7: classified.sep7,
    tx: null,
  };

  const style = settings.color ? COLOR : PLAIN;
  const online = ctx.rpc !== undefined || ctx.intel !== undefined;
  const txResult = online ? await analyzeAsync(classified.base64, ctx) : analyze(classified.base64, ctx);

  if (txResult.status !== "unanalyzable" || txResult.unanalyzableReason !== "decode_failed") {
    const decoded = decodeEnvelope(classified.base64, network.passphrase);
    report.tx = decoded.ok ? decoded.tx : null;
    const ab = book === null ? null : checkBook(addressesOf(txResult), book.entries);
    const exitCode = withBook(exitFor(txResult.status, txResult.findings, settings.failOn), ab, settings.failOn);
    emit(io, settings, exitCode, "transaction", classified, network.source, network.passphrase, txResult, ab, () =>
      renderTransaction(txResult, report, style) + bookText(ab, book, style),
    );
    return exitCode;
  }

  // Not an envelope: maybe the authorization entry a dApp asks a wallet to sign.
  const entry = analyzeAuthEntry(classified.base64, ctx);
  if (entry.status !== "unanalyzable") {
    const ab = book === null ? null : checkBook(addressesOf(entry), book.entries);
    const exitCode = withBook(exitFor(entry.status, entry.findings, settings.failOn), ab, settings.failOn);
    emit(io, settings, exitCode, "auth_entry", classified, network.source, network.passphrase, entry, ab, () =>
      renderAuthEntry(entry, report, style) + bookText(ab, book, style),
    );
    return exitCode;
  }

  const other = identifyOtherXdr(classified.base64);
  if (other !== null) {
    throw new CliError(EXIT.usage, "other_xdr", T.otherXdr(other, T.otherXdrNote[other] ?? ""));
  }
  // Undecodable: still a result, so --json consumers get the standard shape and exit 4.
  emit(io, settings, EXIT.unanalyzable, "transaction", classified, network.source, network.passphrase, txResult, null, () =>
    renderTransaction(txResult, report, style) + `\n${T.notXdr}\n`,
  );
  return EXIT.unanalyzable;
}

function emit(
  io: Io,
  settings: Settings,
  exitCode: number,
  kind: "transaction" | "auth_entry",
  input: Extract<Classified, { kind: "xdr" }>,
  networkSource: NetworkSource,
  passphrase: string,
  result: AnalysisResult | AuthEntryAnalysisResult,
  addressBook: AddressBookReport | null,
  human: () => string,
): void {
  if (!settings.json) {
    io.out(human());
    return;
  }
  const doc = {
    schema: "sorosentinel.cli.check/1",
    version: VERSION,
    exitCode,
    kind,
    input: { source: input.source, sep7: input.sep7 },
    network: { name: networkName(passphrase), passphrase, source: networkSource },
    asOf: settings.asOf.toISOString(),
    result,
    addressBook,
  };
  io.out(JSON.stringify(doc, (_k, v: unknown) => (typeof v === "bigint" ? v.toString() : v), 2) + "\n");
}

/** Findings at or above the threshold beat everything except an undecodable input. */
export function exitFor(status: AnalysisResult["status"], findings: readonly { severity: Severity }[], failOn: FailOn): number {
  if (status === "unanalyzable") return EXIT.unanalyzable;
  if (failOn !== "none" && findings.some((f) => SEVERITY_RANK[f.severity] <= SEVERITY_RANK[failOn])) return EXIT.findings;
  if (status === "partial") return EXIT.partial;
  return EXIT.noIssues;
}

function networkNote(source: NetworkSource, inputSource: string): string | null {
  switch (source) {
    case "flag":
      return null;
    case "input":
      return inputSource === "sep7" ? "from the SEP-7 request" : "from the input JSON";
    case "env":
      return "from SOROSENTINEL_NETWORK";
    case "default":
      return T.networkAssumed;
  }
}

/** Turns every non-XDR classification into the matching input error. */
function expectXdr(input: Classified, fromArgs: boolean): Extract<Classified, { kind: "xdr" }> {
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

/** Null means the empty state: no argument, no file, and an interactive stdin with nothing typed. */
async function readInput(io: Io, values: Values, positionals: string[]): Promise<{ text: string; fromArgs: boolean } | null> {
  if (positionals.length > 1) throw new CliError(EXIT.usage, "too_many_inputs", T.tooManyInputs);
  const file = typeof values["file"] === "string" ? values["file"] : undefined;
  const arg = positionals[0];
  if (file !== undefined && arg !== undefined) throw new CliError(EXIT.usage, "input_and_file", T.inputAndFile);

  if (file !== undefined) {
    const r = io.readFile(file, MAX_INPUT_BYTES);
    if (!r.ok) throw fileError(file, r.reason, MAX_INPUT_BYTES);
    return { text: r.text, fromArgs: false };
  }
  if (arg !== undefined && arg !== "-") return { text: arg, fromArgs: true };
  if (arg === undefined && io.stdinIsTTY) return null;
  if (io.stdinIsTTY) io.err(T.pastePrompt + "\n");
  const r = await io.readStdin(MAX_INPUT_BYTES);
  if (!r.ok) {
    throw r.reason === "too_large"
      ? new CliError(EXIT.usage, "too_large", T.stdinTooLarge(MAX_INPUT_BYTES))
      : new CliError(EXIT.config, "stdin_unreadable", T.fileUnreadable("stdin"));
  }
  if (r.text.trim() === "") throw new CliError(EXIT.usage, "empty_input", T.emptyStdin);
  return { text: r.text, fromArgs: false };
}

function fileError(path: string, reason: ReadFailure, max: number): CliError {
  const shown = path.replace(/[\p{Cc}\p{Cf}]/gu, "");
  switch (reason) {
    case "not_found":
      return new CliError(EXIT.config, "file_not_found", T.fileNotFound(shown));
    case "is_directory":
      return new CliError(EXIT.config, "file_is_directory", T.fileIsDirectory(shown));
    case "unreadable":
      return new CliError(EXIT.config, "file_unreadable", T.fileUnreadable(shown));
    case "too_large":
      return new CliError(EXIT.config, "file_too_large", T.fileTooLarge(shown, max));
  }
}

function readSettings(io: Io, values: Values): Settings {
  const str = (k: string): string | undefined => (typeof values[k] === "string" ? (values[k] as string) : undefined);
  const usage = (code: string, message: string) => new CliError(EXIT.usage, code, message);

  const asOfRaw = str("as-of");
  const asOf = asOfRaw === undefined ? io.now() : new Date(asOfRaw);
  if (!Number.isFinite(asOf.getTime()) || (asOfRaw !== undefined && !/^\d{4}-\d{2}-\d{2}/.test(asOfRaw))) throw usage("bad_as_of", T.badAsOf);

  const int = (flag: string, min: number, max: number): number | undefined => {
    const v = str(flag);
    if (v === undefined) return undefined;
    const n = Number(v);
    if (!/^\d+$/.test(v) || !Number.isSafeInteger(n) || n < min || n > max) throw usage("bad_integer", T.badInteger(`--${flag}`, min, max));
    return n;
  };
  const timeoutMs = int("timeout", 1, MAX_SIMULATION_TIMEOUT_MS) ?? DEFAULT_TIMEOUT_MS;
  const maxAge = int("max-age", 1, 7 * 24 * 3600) ?? DEFAULT_MAX_AGE_SECONDS;
  const minVersion = int("min-version", 1, Number.MAX_SAFE_INTEGER);

  const failOnRaw = str("fail-on") ?? "info";
  if (!["critical", "high", "medium", "low", "info", "none"].includes(failOnRaw)) throw usage("bad_fail_on", T.badFailOn);

  const offline = values["offline"] === true;
  const endpoint = (flag: string, envName: string) => {
    const raw = str(flag) ?? (offline ? undefined : io.env[envName]);
    if (raw === undefined || raw.trim() === "") return null;
    const c = checkEndpoint(raw.trim());
    if (!c.ok) throw usage("bad_url", c.reason === "insecure" ? T.insecureUrl(`--${flag}`) : T.badUrl(`--${flag}`));
    return { url: c.url, display: c.display };
  };

  const pinValues = (values["pin"] as string[] | undefined) ?? [];
  const snapshotPath = str("snapshot");
  let snapshot: Settings["snapshot"] = null;
  if (snapshotPath === undefined && pinValues.length > 0) throw usage("pin_without_snapshot", T.pinWithoutSnapshot);
  if (snapshotPath !== undefined) {
    if (pinValues.length === 0) throw usage("snapshot_without_pin", T.snapshotWithoutPin);
    const pins = parsePins(pinValues);
    if (!pins.ok) throw usage(pins.error, pins.error === "bad_pin" ? T.badPin(pins.value.slice(0, 64)) : T.duplicatePin(pins.value));
    snapshot = { path: snapshotPath, pins: pins.pins, minVersion, maxAge };
  }

  const json = values["json"] === true;
  const env = io.env;
  const color =
    values["no-color"] === true
      ? false
      : values["color"] === true || (env["FORCE_COLOR"] !== undefined && env["FORCE_COLOR"] !== "0")
        ? true
        : !json && io.stdoutIsTTY && env["NO_COLOR"] === undefined && env["TERM"] !== "dumb";

  return {
    json,
    color: color && !json,
    failOn: failOnRaw as FailOn,
    asOf,
    timeoutMs,
    networkFlag: str("network"),
    rpc: endpoint("rpc", "SOROSENTINEL_RPC_URL"),
    intel: endpoint("intel", "SOROSENTINEL_INTEL_URL"),
    snapshot,
    known: str("known") ?? (io.env["SOROSENTINEL_KNOWN"]?.trim() || null),
  };
}

// ---------------------------------------------------------------- codes

function codes(io: Io, json: boolean): number {
  const findings = Object.entries(FINDING_DESCRIPTION) as [FindingCode, string][];
  const notChecked = Object.entries(NOT_CHECKED_DESCRIPTION) as [NotChecked, string][];
  if (json) {
    io.out(JSON.stringify({ schema: "sorosentinel.cli.codes/1", findings: Object.fromEntries(findings), notChecked: Object.fromEntries(notChecked), exitCodes: EXIT }, null, 2) + "\n");
    return EXIT.noIssues;
  }
  const width = 26;
  const lines = ["Finding codes: what each check looks for in a transaction", ""];
  for (const [code, text] of findings) lines.push(`  ${code.padEnd(width)}${text}`);
  lines.push("", "Not-checked codes: what a result did not cover", "");
  for (const [code, text] of notChecked) lines.push(`  ${code.padEnd(width)}${text}`);
  io.out(lines.join("\n") + "\n");
  return EXIT.noIssues;
}

// ---------------------------------------------------------------- address book

interface LoadedBook {
  entries: BookEntry[];
  duplicates: number;
}

function loadBook(io: Io, path: string): LoadedBook {
  const r = io.readFile(path, MAX_INPUT_BYTES);
  if (!r.ok) throw fileError(path, r.reason, MAX_INPUT_BYTES);
  const parsed = parseBook(r.text);
  if (parsed.ok) return parsed;
  const shown = path.replace(/[\p{Cc}\p{Cf}]/gu, "");
  switch (parsed.error) {
    case "secret_key":
      throw new CliError(EXIT.config, "address_book_secret_key", T.bookSecret(shown));
    case "bad_line":
      throw new CliError(EXIT.config, "address_book_bad_line", T.bookBadLine(shown, parsed.line));
    case "too_many":
      throw new CliError(EXIT.config, "address_book_too_large", T.bookTooMany(parsed.max));
  }
}

/** A lookalike counts like a finding: it fails unless --fail-on none, and never rescues an unanalyzable input. */
function withBook(code: number, ab: AddressBookReport | null, failOn: FailOn): number {
  if (code === EXIT.unanalyzable || ab === null || ab.lookalikes === 0 || failOn === "none") return code;
  return EXIT.findings;
}

function bookText(ab: AddressBookReport | null, book: LoadedBook | null, style: typeof COLOR): string {
  return book === null || ab === null ? renderAddressBook(null, 0, style) : renderAddressBook(ab, book.duplicates, style);
}
