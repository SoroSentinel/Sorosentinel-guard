import { parseArgs } from "node:util";

import {
  DEFAULT_MAX_AGE_SECONDS,
  MAX_SNAPSHOT_BYTES,
  MAX_SIMULATION_TIMEOUT_MS,
  checkSnapshot,
  type AnalysisResult,
  type AuthEntryAnalysisResult,
} from "@sorosentinel/guard-core";

import { parseBook, type AddressBookReport } from "./addressbook.ts";
import { parseAuditAddress, renderAudit, runAudit } from "./audit.ts";
import { renderAllowances, runAllowances } from "./allowances.ts";
import { parseContractAddress, renderContract, runContract } from "./contract.ts";
import { DEFAULT_EVERY_MS, MIN_EVERY_MS, runWatch } from "./watch.ts";
import { checkEndpoint } from "./endpoint.ts";
import { containsSecretSeed } from "./input.ts";
import { MAX_INPUT_BYTES, type Io, type ReadFailure } from "./io.ts";
import { networkName, resolveNetwork, type NetworkSource } from "./network.ts";
import { COLOR, PLAIN, renderAddressBook, renderAuthEntry, renderTransaction, type ReportContext } from "./render.ts";
import { fetchSnapshot, parsePins, readSnapshot, snapshotUrl, type FetchFailure } from "./snapshot.ts";
import {
  CliError,
  EXIT,
  VERSION,
  checkDocument,
  codesDocument,
  jsonify,
  runCheck,
  type CheckBook,
  type CheckSnapshot,
  type CheckRun,
  type FailOn,
} from "./check.ts";
import {
  COMMANDS, ALLOWANCES, AUDIT, CONTRACT, FINDING_DESCRIPTION, LINK, NOT_CHECKED_DESCRIPTION, SNAPSHOT_HINT, SNAPSHOT_LABEL,
  T, WATCH,
} from "./text.ts";
import { checkUrl } from "./link.ts";

export { EXIT, VERSION };
export { exitFor } from "./check.ts";

const DEFAULT_TIMEOUT_MS = 10_000;

const OPTIONS = {
  network: { type: "string", short: "n" },
  rpc: { type: "string" },
  intel: { type: "string" },
  snapshot: { type: "string" },
  "snapshot-url": { type: "string" },
  out: { type: "string" },
  pin: { type: "string", multiple: true },
  "min-version": { type: "string" },
  "max-age": { type: "string" },
  "as-of": { type: "string" },
  timeout: { type: "string" },
  offline: { type: "boolean" },
  "fail-on": { type: "string" },
  json: { type: "boolean" },
  format: { type: "string" },
  color: { type: "boolean" },
  "no-color": { type: "boolean" },
  file: { type: "string", short: "f" },
  known: { type: "string", short: "k" },
  asset: { type: "string", multiple: true },
  scanner: { type: "string" },
  "scanner-sha256": { type: "string" },
  every: { type: "string" },
  state: { type: "string" },
  webhook: { type: "string" },
  exec: { type: "string" },
  "build-revoke": { type: "string" },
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
      io.out(jsonify({ schema: "sorosentinel.cli.error/1", exitCode: e.exitCode, error: { code: e.code, message: e.message, note: e.note } }) + "\n");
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
  if (command === "codes") return codes(io, values["json"] === true, typeof values["format"] === "string" ? values["format"] : undefined);
  if (command === "snapshot") return snapshot(io, values, positionals);
  if (command === "audit") return audit(io, values, positionals);
  if (command === "contract") return contract(io, values, positionals);
  if (command === "watch") return watch(io, values, positionals);
  if (command === "allowances") return allowances(io, values, positionals);
  if (command === "link") return link(io, values, positionals);
  return check(io, values, positionals);
}

// ---------------------------------------------------------------- link

async function link(io: Io, values: Values, positionals: string[]): Promise<number> {
  const raw = await readInput(io, values, positionals);
  if (raw === null) {
    io.err(T.welcome + "\n");
    return EXIT.usage;
  }
  const network = typeof values["network"] === "string" ? values["network"] : undefined;
  const url = checkUrl(raw.text, { network, fromArgs: raw.fromArgs });
  if (values["json"] === true) {
    io.out(JSON.stringify({ schema: "sorosentinel.cli.link/1", version: VERSION, url }, null, 2) + "\n");
  } else {
    io.out(url + "\n");
    if (io.stdoutIsTTY) io.err(LINK.note + "\n");
  }
  return EXIT.noIssues;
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
  snapshot: { path: string | null; url: string | null; pins: Record<string, Uint8Array>; minVersion: number | undefined; maxAge: number } | null;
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

  const book = settings.known === null ? null : loadBook(io, settings.known);
  const run = await runCheck({
    text: raw.text,
    fromArgs: raw.fromArgs,
    networkFlag: settings.networkFlag,
    envNetwork: io.env["SOROSENTINEL_NETWORK"],
    asOf: settings.asOf,
    timeoutMs: settings.timeoutMs,
    failOn: settings.failOn,
    rpc: settings.rpc,
    intel: settings.intel,
    snapshot: await loadSnapshot(io, settings),
    book,
    fetch: io.fetch,
  });

  const style = settings.color ? COLOR : PLAIN;
  const report: ReportContext = {
    networkName: networkName(run.networkPassphrase),
    networkNote: networkNote(run.networkSource, run.classified.source),
    asOf: run.asOf,
    rpc: run.rpc,
    sep7: run.classified.sep7,
    tx: run.tx,
  };
  emit(io, settings, run, humanReport(run, report, style, book ?? null));
  return run.exitCode;
}

function humanReport(run: CheckRun, report: ReportContext, style: typeof COLOR, book: CheckBook | null): string {
  if (run.kind === "transaction") {
    const result = run.result as AnalysisResult;
    const text = renderTransaction(result, report, style);
    // An input that is neither an envelope nor an auth entry says so instead of a book line.
    if (result.status === "unanalyzable" && result.txHash === null) return text + `\n${T.notXdr}\n`;
    return text + bookText(run.addressBook, book, style);
  }
  return renderAuthEntry(run.result as AuthEntryAnalysisResult, report, style) + bookText(run.addressBook, book, style);
}

function emit(io: Io, settings: Settings, run: CheckRun, human: string): void {
  if (!settings.json) {
    io.out(human);
    return;
  }
  io.out(jsonify(checkDocument(run)) + "\n");
}

async function loadSnapshot(io: Io, settings: Settings): Promise<CheckSnapshot | null> {
  const snapshot = settings.snapshot;
  if (snapshot === null) return null;
  let data: string;
  let bytes: number;
  if (snapshot.path !== null) {
    const file = readSnapshot(io, snapshot.path);
    if (!file.ok) throw fileError(snapshot.path, file.reason, MAX_SNAPSHOT_BYTES);
    data = file.data;
    bytes = file.bytes;
  } else if (snapshot.url !== null) {
    const fetched = await fetchSnapshot(snapshot.url, io.fetch, settings.timeoutMs);
    if (!fetched.ok) throw new CliError(EXIT.config, "snapshot_unreachable", T.snapshotUnreachable(fetchReason(fetched.reason, fetched.detail)));
    data = fetched.data;
    bytes = fetched.bytes;
  } else {
    return null;
  }
  return {
    data,
    bytes,
    pins: snapshot.pins,
    minVersion: snapshot.minVersion,
    maxAge: snapshot.maxAge,
    strict: snapshot.url !== null,
  };
}

/** Short, user-facing wording for each transport failure; the URL's origin never goes in the message. */
function fetchReason(reason: FetchFailure, detail: string | undefined): string {
  switch (reason) {
    case "bad_url":
      return "not a valid URL";
    case "insecure":
      return "not an https URL";
    case "timeout":
      return "timed out";
    case "network":
      return "network error";
    case "http":
      return `server answered ${detail ?? "with an error"}`;
    case "too_large":
      return `larger than ${MAX_SNAPSHOT_BYTES} bytes`;
    case "decoding":
      return "not UTF-8 text";
  }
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

function readSettings(io: Io, values: Values, allowBarePins = false): Settings {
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
  const snapshotUrlFlag = str("snapshot-url");
  let snapshot: Settings["snapshot"] = null;
  const barePins = snapshotPath === undefined && snapshotUrlFlag === undefined && pinValues.length > 0;
  if (barePins && !allowBarePins) throw usage("pin_without_snapshot", T.pinWithoutSnapshot);
  if (snapshotPath !== undefined && snapshotUrlFlag !== undefined) throw usage("snapshot_and_url", T.snapshotUrlAndFile);
  if (snapshotPath !== undefined || snapshotUrlFlag !== undefined || barePins) {
    if (pinValues.length === 0) throw usage("snapshot_without_pin", T.snapshotWithoutPin);
    const pins = parsePins(pinValues);
    if (!pins.ok) throw usage(pins.error, pins.error === "bad_pin" ? T.badPin(pins.value.slice(0, 64)) : T.duplicatePin(pins.value));
    let url: string | null = null;
    if (snapshotUrlFlag !== undefined) {
      const c = checkEndpoint(snapshotUrlFlag);
      if (!c.ok) throw usage("bad_url", c.reason === "insecure" ? T.insecureUrl("--snapshot-url") : T.badUrl("--snapshot-url"));
      url = c.url;
    }
    snapshot = { path: snapshotPath ?? null, url, pins: pins.pins, minVersion, maxAge };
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

// ---------------------------------------------------------------- audit

async function audit(io: Io, values: Values, positionals: string[]): Promise<number> {
  if (positionals.length !== 1) throw new CliError(EXIT.usage, "missing_address", AUDIT.auditNeedsAddress);
  const settings = readSettings(io, values);
  const network = resolveNetwork(settings.networkFlag, null, io.env["SOROSENTINEL_NETWORK"]);
  if (!network.ok) {
    throw network.error === "unknown_name"
      ? new CliError(EXIT.usage, "unknown_network", T.unknownNetwork(network.value.slice(0, 64)))
      : new CliError(EXIT.usage, "network_conflict", T.networkConflict(network.flag, network.input));
  }
  parseAuditAddress(positionals[0] ?? "");
  if (settings.rpc === null) throw new CliError(EXIT.config, "rpc_required", AUDIT.needsRpc);

  const assets = Array.isArray(values["asset"]) ? (values["asset"] as string[]) : [];
  const book = settings.known === null ? null : loadBook(io, settings.known);
  const run = await runAudit({
    address: positionals[0] ?? "",
    networkPassphrase: network.passphrase,
    networkSource: network.source,
    rpc: settings.rpc,
    assets,
    book: book?.entries ?? null,
    timeoutMs: settings.timeoutMs,
    fetch: io.fetch,
    failOn: settings.failOn,
  });
  if (settings.json) io.out(jsonify(run.document) + "\n");
  else io.out(renderAudit(run.document, settings.color ? COLOR : PLAIN));
  return run.exitCode;
}

// ---------------------------------------------------------------- contract

async function contract(io: Io, values: Values, positionals: string[]): Promise<number> {
  if (positionals.length !== 1) throw new CliError(EXIT.usage, "missing_contract", CONTRACT.contractNeedsAddress);
  const settings = readSettings(io, values);
  const network = resolveNetwork(settings.networkFlag, null, io.env["SOROSENTINEL_NETWORK"]);
  if (!network.ok) {
    throw network.error === "unknown_name"
      ? new CliError(EXIT.usage, "unknown_network", T.unknownNetwork(network.value.slice(0, 64)))
      : new CliError(EXIT.usage, "network_conflict", T.networkConflict(network.flag, network.input));
  }
  parseContractAddress(positionals[0] ?? "");
  if (settings.rpc === null) throw new CliError(EXIT.config, "rpc_required", CONTRACT.needsRpc);

  const scanner = typeof values["scanner"] === "string" ? values["scanner"].trim() : "";
  if (scanner === "") throw new CliError(EXIT.usage, "missing_scanner", CONTRACT.needsScanner);
  const scannerShaRaw = typeof values["scanner-sha256"] === "string" ? values["scanner-sha256"].toLowerCase() : null;
  if (scannerShaRaw !== null && !/^[0-9a-f]{64}$/.test(scannerShaRaw)) throw new CliError(EXIT.usage, "bad_scanner_checksum", CONTRACT.badChecksum);

  const run = await runContract({
    address: positionals[0] ?? "",
    networkPassphrase: network.passphrase,
    networkSource: network.source,
    rpc: settings.rpc,
    scanner,
    scannerSha256: scannerShaRaw,
    timeoutMs: settings.timeoutMs,
    asOf: settings.asOf,
    fetch: io.fetch,
    readFileBytes: io.readFileBytes ?? null,
    run: io.run ?? null,
  });
  if (settings.json) io.out(jsonify(run.document) + "\n");
  else io.out(renderContract(run.document, settings.color ? COLOR : PLAIN));
  return run.exitCode;
}

// ---------------------------------------------------------------- watch

async function watch(io: Io, values: Values, positionals: string[]): Promise<number> {
  if (positionals.length !== 1) throw new CliError(EXIT.usage, "missing_address", WATCH.watchNeedsAddress);
  const settings = readSettings(io, values);
  const network = resolveNetwork(settings.networkFlag, null, io.env["SOROSENTINEL_NETWORK"]);
  if (!network.ok) {
    throw network.error === "unknown_name"
      ? new CliError(EXIT.usage, "unknown_network", T.unknownNetwork(network.value.slice(0, 64)))
      : new CliError(EXIT.usage, "network_conflict", T.networkConflict(network.flag, network.input));
  }
  const address = parseAuditAddress(positionals[0] ?? "");
  if (settings.rpc === null) throw new CliError(EXIT.config, "rpc_required", WATCH.needsRpc);

  const everyRaw = typeof values["every"] === "string" ? values["every"] : undefined;
  const everyMs = everyRaw === undefined ? DEFAULT_EVERY_MS : durationMs(everyRaw);
  if (everyMs === null || everyMs < MIN_EVERY_MS) throw new CliError(EXIT.usage, "bad_every", WATCH.badEvery(MIN_EVERY_MS / 1000));

  let webhook: string | null = null;
  const webhookRaw = typeof values["webhook"] === "string" ? values["webhook"].trim() : "";
  if (webhookRaw !== "") {
    let parsed: URL;
    try {
      parsed = new URL(webhookRaw);
    } catch {
      throw new CliError(EXIT.usage, "bad_webhook", WATCH.badWebhook);
    }
    if (parsed.protocol !== "https:") throw new CliError(EXIT.usage, "bad_webhook", WATCH.badWebhook);
    webhook = parsed.href;
  }

  const execRaw = typeof values["exec"] === "string" ? values["exec"].trim() : "";
  if (execRaw.includes("\0") || execRaw.includes("\n")) throw new CliError(EXIT.usage, "bad_exec", WATCH.badExec);
  const exec = execRaw === "" ? null : execRaw;

  const statePath = typeof values["state"] === "string" ? values["state"] : defaultStatePath(io, networkName(network.passphrase), address.normalized);
  const assets = Array.isArray(values["asset"]) ? (values["asset"] as string[]) : [];
  const control = { stopped: false };
  const stop = new AbortController();
  io.onStop?.(() => {
    control.stopped = true;
    // Ends the wait between polls, so Ctrl-C does not hang for up to `--every`.
    stop.abort();
  });

  return runWatch({
    address: positionals[0] ?? "",
    networkPassphrase: network.passphrase,
    networkSource: network.source,
    rpc: settings.rpc,
    assets,
    everyMs,
    statePath,
    webhook,
    exec,
    timeoutMs: settings.timeoutMs,
    fetch: io.fetch,
    readFile: (path, max) => io.readFile(path, max),
    writeFile: io.writeFile ?? null,
    run: io.run ?? null,
    sleep: io.sleep ?? ((ms) => new Promise((resolve) => setTimeout(resolve, ms))),
    now: io.now,
    out: io.out,
    control,
    signal: stop.signal,
  });
}

function durationMs(raw: string): number | null {
  const m = /^(\d+)(s|m|h)$/.exec(raw);
  if (m === null) return null;
  const n = Number(m[1]);
  const ms = m[2] === "s" ? n * 1000 : m[2] === "m" ? n * 60_000 : n * 3_600_000;
  return Number.isSafeInteger(ms) ? ms : null;
}

function defaultStatePath(io: Io, network: string, address: string): string {
  const xdg = io.env["XDG_CONFIG_HOME"]?.trim();
  const home = io.env["HOME"]?.trim();
  const base = xdg !== undefined && xdg !== "" ? xdg : home !== undefined && home !== "" ? `${home}/.config` : null;
  if (base === null) throw new CliError(EXIT.config, "state_path", WATCH.statePath);
  return `${base}/sorosentinel/watch/${network}-${address}.json`;
}

// ---------------------------------------------------------------- allowances

async function allowances(io: Io, values: Values, positionals: string[]): Promise<number> {
  if (positionals.length !== 1) throw new CliError(EXIT.usage, "missing_address", ALLOWANCES.allowancesNeedsAddress);
  const settings = readSettings(io, values);
  const network = resolveNetwork(settings.networkFlag, null, io.env["SOROSENTINEL_NETWORK"]);
  if (!network.ok) {
    throw network.error === "unknown_name"
      ? new CliError(EXIT.usage, "unknown_network", T.unknownNetwork(network.value.slice(0, 64)))
      : new CliError(EXIT.usage, "network_conflict", T.networkConflict(network.flag, network.input));
  }
  parseAuditAddress(positionals[0] ?? "");
  if (settings.rpc === null) throw new CliError(EXIT.config, "rpc_required", ALLOWANCES.needsRpc);

  let buildRevoke: string | null = null;
  const revokeRaw = typeof values["build-revoke"] === "string" ? values["build-revoke"].trim() : "";
  if (revokeRaw !== "") {
    if (containsSecretSeed(revokeRaw)) throw new CliError(EXIT.usage, "secret_key", ALLOWANCES.secretKey);
    buildRevoke = revokeRaw;
  }

  const run = await runAllowances({
    address: positionals[0] ?? "",
    networkPassphrase: network.passphrase,
    networkSource: network.source,
    rpc: settings.rpc,
    intel: settings.intel,
    timeoutMs: settings.timeoutMs,
    asOf: settings.asOf,
    buildRevoke,
    fetch: io.fetch,
  });
  if (settings.json) io.out(jsonify(run.document) + "\n");
  else io.out(renderAllowances(run.document, settings.color ? COLOR : PLAIN));
  return run.exitCode;
}

// ---------------------------------------------------------------- snapshot

/** `snapshot fetch` and `snapshot verify`: download or verify a signed snapshot against a pinned key. */
async function snapshot(io: Io, values: Values, positionals: string[]): Promise<number> {
  const sub = positionals[0];
  if (sub === undefined || sub === "help") return print(io, T.snapshotFetchUsage + "\n");
  if (sub === "verify") return snapshotVerify(io, values, positionals.slice(1));
  if (sub !== "fetch") throw new CliError(EXIT.usage, "unknown_command", T.snapshotUnknownSub(sub.slice(0, 32)));
  const settings = readSettings(io, values, true);

  const network = resolveNetwork(settings.networkFlag, null, io.env["SOROSENTINEL_NETWORK"]);
  if (!network.ok) {
    throw network.error === "unknown_name"
      ? new CliError(EXIT.usage, "unknown_network", T.unknownNetwork(network.value.slice(0, 64)))
      : new CliError(EXIT.usage, "network_conflict", T.networkConflict(network.flag, network.input));
  }
  const name = networkName(network.passphrase);
  if (name !== "public" && name !== "testnet") throw new CliError(EXIT.config, "snapshot_network", T.snapshotNetworks);
  if (settings.snapshot === null) throw new CliError(EXIT.usage, "snapshot_without_pin", T.snapshotNeedsPin);
  const pins = settings.snapshot;

  const url = snapshotUrl(name);
  const fetched = await fetchSnapshot(url, io.fetch, settings.timeoutMs);
  if (!fetched.ok) throw new CliError(EXIT.config, "snapshot_unreachable", T.snapshotUnreachable(fetchReason(fetched.reason, fetched.detail)));

  const check = checkSnapshot(fetched.data, {
    pinnedKeys: pins.pins,
    network: name,
    asOf: settings.asOf,
    maxAgeSeconds: pins.maxAge,
    ...(pins.minVersion === undefined ? {} : { minVersion: pins.minVersion }),
  });
  if (!check.ok) {
    throw new CliError(EXIT.config, "snapshot_rejected", T.snapshotRejected(SNAPSHOT_LABEL[check.reason], SNAPSHOT_HINT[check.reason] ?? null));
  }

  const out = typeof values["out"] === "string" ? values["out"] : `snapshot-${name}-latest.json`;
  if (out === "-") {
    io.out(fetched.data);
  } else {
    if (io.writeFile === undefined) throw new CliError(EXIT.config, "snapshot_write", T.snapshotNoWriter);
    if (!io.writeFile(out, fetched.data)) throw new CliError(EXIT.config, "snapshot_write", T.fileUnreadable(out.replace(/[\p{Cc}\p{Cf}]/gu, "")));
  }

  if (settings.json) {
    io.out(
      jsonify({
        schema: "sorosentinel.cli.snapshot/1",
        exitCode: EXIT.noIssues,
        network: name,
        version: check.snapshot.version,
        key_id: check.snapshot.key_id,
        generated_at: check.snapshot.generated_at,
        ruleset_version: check.snapshot.ruleset_version,
        entries: check.snapshot.entries.length,
        bytes: fetched.bytes,
        url: fetched.url,
        path: out === "-" ? null : out,
      }) + "\n",
    );
  } else if (out !== "-") {
    io.out(T.snapshotWrote(out, check.snapshot.version, check.snapshot.key_id) + "\n");
  }
  return EXIT.noIssues;
}

/** `snapshot verify`: verify a local snapshot file against a pinned key, exiting 5 on any failure. */
function snapshotVerify(io: Io, values: Values, positionals: string[]): number {
  if (positionals.length > 1) throw new CliError(EXIT.usage, "too_many_inputs", T.tooManyInputs);
  const settings = readSettings(io, values, true);
  const filePath = positionals[0] ?? settings.snapshot?.path ?? undefined;
  if (positionals.length === 1 && settings.snapshot?.path !== null && settings.snapshot?.path !== undefined) {
    throw new CliError(EXIT.usage, "too_many_inputs", T.tooManyInputs);
  }
  if (filePath === undefined || filePath.trim() === "") {
    throw new CliError(EXIT.usage, "bad_option", T.snapshotVerifyUsage);
  }

  const network = resolveNetwork(settings.networkFlag, null, io.env["SOROSENTINEL_NETWORK"]);
  if (!network.ok) {
    throw network.error === "unknown_name"
      ? new CliError(EXIT.usage, "unknown_network", T.unknownNetwork(network.value.slice(0, 64)))
      : new CliError(EXIT.usage, "network_conflict", T.networkConflict(network.flag, network.input));
  }
  const name = networkName(network.passphrase);
  if (name !== "public" && name !== "testnet") throw new CliError(EXIT.config, "snapshot_network", T.snapshotNetworks);
  if (settings.snapshot === null) throw new CliError(EXIT.usage, "snapshot_without_pin", T.snapshotNeedsPin);
  const pins = settings.snapshot;

  const file = readSnapshot(io, filePath);
  if (!file.ok) throw fileError(filePath, file.reason, MAX_SNAPSHOT_BYTES);

  const check = checkSnapshot(file.data, {
    pinnedKeys: pins.pins,
    network: name,
    asOf: settings.asOf,
    maxAgeSeconds: pins.maxAge,
    ...(pins.minVersion === undefined ? {} : { minVersion: pins.minVersion }),
  });
  if (!check.ok) {
    throw new CliError(EXIT.config, "snapshot_rejected", T.snapshotFileRejected(SNAPSHOT_LABEL[check.reason], SNAPSHOT_HINT[check.reason] ?? null));
  }

  if (settings.json) {
    io.out(
      jsonify({
        schema: "sorosentinel.cli.snapshot/1",
        exitCode: EXIT.noIssues,
        network: name,
        version: check.snapshot.version,
        key_id: check.snapshot.key_id,
        generated_at: check.snapshot.generated_at,
        ruleset_version: check.snapshot.ruleset_version,
        entries: check.snapshot.entries.length,
        bytes: file.bytes,
        path: filePath,
      }) + "\n",
    );
  } else {
    io.out(T.snapshotVerified(filePath, check.snapshot.version, check.snapshot.entries.length, check.snapshot.key_id) + "\n");
  }
  return EXIT.noIssues;
}

// ---------------------------------------------------------------- codes

function codes(io: Io, json: boolean, format: string | undefined): number {
  const findings = Object.entries(FINDING_DESCRIPTION) as [string, string][];
  const notChecked = Object.entries(NOT_CHECKED_DESCRIPTION) as [string, string][];
  if (json) {
    io.out(jsonify(codesDocument()) + "\n");
    return EXIT.noIssues;
  }
  if (format === "markdown") {
    const lines = ["# Finding codes", "", "| Code | Description |", "|---|---|"];
    for (const [code, text] of findings) lines.push(`| \`${code}\` | ${text} |`);
    lines.push("", "# Not-checked codes", "", "| Code | Description |", "|---|---|");
    for (const [code, text] of notChecked) lines.push(`| \`${code}\` | ${text} |`);
    io.out(lines.join("\n") + "\n");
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

function loadBook(io: Io, path: string): CheckBook {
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

function bookText(ab: AddressBookReport | null, book: CheckBook | null, style: typeof COLOR): string {
  return book === null || ab === null ? renderAddressBook(null, 0, style) : renderAddressBook(ab, book.duplicates, style);
}
