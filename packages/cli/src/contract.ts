import { createHash } from "node:crypto";

import { StrKey, xdr } from "@stellar/stellar-sdk/base";

import { MAX_SIMULATION_RESPONSE_BYTES, callRpc, sanitizeUntrusted, type RpcConfig } from "@sorosentinel/guard-core";

import { CliError, EXIT, VERSION } from "./check.ts";
import { containsSecretSeed } from "./input.ts";
import { networkName, type NetworkSource } from "./network.ts";
import { COLOR } from "./render.ts";
import { CONTRACT } from "./text.ts";

/**
 * `sorosentinel contract <C...>`: reads a deployed contract's code from Stellar
 * RPC and runs the pinned Scan binary on it. Scan's output is static indicators,
 * never a verdict; nothing here executes the contract.
 */

/** Scan's own module cap; a larger code entry is not handed to the scanner. */
export const MAX_WASM_BYTES = 1 << 20;
// A code entry at the cap is ~1.33 MB once base64-wrapped in the JSON reply.
const MAX_CODE_RESPONSE_BYTES = 2 * 1024 * 1024;
const MAX_SCANNER_BYTES = 64 * 1024 * 1024;

export interface ScanIndicator {
  code: string;
  informational: boolean;
  facts?: Record<string, string>;
}

export interface ContractDocument {
  schema: "sorosentinel.cli.contract/1";
  version: string;
  exitCode: number;
  contract: { input: string; normalized: string };
  network: { name: string; passphrase: string; source: NetworkSource };
  asOf: string;
  ledger: { latest: number; lastModified: number };
  kind: "wasm" | "sac";
  sac?: string;
  wasm?: { sha256: string; bytes: number };
  scan?: {
    rulesetVersion: string;
    indicators: ScanIndicator[];
    notChecked: string[];
    claimedMeta: { specPresent: boolean; sdkVersion: string; protocolVersion: number };
  };
  attribution: string;
}

export interface ContractRequest {
  address: string;
  networkPassphrase: string;
  networkSource: NetworkSource;
  rpc: { url: string; display: string };
  scanner: string;
  scannerSha256: string | null;
  timeoutMs: number;
  asOf: Date;
  fetch: typeof fetch;
  readFileBytes: ((path: string, maxBytes: number) => { ok: true; bytes: Uint8Array } | { ok: false; reason: string }) | null;
  run: ((req: { command: string; args: readonly string[]; stdin: Uint8Array; timeoutMs: number }) => Promise<
    | { ok: true; status: number; stdout: string }
    | { ok: false; reason: "not_found" | "timeout" | "too_large" | "failed"; status: number | null; stderr: string }
  >) | null;
}

export interface ContractRun {
  exitCode: number;
  document: ContractDocument;
}

export function parseContractAddress(raw: string): { input: string; normalized: string } {
  if (containsSecretSeed(raw)) throw new CliError(EXIT.usage, "secret_key", CONTRACT.secretKey);
  const input = raw.trim();
  if (!StrKey.isValidContract(input)) {
    throw new CliError(EXIT.usage, "invalid_contract", CONTRACT.invalidContract(input.replace(/[\p{Cc}\p{Cf}]/gu, "").slice(0, 64)));
  }
  return { input, normalized: input };
}

export async function runContract(req: ContractRequest): Promise<ContractRun> {
  const contract = parseContractAddress(req.address);

  const rpc: RpcConfig = { url: req.rpc.url, timeoutMs: req.timeoutMs, fetch: req.fetch };
  const instanceKey = instanceLedgerKey(contract.normalized).toXdr("base64");
  const [entries, network] = await Promise.all([
    callRpc(rpc, "getLedgerEntries", { keys: [instanceKey] }, MAX_SIMULATION_RESPONSE_BYTES),
    callRpc(rpc, "getNetwork", {}, MAX_SIMULATION_RESPONSE_BYTES),
  ]);
  if (!entries.ok) throw rpcFailure(req.rpc.display, entries.failure);
  if (!network.ok) throw rpcFailure(req.rpc.display, network.failure);
  const passphrase = stringField(network.result, "passphrase");
  if (passphrase !== req.networkPassphrase) {
    throw new CliError(EXIT.config, "rpc_network_mismatch", CONTRACT.rpcMismatch(passphrase === null ? "unknown" : networkName(passphrase), networkName(req.networkPassphrase)));
  }
  const latest = numberField(entries.result, "latestLedger");
  const rawEntries = entries.result["entries"];
  if (latest === null || !Array.isArray(rawEntries)) throw unanalyzable("rpc_response", req.rpc.display);

  const base = {
    schema: "sorosentinel.cli.contract/1" as const,
    version: VERSION,
    contract,
    network: { name: networkName(req.networkPassphrase), passphrase: req.networkPassphrase, source: req.networkSource },
    asOf: req.asOf.toISOString(),
  };
  const noEntry = new CliError(EXIT.unanalyzable, "contract_not_found", CONTRACT.notFound(networkName(req.networkPassphrase)), CONTRACT.restoreNote);

  if (rawEntries.length === 0) throw noEntry;
  const found = rawEntries[0] as Record<string, unknown>;
  if (!isRecord(found) || found["key"] !== instanceKey || typeof found["xdr"] !== "string") throw unanalyzable("rpc_response", req.rpc.display);
  const lastModified = numberField(found, "lastModifiedLedgerSeq") ?? 0;
  let instance: xdr.LedgerEntryData;
  try {
    instance = xdr.LedgerEntryData.fromXdr(found["xdr"], "base64");
  } catch {
    throw unanalyzable("rpc_entry", req.rpc.display);
  }
  if (instance.type !== "contractData") throw unanalyzable("rpc_entry", req.rpc.display);
  const val = instance.contractData.val;
  if (val.type !== "scvContractInstance") throw unanalyzable("contract_instance", req.rpc.display);
  const executable = val.instance.executable;

  if (executable.type === "contractExecutableStellarAsset") {
    const document: ContractDocument = {
      ...base,
      exitCode: EXIT.noIssues,
      ledger: { latest, lastModified },
      kind: "sac",
      sac: CONTRACT.sacNote,
      attribution: CONTRACT.attribution,
    };
    return { exitCode: EXIT.noIssues, document };
  }
  if (executable.type !== "contractExecutableWasm") throw unanalyzable("contract_executable", req.rpc.display);
  const wasmHashHex = hex(executable.wasmHash.toBytes());

  const codeKey = xdr.LedgerKey.contractCode(new xdr.LedgerKeyContractCode({ hash: executable.wasmHash })).toXdr("base64");
  const codeReply = await callRpc(rpc, "getLedgerEntries", { keys: [codeKey] }, MAX_CODE_RESPONSE_BYTES);
  if (!codeReply.ok) throw rpcFailure(req.rpc.display, codeReply.failure);
  const codeEntries = codeReply.result["entries"];
  if (!Array.isArray(codeEntries)) throw unanalyzable("rpc_response", req.rpc.display);
  if (codeEntries.length === 0) {
    throw new CliError(EXIT.unanalyzable, "contract_code_not_found", CONTRACT.codeNotFound(wasmHashHex), CONTRACT.restoreNote);
  }
  const codeFound = codeEntries[0] as Record<string, unknown>;
  if (!isRecord(codeFound) || codeFound["key"] !== codeKey || typeof codeFound["xdr"] !== "string") throw unanalyzable("rpc_response", req.rpc.display);
  const codeLastModified = numberField(codeFound, "lastModifiedLedgerSeq") ?? 0;
  let codeEntry: xdr.LedgerEntryData;
  try {
    codeEntry = xdr.LedgerEntryData.fromXdr(codeFound["xdr"], "base64");
  } catch {
    throw unanalyzable("rpc_entry", req.rpc.display);
  }
  if (codeEntry.type !== "contractCode") throw unanalyzable("rpc_entry", req.rpc.display);
  const wasm = codeEntry.contractCode.code;
  if (hex(codeEntry.contractCode.hash.toBytes()) !== wasmHashHex) throw unanalyzable("rpc_entry", req.rpc.display);
  if (wasm.byteLength > MAX_WASM_BYTES) throw new CliError(EXIT.unanalyzable, "wasm_too_large", CONTRACT.tooLarge(wasm.byteLength, MAX_WASM_BYTES));

  const sha256 = sha256Hex(wasm);
  await verifyScanner(req);
  const scan = await scanWasm(req, wasm, sha256);

  const document: ContractDocument = {
    ...base,
    exitCode: EXIT.noIssues,
    ledger: { latest, lastModified: Math.max(lastModified, codeLastModified) },
    kind: "wasm",
    wasm: { sha256, bytes: wasm.byteLength },
    scan,
    attribution: CONTRACT.attribution,
  };
  return { exitCode: EXIT.noIssues, document };
}

// ---------------------------------------------------------------- scanner

interface ScanReport {
  rulesetVersion: string;
  indicators: ScanIndicator[];
  notChecked: string[];
  claimedMeta: { specPresent: boolean; sdkVersion: string; protocolVersion: number };
}

function scannerInvocation(scanner: string): { command: string; args: string[]; docker: boolean } {
  if (scanner.startsWith("docker:")) {
    const image = scanner.slice("docker:".length);
    // A leading "-" would be read by docker as an option, not as an image.
    if (image.trim() === "" || image.startsWith("-")) throw new CliError(EXIT.config, "scanner_unavailable", CONTRACT.badScanner);
    // Never pulled: a name nobody owns on a registry could be claimed by anyone, and the scanner's word is taken as fact.
    const sandbox = ["run", "--rm", "-i", "--pull", "never", "--network", "none", "--read-only"];
    return { command: "docker", args: [...sandbox, image, "-", "--format", "json"], docker: true };
  }
  return { command: scanner, args: ["-", "--format", "json"], docker: false };
}

/** `docker run` exits 125 when docker itself failed, before the scanner started: here, most often a missing image. */
const DOCKER_NOT_STARTED = 125;

async function verifyScanner(req: ContractRequest): Promise<void> {
  if (req.scannerSha256 === null) return;
  const { docker } = scannerInvocation(req.scanner);
  if (docker) throw new CliError(EXIT.config, "scanner_checksum", CONTRACT.checksumNeedsFile);
  if (req.readFileBytes === null) throw new CliError(EXIT.config, "scanner_checksum", CONTRACT.checksumUnsupported);
  const read = req.readFileBytes(req.scanner, MAX_SCANNER_BYTES);
  if (!read.ok) {
    throw read.reason === "too_large"
      ? new CliError(EXIT.config, "scanner_unreadable", CONTRACT.scannerTooLarge(MAX_SCANNER_BYTES))
      : new CliError(EXIT.config, "scanner_unreadable", CONTRACT.scannerUnreadable(req.scanner));
  }
  const actual = sha256Hex(read.bytes);
  if (actual !== req.scannerSha256) throw new CliError(EXIT.config, "scanner_checksum", CONTRACT.checksumMismatch(actual, req.scannerSha256));
}

async function scanWasm(req: ContractRequest, wasm: Uint8Array, sha256: string): Promise<ScanReport> {
  const run = req.run;
  if (run === null) throw new CliError(EXIT.config, "scanner_unavailable", CONTRACT.needsRunner);
  const invocation = scannerInvocation(req.scanner);
  const outcome = await run({ command: invocation.command, args: invocation.args, stdin: wasm, timeoutMs: req.timeoutMs });
  if (!outcome.ok) {
    switch (outcome.reason) {
      case "not_found":
        throw new CliError(EXIT.config, "scanner_unavailable", CONTRACT.scannerMissing(invocation.docker ? "docker" : req.scanner), invocation.docker ? CONTRACT.dockerHint : CONTRACT.scannerHint);
      case "timeout":
        throw new CliError(EXIT.partial, "sandbox_timeout", CONTRACT.scannerTimeout(req.timeoutMs));
      case "too_large":
        throw new CliError(EXIT.unanalyzable, "scanner_output", CONTRACT.scannerOutputTooLarge);
      case "failed": {
        if (invocation.docker && outcome.status === DOCKER_NOT_STARTED) {
          throw new CliError(EXIT.config, "scanner_unavailable", CONTRACT.dockerNotStarted, CONTRACT.dockerImageHint);
        }
        const code = scanErrorCode(outcome.stderr);
        throw new CliError(EXIT.unanalyzable, code === null ? "scanner_failed" : `scan_${code}`, CONTRACT.scannerFailed(code === null ? `exit ${outcome.status ?? "unknown"}` : code));
      }
    }
  }
  return parseReport(outcome.stdout, sha256);
}

function scanErrorCode(stderr: string): string | null {
  try {
    const parsed: unknown = JSON.parse(stderr.trim());
    if (isRecord(parsed) && typeof parsed["error"] === "string" && /^[a-z_]{1,40}$/.test(parsed["error"])) return parsed["error"];
  } catch {
    // Not the documented {"error": "..."} line; reported as a bare failure.
  }
  return null;
}

function parseReport(stdout: string, sha256: string): ScanReport {
  let parsed: unknown;
  try {
    parsed = JSON.parse(stdout);
  } catch {
    throw new CliError(EXIT.unanalyzable, "scanner_output", CONTRACT.scannerOutputUnreadable);
  }
  if (!isRecord(parsed)) throw new CliError(EXIT.unanalyzable, "scanner_output", CONTRACT.scannerOutputUnreadable);
  if (parsed["wasm_sha256"] !== sha256) throw new CliError(EXIT.unanalyzable, "scanner_output", CONTRACT.scannerOutputMismatch);
  const rulesetVersion = parsed["ruleset_version"];
  const rawIndicators = parsed["indicators"];
  const rawNotChecked = parsed["not_checked"];
  if (typeof rulesetVersion !== "string" || !Array.isArray(rawIndicators) || !Array.isArray(rawNotChecked)) {
    throw new CliError(EXIT.unanalyzable, "scanner_output", CONTRACT.scannerOutputUnreadable);
  }
  const indicators: ScanIndicator[] = [];
  for (const raw of rawIndicators) {
    if (!isRecord(raw) || typeof raw["code"] !== "string" || typeof raw["informational"] !== "boolean") {
      throw new CliError(EXIT.unanalyzable, "scanner_output", CONTRACT.scannerOutputUnreadable);
    }
    const code = raw["code"];
    if (!/^S-[A-Z0-9-]{1,40}$/.test(code)) throw new CliError(EXIT.unanalyzable, "scanner_output", CONTRACT.scannerOutputUnreadable);
    const indicator: ScanIndicator = { code, informational: raw["informational"] };
    const facts = factsOf(raw["facts"]);
    if (facts !== undefined) indicator.facts = facts;
    indicators.push(indicator);
  }
  const notChecked = rawNotChecked.filter((c): c is string => typeof c === "string" && /^NC-[A-Z0-9-]{1,40}$/.test(c));
  if (notChecked.length !== rawNotChecked.length) throw new CliError(EXIT.unanalyzable, "scanner_output", CONTRACT.scannerOutputUnreadable);
  const meta = isRecord(parsed["claimed_meta"]) ? parsed["claimed_meta"] : {};
  return {
    rulesetVersion: sanitizeUntrusted(rulesetVersion).slice(0, 32),
    indicators,
    notChecked,
    claimedMeta: {
      specPresent: meta["spec_present"] === true,
      sdkVersion: typeof meta["sdk_version"] === "string" ? sanitizeUntrusted(meta["sdk_version"]).slice(0, 64) : "",
      protocolVersion: typeof meta["protocol_version"] === "number" && Number.isSafeInteger(meta["protocol_version"]) ? meta["protocol_version"] : 0,
    },
  };
}

function factsOf(value: unknown): Record<string, string> | undefined {
  if (!isRecord(value)) return undefined;
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(value)) {
    if (typeof k !== "string") continue;
    out[sanitizeUntrusted(k).slice(0, 48)] = sanitizeUntrusted(typeof v === "string" ? v : JSON.stringify(v)).slice(0, 128);
  }
  return Object.keys(out).length === 0 ? undefined : out;
}

// ---------------------------------------------------------------- keys and helpers

function instanceLedgerKey(contract: string): xdr.LedgerKey {
  return xdr.LedgerKey.contractData(
    new xdr.LedgerKeyContractData({
      contract: xdr.ScAddress.scAddressTypeContract(xdr.ContractId.fromXdrObject(StrKey.decodeContract(contract))),
      key: xdr.ScVal.scvLedgerKeyContractInstance(),
      durability: xdr.ContractDataDurability.persistent,
    }),
  );
}

function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function hex(bytes: Uint8Array): string {
  let out = "";
  for (const b of bytes) out += b.toString(16).padStart(2, "0");
  return out;
}

function rpcFailure(display: string, failure: { status: string; reason?: string; httpStatus?: number }): CliError {
  const detail = sanitizeUntrusted([failure.status, failure.reason, failure.httpStatus === undefined ? null : String(failure.httpStatus)].filter((p): p is string => p !== undefined && p !== null).join(" "));
  return new CliError(EXIT.config, "rpc_unreachable", CONTRACT.rpcFailure(display, detail));
}

function unanalyzable(reason: string, detail: string): CliError {
  return new CliError(EXIT.unanalyzable, reason, CONTRACT.unanalyzable(sanitizeUntrusted(detail).slice(0, 64)));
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

/** Human report; every sentence comes from the catalog. */
export function renderContract(doc: ContractDocument, style: typeof COLOR): string {
  const lines: string[] = [];
  lines.push(`${CONTRACT.title} ${doc.contract.normalized}`);
  lines.push(`${CONTRACT.network}: ${doc.network.name} (${doc.network.source})`);
  lines.push(`${CONTRACT.ledger}: ${doc.ledger.latest}`);
  if (doc.kind === "sac") {
    lines.push(CONTRACT.sacNote);
  } else {
    lines.push(`${CONTRACT.wasm}: ${doc.wasm?.sha256 ?? ""} (${doc.wasm?.bytes ?? 0} ${CONTRACT.bytes})`);
    if (doc.scan !== undefined) {
      lines.push(`${CONTRACT.ruleset}: ${doc.scan.rulesetVersion}`);
      lines.push(`${CONTRACT.indicators}:`);
      if (doc.scan.indicators.length === 0) lines.push(`  ${CONTRACT.noIndicators}`);
      for (const i of doc.scan.indicators) {
        const facts = i.facts === undefined ? "" : ` ${Object.entries(i.facts).map(([k, v]) => `${k}=${v}`).join(" ")}`;
        lines.push(`  ${i.code}${i.informational ? ` ${CONTRACT.informational}` : ""}${facts}`);
      }
      lines.push(`${CONTRACT.notChecked}: ${doc.scan.notChecked.join(", ") || CONTRACT.none}`);
      const meta = doc.scan.claimedMeta;
      lines.push(`${CONTRACT.claimedMeta} ${meta.specPresent ? `spec, sdk ${meta.sdkVersion || "unknown"}, protocol ${meta.protocolVersion}` : CONTRACT.none}`);
    }
  }
  const paint = (s: string) => (style === COLOR ? `\u001b[2m${s}\u001b[0m` : s);
  lines.push(paint(CONTRACT.attribution));
  return lines.join("\n") + "\n";
}
