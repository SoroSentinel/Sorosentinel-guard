import { StrKey, xdr } from "@stellar/stellar-sdk/base";

import {
  MAX_SIMULATION_RESPONSE_BYTES,
  callRpc,
  sanitizeUntrusted,
  type RpcConfig,
} from "@sorosentinel/guard-core";

import { checkBook, type AddressBookReport, type BookEntry } from "./addressbook.ts";
import { CliError, EXIT, VERSION, type FailOn } from "./check.ts";
import { containsSecretSeed } from "./input.ts";
import { networkName, type NetworkSource } from "./network.ts";
import { COLOR } from "./render.ts";
import { AUDIT, T } from "./text.ts";

/**
 * `sorosentinel audit <G...>`: reads one account's ledger entry and reports how
 * it can be authorized today. Everything here is a structured fact about the
 * entry as the endpoint returned it; nothing is a judgment about the account.
 */

export type ObservationCode =
  | "master_weight_zero_with_signers"
  | "signer_alone_meets_high"
  | "pre_auth_tx_signer"
  | "hash_x_signer"
  | "signed_payload_signer"
  | "auth_flags"
  | "home_domain"
  | "signer_lookalike";

export interface AuditObservation {
  code: ObservationCode;
  /** Whether the fact alone warrants a non-zero exit. */
  caution: boolean;
  /** Subject of the fact: a signer address or hash when one applies. */
  subject?: string;
  detail?: string;
}

export type AuditSigner =
  | { type: "ed25519"; key: string; weight: number }
  | { type: "pre_auth_tx" | "hash_x"; hash: string; weight: number }
  | { type: "ed25519_signed_payload"; key: string; payload: string; weight: number };

export interface AuditTrustLine {
  asset: string;
  balance: string;
  limit: string;
  authorized: boolean;
  flags: number;
}

export interface AuditDocument {
  schema: "sorosentinel.cli.audit/1";
  version: string;
  exitCode: number;
  address: { input: string; normalized: string; muxed: boolean };
  network: { name: string; passphrase: string; source: NetworkSource };
  ledger: { latest: number; lastModified: number };
  account: {
    balance: string;
    numSubEntries: number;
    thresholds: { master: number; low: number; medium: number; high: number };
    flags: { authRequired: boolean; authRevocable: boolean; authImmutable: boolean; authClawbackEnabled: boolean; raw: number };
    homeDomain: string;
    sponsorship: { numSponsored: number; numSponsoring: number };
  };
  signers: AuditSigner[];
  trustlines:
    | { status: "not_enumerated"; hint: string }
    | { status: "read"; requested: Array<{ asset: string; status: "present"; entry: AuditTrustLine } | { asset: string; status: "not_found" }> };
  observations: AuditObservation[];
  addressBook: AddressBookReport | null;
  notChecked: ["NC-TRUSTLINES"];
}

export interface AuditRequest {
  address: string;
  networkPassphrase: string;
  networkSource: NetworkSource;
  rpc: { url: string; display: string };
  assets: readonly string[];
  book: readonly BookEntry[] | null;
  timeoutMs: number;
  fetch: typeof fetch;
  failOn: FailOn;
}

export interface AuditRun {
  exitCode: number;
  document: AuditDocument;
}

const FLAG_AUTH_REQUIRED = 1;
const FLAG_AUTH_REVOCABLE = 2;
const FLAG_AUTH_IMMUTABLE = 4;
const FLAG_AUTH_CLAWBACK_ENABLED = 8;
const MAX_ASSETS = 20;

export async function runAudit(req: AuditRequest): Promise<AuditRun> {
  // A seed in any argument is refused before it can reach a message or the endpoint.
  if (req.assets.some((a) => containsSecretSeed(a))) {
    throw new CliError(EXIT.usage, "secret_key", T.secretKey);
  }
  const address = parseAuditAddress(req.address);
  const assets = req.assets.map(parseAsset);
  if (assets.length > MAX_ASSETS) throw new CliError(EXIT.usage, "too_many_assets", AUDIT.tooManyAssets(MAX_ASSETS));
  const uniqueAssets = new Map(assets.map((a) => [a.label, a]));

  const rpc: RpcConfig = { url: req.rpc.url, timeoutMs: req.timeoutMs, fetch: req.fetch };
  const keys = new Map<string, "account" | string>();
  keys.set(accountKey(address.normalized).toXdr("base64"), "account");
  for (const a of uniqueAssets.values()) {
    keys.set(trustlineKey(address.normalized, a.asset).toXdr("base64"), a.label);
  }

  const [entries, network] = await Promise.all([
    callRpc(rpc, "getLedgerEntries", { keys: [...keys.keys()] }, MAX_SIMULATION_RESPONSE_BYTES),
    callRpc(rpc, "getNetwork", {}, MAX_SIMULATION_RESPONSE_BYTES),
  ]);
  if (!entries.ok) throw rpcError(req.rpc.display, entries.failure);
  if (!network.ok) throw rpcError(req.rpc.display, network.failure);
  const passphrase = stringField(network.result, "passphrase");
  if (passphrase !== req.networkPassphrase) {
    throw new CliError(
      EXIT.config,
      "rpc_network_mismatch",
      T.rpcMismatch(passphrase === null ? "an unknown network" : networkName(passphrase), networkName(req.networkPassphrase)),
    );
  }

  const latest = numberField(entries.result, "latestLedger");
  const raw = entries.result["entries"];
  if (latest === null || !Array.isArray(raw)) throw unanalyzable("rpc_response", req.rpc.display);

  let accountEntry: xdr.AccountEntry | null = null;
  let lastModified = 0;
  const trustEntries = new Map<string, xdr.LedgerEntryData>();
  const seen = new Set<string>();
  for (const e of raw) {
    if (!isRecord(e) || typeof e["key"] !== "string" || typeof e["xdr"] !== "string") throw unanalyzable("rpc_response", req.rpc.display);
    const label = keys.get(e["key"]);
    if (label === undefined || seen.has(e["key"])) throw unanalyzable("rpc_response", req.rpc.display);
    seen.add(e["key"]);
    let data: xdr.LedgerEntryData;
    try {
      data = xdr.LedgerEntryData.fromXdr(e["xdr"], "base64");
    } catch {
      throw unanalyzable("rpc_entry", req.rpc.display);
    }
    if (label === "account") {
      if (data.type !== "account") throw unanalyzable("rpc_entry", req.rpc.display);
      accountEntry = data.account;
      const modified = numberField(e, "lastModifiedLedgerSeq");
      lastModified = modified ?? 0;
    } else {
      if (data.type !== "trustline") throw unanalyzable("rpc_entry", req.rpc.display);
      trustEntries.set(label, data);
    }
  }

  if (accountEntry === null) {
    throw new CliError(EXIT.unanalyzable, "account_not_found", AUDIT.accountNotFound(networkName(req.networkPassphrase)), AUDIT.accountNotFoundHint(networkName(req.networkPassphrase)));
  }
  const entry = accountEntry;
  const owner = StrKey.encodeEd25519PublicKey(entry.accountId.ed25519.toBytes());
  if (owner !== address.normalized) throw unanalyzable("rpc_entry", req.rpc.display);

  const thresholds = thresholdsOf(entry);
  const signers = entry.signers.map((s): AuditSigner => signerOf(s));
  const observations = observe(entry, thresholds, signers);
  const book = req.book === null ? null : checkBook([address.normalized, ...signers.flatMap((s) => (s.type === "ed25519" || s.type === "ed25519_signed_payload" ? [s.key] : []))], req.book);
  if (book !== null) {
    for (const m of book.matches) {
      if (m.status === "lookalike" && m.address !== address.normalized) {
        observations.push({ code: "signer_lookalike", caution: true, subject: m.address, detail: m.resembles });
      }
    }
  }

  const exitCode = observations.some((o) => o.caution) && req.failOn !== "none" ? EXIT.findings : EXIT.noIssues;
  const document: AuditDocument = {
    schema: "sorosentinel.cli.audit/1",
    version: VERSION,
    exitCode,
    address,
    network: { name: networkName(req.networkPassphrase), passphrase: req.networkPassphrase, source: req.networkSource },
    ledger: { latest, lastModified },
    account: {
      balance: entry.balance.toString(),
      numSubEntries: entry.numSubEntries,
      thresholds,
      flags: {
        authRequired: (entry.flags & FLAG_AUTH_REQUIRED) !== 0,
        authRevocable: (entry.flags & FLAG_AUTH_REVOCABLE) !== 0,
        authImmutable: (entry.flags & FLAG_AUTH_IMMUTABLE) !== 0,
        authClawbackEnabled: (entry.flags & FLAG_AUTH_CLAWBACK_ENABLED) !== 0,
        raw: entry.flags,
      },
      homeDomain: sanitizeUntrusted(lenient(entry.homeDomain)),
      sponsorship: sponsorshipOf(entry),
    },
    signers,
    trustlines:
      assets.length === 0
        ? { status: "not_enumerated", hint: AUDIT.trustlinesHint }
        : {
            status: "read",
            requested: [...uniqueAssets.values()].map((a) => {
              const data = trustEntries.get(a.label);
              if (data === undefined || data.type !== "trustline") return { asset: a.label, status: "not_found" as const };
              const tl = data.trustLine;
              return {
                asset: a.label,
                status: "present" as const,
                entry: {
                  asset: assetLabel(tl.asset),
                  balance: tl.balance.toString(),
                  limit: tl.limit.toString(),
                  authorized: (tl.flags & 1) !== 0,
                  flags: tl.flags,
                },
              };
            }),
          },
    observations,
    addressBook: book,
    notChecked: ["NC-TRUSTLINES"],
  };
  return { exitCode, document };
}

// ---------------------------------------------------------------- observations

function observe(entry: xdr.AccountEntry, t: AuditDocument["account"]["thresholds"], signers: readonly AuditSigner[]): AuditObservation[] {
  const out: AuditObservation[] = [];
  if (t.master === 0 && signers.length > 0) out.push({ code: "master_weight_zero_with_signers", caution: true });
  for (const s of signers) {
    if (s.weight >= t.high) out.push({ code: "signer_alone_meets_high", caution: true, subject: subjectOf(s) });
    if (s.type === "pre_auth_tx") out.push({ code: "pre_auth_tx_signer", caution: true, subject: s.hash });
    if (s.type === "hash_x") out.push({ code: "hash_x_signer", caution: true, subject: s.hash });
    if (s.type === "ed25519_signed_payload") out.push({ code: "signed_payload_signer", caution: true, subject: s.key });
  }
  const flags = entry.flags;
  if (flags !== 0) {
    const names = [
      (flags & FLAG_AUTH_REQUIRED) !== 0 ? "AUTH_REQUIRED" : null,
      (flags & FLAG_AUTH_REVOCABLE) !== 0 ? "REVOCABLE" : null,
      (flags & FLAG_AUTH_IMMUTABLE) !== 0 ? "IMMUTABLE" : null,
      (flags & FLAG_AUTH_CLAWBACK_ENABLED) !== 0 ? "CLAWBACK_ENABLED" : null,
    ].filter((n): n is string => n !== null);
    out.push({ code: "auth_flags", caution: false, detail: names.join(",") });
  }
  const home = sanitizeUntrusted(lenient(entry.homeDomain));
  if (home !== "") out.push({ code: "home_domain", caution: false, detail: home });
  return out;
}

function subjectOf(s: AuditSigner): string {
  switch (s.type) {
    case "pre_auth_tx":
    case "hash_x":
      return s.hash;
    case "ed25519":
    case "ed25519_signed_payload":
      return s.key;
  }
}

export function thresholdsOf(entry: xdr.AccountEntry): AuditDocument["account"]["thresholds"] {
  const b = entry.thresholds.toBytes();
  return { master: b[0] ?? 0, low: b[1] ?? 0, medium: b[2] ?? 0, high: b[3] ?? 0 };
}

export function signerOf(s: xdr.Signer): AuditSigner {
  const key = s.key;
  switch (key.type) {
    case "signerKeyTypeEd25519":
      return { type: "ed25519", key: StrKey.encodeEd25519PublicKey(key.ed25519.toBytes()), weight: s.weight };
    case "signerKeyTypePreAuthTx":
      return { type: "pre_auth_tx", hash: hex(key.preAuthTx.toBytes()), weight: s.weight };
    case "signerKeyTypeHashX":
      return { type: "hash_x", hash: hex(key.hashX.toBytes()), weight: s.weight };
    case "signerKeyTypeEd25519SignedPayload": {
      const p = key.ed25519SignedPayload;
      return { type: "ed25519_signed_payload", key: StrKey.encodeEd25519PublicKey(p.ed25519.toBytes()), payload: hex(p.payload), weight: s.weight };
    }
    default:
      // A signer type this build does not know is reported by type; never dropped.
      throw unanalyzable("unknown_signer", (key as unknown as { type: string }).type);
  }
}

function sponsorshipOf(entry: xdr.AccountEntry): { numSponsored: number; numSponsoring: number } {
  const ext = entry.ext;
  if (ext.type === "v1" && ext.v1.ext.type === "v2") {
    return { numSponsored: ext.v1.ext.v2.numSponsored, numSponsoring: ext.v1.ext.v2.numSponsoring };
  }
  return { numSponsored: 0, numSponsoring: 0 };
}

// ---------------------------------------------------------------- addresses and keys

/** Validates the address argument before any endpoint requirement, so input errors come first. */
export function parseAuditAddress(raw: string): AuditDocument["address"] {
  // A seed is refused before it can reach a message.
  if (containsSecretSeed(raw)) throw new CliError(EXIT.usage, "secret_key", T.secretKey);
  const input = raw.trim();
  if (StrKey.isValidEd25519PublicKey(input)) return { input, normalized: input, muxed: false };
  if (StrKey.isValidMed25519PublicKey(input)) {
    const g = StrKey.encodeEd25519PublicKey(StrKey.decodeMed25519PublicKey(input).subarray(0, 32));
    return { input, normalized: g, muxed: true };
  }
  throw new CliError(EXIT.usage, "invalid_address", AUDIT.invalidAddress(input.replace(/[\p{Cc}\p{Cf}]/gu, "").slice(0, 64)));
}

export function accountKey(account: string): xdr.LedgerKey {
  return xdr.LedgerKey.account(
    new xdr.LedgerKeyAccount({ accountId: xdr.PublicKey.publicKeyTypeEd25519(StrKey.decodeEd25519PublicKey(account)) }),
  );
}

export interface ParsedAsset {
  label: string;
  asset: xdr.Asset;
}

export function parseAsset(spec: string): ParsedAsset {
  const colon = spec.indexOf(":");
  const code = colon === -1 ? "" : spec.slice(0, colon);
  const issuer = colon === -1 ? "" : spec.slice(colon + 1);
  if (!/^[A-Za-z0-9]{1,12}$/.test(code) || !StrKey.isValidEd25519PublicKey(issuer)) {
    throw new CliError(EXIT.usage, "bad_asset", AUDIT.badAsset(sanitizeUntrusted(spec).slice(0, 64)));
  }
  const bytes = new Uint8Array(code.length <= 4 ? 4 : 12);
  for (let i = 0; i < code.length; i++) bytes[i] = code.charCodeAt(i);
  const id = xdr.PublicKey.publicKeyTypeEd25519(StrKey.decodeEd25519PublicKey(issuer));
  const asset =
    code.length <= 4
      ? xdr.Asset.assetTypeCreditAlphanum4(new xdr.AlphaNum4({ assetCode: bytes, issuer: id }))
      : xdr.Asset.assetTypeCreditAlphanum12(new xdr.AlphaNum12({ assetCode: bytes, issuer: id }));
  return { label: `${code}:${issuer}`, asset };
}

export function trustlineKey(account: string, asset: xdr.Asset): xdr.LedgerKey {
  return xdr.LedgerKey.trustline(
    new xdr.LedgerKeyTrustLine({
      accountId: xdr.PublicKey.publicKeyTypeEd25519(StrKey.decodeEd25519PublicKey(account)),
      asset: xdr.TrustLineAsset.fromXdrObject(asset.toXdrObject()),
    }),
  );
}

export function assetLabel(asset: xdr.TrustLineAsset): string {
  switch (asset.type) {
    case "assetTypeNative":
      return "native";
    case "assetTypeCreditAlphanum4":
    case "assetTypeCreditAlphanum12": {
      const arm = asset.value;
      const code = new TextDecoder().decode(arm.assetCode.toBytes()).replace(/\0+$/, "");
      return `${code}:${StrKey.encodeEd25519PublicKey(arm.issuer.ed25519.toBytes())}`;
    }
    case "assetTypePoolShare":
      return `pool:${hex(asset.liquidityPoolId.toBytes())}`;
  }
}

// ---------------------------------------------------------------- helpers

function rpcError(display: string, failure: { status: string; reason?: string; httpStatus?: number }): CliError {
  const detail = sanitizeUntrusted([failure.status, failure.reason, failure.httpStatus === undefined ? null : String(failure.httpStatus)].filter((p): p is string => p !== undefined && p !== null).join(" "));
  return new CliError(EXIT.config, "rpc_unreachable", AUDIT.rpcFailure(display, detail));
}

function unanalyzable(reason: "rpc_response" | "rpc_entry" | "unknown_signer", detail: string): CliError {
  return new CliError(EXIT.unanalyzable, reason, AUDIT.unanalyzable(sanitizeUntrusted(detail).slice(0, 64)));
}

function lenient(s: { toString(): string }): string {
  try {
    return s.toString();
  } catch {
    return "";
  }
}

function hex(bytes: Uint8Array): string {
  let out = "";
  for (const b of bytes) out += b.toString(16).padStart(2, "0");
  return out;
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
export function renderAudit(doc: AuditDocument, style: typeof COLOR): string {
  const lines: string[] = [];
  lines.push(`${AUDIT.title} ${doc.address.normalized}`);
  if (doc.address.muxed) lines.push(AUDIT.muxed);
  lines.push(`${AUDIT.network}: ${doc.network.name} (${doc.network.source})`);
  lines.push(`${AUDIT.ledger}: ${doc.ledger.latest} (${AUDIT.lastModified} ${doc.ledger.lastModified})`);
  lines.push("");
  lines.push(`${AUDIT.thresholds}: ${AUDIT.master} ${doc.account.thresholds.master} / ${AUDIT.low} ${doc.account.thresholds.low} / ${AUDIT.medium} ${doc.account.thresholds.medium} / ${AUDIT.high} ${doc.account.thresholds.high}`);
  lines.push(`${AUDIT.flags}: ${flagNames(doc)}`);
  lines.push(`${AUDIT.homeDomain}: ${doc.account.homeDomain === "" ? AUDIT.none : doc.account.homeDomain}`);
  lines.push(`${AUDIT.sponsorship}: ${AUDIT.sponsoredOut} ${doc.account.sponsorship.numSponsoring}, ${AUDIT.sponsoredIn} ${doc.account.sponsorship.numSponsored}`);
  lines.push(`${AUDIT.signers}:`);
  if (doc.signers.length === 0) lines.push(`  ${AUDIT.noSigners}`);
  for (const s of doc.signers) lines.push(`  ${AUDIT.signerWeight} ${s.weight}  ${subjectOf(s)} (${s.type})`);
  lines.push("");
  lines.push(`${AUDIT.observations}:`);
  if (doc.observations.length === 0) lines.push(`  ${AUDIT.noObservations}`);
  for (const o of doc.observations) lines.push(`  ${o.caution ? AUDIT.cautionMark : AUDIT.infoMark} ${AUDIT.observation[o.code]}${o.subject === undefined ? "" : ` ${o.subject}`}${o.detail === undefined ? "" : ` ${o.detail}`}`);
  lines.push("");
  if (doc.trustlines.status === "not_enumerated") {
    lines.push(AUDIT.trustlinesNotEnumerated);
  } else {
    lines.push(`${AUDIT.trustlines}:`);
    for (const r of doc.trustlines.requested) {
      lines.push(r.status === "not_found" ? `  ${r.asset} ${AUDIT.trustlineMissing}` : `  ${r.asset} ${AUDIT.trustlineBalance} ${r.entry.balance} / ${r.entry.limit}`);
    }
  }
  lines.push("");
  lines.push(`${AUDIT.notChecked}: ${AUDIT.notCheckedText}`);
  if (doc.addressBook !== null) lines.push(`${AUDIT.addressBook}: ${doc.addressBook.lookalikes} ${AUDIT.lookalikes}`);
  const paint = (s: string) => (style === COLOR ? `\u001b[2m${s}\u001b[0m` : s);
  lines.push(paint(AUDIT.attribution));
  return lines.join("\n") + "\n";
}

function flagNames(doc: AuditDocument): string {
  const f = doc.account.flags;
  const names = [f.authRequired ? "AUTH_REQUIRED" : null, f.authRevocable ? "REVOCABLE" : null, f.authImmutable ? "IMMUTABLE" : null, f.authClawbackEnabled ? "CLAWBACK_ENABLED" : null].filter((n): n is string => n !== null);
  return names.length === 0 ? AUDIT.none : names.join(", ");
}
