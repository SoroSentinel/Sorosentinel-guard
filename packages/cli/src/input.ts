import { StrKey, xdr } from "@stellar/stellar-sdk/base";
import { MAX_ENVELOPE_BASE64_LENGTH, sanitizeUntrusted } from "@sorosentinel/guard-core";

/**
 * Works out what a user pasted. Everything here is hostile input: nothing is
 * echoed back except through `sanitizeUntrusted`, and a secret key anywhere in
 * the input stops processing before any other step looks at it.
 */

/** SEP-7 fields shown next to the analysis. All of them are claims by whoever built the link. */
export interface Sep7Context {
  originDomain: string | null;
  /** Callback URL with the `url:` prefix removed. */
  callback: string | null;
  message: string | null;
  pubkey: string | null;
  /** The request carries a `signature` parameter. It is not verified here. */
  signed: boolean;
}

export type InputSource = "raw" | "sep7" | "json";

export type Classified =
  | { kind: "empty" }
  | { kind: "secret_key" }
  | { kind: "account"; muxed: boolean }
  | { kind: "contract" }
  | { kind: "tx_hash" }
  | { kind: "sep7_unsupported"; operation: string }
  | { kind: "sep7_missing_xdr" }
  | { kind: "sep7_ambiguous"; param: string }
  | { kind: "json_invalid" }
  | { kind: "json_no_xdr" }
  | { kind: "not_base64"; reason: "character"; position: number }
  | { kind: "not_base64"; reason: "length"; length: number }
  | { kind: "too_large"; length: number; max: number }
  | {
      kind: "xdr";
      base64: string;
      source: InputSource;
      networkPassphrase: string | null;
      sep7: Sep7Context | null;
    };

const SEED = /(?<![A-Za-z0-9])S[A-Z2-7]{55}(?![A-Za-z0-9])/g;

/** True when any token in the text is a valid ed25519 secret seed (checksum included). */
export function containsSecretSeed(text: string): boolean {
  for (const m of text.matchAll(SEED)) if (StrKey.isValidEd25519SecretSeed(m[0])) return true;
  return false;
}

export function classify(raw: string): Classified {
  const trimmed = raw.trim();
  if (trimmed === "") return { kind: "empty" };
  // First, before any parsing: a seed inside JSON or a URL-encoded link counts too.
  if (containsSecretSeed(trimmed) || containsSecretSeed(decodeLoosely(trimmed))) return { kind: "secret_key" };

  const text = unquote(trimmed);
  if (text === "") return { kind: "empty" };
  if (/^web\+stellar:/i.test(text)) return fromSep7(text);
  if (text.startsWith("{")) return fromJson(text);

  if (!/\s/.test(text)) {
    if (StrKey.isValidEd25519PublicKey(text)) return { kind: "account", muxed: false };
    if (StrKey.isValidMed25519PublicKey(text)) return { kind: "account", muxed: true };
    if (StrKey.isValidContract(text)) return { kind: "contract" };
    if (/^[0-9a-fA-F]{64}$/.test(text)) return { kind: "tx_hash" };
  }
  return fromBase64(text, "raw", null, null);
}

function fromBase64(text: string, source: InputSource, networkPassphrase: string | null, sep7: Sep7Context | null): Classified {
  const compact = text.replace(/\s+/g, "");
  if (compact.length > MAX_ENVELOPE_BASE64_LENGTH) {
    return { kind: "too_large", length: compact.length, max: MAX_ENVELOPE_BASE64_LENGTH };
  }
  const body = /^[A-Za-z0-9+/]*/.exec(compact)?.[0].length ?? 0;
  const padding = /^={0,2}/.exec(compact.slice(body))?.[0].length ?? 0;
  if (body + padding < compact.length) return { kind: "not_base64", reason: "character", position: body + padding + 1 };
  if (compact.length % 4 !== 0) return { kind: "not_base64", reason: "length", length: compact.length };
  return { kind: "xdr", base64: compact, source, networkPassphrase, sep7 };
}

function fromSep7(text: string): Classified {
  const q = text.indexOf("?");
  const operation = text.slice("web+stellar:".length, q === -1 ? undefined : q).toLowerCase();
  if (operation !== "tx") return { kind: "sep7_unsupported", operation: sanitizeUntrusted(operation).slice(0, 32) };

  const params = new Map<string, string>();
  for (const pair of (q === -1 ? "" : text.slice(q + 1)).split("&")) {
    if (pair === "") continue;
    const eq = pair.indexOf("=");
    const key = decodeLoosely(eq === -1 ? pair : pair.slice(0, eq));
    // A repeated parameter is read differently by different wallets: refuse rather than pick one.
    if (params.has(key)) return { kind: "sep7_ambiguous", param: sanitizeUntrusted(key).slice(0, 32) };
    params.set(key, decodeLoosely(eq === -1 ? "" : pair.slice(eq + 1)));
  }
  const envelope = params.get("xdr");
  if (envelope === undefined || envelope.trim() === "") return { kind: "sep7_missing_xdr" };
  const callback = params.get("callback") ?? null;
  const sep7: Sep7Context = {
    originDomain: params.get("origin_domain") ?? null,
    callback: callback === null ? null : callback.replace(/^url:/, ""),
    message: params.get("msg") ?? null,
    pubkey: params.get("pubkey") ?? null,
    signed: params.has("signature"),
  };
  // In a query string "+" can mean a space; base64 has no spaces, so any space was a "+".
  return fromBase64(envelope.replaceAll(" ", "+"), "sep7", params.get("network_passphrase") ?? null, sep7);
}

const XDR_FIELDS = ["xdr", "envelope_xdr", "envelopeXdr", "tx", "transaction"];
const PASSPHRASE_FIELDS = ["network_passphrase", "networkPassphrase"];

function fromJson(text: string): Classified {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { kind: "json_invalid" };
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return { kind: "json_no_xdr" };
  const o = parsed as Record<string, unknown>;
  const envelope = XDR_FIELDS.map((f) => o[f]).find((v): v is string => typeof v === "string" && v.trim() !== "");
  if (envelope === undefined) return { kind: "json_no_xdr" };
  const passphrase = PASSPHRASE_FIELDS.map((f) => o[f]).find((v): v is string => typeof v === "string") ?? null;
  return fromBase64(envelope, "json", passphrase, null);
}

/** Strips one pair of matching quotes, as left by copying from code or a shell. */
function unquote(s: string): string {
  const first = s[0];
  return s.length >= 2 && (first === '"' || first === "'" || first === "`") && s.endsWith(first) ? s.slice(1, -1).trim() : s;
}

/** Percent-decodes without throwing: a malformed escape leaves the text as it was. */
function decodeLoosely(s: string): string {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

/** XDR types people paste by mistake, tried only after envelope and auth-entry decoding failed. */
const OTHER_TYPES: ReadonlyArray<readonly [string, (b: string) => unknown]> = [
  ["TransactionResult", (b) => xdr.TransactionResult.fromXDR(b, "base64")],
  ["TransactionMeta", (b) => xdr.TransactionMeta.fromXDR(b, "base64")],
  ["LedgerEntry", (b) => xdr.LedgerEntry.fromXDR(b, "base64")],
  ["LedgerKey", (b) => xdr.LedgerKey.fromXDR(b, "base64")],
];
// ScVal is deliberately absent: almost any short input decodes as one, including
// a truncated envelope, and naming it would hide the real problem.

/**
 * Names the XDR type of a value that is not an envelope or auth entry. The SDK
 * rejects trailing bytes, so a match means the whole input is that type.
 */
export function identifyOtherXdr(base64: string): string | null {
  for (const [name, decode] of OTHER_TYPES) {
    try {
      decode(base64);
      return name;
    } catch {
      // Not this type.
    }
  }
  return null;
}
