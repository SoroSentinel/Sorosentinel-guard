import { StrKey } from "@stellar/stellar-sdk/base";
import { sanitizeUntrusted, type AnalysisResult, type AuthEntryAnalysisResult } from "@sorosentinel/guard-core";

import { containsSecretSeed } from "./input.ts";

/**
 * Address-poisoning check against the user's own address book.
 *
 * The attack: someone sends a tiny payment from an address whose first and
 * last characters match one you use, hoping you later copy it from history.
 * Wallets show addresses shortened, so matching ends are what fool people.
 * This compares every address in the transaction with the book: an exact
 * match is "known", and a different address that shares both ends with a
 * known one is a "lookalike". It is a CLI-side check over the user's own data,
 * not an Intel signal, and carries no claim about who controls the address.
 */

export const MAX_ENTRIES = 10_000;
/** Characters compared after the version letter (G/C/M): 3 each side catches common vanity attacks. */
export const MIN_PREFIX = 3;
export const MIN_SUFFIX = 3;

export interface BookEntry {
  address: string;
  label: string;
}

export type BookParse =
  | { ok: true; entries: BookEntry[]; duplicates: number }
  | { ok: false; error: "secret_key" }
  | { ok: false; error: "bad_line"; line: number }
  | { ok: false; error: "too_many"; max: number };

/**
 * One address per line, optional label after it. `#` starts a comment; blank
 * lines are skipped. Muxed `M…` addresses are stored as their `G…` account.
 */
export function parseBook(text: string): BookParse {
  if (containsSecretSeed(text)) return { ok: false, error: "secret_key" };
  const entries: BookEntry[] = [];
  const seen = new Set<string>();
  let duplicates = 0;
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i] ?? "";
    const hash = raw.indexOf("#");
    const line = (hash === -1 ? raw : raw.slice(0, hash)).trim();
    if (line === "") continue;
    const [first = "", ...rest] = line.split(/\s+/);
    const address = normalize(first);
    if (address === null) return { ok: false, error: "bad_line", line: i + 1 };
    if (seen.has(address)) {
      duplicates++;
      continue;
    }
    if (entries.length >= MAX_ENTRIES) return { ok: false, error: "too_many", max: MAX_ENTRIES };
    seen.add(address);
    entries.push({ address, label: sanitizeUntrusted(rest.join(" ")).slice(0, 64) });
  }
  return { ok: true, entries, duplicates };
}

function normalize(a: string): string | null {
  if (StrKey.isValidEd25519PublicKey(a) || StrKey.isValidContract(a)) return a;
  if (StrKey.isValidMed25519PublicKey(a)) {
    // The first 32 bytes of a muxed key are the underlying ed25519 key.
    return StrKey.encodeEd25519PublicKey(StrKey.decodeMed25519PublicKey(a).subarray(0, 32));
  }
  return null;
}

export type AddressMatch =
  | { address: string; status: "known"; label: string }
  | { address: string; status: "lookalike"; resembles: string; label: string; prefix: number; suffix: number }
  | { address: string; status: "not_in_book" };

export interface AddressBookReport {
  entries: number;
  matches: AddressMatch[];
  lookalikes: number;
}

/** Every `G…`/`C…` address the result names, deduplicated, in first-seen order. */
export function addressesOf(result: AnalysisResult | AuthEntryAnalysisResult): string[] {
  const out: string[] = [];
  const add = (a: string | null | undefined) => {
    if (a !== null && a !== undefined && /^[GC][A-Z2-7]{55}$/.test(a) && !out.includes(a)) out.push(a);
  };
  if ("effects" in result) {
    for (const e of result.effects) add(e.account);
    for (const e of result.accountEffects) {
      add(e.account);
      if (e.kind === "signer") add(e.signer);
      if (e.kind === "merge" || e.kind === "inflation_destination") add(e.destination);
      if (e.kind === "create_claimable_balance") for (const c of e.claimants) add(c.account);
      if (e.kind === "sponsorship") add(e.sponsored);
      if (e.kind === "trustline_flags") add(e.trustor);
      if (e.kind === "revoke_sponsorship") {
        switch (e.target.type) {
          case "account":
          case "trustline":
          case "trustline_pool_share":
          case "data":
            add(e.target.account);
            break;
          case "offer":
            add(e.target.seller);
            break;
          case "signer":
            add(e.target.account);
            add(e.target.signer);
            break;
          case "claimable_balance":
            break;
        }
      }
    }
  } else {
    if (result.address?.kind === "account") add(result.address.account);
    if (result.address?.kind === "contract") add(result.address.contract);
    for (const c of result.contracts) add(c);
  }
  for (const f of result.findings) for (const v of Object.values(f.facts)) add(v);
  return out;
}

export function checkBook(addresses: readonly string[], book: readonly BookEntry[]): AddressBookReport {
  const byAddress = new Map(book.map((e) => [e.address, e]));
  const matches = addresses.map((address): AddressMatch => {
    const known = byAddress.get(address);
    if (known !== undefined) return { address, status: "known", label: known.label };
    let best: AddressMatch | null = null;
    for (const e of book) {
      if (e.address[0] !== address[0]) continue;
      const prefix = common(address.slice(1), e.address.slice(1));
      const suffix = common([...address].reverse().join(""), [...e.address].reverse().join(""));
      if (prefix < MIN_PREFIX || suffix < MIN_SUFFIX) continue;
      if (best === null || (best.status === "lookalike" && prefix + suffix > best.prefix + best.suffix)) {
        best = { address, status: "lookalike", resembles: e.address, label: e.label, prefix, suffix };
      }
    }
    return best ?? { address, status: "not_in_book" };
  });
  return { entries: book.length, matches, lookalikes: matches.filter((m) => m.status === "lookalike").length };
}

function common(a: string, b: string): number {
  let n = 0;
  while (n < a.length && n < b.length && a[n] === b[n]) n++;
  return n;
}
