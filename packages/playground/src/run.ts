import { classify, containsSecretSeed, type CheckRun } from "@sorosentinel/cli";
import {
  NETWORKS,
  failureView,
  inspect,
  normalizeSettings,
  parseBookText,
  type FailureView,
  type NetworkChoice,
  type ResultView,
} from "@sorosentinel/guard-extension";

import { P } from "./strings.ts";
import { PLAYGROUND_SNAPSHOT, isConfigured, pinsFor, type PlaygroundSnapshot } from "./snapshot-config.ts";

/**
 * The playground's one entry into Guard: the extension's `inspect`, which calls
 * the same `runCheck` as the CLI and the MCP server. Snapshot loading is off by
 * default (`online: false`, `permitted: false`, no URL), so the page makes no
 * request of any kind and the result lists counterparty checks as not checked.
 * With the opt-in toggle on, and a published pin configured, the only request
 * is the signed snapshot download that Guard verifies before use.
 */

export type PlaygroundOutcome =
  | {
      readonly kind: "result";
      readonly view: ResultView;
      readonly rawDetails: TechnicalDetailsView | null;
      readonly shareable: boolean;
      /** One short sentence for the status region; the full result is read by moving focus to it. */
      readonly announcement: string;
    }
  | { readonly kind: "failure"; readonly view: FailureView; readonly shareable: false; readonly announcement: string };

export interface PlaygroundRequest {
  readonly text: string;
  readonly network: NetworkChoice;
  readonly bookText: string;
  readonly now: Date;
  /** The "Use Intel's signed snapshot" toggle; ignored unless a pin is configured. */
  readonly useSnapshot?: boolean;
  /** The "read as an authorization entry" toggle. Off, an entry is still recognised automatically. */
  readonly authEntry?: boolean;
}

export interface PlaygroundDeps {
  /** Test seam; the page passes nothing and the global fetch is used. */
  readonly fetch?: typeof fetch;
  /** Test seam; the page uses PLAYGROUND_SNAPSHOT. */
  readonly config?: PlaygroundSnapshot | null;
}

export type EnvelopeKind = "tx_v0" | "tx" | "fee_bump";

/** The decoded envelope fields behind the "Raw technical details" panel; nulls when decode failed. */
export interface TechnicalDetailsView {
  readonly txHash: string | null;
  readonly innerTxHash: string | null;
  readonly sequence: string | null;
  readonly feeStroops: bigint | null;
  readonly innerFeeStroops: bigint | null;
  readonly feeDisplay: string | null;
  readonly opCount: number;
  readonly envelope: EnvelopeKind | null;
  readonly envelopeLabel: string | null;
}

const NO_NETWORK: typeof fetch = () => Promise.reject(new Error("the playground makes no network requests"));

/**
 * Detects an accidentally pasted Stellar secret key (`S...`) locally, with zero
 * network calls, returning a failure view that never echoes the key.
 */
export function detectSecretKey(text: string): FailureView | null {
  if (!containsSecretSeed(text) && classify(text).kind !== "secret_key") return null;
  return failureView({
    code: "secret_key",
    message: P.secretKeyWarning.message,
    note: P.secretKeyWarning.note,
  });
}

export async function runPlayground(req: PlaygroundRequest, deps: PlaygroundDeps = {}): Promise<PlaygroundOutcome> {
  const secretWarning = detectSecretKey(req.text);
  if (secretWarning !== null) {
    return { kind: "failure", view: secretWarning, shareable: false, announcement: P.announce.failure };
  }
  const config = deps.config === undefined ? PLAYGROUND_SNAPSHOT : deps.config;
  const active = req.useSnapshot === true && isConfigured(config) ? config : null;
  const settings = {
    ...normalizeSettings(null),
    network: req.network,
    ...(active === null ? {} : { snapshotUrl: active.url, fetchSnapshot: true }),
  };
  const book = req.bookText.trim() === "" ? null : parseBookText(req.bookText);
  const outcome = await inspect(
    {
      text: req.text,
      settings,
      pins: active === null ? {} : pinsFor(active),
      book,
      now: req.now,
      ...(req.authEntry === true ? { expect: "auth_entry" as const } : {}),
    },
    active === null
      ? { fetch: NO_NETWORK, online: false, permitted: false }
      : { fetch: deps.fetch ?? globalThis.fetch, online: true, permitted: true },
  );
  if (outcome.failure !== null || outcome.view === null) {
    const failure = outcome.failure ?? { code: "unexpected", message: "", note: null };
    return { kind: "failure", view: failureView(failure), shareable: false, announcement: P.announce.failure };
  }
  const view = forPlayground(outcome.view, book !== null);
  return { kind: "result", view, rawDetails: buildTechnicalDetails(outcome.run, view), shareable: isShareable(req.text), announcement: announceResult(view) };
}

function fill(template: string, values: Readonly<Record<string, string>>): string {
  return template.replace(/\{(\w+)\}/g, (whole, key: string) => values[key] ?? whole);
}

/**
 * The sentence the status region speaks when a check ends: the status label the
 * result itself shows, and the counts, never a judgement of its own.
 */
export function announceResult(view: ResultView): string {
  const values = { status: view.statusLabel, findings: String(view.findings.length), operations: String(view.operations) };
  return fill(view.kind === "transaction" ? P.announce.transaction : P.announce.authEntry, values);
}
}

/**
 * The extension's view speaks about its own Settings tab and RPC setup. The
 * page has neither, so those few strings are swapped for the playground's
 * (linted in test/text.test.ts). Statuses, findings and facts are untouched.
 */
function forPlayground(view: ResultView, bookGiven: boolean): ResultView {
  const hints: Readonly<Record<string, string>> = P.notCheckedHints;
  return {
    ...view,
    banners: view.banners.map((b) => (b.kind === "no_snapshot" ? { ...b, title: P.noSnapshot.title, detail: P.noSnapshot.detail } : b)),
    notChecked: view.notChecked.map((n) => (hints[n.code] === undefined ? n : { ...n, hint: hints[n.code] ?? null })),
    // No book typed is not an unreadable book: say nothing rather than report a failure.
    bookUnavailable: bookGiven && view.bookUnavailable,
  };
}

/**
 * The raw envelope fields for the collapsible technical panel. Pure and total:
 * a failed decode (or an auth entry) still yields a view, with nulls and the
 * operation count the result view already showed. Fees stay integer stroops
 * (`bigint`, never floating point) and are only formatted for display.
 */
export function buildTechnicalDetails(run: CheckRun | null, view: ResultView): TechnicalDetailsView | null {
  if (view.kind !== "transaction") return null;
  const tx = run?.tx ?? null;
  const feeBumpFee = tx?.feeBumpFee;
  const feeStroops = feeBumpFee === undefined ? parseStroops(tx?.fee) : parseStroops(feeBumpFee);
  const innerFeeStroops = feeBumpFee === undefined ? null : parseStroops(tx?.fee);
  const feeDisplay =
    feeStroops === null
      ? null
      : innerFeeStroops === null
        ? `${feeStroops.toString()} ${P.technicalDetails.stroopsUnit}`
        : `${feeStroops.toString()} ${P.technicalDetails.stroopsUnit} (${P.technicalDetails.innerFeeLabel} ${innerFeeStroops.toString()} ${P.technicalDetails.stroopsUnit})`;
  return {
    txHash: tx?.txHash ?? view.txHash,
    innerTxHash: tx?.innerTxHash ?? null,
    sequence: tx?.sequence ?? null,
    feeStroops,
    innerFeeStroops,
    feeDisplay,
    opCount: tx !== null ? tx.operations.length : view.operations,
    envelope: tx?.envelope ?? null,
    envelopeLabel: tx === null ? null : envelopeLabel(tx.envelope),
  };
}

/** Strictly integer stroops; anything that is not a decimal integer string is unavailable. */
function parseStroops(raw: string | undefined): bigint | null {
  if (raw === undefined || !/^-?\d+$/.test(raw)) return null;
  return BigInt(raw);
}

function envelopeLabel(kind: EnvelopeKind): string {
  switch (kind) {
    case "tx_v0":
      return P.technicalDetails.envelopeKinds.tx_v0;
    case "tx":
      return P.technicalDetails.envelopeKinds.tx;
    case "fee_bump":
      return P.technicalDetails.envelopeKinds.fee_bump;
    default: {
      const _exhaustive: never = kind;
      return _exhaustive;
    }
  }
}

/**
 * Only an envelope or SEP-7 link goes into the share link. Anything else
 * (including text containing a secret key, which `classify` reports first)
 * stays out of the URL.
 */
export function isShareable(text: string): boolean {
  return classify(text).kind === "xdr";
}

/** Max characters kept in a share link; envelopes are capped well below this by Guard. */
export const MAX_SHARE_LENGTH = 400_000;

export function encodeShare(text: string, network: NetworkChoice): string | null {
  if (!isShareable(text)) return null;
  const params = new URLSearchParams({ tx: text.trim() });
  if (network !== "input") params.set("network", network);
  const hash = `#${params.toString()}`;
  return hash.length > MAX_SHARE_LENGTH ? null : hash;
}

export interface SharedCheck {
  readonly text: string;
  readonly network: NetworkChoice;
}

/** Reads a share link's fragment. Returns null for anything that is not a shareable envelope. */
export function decodeShare(hash: string): SharedCheck | null {
  if (!hash.startsWith("#") || hash.length > MAX_SHARE_LENGTH) return null;
  const params = new URLSearchParams(hash.slice(1));
  const text = params.get("tx");
  if (text === null || !isShareable(text)) return null;
  const raw = params.get("network");
  const network = NETWORKS.find((n) => n === raw) ?? "input";
  return { text, network };
}
