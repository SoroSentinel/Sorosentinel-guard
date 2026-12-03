import { classify } from "@sorosentinel/cli";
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

/**
 * The playground's one entry into Guard: the extension's `inspect`, which calls
 * the same `runCheck` as the CLI and the MCP server. Snapshot loading is off
 * (`online: false`, `permitted: false`, no URL), so the page makes no request
 * of any kind, and the result lists counterparty checks as not checked.
 */

export type PlaygroundOutcome =
  | { readonly kind: "result"; readonly view: ResultView; readonly shareable: boolean }
  | { readonly kind: "failure"; readonly view: FailureView; readonly shareable: false };

export interface PlaygroundRequest {
  readonly text: string;
  readonly network: NetworkChoice;
  readonly bookText: string;
  readonly now: Date;
}

const NO_NETWORK: typeof fetch = () => Promise.reject(new Error("the playground makes no network requests"));

export async function runPlayground(req: PlaygroundRequest): Promise<PlaygroundOutcome> {
  const settings = { ...normalizeSettings(null), network: req.network };
  const book = req.bookText.trim() === "" ? null : parseBookText(req.bookText);
  const outcome = await inspect(
    { text: req.text, settings, pins: {}, book, now: req.now },
    { fetch: NO_NETWORK, online: false, permitted: false },
  );
  if (outcome.failure !== null || outcome.view === null) {
    const failure = outcome.failure ?? { code: "unexpected", message: "", note: null };
    return { kind: "failure", view: failureView(failure), shareable: false };
  }
  return { kind: "result", view: forPlayground(outcome.view, book !== null), shareable: isShareable(req.text) };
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
