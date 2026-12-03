import { classify, containsSecretSeed } from "@sorosentinel/cli";
import { sanitizeUntrusted } from "@sorosentinel/guard-core";

import { T } from "./strings.ts";

/**
 * Detection for `web+stellar:` links on the page a user is looking at. The
 * extension never opens, resolves or fetches a detected link: a candidate is
 * the raw href, analyzed only when the user presses "Check before opening".
 * The href is never displayed or turned into a link, and a link carrying a
 * secret key is dropped without echoing it.
 */

export const MAX_PAGE_LINKS = 200;
export const MAX_HREF_LENGTH = 300_000;
const MAX_LABEL = 80;

export interface PageLink {
  readonly href: string;
  readonly text: string;
}

export interface DetectedLink {
  readonly href: string;
  readonly label: string;
}

export interface Detection {
  readonly links: DetectedLink[];
  /** `web+stellar:` links that are not checkable transaction requests. */
  readonly skipped: number;
  /** At least one candidate contained a secret key and was dropped. */
  readonly secret: boolean;
}

/** Filters page anchors down to checkable SEP-7 transaction requests. Pure and bounded. */
export function detectSep7Links(input: readonly PageLink[]): Detection {
  const links: DetectedLink[] = [];
  const seen = new Set<string>();
  let skipped = 0;
  let secret = false;
  for (const item of input.slice(0, MAX_PAGE_LINKS * 4)) {
    const href = item.href.trim();
    if (!/^web\+stellar:/i.test(href)) continue;
    if (href.length > MAX_HREF_LENGTH) {
      skipped++;
      continue;
    }
    if (containsSecretSeed(href)) {
      secret = true;
      skipped++;
      continue;
    }
    const classified = classify(href);
    if (classified.kind !== "xdr" || classified.source !== "sep7") {
      skipped++;
      continue;
    }
    if (seen.has(href)) continue;
    if (links.length >= MAX_PAGE_LINKS) {
      skipped++;
      continue;
    }
    seen.add(href);
    const text = sanitizeUntrusted(item.text).trim();
    links.push({ href, label: text === "" ? T.check.linkLabelFallback : text.slice(0, MAX_LABEL) });
  }
  return { links, skipped, secret };
}

export interface ContextMenuInfo {
  readonly selectionText?: string | undefined;
  readonly linkUrl?: string | undefined;
}

export type MenuTarget = { readonly kind: "text"; readonly text: string } | { readonly kind: "none" };

/** What the context-menu click should inspect: the selection, else a SEP-7 link. No other URL is fetched. */
export function contextMenuInput(info: ContextMenuInfo): MenuTarget {
  const selection = (info.selectionText ?? "").trim();
  if (selection !== "" && selection.length <= MAX_HREF_LENGTH) return { kind: "text", text: selection };
  const link = (info.linkUrl ?? "").trim();
  if (/^web\+stellar:/i.test(link) && link.length <= MAX_HREF_LENGTH) return { kind: "text", text: link };
  return { kind: "none" };
}
