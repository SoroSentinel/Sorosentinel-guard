import { containsSecretSeed } from "@sorosentinel/cli";

import { contextMenuInput, type ContextMenuInfo } from "./sep7.ts";

/**
 * What the context menu hands to the extension page. A secret key anywhere in
 * the selection stops it here: the key is never written to storage, never
 * passed to the page and never echoed.
 *
 * The hand-off lives in `chrome.storage.session`: it survives service-worker
 * restarts while the browser stays open, and is cleared when the browser closes,
 * so a selection never outlives the session.
 */

export const PENDING_KEY = "pending";

export type Pending = { readonly kind: "text"; readonly text: string } | { readonly kind: "refused_secret" } | { readonly kind: "none" };

export function preparePending(info: ContextMenuInfo): Pending {
  const target = contextMenuInput(info);
  if (target.kind === "none") return { kind: "none" };
  if (containsSecretSeed(target.text)) return { kind: "refused_secret" };
  return { kind: "text", text: target.text };
}

/** Validates a value read back from `chrome.storage.session`; anything unrecognized is "none". */
export function readPending(raw: unknown): Pending {
  if (typeof raw !== "object" || raw === null) return { kind: "none" };
  const kind = (raw as Record<string, unknown>)["kind"];
  if (kind === "none") return { kind: "none" };
  if (kind === "refused_secret") return { kind: "refused_secret" };
  const text = (raw as Record<string, unknown>)["text"];
  if (kind === "text" && typeof text === "string") {
    // Re-check on read: storage could have been written by an older version.
    if (containsSecretSeed(text)) return { kind: "refused_secret" };
    return { kind: "text", text };
  }
  return { kind: "none" };
}
