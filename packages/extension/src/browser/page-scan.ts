import { MAX_HREF_LENGTH, MAX_PAGE_LINKS, detectSep7Links, type Detection, type PageLink } from "../sep7.ts";

/**
 * The only code that touches the inspected page, and only when the user presses
 * "Find Stellar links on this page" (activeTab, granted by that click). It reads
 * `href` attributes and anchor text; it does not click, navigate, fetch, or
 * inject anything into the page.
 *
 * `collectLinks` is serialized by `chrome.scripting.executeScript`, so it must
 * stay self-contained: no imports, no closure over module constants.
 */

export function collectLinks(): unknown {
  const out: { href: string; text: string }[] = [];
  const max = 800;
  const anchors = document.querySelectorAll("a[href]");
  for (let i = 0; i < anchors.length && out.length < max; i++) {
    const anchor = anchors[i];
    if (anchor === undefined) continue;
    const href = anchor.getAttribute("href") ?? "";
    if (!/^web\+stellar:/i.test(href)) continue;
    out.push({ href, text: anchor.textContent ?? "" });
  }
  return out;
}

export type ScanOutcome =
  | { readonly ok: true; readonly detection: Detection }
  | { readonly ok: false; readonly reason: "no_tab" | "restricted" };

/** Reads anchors from the active tab and runs the pure detector on them. */
export async function scanActiveTab(): Promise<ScanOutcome> {
  const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  const tabId = tabs[0]?.id;
  if (tabId === undefined) return { ok: false, reason: "no_tab" };
  let results: ChromeInjectionResult[];
  try {
    results = await chrome.scripting.executeScript({ target: { tabId }, func: collectLinks });
  } catch {
    // chrome://, the Web Store, PDF viewers and similar pages refuse injection.
    return { ok: false, reason: "restricted" };
  }
  return { ok: true, detection: detectSep7Links(readPageLinks(results[0]?.result)) };
}

/** Validates what the injected function returned; anything malformed is dropped, not guessed at. */
export function readPageLinks(raw: unknown): PageLink[] {
  if (!Array.isArray(raw)) return [];
  const out: PageLink[] = [];
  for (const item of raw.slice(0, MAX_PAGE_LINKS * 4)) {
    if (typeof item !== "object" || item === null) continue;
    const href = (item as Record<string, unknown>)["href"];
    const text = (item as Record<string, unknown>)["text"];
    if (typeof href !== "string" || href.length > MAX_HREF_LENGTH) continue;
    out.push({ href, text: typeof text === "string" ? text.slice(0, 2_000) : "" });
  }
  return out;
}
