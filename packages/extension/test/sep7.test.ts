import { Keypair } from "@stellar/stellar-sdk/base";
import { describe, expect, it } from "vitest";

import { inspect } from "../src/inspect.ts";
import { readPageLinks } from "../src/browser/page-scan.ts";
import { MAX_PAGE_LINKS, contextMenuInput, detectSep7Links, type PageLink } from "../src/sep7.ts";
import { T } from "../src/strings.ts";
import { asOf, countingFetch, envelope, jsonResponse, settings } from "./helpers.ts";

/**
 * Page detection and context-menu targeting. The extension reads links and
 * offers to check them; it never opens a link, resolves `callback`, or passes
 * anything to the page. A repeated SEP-7 parameter is refused because wallets
 * disagree on which value wins.
 */

const XDR = envelope("benign", "payment_native");
const LINK = `web+stellar:tx?xdr=${encodeURIComponent(XDR)}&origin_domain=example.test&msg=Pay%20invoice`;

function anchor(href: string, text = ""): PageLink {
  return { href, text };
}

describe("detectSep7Links", () => {
  it("keeps only web+stellar: transaction requests", () => {
    const detection = detectSep7Links([
      anchor("https://example.test/pay", "ordinary link"),
      anchor(LINK, "Pay invoice"),
      anchor("web+stellar:pay?destination=GCDEST", "payment request"),
    ]);
    expect(detection.links).toHaveLength(1);
    expect(detection.links[0]?.label).toBe("Pay invoice");
    expect(detection.skipped).toBe(1);
    expect(detection.secret).toBe(false);
  });

  it("refuses a repeated parameter instead of picking one", () => {
    const href = `web+stellar:tx?xdr=${encodeURIComponent(XDR)}&xdr=${encodeURIComponent(XDR)}`;
    const detection = detectSep7Links([anchor(href)]);
    expect(detection.links).toEqual([]);
    expect(detection.skipped).toBe(1);
  });

  it("drops a link carrying a secret key without echoing it", () => {
    const seed = Keypair.random().secret();
    const detection = detectSep7Links([anchor(`${LINK}&extra=${seed}`)]);
    expect(detection.links).toEqual([]);
    expect(detection.secret).toBe(true);
    expect(JSON.stringify(detection)).not.toContain(seed);
  });

  it("strips control and bidi characters from the label and falls back when empty", () => {
    const detection = detectSep7Links([
      anchor(LINK, "Pay\u202E \u0007now"),
      anchor(`${LINK}&n=3`, "  "),
      anchor(`${LINK}&n=2`, ""),
    ]);
    expect(detection.links[0]?.label).toBe("Pay now");
    expect(detection.links[1]?.label).toBe(T.check.linkLabelFallback);
    expect(detection.links[0]?.href).toBe(LINK);
  });

  it("deduplicates and caps the list", () => {
    const input: PageLink[] = [];
    for (let i = 0; i < MAX_PAGE_LINKS + 20; i++) input.push(anchor(`${LINK}&n=${i}`));
    input.push(anchor(LINK));
    const detection = detectSep7Links(input);
    expect(detection.links).toHaveLength(MAX_PAGE_LINKS);
    expect(detection.skipped).toBe(21);
  });
});

describe("contextMenuInput", () => {
  it("uses a selection first", () => {
    expect(contextMenuInput({ selectionText: `  ${LINK}  `, linkUrl: "web+stellar:tx?xdr=other" })).toEqual({
      kind: "text",
      text: LINK,
    });
  });

  it("accepts a right-clicked web+stellar: link", () => {
    expect(contextMenuInput({ linkUrl: LINK })).toEqual({ kind: "text", text: LINK });
  });

  it("never takes an ordinary URL", () => {
    expect(contextMenuInput({ linkUrl: "https://example.test/pay", selectionText: "  " })).toEqual({ kind: "none" });
  });
});

describe("readPageLinks", () => {
  it("drops malformed entries instead of guessing", () => {
    const out = readPageLinks([
      { href: LINK, text: "ok" },
      { href: 42, text: "no" },
      { text: "no href" },
      "not an object",
      null,
      { href: LINK, text: 7 },
    ]);
    expect(out).toEqual([
      { href: LINK, text: "ok" },
      { href: LINK, text: "" },
    ]);
  });

  it("returns nothing for a non-array result", () => {
    expect(readPageLinks(undefined)).toEqual([]);
    expect(readPageLinks({ href: LINK })).toEqual([]);
  });
});

describe("a SEP-7 input through inspect", () => {
  it("analyzes the envelope, shows the request fields, and makes no request", async () => {
    const counted = countingFetch(() => jsonResponse("{}"));
    const outcome = await inspect(
      {
        text: LINK,
        settings: settings(),
        pins: {},
        book: { ok: true, entries: [], duplicates: 0 },
        now: asOf(),
      },
      { fetch: counted.fetch, online: true, permitted: true },
    );
    expect(outcome.failure).toBeNull();
    expect(outcome.view?.sep7?.originDomain).toBe("example.test");
    expect(outcome.view?.sep7?.signature).toBe(T.result.none);
    expect(outcome.view?.sep7?.message).toBe("Pay invoice");
    expect(outcome.view?.sep7?.callback).toBeNull();
    expect(counted.calls).toEqual([]);
  });

  it("refuses the ambiguous form with a specific error", async () => {
    const href = `web+stellar:tx?xdr=${encodeURIComponent(XDR)}&xdr=${encodeURIComponent(XDR)}`;
    const outcome = await inspect(
      { text: href, settings: settings(), pins: {}, book: { ok: true, entries: [], duplicates: 0 }, now: asOf() },
      { fetch: countingFetch(() => jsonResponse("{}")).fetch, online: true, permitted: true },
    );
    expect(outcome.failure?.code).toBe("sep7_ambiguous");
    expect(outcome.view).toBeNull();
  });
});
