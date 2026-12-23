import { readFileSync } from "node:fs";

import { checkUrl, LINK_NETWORKS, MAX_LINK_FRAGMENT } from "@sorosentinel/cli";
import { MAX_ENVELOPE_BASE64_LENGTH } from "@sorosentinel/guard-core";
import { T } from "@sorosentinel/guard-extension";
import { Networks } from "@stellar/stellar-sdk/base";
import { describe, expect, it } from "vitest";

import { decodeShare, encodeShare, MAX_SHARE_LENGTH, runPlayground, type PlaygroundOutcome } from "../src/run.ts";

const fixture = (dir: string, name: string) =>
  JSON.parse(readFileSync(new URL(`../../../fixtures/tx/${dir}/${name}.json`, import.meta.url), "utf8")) as { xdr: string; network_passphrase: string };

describe("CLI links open in the playground", () => {
  it("an envelope round-trips through decodeShare", () => {
    const { xdr } = fixture("benign", "payment_native");
    expect(decodeShare(new URL(checkUrl(xdr)).hash)).toEqual({ text: xdr, network: "input" });
  });

  it.each(LINK_NETWORKS)("every supported network (%s) round-trips through decodeShare", (network) => {
    const { xdr } = fixture("benign", "payment_native");
    expect(decodeShare(new URL(checkUrl(xdr, { network })).hash)).toEqual({ text: xdr, network });
  });

  it("JSON input arrives as its envelope with its network", () => {
    const f = fixture("benign", "change_trust");
    expect(decodeShare(new URL(checkUrl(JSON.stringify(f))).hash)).toEqual({ text: f.xdr, network: "testnet" });
  });

  it("a SEP-7 link round-trips", () => {
    const { xdr } = fixture("benign", "payment_native");
    const sep7 = `web+stellar:tx?xdr=${encodeURIComponent(xdr)}`;
    expect(decodeShare(new URL(checkUrl(sep7, { network: "public" })).hash)).toEqual({ text: sep7, network: "public" });
  });

  it("a SEP-7 link with an embedded network passphrase round-trips with that network", () => {
    const f = fixture("benign", "change_trust");
    const sep7 = `web+stellar:tx?xdr=${encodeURIComponent(f.xdr)}&network_passphrase=${encodeURIComponent(Networks.TESTNET)}`;
    expect(decodeShare(new URL(checkUrl(sep7)).hash)).toEqual({ text: sep7, network: "testnet" });
  });

  it("shares the same fragment length cap between CLI and playground", () => {
    expect(MAX_LINK_FRAGMENT).toBe(MAX_SHARE_LENGTH);
    expect(decodeShare(`#tx=${"A".repeat(MAX_SHARE_LENGTH)}`)).toBeNull();
  });
});

const NOW = new Date("2026-12-03T12:00:00Z");
const KIB_64 = 64 * 1024;
const share = (params: Record<string, string>) => `#${new URLSearchParams(params).toString()}`;
const read = (p: string) => readFileSync(new URL(p, import.meta.url), "utf8");

/** Opens a link the way the page does: decode the fragment, then run the check on what it holds. */
async function open(hash: string): Promise<PlaygroundOutcome | null> {
  const shared = decodeShare(hash);
  if (shared === null) return null;
  return runPlayground({ text: shared.text, network: shared.network, bookText: "", now: NOW });
}

/** A failure view, or a result that says it could not analyze: never a clean result. */
function failsLoud(out: PlaygroundOutcome | null): boolean {
  if (out === null) return false;
  return out.kind === "failure" || out.view.status === "unanalyzable";
}

describe("hostile share links fail cleanly", () => {
  const { xdr } = fixture("benign", "payment_native");

  describe("corrupted base64", () => {
    it.each([
      ["a character outside the alphabet", `${xdr.slice(0, 100)}*${xdr.slice(101)}`],
      ["a length that is not a multiple of 4", xdr.slice(0, -1)],
      ["padding in the middle", `${xdr.slice(0, 100)}==${xdr.slice(102)}`],
      ["control and non-ASCII characters", "\u0000ÿ\ufffe"],
    ])("%s is refused before any check runs", (_name, tx) => {
      expect(decodeShare(share({ tx }))).toBeNull();
    });

    it("malformed percent escapes are refused without throwing", () => {
      expect(() => decodeShare("#tx=%E0%A4%A&network=%ZZ")).not.toThrow();
      expect(decodeShare("#tx=%E0%A4%A&network=%ZZ")).toBeNull();
    });

    it("an envelope cut short by one block decodes from the link and is unanalyzable", async () => {
      expect(failsLoud(await open(share({ tx: xdr.slice(0, -4) })))).toBe(true);
    });

    it("well-formed base64 that is not an envelope is unanalyzable, never a clean result", async () => {
      // 0xFFFFFFFF is not an envelope type.
      expect(failsLoud(await open(share({ tx: "////".repeat(16) })))).toBe(true);
    });

    it("a query string is not a share link", () => {
      expect(decodeShare(`?tx=${encodeURIComponent(xdr)}`)).toBeNull();
      expect(decodeShare(`tx=${encodeURIComponent(xdr)}`)).toBeNull();
    });
  });

  describe("invalid network param", () => {
    it.each(["mainnet", "PUBLIC", " testnet", "", "input ", "__proto__", "constructor", "<script>alert(1)</script>", "javascript:alert(1)"])(
      "%j is ignored: the link opens with no network choice",
      (network) => {
        const shared = decodeShare(share({ tx: xdr, network }));
        expect(shared).toEqual({ text: xdr, network: "input" });
      },
    );

    it("the fallback is shown as an assumed network, not passed off as the link's choice", async () => {
      const out = await open(share({ tx: xdr, network: "<script>alert(1)</script>" }));
      expect(out?.kind).toBe("result");
      if (out?.kind !== "result") return;
      expect(out.view.networkNote).toBe(T.result.networkNote.default);
      expect(out.view.status).not.toBe("no_issues_found");
      expect(JSON.stringify(out, (_k, v) => (typeof v === "bigint" ? v.toString() : v))).not.toContain("<script>");
    });
  });

  describe("<script> payloads", () => {
    it.each([
      ["in tx, encoded", share({ tx: "<script>alert(1)</script>" })],
      ["in tx, raw", "#tx=<script>alert(1)</script>"],
      ["as the whole fragment", "#<script>alert(1)</script>"],
      ["as an img onerror", share({ tx: '"><img src=x onerror=alert(1)>' })],
      ["as a javascript: URL", share({ tx: "javascript:alert(document.cookie)" })],
      ["after a valid envelope", share({ tx: `${xdr}<script>alert(1)</script>` })],
    ])("%s is refused", (_name, hash) => {
      expect(decodeShare(hash)).toBeNull();
    });

    it("SEP-7 fields carrying markup reach the result as sanitized plain text", async () => {
      const sep7 =
        `web+stellar:tx?xdr=${encodeURIComponent(xdr)}` +
        `&msg=${encodeURIComponent("<script>alert(1)</script>\u202E")}` +
        `&origin_domain=${encodeURIComponent('"><img src=x onerror=alert(1)>')}` +
        `&callback=${encodeURIComponent("url:javascript:alert(1)")}`;
      const hash = encodeShare(sep7, "input");
      expect(hash).not.toBeNull();
      const out = await open(hash ?? "");
      expect(out?.kind).toBe("result");
      if (out?.kind !== "result") return;
      // Bidi and control characters are stripped; the rest is data for textContent, never markup.
      expect(out.view.sep7?.message).toBe("<script>alert(1)</script>");
      expect(out.view.sep7?.originDomain).toBe('"><img src=x onerror=alert(1)>');
      expect(out.view.sep7?.callback).toBe("javascript:alert(1)");
      expect(JSON.stringify(out, (_k, v) => (typeof v === "bigint" ? v.toString() : v))).not.toContain("\u202E");
    });

    it("the page reads the fragment only through decodeShare", () => {
      const page = read("../src/page.ts");
      expect(page.match(/decodeShare\(/g)).toHaveLength(1);
      expect(page).toContain("decodeShare(location.hash)");
      expect(page).not.toMatch(/URLSearchParams|searchParams|location\.href|decodeURI/);
    });

    it("the shared renderer writes no markup and makes no links from data", () => {
      const renderer = read("../../extension/src/browser/render.ts");
      expect(renderer).not.toMatch(/innerHTML|outerHTML|insertAdjacentHTML|document\.write|srcdoc/);
      expect(renderer).not.toMatch(/\.href\b|setAttribute\(|node\("a"|createElement\("a"\)/);
    });
  });

  describe("fragments over 64 KiB", () => {
    it("junk over 64 KiB is refused", () => {
      const hash = share({ tx: "<script>alert(1)</script>".repeat(Math.ceil(KIB_64 / 25) + 1) });
      expect(hash.length).toBeGreaterThan(KIB_64);
      expect(decodeShare(hash)).toBeNull();
    });

    it("an envelope-shaped body over 64 KiB decodes from the link and is unanalyzable", async () => {
      const hash = share({ tx: "////".repeat(KIB_64 / 4 + 1) });
      expect(hash.length).toBeGreaterThan(KIB_64);
      expect(failsLoud(await open(hash))).toBe(true);
    });

    it("base64 over Guard's envelope cap is refused even below the fragment cap", () => {
      const tx = "AAAA".repeat(MAX_ENVELOPE_BASE64_LENGTH / 4 + 1);
      const hash = share({ tx });
      expect(hash.length).toBeLessThanOrEqual(MAX_SHARE_LENGTH);
      expect(decodeShare(hash)).toBeNull();
    });

    it("a fragment one character over the cap is refused, even with a valid envelope inside", () => {
      const hash = share({ tx: xdr, pad: "A".repeat(MAX_SHARE_LENGTH) }).slice(0, MAX_SHARE_LENGTH + 1);
      expect(hash.length).toBe(MAX_SHARE_LENGTH + 1);
      expect(decodeShare(hash)).toBeNull();
    });
  });
});
