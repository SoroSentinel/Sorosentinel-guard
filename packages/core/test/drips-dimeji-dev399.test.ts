import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import { parseBookText } from "../../extension/src/book.ts";
import { preparePending, readPending } from "../../extension/src/pending.ts";
import { MAX_HREF_LENGTH, detectSep7Links, type PageLink } from "../../extension/src/sep7.ts";

const TX = new URL("../../../fixtures/tx/", import.meta.url);
const envelope = (JSON.parse(readFileSync(new URL("benign/payment_native.json", TX), "utf8")) as { xdr: string }).xdr;
const LINK = `web+stellar:tx?xdr=${encodeURIComponent(envelope)}&msg=${encodeURIComponent("Pay")}`;
const SOURCE = "GCFIRY65OQE7DFP5KLNS2PF2LVZMUZYJX4OZIEQ36N2IQANUB5XVYOJR";

const anchor = (href: string, text = ""): PageLink => ({ href, text });

describe("drips: dimeji-dev399", () => {
  it("#242 rejects malformed SEP-7 URIs and sanitizes hostile parameters", () => {
    const detection = detectSep7Links([
      anchor("https://example.test/tx?xdr=abc"),
      anchor("web+stellar:tx?msg=missing-xdr"),
      anchor(`web+stellar:tx?xdr=${encodeURIComponent(envelope)}&xdr=${encodeURIComponent(envelope)}`),
      anchor(`web+stellar:tx?xdr=${encodeURIComponent(envelope)}`, "Pay\u202e \u001b[31mnow"),
      anchor(`web+stellar:tx?xdr=${encodeURIComponent(envelope)}&pad=${"a".repeat(MAX_HREF_LENGTH)}`),
    ]);
    expect(detection.links).toHaveLength(1);
    expect(detection.links[0]?.label).not.toContain("\u202e");
    expect(detection.links[0]?.label).not.toContain("\u001b");
    expect(detection.links[0]?.label).toContain("now");
    expect(detection.skipped).toBe(3);
  });

  it("#243 keeps a single bounded pending slot and rejects corrupt stored values", () => {
    const first = preparePending({ selectionText: LINK });
    const second = preparePending({ selectionText: "GABCDEF example" });
    expect(first.kind).toBe("text");
    expect(second).toEqual({ kind: "text", text: "GABCDEF example" });
    expect(readPending({ kind: "text", text: LINK })).toEqual({ kind: "text", text: LINK });
    expect(readPending([first, second])).toEqual({ kind: "none" });
    expect(readPending({ kind: "queue", items: [LINK, "x"] })).toEqual({ kind: "none" });
    const background = readFileSync(new URL("../../extension/src/browser/background.ts", import.meta.url), "utf8");
    expect(background).toContain("chrome.storage.session.set({ [PENDING_KEY]: pending })");
    expect(background).not.toMatch(/\.push\(/);
  });

  it("#244 keeps manifest V3 minimal permissions and a strict CSP", () => {
    const manifest = JSON.parse(readFileSync(new URL("../../extension/static/manifest.json", import.meta.url), "utf8")) as Record<string, unknown>;
    expect(manifest["manifest_version"]).toBe(3);
    expect(manifest["permissions"]).toEqual(["storage", "contextMenus", "scripting", "activeTab"]);
    expect(manifest["host_permissions"]).toBeUndefined();
    expect(manifest["optional_host_permissions"]).toEqual(["https://*/*"]);
    const csp = manifest["content_security_policy"] as Record<string, string>;
    expect(csp["extension_pages"]).toContain("script-src 'self'");
    expect(csp["extension_pages"]).toContain("object-src 'none'");
    expect(csp["extension_pages"]).not.toContain("unsafe-eval");
    expect(csp["extension_pages"]).not.toContain("unsafe-inline");
  });

  it("#245 rejects invalid StrKeys and strips HTML/bidi from address-book labels", () => {
    const invalid = parseBookText(`${SOURCE}\nGNOTANADDRESS`);
    expect(invalid.ok).toBe(false);
    const parsed = parseBookText(`${SOURCE} <b>Exchange</b>\u202e`);
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(parsed.entries).toHaveLength(1);
    expect(parsed.entries[0]?.address).toBe(SOURCE);
    expect(parsed.entries[0]?.label).not.toContain("\u202e");
    expect(parsed.entries[0]?.label).toContain("<b>Exchange</b>");
  });
});
