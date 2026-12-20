import { Keypair } from "@stellar/stellar-sdk/base";
import { afterEach, describe, expect, it, vi } from "vitest";

import { collectLinks, readPageLinks } from "../src/browser/page-scan.ts";
import type { NetworkChoice } from "../src/config.ts";
import { inspect } from "../src/inspect.ts";
import { detectSep7Links, MAX_PAGE_LINKS } from "../src/sep7.ts";
import { T } from "../src/strings.ts";
import { asOf, authEntry, countingFetch, envelope, jsonResponse, noFetch, settings } from "./helpers.ts";

/**
 * The input states the CLI distinguishes, through the extension's one entry
 * point. Each must end as a visible refusal, never as a status, and none may
 * download a snapshot: a malformed paste or a secret key must not cause egress.
 */

const SOURCE = "GCFIRY65OQE7DFP5KLNS2PF2LVZMUZYJX4OZIEQ36N2IQANUB5XVYOJR";

function request(text: string, overrides: Parameters<typeof settings>[0] = {}) {
  return {
    text,
    settings: settings(overrides),
    pins: {},
    book: { ok: true as const, entries: [], duplicates: 0 },
    now: asOf(),
  };
}

async function run(text: string, overrides: Parameters<typeof settings>[0] = {}) {
  return inspect(request(text, overrides), { fetch: noFetch(), online: true, permitted: true });
}

describe("inspect: input that is not an envelope", () => {
  it("empty input: refused with the popup's own prompt, not a status", async () => {
    const outcome = await run("");
    expect(outcome.view).toBeNull();
    expect(outcome.failure?.code).toBe("empty_input");
    expect(T.check.emptyInput).toMatch(/Paste a transaction envelope/);
  });

  it("text that is not base64 is refused by name", async () => {
    const outcome = await run("hello world, definitely not base64");
    expect(outcome.failure?.code).toBe("not_base64");
    expect(outcome.view).toBeNull();
  });

  it("an account address is not treated as an envelope, and is not echoed", async () => {
    const outcome = await run(SOURCE);
    expect(outcome.failure?.code).toBe("account_address");
    expect(outcome.failure?.message).not.toContain(SOURCE);
  });

  it("a transaction hash is not treated as an envelope", async () => {
    const outcome = await run("ab".repeat(32));
    expect(outcome.failure?.code).toBe("transaction_hash");
  });

  it("a cut-off base64 envelope is refused, not decoded partially", async () => {
    const truncated = envelope("benign", "payment_native").slice(0, -1);
    const outcome = await run(truncated);
    expect(outcome.failure?.code).toBe("not_base64");
    expect(outcome.view).toBeNull();
  });

  it("an unknown network name is a refusal, never a default", async () => {
    const outcome = await run(envelope("benign", "payment_native"), { network: "moonnet" as NetworkChoice });
    expect(outcome.failure?.code).toBe("unknown_network");
    expect(outcome.view).toBeNull();
  });

  it("a secret key is refused without echoing it, and nothing is fetched", async () => {
    const seed = Keypair.random().secret();
    const counted = countingFetch(() => jsonResponse("{}"));
    const outcome = await inspect(
      request(seed, { fetchSnapshot: true, snapshotUrl: "https://intel.example/snapshot.json" }),
      { fetch: counted.fetch, online: true, permitted: true },
    );
    expect(outcome.failure?.code).toBe("secret_key");
    expect(outcome.view).toBeNull();
    expect(outcome.failure?.message).not.toContain(seed);
    expect(counted.calls).toEqual([]);
  });
});

describe("inspect: an envelope", () => {
  it("checks it with Guard and reports partial when no snapshot is configured", async () => {
    const outcome = await run(envelope("benign", "payment_native"));
    expect(outcome.failure).toBeNull();
    expect(outcome.run?.kind).toBe("transaction");
    expect(outcome.view?.status).toBe("partial");
    expect(outcome.view?.banners.map((b) => b.kind)).toEqual(["no_snapshot"]);
    expect(outcome.view?.notChecked.map((n) => n.code)).toContain("NC-COUNTERPARTY-SIGNALS");
  });

  it("recognizes an authorization entry and says its effects cannot be simulated", async () => {
    const outcome = await run(authEntry("credential_address"));
    expect(outcome.failure).toBeNull();
    expect(outcome.run?.kind).toBe("auth_entry");
    expect(outcome.view?.note).toBe(T.result.authEntryNote);
    expect(outcome.view?.authEntry).not.toBeNull();
  });
});

describe("collectLinks", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  function anchor(href: string, textContent: string) {
    return Object.freeze({
      getAttribute: (name: string) => (name === "href" ? href : null),
      textContent,
    });
  }

  it("reads only anchors, skips malformed requests and sees links added between scans", () => {
    const addEventListener = vi.fn();
    const ordinary = Object.freeze({ ...anchor("https://example.test/", "Home"), addEventListener });
    const malformed = anchor("web+stellar:tx?xdr=", "Incomplete");
    const anchors = [ordinary, malformed];
    // Each scan sees a static list. Writes to the document or its anchors must fail.
    const page = Object.freeze({
      addEventListener,
      get forms(): never {
        throw new Error("A link scan must not read forms");
      },
      querySelectorAll(selector: string) {
        expect(selector).toBe("a[href]");
        return Object.freeze([...anchors]);
      },
    });
    vi.stubGlobal("document", page);

    expect(collectLinks()).toEqual([{ href: "web+stellar:tx?xdr=", text: "Incomplete" }]);
    const href = `web+stellar:tx?xdr=${encodeURIComponent(envelope("benign", "payment_native"))}`;
    anchors.push(anchor(href, "Pay"));
    const result = detectSep7Links(readPageLinks(collectLinks()));
    expect(result.links).toEqual([{ href, label: "Pay" }]);
    expect(result.skipped).toBe(1);
    expect(addEventListener).not.toHaveBeenCalled();
  });

  it("stops reading the page at the candidate limit", () => {
    const limit = MAX_PAGE_LINKS * 4;
    const extra = { getAttribute: vi.fn(() => "web+stellar:tx") };
    const anchors = [...Array.from({ length: limit }, () => anchor("web+stellar:tx", "")), extra];
    vi.stubGlobal("document", { querySelectorAll: () => anchors });

    expect(collectLinks()).toHaveLength(limit);
    expect(extra.getAttribute).not.toHaveBeenCalled();
  });
});
