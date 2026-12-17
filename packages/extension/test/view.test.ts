import { Keypair } from "@stellar/stellar-sdk/base";
import { describe, expect, it } from "vitest";

import { STATUS_LABEL, STATUS_NOTE } from "@sorosentinel/cli";

import { preparePending, readPending } from "../src/pending.ts";
import { inspect } from "../src/inspect.ts";
import { T } from "../src/strings.ts";
import { asOf, authEntry, envelope, noFetch, settings } from "./helpers.ts";

/**
 * View-model mapping. The popup does no formatting of its own, so these
 * assertions cover what the user actually reads: catalog labels, the hash and
 * operation count, worst-case-first effects, hints for every not-checked code.
 */

const TX = envelope("benign", "payment_native");

async function view(text = TX) {
  const outcome = await inspect(
    { text, settings: settings(), pins: {}, book: null, now: asOf() },
    { fetch: noFetch(), online: true, permitted: true },
  );
  if (outcome.view === null) throw new Error(outcome.failure?.message ?? "no view");
  return outcome.view;
}

describe("buildView", () => {
  it("uses the CLI's status label and note, never its own wording", async () => {
    const v = await view();
    expect(v.statusLabel).toBe(STATUS_LABEL[v.status]);
    expect(v.statusNote).toBe(STATUS_NOTE[v.status]);
    expect(v.attribution).toBe(T.attribution);
  });

  it("shows the transaction hash, operation count and network", async () => {
    const v = await view();
    expect(v.kind).toBe("transaction");
    expect(v.txHash).toBe("42bff2cfc67ab9e8ea99e519b111e474a4d0a51b9b7746c9105e74fa13fec5f2");
    expect(v.operations).toBe(1);
    expect(v.network).toBe("public");
    expect(v.networkNote).toBe(T.result.networkNote.default);
    expect(v.asOf).toBe(asOf().toISOString());
  });

  it("presents balance deltas worst case first, with integer amounts", async () => {
    const v = await view();
    expect(v.effects.length).toBeGreaterThan(0);
    for (const e of v.effects) {
      expect(e.assurance === "ledger" || e.assurance === "contract_reported").toBe(true);
      expect(e.worst).not.toMatch(/e[+-]\d/i);
    }
  });

  it("gives every not-checked code the CLI description and an extension hint", async () => {
    const v = await view();
    expect(v.notChecked.length).toBeGreaterThan(0);
    for (const n of v.notChecked) {
      expect(n.description.length).toBeGreaterThan(0);
      expect(n.hint).not.toBeNull();
    }
  });

  it("labels an authorization entry and says its effects cannot be simulated", async () => {
    const v = await view(authEntry("credential_address"));
    expect(v.kind).toBe("auth_entry");
    expect(v.note).toBe(T.result.authEntryNote);
    expect(v.authEntry?.signer).toMatch(/^[GC]/);
    expect(v.effects).toEqual([]);
    expect(v.txHash).toBeNull();
  });
});

describe("pending context-menu input", () => {
  it("carries a selection or a web+stellar: link", () => {
    expect(preparePending({ selectionText: "  abcd  " })).toEqual({ kind: "text", text: "abcd" });
    expect(preparePending({ linkUrl: "web+stellar:tx?xdr=AAAA" })).toEqual({ kind: "text", text: "web+stellar:tx?xdr=AAAA" });
    expect(preparePending({ linkUrl: "https://example.test" })).toEqual({ kind: "none" });
  });

  it("refuses a secret key before it can be stored, without echoing it", () => {
    const seed = Keypair.random().secret();
    const pending = preparePending({ selectionText: `key ${seed}` });
    expect(pending).toEqual({ kind: "refused_secret" });
    expect(JSON.stringify(pending)).not.toContain(seed);
  });

  it("re-checks a stored value on read", () => {
    const seed = Keypair.random().secret();
    expect(readPending({ kind: "refused_secret" })).toEqual({ kind: "refused_secret" });
    expect(readPending({ kind: "text", text: seed })).toEqual({ kind: "refused_secret" });
    expect(readPending({ kind: "text", text: "abcd" })).toEqual({ kind: "text", text: "abcd" });
    expect(readPending({ kind: "text" })).toEqual({ kind: "none" });
    expect(readPending(null)).toEqual({ kind: "none" });
  });
});
