import { describe, expect, it } from "vitest";

import { EXAMPLES, LOOKALIKE_OF_DESTINATION, PAYMENT_DESTINATION, exampleById } from "../src/examples.ts";
import { decodeShare, encodeShare, runPlayground } from "../src/run.ts";

const NOW = new Date("2026-12-03T12:00:00Z");
const run = (text: string, bookText = "") => runPlayground({ text, network: "input", bookText, now: NOW });

function example(id: string) {
  const ex = exampleById(id);
  if (ex === undefined) throw new Error(`no example ${id}`);
  return ex;
}

describe("every example renders a state, never a blank page", () => {
  it.each(EXAMPLES.map((e) => [e.id, e] as const))("%s", async (_id, ex) => {
    const out = await run(ex.text(), ex.book ?? "");
    if (out.kind === "result") {
      expect(out.view.statusLabel.length).toBeGreaterThan(0);
      // Offline: counterparty checks are listed as not checked, never silently passed.
      expect(out.view.notChecked.length).toBeGreaterThan(0);
      expect(out.view.status).not.toBe("no_issues_found");
    } else {
      expect(out.view.message.length).toBeGreaterThan(0);
    }
  });
});

describe("examples show what they claim", () => {
  it("the buried signer change is found at its real operation", async () => {
    const out = await run(example("buried").text());
    expect(out.kind).toBe("result");
    if (out.kind !== "result") return;
    // Offline the status stays partial; the findings are what matter, at the 50th operation (index 49).
    expect(out.view.findings.map((f) => [f.code, f.operationLabel])).toContainEqual(["G-SIGNER-ADDED", "operation 49"]);
  });

  it("spending another account shows that account's balance change", async () => {
    const out = await run(example("otherSource").text());
    expect(out.kind).toBe("result");
    if (out.kind === "result") expect(new Set(out.view.effects.map((e) => e.account)).size).toBeGreaterThanOrEqual(2);
  });

  it("a cut-off paste is unanalyzable, never a clean result", async () => {
    const out = await run(example("truncated").text());
    expect(out.kind === "result" && out.view.status).toBe("unanalyzable");
  });

  it("the lookalike example marks the destination as a lookalike of the saved address", async () => {
    const ex = example("lookalike");
    const out = await run(ex.text(), ex.book ?? "");
    expect(out.kind).toBe("result");
    if (out.kind !== "result") return;
    expect(out.view.book?.lookalikes).toBe(1);
    const line = out.view.book?.lines.find((l) => l.address === PAYMENT_DESTINATION);
    expect(line?.statusLabel).toBe("LOOKALIKE");
    expect(line?.matchNote).toContain("first 20 and last 3 characters match");
    expect(PAYMENT_DESTINATION).not.toBe(LOOKALIKE_OF_DESTINATION);
  });

  it("a plain payment has no findings and is partial offline", async () => {
    const out = await run(example("payment").text());
    expect(out.kind === "result" && out.view.findings.length === 0 && out.view.status === "partial").toBe(true);
  });

  it("the SEP-7 example shows the link's origin domain, marked unverified", async () => {
    const out = await run(example("sep7").text());
    expect(out.kind === "result" && out.view.sep7?.originDomain).toContain("example.org");
  });
});

describe("input mistakes are failures with a message, and never shareable", () => {
  it.each(["secret", "address"])("%s", async (id) => {
    const text = example(id).text();
    const out = await run(text);
    expect(out.kind).toBe("failure");
    expect(out.shareable).toBe(false);
    expect(encodeShare(text, "input")).toBeNull();
  });

  it("a secret key is never echoed", async () => {
    const seed = example("secret").text();
    const out = await run(seed);
    expect(JSON.stringify(out)).not.toContain(seed);
  });

  it("empty input is a failure, not a result", async () => {
    expect((await run("   ")).kind).toBe("failure");
  });

  it("a malformed address book is reported, and the check still runs", async () => {
    const out = await run(example("payment").text(), "not-an-address\n");
    expect(out.kind).toBe("result");
    if (out.kind === "result") expect(out.view.bookUnavailable || out.view.book === null).toBe(true);
  });
});

describe("wording fits the page", () => {
  it.each(EXAMPLES.map((e) => [e.id, e] as const))("%s never points at the extension's Settings", async (_id, ex) => {
    const out = await run(ex.text(), ex.book ?? "");
    const text = JSON.stringify(out.view);
    expect(text).not.toMatch(/\bSettings\b|This extension/);
  });

  it("an empty address book is not reported as unreadable", async () => {
    const out = await run(example("buried").text(), "");
    expect(out.kind === "result" && out.view.bookUnavailable).toBe(false);
  });

  it("a malformed address book is still reported", async () => {
    const out = await run(example("payment").text(), "not-an-address");
    expect(out.kind === "result" && out.view.bookUnavailable).toBe(true);
  });
});

describe("share links", () => {
  it("round-trips an envelope and a network", () => {
    const text = example("payment").text();
    const hash = encodeShare(text, "testnet");
    expect(hash).not.toBeNull();
    expect(decodeShare(hash ?? "")).toEqual({ text, network: "testnet" });
  });

  it("round-trips a SEP-7 link", () => {
    const text = example("sep7").text();
    expect(decodeShare(encodeShare(text, "input") ?? "")?.text).toBe(text);
  });

  it("refuses to decode a secret key, garbage, or an unknown network", () => {
    const seed = example("secret").text();
    expect(decodeShare(`#tx=${encodeURIComponent(seed)}`)).toBeNull();
    expect(decodeShare("#tx=%%%")).toBeNull();
    expect(decodeShare("#nothing")).toBeNull();
    expect(decodeShare("")).toBeNull();
    const text = example("payment").text();
    expect(decodeShare(`#tx=${encodeURIComponent(text)}&network=mainnet-ish`)?.network).toBe("input");
  });
});
