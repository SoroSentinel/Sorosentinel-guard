import { Keypair } from "@stellar/stellar-sdk/base";
import { describe, expect, it } from "vitest";

import { checkUrl, PLAYGROUND_URL } from "../src/link.ts";
import { EXIT } from "../src/main.ts";
import { fixture, run } from "./helpers.ts";

const payment = fixture("tx/benign", "payment_native");
const testnet = fixture("tx/benign", "change_trust");
const params = (url: string) => new URLSearchParams(new URL(url).hash.slice(1));

describe("checkUrl", () => {
  it("puts the envelope in the fragment of the playground URL", () => {
    const url = checkUrl(payment.xdr);
    expect(url.startsWith(`${PLAYGROUND_URL}#`)).toBe(true);
    expect(params(url).get("tx")).toBe(payment.xdr);
    expect(params(url).get("network")).toBeNull();
    expect(new URL(url).search).toBe("");
  });

  it("reduces JSON to its envelope and keeps its network", () => {
    const url = checkUrl(JSON.stringify({ xdr: testnet.xdr, network_passphrase: testnet.network_passphrase, note: "private" }));
    expect(params(url).get("tx")).toBe(testnet.xdr);
    expect(params(url).get("network")).toBe("testnet");
    expect(url).not.toContain("private");
  });

  it("keeps a SEP-7 link whole", () => {
    const sep7 = `web+stellar:tx?xdr=${encodeURIComponent(payment.xdr)}`;
    expect(params(checkUrl(sep7)).get("tx")).toBe(sep7);
  });

  it("a --network flag wins and must be a known name", () => {
    expect(params(checkUrl(payment.xdr, { network: "Testnet" })).get("network")).toBe("testnet");
    expect(() => checkUrl(payment.xdr, { network: "mainnet-ish" })).toThrow();
  });

  it("refuses a custom network passphrase rather than let the page assume public", () => {
    expect(() => checkUrl(JSON.stringify({ xdr: payment.xdr, network_passphrase: "My Private Net ; 2026" }))).toThrow();
  });
});

describe("sorosentinel link", () => {
  it("prints only the URL on stdout", async () => {
    const r = await run(["link", payment.xdr]);
    expect(r.code).toBe(EXIT.noIssues);
    expect(r.out.trim()).toBe(checkUrl(payment.xdr));
  });

  it("--json prints a sorosentinel.cli.link/1 document", async () => {
    const r = await run(["link", "--json", payment.xdr]);
    expect(JSON.parse(r.out)).toMatchObject({ schema: "sorosentinel.cli.link/1", url: checkUrl(payment.xdr) });
  });

  it("reads stdin", async () => {
    const r = await run(["link"], { stdin: payment.xdr });
    expect(r.out.trim()).toBe(checkUrl(payment.xdr));
  });

  it("refuses a secret key without echoing it, and prints no URL", async () => {
    const seed = Keypair.random().secret();
    const r = await run(["link", seed]);
    expect(r.code).toBe(EXIT.usage);
    expect(r.out).toBe("");
    expect(r.out + r.err).not.toContain(seed);
  });

  it.each([
    ["an account address", Keypair.random().publicKey()],
    ["a transaction hash", "a".repeat(64)],
    ["garbage", "not base64!"],
  ])("refuses %s", async (_name, input) => {
    const r = await run(["link", input]);
    expect(r.code).toBe(EXIT.usage);
    expect(r.out).toBe("");
  });

  it("with no input and a terminal, shows the welcome text", async () => {
    const r = await run(["link"]);
    expect(r.code).toBe(EXIT.usage);
    expect(r.out).toBe("");
  });

  it("a bad --network is a usage error", async () => {
    const r = await run(["link", "-n", "mars", payment.xdr]);
    expect(r.code).toBe(EXIT.usage);
  });
});
