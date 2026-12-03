import { Keypair, StrKey } from "@stellar/stellar-sdk/base";
import { describe, expect, it } from "vitest";

import { checkBook, parseBook } from "../src/addressbook.ts";
import { EXIT } from "../src/main.ts";
import { grindLookalike } from "./grind.ts";
import { AS_OF, fixture, run } from "./helpers.ts";

const DEST = "GCATS5YOVB6ROX2WUNKGNQ2MP3GMXDMKSG2O4N5CLX3A6W4PZGZZI55U";
const SOURCE = "GCFIRY65OQE7DFP5KLNS2PF2LVZMUZYJX4OZIEQ36N2IQANUB5XVYOJR";
const LOOKALIKE = grindLookalike(DEST);
const payment = fixture("tx/benign", "payment_native");
const args = ["check", "--as-of", AS_OF, "-f", "tx.json", "-k", "book.txt"];
const files = (book: string) => ({ "tx.json": JSON.stringify(payment), "book.txt": book });

describe("parseBook", () => {
  it("reads addresses, labels and comments; normalizes muxed accounts", () => {
    const muxed = StrKey.encodeMed25519PublicKey(Uint8Array.from([...StrKey.decodeEd25519PublicKey(SOURCE), 0, 0, 0, 0, 0, 0, 0, 7]));
    const r = parseBook(`# contacts\n\n${DEST}  Exchange  deposit\n${muxed} me # muxed\n${DEST} again\r\n`);
    expect(r).toEqual({
      ok: true,
      entries: [
        { address: DEST, label: "Exchange deposit" },
        { address: SOURCE, label: "me" },
      ],
      duplicates: 1,
    });
  });

  it("names the first bad line", () => {
    expect(parseBook(`${DEST}\nGNOTANADDRESS\n`)).toEqual({ ok: false, error: "bad_line", line: 2 });
  });

  it("refuses a file containing a secret key", () => {
    expect(parseBook(`${DEST}\n${Keypair.random().secret()}\n`)).toEqual({ ok: false, error: "secret_key" });
  });

  it("a line of many # characters is a comment and parses in linear time", () => {
    const start = Date.now();
    expect(parseBook(`${"#".repeat(200_000)}\n${DEST}`)).toMatchObject({ ok: true, entries: [{ address: DEST }] });
    expect(Date.now() - start).toBeLessThan(1000);
  });

  it("strips control and bidi characters from labels", () => {
    const r = parseBook(`${DEST} Ex‮change\u0007`);
    expect(r.ok && r.entries[0]?.label).toBe("Exchange");
  });
});

describe("checkBook", () => {
  it("flags a ground lookalike and marks how much matches", () => {
    const r = checkBook([LOOKALIKE], [{ address: DEST, label: "x" }]);
    expect(r.lookalikes).toBe(1);
    expect(r.matches[0]).toMatchObject({ status: "lookalike", resembles: DEST });
  });

  it("does not flag an address that only shares a prefix, or a contract against an account", () => {
    const prefixOnly = StrKey.encodeEd25519PublicKey(Uint8Array.from([...StrKey.decodeEd25519PublicKey(DEST).subarray(0, 20), ...new Uint8Array(12)]));
    const contract = StrKey.encodeContract(new Uint8Array(32));
    const r = checkBook([prefixOnly, contract], [{ address: DEST, label: "" }]);
    expect(r.matches.map((m) => m.status)).toEqual(["not_in_book", "not_in_book"]);
  });

  it("an exact match is known, never a lookalike", () => {
    expect(checkBook([DEST], [{ address: DEST, label: "" }]).matches[0]?.status).toBe("known");
  });
});

describe("check --known", () => {
  it("a lookalike of a book entry fails the check and is shown in full", async () => {
    const r = await run(args, { files: files(`${LOOKALIKE} Exchange deposit\n${SOURCE} me\n`) });
    expect(r.code).toBe(EXIT.findings);
    expect(r.out).toContain("LOOKALIKE");
    expect(r.out).toContain("(Exchange deposit)");
    expect(r.out).toContain("known     " + SOURCE);
    expect(r.out).toContain(`${DEST.slice(0, 20)}[`);
  });

  it("--fail-on none still shows it but leaves the exit code to the analysis", async () => {
    const r = await run([...args, "--fail-on", "none"], { files: files(LOOKALIKE) });
    expect(r.code).toBe(EXIT.partial);
    expect(r.out).toContain("LOOKALIKE");
  });

  it("all addresses known: no lookalike, exit from the analysis", async () => {
    const r = await run(args, { files: files(`${DEST}\n${SOURCE}\n`) });
    expect(r.code).toBe(EXIT.partial);
    expect(r.out).toContain("Address book (2 entries)");
  });

  it("JSON carries the address book report", async () => {
    const r = await run([...args, "--json"], { files: files(LOOKALIKE) });
    const doc = JSON.parse(r.out) as { exitCode: number; addressBook: { lookalikes: number } };
    expect(doc.addressBook.lookalikes).toBe(1);
    expect(doc.exitCode).toBe(EXIT.findings);
  });

  it("is read from SOROSENTINEL_KNOWN", async () => {
    const r = await run(["check", "-f", "tx.json"], { files: files(LOOKALIKE), env: { SOROSENTINEL_KNOWN: "book.txt" } });
    expect(r.out).toContain("LOOKALIKE");
  });

  it("without a book, says how to add one", async () => {
    const r = await run(["check", "-f", "tx.json"], { files: files("") });
    expect(r.out).toContain("pass --known <file>");
  });

  it("an empty book is a visible state, not a pass", async () => {
    const r = await run(args, { files: files("# nothing yet\n\n") });
    expect(r.out).toContain("the file has no addresses");
    expect(r.code).toBe(EXIT.partial);
  });

  it.each([
    [{ "tx.json": JSON.stringify(payment) }, "File not found: book.txt"],
    [{ "tx.json": JSON.stringify(payment), "book.txt": "DIR" }, "is a directory"],
    [files(`${DEST}\nnot-an-address\n`), "line 2 does not start with a valid"],
  ] as const)("configuration error → exit 5: %#", async (f, message) => {
    const r = await run(args, { files: { ...f } });
    expect(r.code).toBe(EXIT.config);
    expect(r.err).toContain(message);
  });

  it("a secret key in the book is refused and never echoed", async () => {
    const seed = Keypair.random().secret();
    const r = await run(args, { files: files(`${DEST}\n${seed}\n`) });
    expect(r.code).toBe(EXIT.config);
    expect(r.out + r.err).not.toContain(seed);
    expect(r.err).toContain("contains a Stellar secret key");
  });
});
