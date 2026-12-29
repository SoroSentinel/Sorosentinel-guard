import { Account, Asset, Claimant, Keypair, Networks, Operation, StrKey, TransactionBuilder } from "@stellar/stellar-sdk/base";
import { describe, expect, it } from "vitest";

import { checkBook, MAX_ENTRIES, parseBook } from "../src/addressbook.ts";
import { MAX_INPUT_BYTES } from "../src/io.ts";
import { EXIT } from "../src/main.ts";
import { grindLookalike } from "./grind.ts";
import { AS_OF, fixture, run } from "./helpers.ts";

const DEST = "GCATS5YOVB6ROX2WUNKGNQ2MP3GMXDMKSG2O4N5CLX3A6W4PZGZZI55U";
const SOURCE = "GCFIRY65OQE7DFP5KLNS2PF2LVZMUZYJX4OZIEQ36N2IQANUB5XVYOJR";
const CONTRACT = StrKey.encodeContract(new Uint8Array(32).fill(7));
const LOOKALIKE = grindLookalike(DEST);
const payment = fixture("tx/benign", "payment_native");
const args = ["check", "--as-of", AS_OF, "-f", "tx.json", "-k", "book.txt"];
const files = (book: string) => ({ "tx.json": JSON.stringify(payment), "book.txt": book });

function corruptChecksum(strKey: string): string {
  const last = strKey[strKey.length - 1];
  return strKey.slice(0, -1) + (last === "A" ? "B" : "A");
}

describe("parseBook", () => {
  it("reads G..., C... and M... addresses, labels and comments; normalizes muxed accounts", () => {
    const muxed = StrKey.encodeMed25519PublicKey(Uint8Array.from([...StrKey.decodeEd25519PublicKey(SOURCE), 0, 0, 0, 0, 0, 0, 0, 7]));
    const r = parseBook(`# contacts\n\n${DEST}  Exchange  deposit\n${CONTRACT} Swap router\n${muxed} me # muxed\n${DEST} again\r\n`);
    expect(r).toEqual({
      ok: true,
      entries: [
        { address: DEST, label: "Exchange deposit" },
        { address: CONTRACT, label: "Swap router" },
        { address: SOURCE, label: "me" },
      ],
      duplicates: 1,
    });
  });

  it("names the first bad line", () => {
    expect(parseBook(`${DEST}\nGNOTANADDRESS\n`)).toEqual({ ok: false, error: "bad_line", line: 2 });
  });

  it.each([
    ["corrupted G... checksum", corruptChecksum(DEST)],
    ["corrupted C... checksum", corruptChecksum(CONTRACT)],
    [
      "corrupted M... checksum",
      corruptChecksum(
        StrKey.encodeMed25519PublicKey(Uint8Array.from([...StrKey.decodeEd25519PublicKey(SOURCE), 0, 0, 0, 0, 0, 0, 0, 7])),
      ),
    ],
    ["pre-auth tx StrKey (T...)", StrKey.encodePreAuthTx(new Uint8Array(32).fill(1))],
    ["sha256 hash StrKey (X...)", StrKey.encodeSha256Hash(new Uint8Array(32).fill(2))],
    ["liquidity pool StrKey (L...)", StrKey.encodeLiquidityPool(new Uint8Array(32).fill(3))],
    ["claimable balance StrKey (B...)", StrKey.encodeClaimableBalance(new Uint8Array(33).fill(4))],
    ["truncated G...", DEST.slice(0, 30)],
    ["lowercase g...", DEST.toLowerCase()],
    ["corrupt JSON object", '{"address": "GCATS...'],
    ["valid JSON instead of address book", JSON.stringify([{ address: DEST, label: "x" }])],
    ["binary / NUL bytes", "\u0000\u0001\u0002"],
  ] as const)("rejects invalid StrKey or corrupt content: %s", (_label, line) => {
    expect(parseBook(`${DEST} valid\n${line}\n`)).toEqual({ ok: false, error: "bad_line", line: 2 });
  });

  it("refuses a file containing a secret key", () => {
    expect(parseBook(`${DEST}\n${Keypair.random().secret()}\n`)).toEqual({ ok: false, error: "secret_key" });
  });

  it("a line of many # characters is a comment and parses in linear time", () => {
    const start = Date.now();
    expect(parseBook(`${"#".repeat(200_000)}\n${DEST}`)).toMatchObject({ ok: true, entries: [{ address: DEST }] });
    expect(Date.now() - start).toBeLessThan(1000);
  });

  it("strips control, ANSI escape, and bidi characters from labels and caps length at 64", () => {
    const r = parseBook(`${DEST} \u001b[31mEx\u202e\u2066\u2067\u2068\u2069change\u0007\u0000\u007f`);
    expect(r.ok && r.entries[0]?.label).toBe("[31mExchange");
    const long = parseBook(`${DEST} ${"a".repeat(100)}`);
    expect(long.ok && long.entries[0]?.label).toBe("a".repeat(64));
  });

  it("rejects more than MAX_ENTRIES distinct addresses", () => {
    const lines: string[] = [];
    for (let i = 0; i <= MAX_ENTRIES; i++) {
      const raw = new Uint8Array(32);
      raw[0] = (i >> 8) & 0xff;
      raw[1] = i & 0xff;
      lines.push(StrKey.encodeContract(raw));
    }
    expect(parseBook(lines.join("\n"))).toEqual({ ok: false, error: "too_many", max: MAX_ENTRIES });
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

  it("a lookalike that can claim a claimable balance fails the check too", async () => {
    const tx = new TransactionBuilder(new Account(SOURCE, "1"), { fee: "100", networkPassphrase: Networks.PUBLIC })
      .setTimebounds(0, 1)
      .addOperation(Operation.createClaimableBalance({ asset: Asset.native(), amount: "10000", claimants: [new Claimant(LOOKALIKE)] }))
      .build();
    const input = JSON.stringify({ xdr: tx.toXDR(), network_passphrase: Networks.PUBLIC });
    const r = await run(args, { files: { "tx.json": input, "book.txt": `${DEST} Exchange\n${SOURCE} me` } });
    expect(r.code).toBe(EXIT.findings);
    expect(r.out).toContain("create_claimable_balance");
    expect(r.out).toContain(LOOKALIKE);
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
    [{ "tx.json": JSON.stringify(payment), "book.txt": "EACCES" }, "Cannot read"],
    [files(`${DEST}\nnot-an-address\n`), "line 2 does not start with a valid"],
    [files(`${DEST}\n${corruptChecksum(DEST)}\n`), "line 2 does not start with a valid"],
    [files('{"entries": [corrupt'), "line 1 does not start with a valid"],
    [files(JSON.stringify({ address: DEST })), "line 1 does not start with a valid"],
    [files("a".repeat(MAX_INPUT_BYTES + 1)), "larger than"],
  ] as const)("configuration error → exit 5: %#", async (f, message) => {
    const r = await run(args, { files: { ...f } });
    expect(r.code).toBe(EXIT.config);
    expect(r.err).toContain(message);
  });

  it("strips control and bidi characters from labels in CLI human and JSON output", async () => {
    const hostileLabel = "Ex\u202echange\u0007\u2066Vault\u2069";
    const human = await run(args, { files: files(`${LOOKALIKE} ${hostileLabel}\n${SOURCE} me\u0007\n`) });
    expect(human.code).toBe(EXIT.findings);
    expect(human.out).toContain("(ExchangeVault)");
    expect(human.out).not.toMatch(/[\u0000-\u0008\u000B-\u001A\u202A-\u202E\u2066-\u2069]/);

    const json = await run([...args, "--json"], { files: files(`${LOOKALIKE} ${hostileLabel}\n`) });
    expect(json.code).toBe(EXIT.findings);
    expect(json.out).toContain('"ExchangeVault"');
    expect(json.out).not.toMatch(/[\u202A-\u202E\u2066-\u2069]/);
  });

  it("a secret key in the book is refused and never echoed", async () => {
    const seed = Keypair.random().secret();
    const r = await run(args, { files: files(`${DEST}\n${seed}\n`) });
    expect(r.code).toBe(EXIT.config);
    expect(r.out + r.err).not.toContain(seed);
    expect(r.err).toContain("contains a Stellar secret key");
  });
});
