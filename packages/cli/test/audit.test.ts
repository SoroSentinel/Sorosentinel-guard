import { readFileSync } from "node:fs";

import { Keypair, Networks, StrKey, xdr } from "@stellar/stellar-sdk/base";
import { describe, expect, it } from "vitest";

import { compileBlocklist, findBlockedTerms, parseBlocklistYaml } from "../../core/src/wording/blocklist.ts";
import { EXIT } from "../src/main.ts";
import { AS_OF, run } from "./helpers.ts";

const BLOCKED = compileBlocklist(
  parseBlocklistYaml(readFileSync(new URL("../../../intel-schemas/blocklist.yaml", import.meta.url), "utf8")),
);

function lint(text: string): void {
  expect(findBlockedTerms(BLOCKED, text)).toEqual([]);
  expect(text).not.toMatch(/\bsafe(ly|ty)?\b/i);
}

const key = (b: number) => Keypair.fromRawEd25519Seed(new Uint8Array(32).fill(b));
const ACCOUNT = key(1).publicKey();
const SIGNER = key(2).publicKey();
const OTHER = key(3).publicKey();
const RPC = "https://rpc.example";

const publicKey = (g: string) => xdr.PublicKey.publicKeyTypeEd25519(StrKey.decodeEd25519PublicKey(g));

interface Entry {
  key: string;
  xdr: string;
  lastModifiedLedgerSeq: number;
}

function accountKey(g: string): string {
  return xdr.LedgerKey.account(new xdr.LedgerKeyAccount({ accountId: publicKey(g) })).toXdr("base64");
}

function asset4(code: string, issuer: string): xdr.Asset {
  const bytes = new Uint8Array(4);
  for (let i = 0; i < code.length; i++) bytes[i] = code.charCodeAt(i);
  return xdr.Asset.assetTypeCreditAlphanum4(new xdr.AlphaNum4({ assetCode: bytes, issuer: publicKey(issuer) }));
}

function trustlineKey(g: string, asset: xdr.Asset): string {
  return xdr.LedgerKey.trustline(
    new xdr.LedgerKeyTrustLine({ accountId: publicKey(g), asset: xdr.TrustLineAsset.fromXdrObject(asset.toXdrObject()) }),
  ).toXdr("base64");
}

interface AccountOptions {
  signers?: { key: xdr.SignerKey; weight: number }[];
  thresholds?: [number, number, number, number];
  flags?: number;
  homeDomain?: string;
}

function accountEntry(g: string, o: AccountOptions = {}): xdr.AccountEntry {
  return new xdr.AccountEntry({
    accountId: publicKey(g),
    balance: 1234567890n,
    seqNum: 42n,
    numSubEntries: 3,
    inflationDest: null,
    flags: o.flags ?? 0,
    homeDomain: o.homeDomain ?? "",
    thresholds: new Uint8Array(o.thresholds ?? [1, 0, 0, 1]),
    signers: (o.signers ?? []).map((s) => new xdr.Signer(s)),
    ext: xdr.AccountEntryExt.v0(),
  });
}

function accountEntries(g: string, o: AccountOptions = {}): Entry[] {
  return [{ key: accountKey(g), xdr: xdr.LedgerEntryData.account(accountEntry(g, o)).toXdr("base64"), lastModifiedLedgerSeq: 41 }];
}

function ledgerEntriesXdr(entries: Entry[]): string {
  return JSON.stringify({ latestLedger: 42, entries });
}

type Handler = (method: string, params: Record<string, unknown>) => unknown;

function rpc(handler: Handler): (url: string, body: string) => Promise<Response> {
  return (_url, body) => {
    const req = JSON.parse(body) as { method: string; params: Record<string, unknown> };
    const result = handler(req.method, req.params);
    return Promise.resolve(new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result }), { status: 200 }));
  };
}

const network = () => ({ passphrase: Networks.PUBLIC });
const entries = (doc: string): Handler => (method) => (method === "getNetwork" ? network() : JSON.parse(doc));

const log = (r: { out: string; err: string }) => r.out + r.err;

describe("sorosentinel audit", () => {
  it("reports thresholds, signers and observations with exit 1, full addresses, catalog text", async () => {
    const r = await run(
      ["audit", ACCOUNT, "--rpc", RPC, "--as-of", AS_OF],
      { fetch: rpc(entries(ledgerEntriesXdr(accountEntries(ACCOUNT, { signers: [{ key: xdr.SignerKey.signerKeyTypeEd25519(StrKey.decodeEd25519PublicKey(SIGNER)), weight: 255 }] })))) },
    );
    expect(r.code).toBe(EXIT.findings);
    expect(r.err).toBe("");
    expect(r.out).toContain("Account control:");
    expect(r.out).toContain(ACCOUNT);
    expect(r.out).toContain(SIGNER);
    expect(r.out).toContain("One signer's weight on its own meets the high threshold.");
    expect(r.out).toContain("not enumerated");
    expect(r.out).toContain("NC-TRUSTLINES");
    expect(r.out).toContain("indicator, not a determination of intent or wrongdoing");
    lint(log(r));
  });

  it("emits the audit JSON document with integer strings and the not-checked list", async () => {
    const r = await run(
      ["audit", ACCOUNT, "--json", "--rpc", RPC, "--as-of", AS_OF],
      { fetch: rpc(entries(ledgerEntriesXdr(accountEntries(ACCOUNT)))) },
    );
    const doc = JSON.parse(r.out) as {
      schema: string;
      exitCode: number;
      account: { balance: string; thresholds: { high: number } };
      trustlines: { status: string };
      notChecked: string[];
    };
    expect(doc.schema).toBe("sorosentinel.cli.audit/1");
    expect(doc.exitCode).toBe(r.code);
    expect(doc.account.balance).toBe("1234567890");
    expect(doc.account.thresholds.high).toBe(1);
    expect(doc.trustlines.status).toBe("not_enumerated");
    expect(doc.notChecked).toContain("NC-TRUSTLINES");
  });

  it("--fail-on none reports the same facts with exit 0", async () => {
    const r = await run(
      ["audit", ACCOUNT, "--fail-on", "none", "--rpc", RPC],
      { fetch: rpc(entries(ledgerEntriesXdr(accountEntries(ACCOUNT, { signers: [{ key: xdr.SignerKey.signerKeyTypeEd25519(StrKey.decodeEd25519PublicKey(SIGNER)), weight: 255 }] })))) },
    );
    expect(r.code).toBe(EXIT.noIssues);
    expect(r.out).toContain("meets the high threshold");
  });

  it("reports master weight 0 with signers, auth flags and home domain", async () => {
    const r = await run(
      ["audit", ACCOUNT, "--rpc", RPC],
      {
        fetch: rpc(
          entries(
            ledgerEntriesXdr(
              accountEntries(ACCOUNT, {
                thresholds: [0, 0, 0, 1],
                signers: [{ key: xdr.SignerKey.signerKeyTypeEd25519(StrKey.decodeEd25519PublicKey(SIGNER)), weight: 1 }],
              }),
            ),
          ),
        ),
      },
    );
    expect(r.out).toContain("Master weight is 0 and signers exist");
    expect(r.out).toContain("Home domain");
  });

  it("shows flags and a pre-authorized transaction signer without raising on its own", async () => {
    const hash = new Uint8Array(32).fill(7);
    const r = await run(
      ["audit", ACCOUNT, "--json", "--rpc", RPC],
      {
        fetch: rpc(
          entries(
            ledgerEntriesXdr(
              accountEntries(ACCOUNT, {
                flags: 2,
                thresholds: [1, 0, 0, 255],
                signers: [{ key: xdr.SignerKey.signerKeyTypePreAuthTx(hash), weight: 1 }],
              }),
            ),
          ),
        ),
      },
    );
    interface Doc {
      account: { flags: { authRevocable: boolean; raw: number } };
      observations: { code: string; caution: boolean }[];
    }
    const doc = JSON.parse(r.out) as Doc;
    expect(doc.account.flags.authRevocable).toBe(true);
    expect(doc.account.flags.raw).toBe(2);
    const pre = doc.observations.find((o) => o.code === "pre_auth_tx_signer");
    expect(pre?.caution).toBe(true);
    expect(r.code).toBe(EXIT.findings);
  });

  it("strips bidi and control characters from the home domain", async () => {
    const r = await run(
      ["audit", ACCOUNT, "--json", "--rpc", RPC],
      { fetch: rpc(entries(ledgerEntriesXdr(accountEntries(ACCOUNT, { homeDomain: "exa\u202E\u0007mple.com" })))) },
    );
    const doc = JSON.parse(r.out) as { account: { homeDomain: string } };
    expect(doc.account.homeDomain).toBe("example.com");
    expect(r.out).not.toContain("\u202E");
    expect(r.out).not.toContain("\u0007");
  });

  it("normalizes a muxed address and says so", async () => {
    const raw = StrKey.decodeEd25519PublicKey(ACCOUNT);
    const muxed = new Uint8Array(40);
    muxed.set(raw, 0);
    muxed.set([1, 2, 3, 4, 5, 6, 7, 8], 32);
    const m = StrKey.encodeMed25519PublicKey(muxed);
    const r = await run(["audit", m, "--json", "--rpc", RPC], { fetch: rpc(entries(ledgerEntriesXdr(accountEntries(ACCOUNT)))) });
    const doc = JSON.parse(r.out) as { address: { input: string; normalized: string; muxed: boolean } };
    expect(doc.address.muxed).toBe(true);
    expect(doc.address.normalized).toBe(ACCOUNT);
    expect(r.code).not.toBe(EXIT.usage);
  });

  it("reads a requested trustline and marks a missing one without failing", async () => {
    const usdc = asset4("USDC", OTHER);
    const tl = new xdr.TrustLineEntry({
      accountId: publicKey(ACCOUNT),
      asset: xdr.TrustLineAsset.fromXdrObject(usdc.toXdrObject()),
      balance: 500n,
      limit: 1000n,
      flags: 1,
      ext: xdr.TrustLineEntryExt.v0(),
    });
    const list = [
      ...accountEntries(ACCOUNT),
      { key: trustlineKey(ACCOUNT, usdc), xdr: xdr.LedgerEntryData.trustline(tl).toXdr("base64"), lastModifiedLedgerSeq: 40 },
    ];
    const r = await run(
      ["audit", ACCOUNT, "--json", "--rpc", RPC, "--asset", `USDC:${OTHER}`, "--asset", `EUR:${OTHER}`],
      { fetch: rpc(entries(ledgerEntriesXdr(list))) },
    );
    interface Doc {
      trustlines: {
        status: string;
        requested: { asset: string; status: string; entry?: { balance: string; authorized: boolean } }[];
      };
    }
    const doc = JSON.parse(r.out) as Doc;
    expect(doc.trustlines.status).toBe("read");
    expect(doc.trustlines.requested).toEqual([
      { asset: `USDC:${OTHER}`, status: "present", entry: { asset: `USDC:${OTHER}`, balance: "500", limit: "1000", authorized: true, flags: 1 } },
      { asset: `EUR:${OTHER}`, status: "not_found" },
    ]);
  });

  it("flags a signer that shares both ends with an address-book entry", async () => {
    const known = OTHER;
    const raw = StrKey.decodeEd25519PublicKey(known);
    let lookalike: string | null = null;
    for (let i = 0; i < 300_000 && lookalike === null; i++) {
      const b = raw.slice();
      b[29] = (b[29] ?? 0) ^ (i & 0xff);
      b[31] = (i >> 8) & 0xff;
      const a = StrKey.encodeEd25519PublicKey(b);
      if (a !== known && a.slice(1, 4) === known.slice(1, 4) && a.slice(-3) === known.slice(-3)) lookalike = a;
    }
    expect(lookalike).not.toBeNull();
    const r = await run(
      ["audit", ACCOUNT, "--json", "--rpc", RPC, "--known", "book.txt"],
      {
        files: { "book.txt": `${known} exchange\n` },
        fetch: rpc(
          entries(
            ledgerEntriesXdr(
              accountEntries(ACCOUNT, { signers: [{ key: xdr.SignerKey.signerKeyTypeEd25519(StrKey.decodeEd25519PublicKey(lookalike!)), weight: 1 }] }),
            ),
          ),
        ),
      },
    );
    interface Doc {
      addressBook: { lookalikes: number };
      observations: { code: string; subject?: string }[];
    }
    const doc = JSON.parse(r.out) as Doc;
    expect(doc.addressBook.lookalikes).toBeGreaterThanOrEqual(1);
    expect(doc.observations.some((o) => o.code === "signer_lookalike" && o.subject === lookalike)).toBe(true);
    expect(r.code).toBe(EXIT.findings);
  });

  it("suggests the other network when no ledger entry exists", async () => {
    const r = await run(["audit", ACCOUNT, "--rpc", RPC], { fetch: rpc(entries(ledgerEntriesXdr([]))) });
    expect(r.code).toBe(EXIT.unanalyzable);
    expect(r.err).toContain("No account ledger entry on public");
    expect(r.err).toContain("--network testnet");
  });

  it("exits 5 when --rpc is missing and sends nothing", async () => {
    const r = await run(["audit", ACCOUNT]);
    expect(r.code).toBe(EXIT.config);
    expect(r.err).toContain("--rpc is required");
    expect(r.requests).toEqual([]);
  });

  it("exits 5 on an HTTP error from the endpoint", async () => {
    const r = await run(["audit", ACCOUNT, "--rpc", RPC], {
      fetch: () => Promise.resolve(new Response("upstream down", { status: 500 })),
    });
    expect(r.code).toBe(EXIT.config);
    expect(r.err).toContain("could not read the ledger");
  });

  it("exits 5 when the endpoint serves a different network", async () => {
    const r = await run(["audit", ACCOUNT, "--rpc", RPC], {
      fetch: rpc((method) => (method === "getNetwork" ? { passphrase: Networks.TESTNET } : JSON.parse(ledgerEntriesXdr(accountEntries(ACCOUNT))))),
    });
    expect(r.code).toBe(EXIT.config);
    expect(r.err).toContain("network");
  });

  it("reports an undecodable entry as unanalyzable, not as absence", async () => {
    const r = await run(["audit", ACCOUNT, "--rpc", RPC], {
      fetch: rpc(entries(ledgerEntriesXdr([{ key: accountKey(ACCOUNT), xdr: "AAAA", lastModifiedLedgerSeq: 41 }]))),
    });
    expect(r.code).toBe(EXIT.unanalyzable);
    expect(r.err).toContain("could not be read");
  });

  it("reports a reply for an unrequested key as unanalyzable", async () => {
    const r = await run(["audit", ACCOUNT, "--rpc", RPC], {
      fetch: rpc(entries(ledgerEntriesXdr([{ key: accountKey(OTHER), xdr: xdr.LedgerEntryData.account(accountEntry(OTHER)).toXdr("base64"), lastModifiedLedgerSeq: 41 }]))),
    });
    expect(r.code).toBe(EXIT.unanalyzable);
    expect(r.err).toContain("could not be read");
  });

  it("exits 2 for a malformed address, echoing it sanitized", async () => {
    const r = await run(["audit", "not-an-address", "--rpc", RPC]);
    expect(r.code).toBe(EXIT.usage);
    expect(r.err).toContain('"not-an-address" is not a G... account');
    expect(r.requests).toEqual([]);
  });

  it("refuses a secret seed in the address or an asset and never echoes it", async () => {
    const seed = Keypair.random().secret();
    for (const argv of [
      ["audit", seed, "--rpc", RPC],
      ["audit", ACCOUNT, "--rpc", RPC, "--asset", seed],
    ]) {
      const r = await run(argv);
      expect(r.code).toBe(EXIT.usage);
      expect(r.err).toContain("secret");
      expect(log(r)).not.toContain(seed);
      expect(r.requests).toEqual([]);
    }
  });

  it("exits 2 for a bad or excessive --asset list", async () => {
    const bad = await run(["audit", ACCOUNT, "--rpc", RPC, "--asset", "too-long-code:whatever"]);
    expect(bad.code).toBe(EXIT.usage);
    expect(bad.err).toContain("is not CODE:ISSUER");

    const many = Array.from({ length: 21 }, () => "USDC:" + OTHER);
    const r = await run(["audit", ACCOUNT, "--rpc", RPC, ...many.flatMap((a) => ["--asset", a])]);
    expect(r.code).toBe(EXIT.usage);
    expect(r.err).toContain("at most 20");
  });

  it("keeps JSON errors on stdout with the standard error schema", async () => {
    const r = await run(["audit", "bad", "--json"]);
    expect(r.code).toBe(EXIT.usage);
    const doc = JSON.parse(r.out) as { schema: string; error: { code: string } };
    expect(doc.schema).toBe("sorosentinel.cli.error/1");
    expect(doc.error.code).toBe("invalid_address");
  });
});
