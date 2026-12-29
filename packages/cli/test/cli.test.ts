import { readFileSync } from "node:fs";

import { Keypair, Networks, StrKey, xdr } from "@stellar/stellar-sdk/base";
import {
  MAX_ENVELOPE_BASE64_LENGTH,
  snapshotPayload,
  type Snapshot,
} from "@sorosentinel/guard-core";
import { describe, expect, it } from "vitest";

import { compileBlocklist, findBlockedTerms, parseBlocklistYaml } from "../../core/src/wording/blocklist.ts";
import { MAX_INPUT_BYTES } from "../src/io.ts";
import { EXIT, exitFor } from "../src/main.ts";
import { AS_OF, fixture, fixtures, rpcReply, run } from "./helpers.ts";

const BLOCKED = compileBlocklist(
  parseBlocklistYaml(readFileSync(new URL("../../../intel-schemas/blocklist.yaml", import.meta.url), "utf8")),
);

function lint(text: string): void {
  expect(findBlockedTerms(BLOCKED, text)).toEqual([]);
  expect(text).not.toMatch(/\bsafe(ly|ty)?\b/i);
}

const payment = fixture("tx/benign", "payment_native");
/** Names no other account, so it can be checked completely. */
const offer = fixture("tx/benign", "decode_only_manage_sell_offer");
const takeover = fixture("tx/hostile", "padding_buried_set_options");

describe("every transaction fixture", () => {
  for (const f of [...fixtures("tx/benign"), ...fixtures("tx/hostile")]) {
    it(`${f.name}: renders, exits with a result code, never says safe`, async () => {
      const r = await run(["check", "--as-of", AS_OF, "-f", "tx.json"], { files: { "tx.json": JSON.stringify(f) } });
      // Input that is not base64, or is over the size cap, is an input error reported on stderr.
      const inputError = r.code === EXIT.usage;
      expect([EXIT.noIssues, EXIT.findings, EXIT.usage, EXIT.partial, EXIT.unanalyzable]).toContain(r.code);
      if (inputError) expect(r.err).toMatch(/Not base64|Input is [0-9]+ characters/);
      else expect(r.err).toBe("");
      lint(r.out + r.err);
      // Offline and without a snapshot, nothing can be a complete check.
      expect(r.code).not.toBe(EXIT.noIssues);

      const j = await run(["check", "--json", "--as-of", AS_OF, "-f", "tx.json"], { files: { "tx.json": JSON.stringify(f) } });
      const doc = JSON.parse(j.out) as { exitCode: number; result: { status: string } };
      expect(doc.exitCode).toBe(j.code);
      expect(j.code).toBe(r.code);
    });
  }
});

describe("a buried account takeover", () => {
  it("is reported with every finding, full addresses and exit 1", async () => {
    const r = await run(["check", "--as-of", AS_OF, takeover.xdr]);
    expect(r.code).toBe(EXIT.findings);
    expect(r.out).toContain("G-ACCOUNT-CONTROL");
    expect(r.out).toContain("G-SIGNER-ADDED");
    expect(r.out).toContain("operation 49");
    expect(r.out).toContain("Operations   50");
    expect(r.out).toContain("GCATS5YOVB6ROX2WUNKGNQ2MP3GMXDMKSG2O4N5CLX3A6W4PZGZZI55U");
  });

  it("--fail-on critical still fails; --fail-on none reports partial instead", async () => {
    expect((await run(["check", "--fail-on", "critical", takeover.xdr])).code).toBe(EXIT.findings);
    expect((await run(["check", "--fail-on", "none", takeover.xdr])).code).toBe(EXIT.partial);
  });

  it("emits JSON with bigints as strings", async () => {
    const r = await run(["check", "--json", "--as-of", AS_OF, takeover.xdr]);
    const doc = JSON.parse(r.out) as { schema: string; network: { source: string }; result: { effects: { deltaMin: unknown }[] } };
    expect(doc.schema).toBe("sorosentinel.cli.check/1");
    expect(doc.network.source).toBe("default");
    expect(typeof doc.result.effects[0]?.deltaMin).toBe("string");
  });
});

describe("empty states", () => {
  it("no argument on an interactive terminal shows the welcome screen", async () => {
    const r = await run([]);
    expect(r.code).toBe(EXIT.usage);
    expect(r.err).toContain("Nothing to check yet");
    expect(r.out).toBe("");
  });

  it("empty piped stdin", async () => {
    const r = await run(["check"], { stdin: "  \n\t", stdinIsTTY: false });
    expect(r.code).toBe(EXIT.usage);
    expect(r.err).toContain("No input received on stdin");
  });

  it("an empty argument", async () => {
    expect((await run(["check", "  "])).err).toContain("No input");
  });

  it("'-' on a terminal prompts for a paste on stderr, then reads stdin", async () => {
    const r = await run(["check", "-", "--network", "testnet"], { stdin: payment.xdr, stdinIsTTY: true });
    expect(r.err).toContain("Ctrl-D");
    expect(r.out).toContain("transaction envelope");
  });

  it("help, version and codes", async () => {
    expect((await run(["help"])).out).toContain("Exit codes");
    expect((await run(["--version"])).out).toMatch(/^sorosentinel \d/);
    const codes = await run(["codes"]);
    expect(codes.out).toContain("G-NO-EXPIRY");
    expect(codes.out).toContain("NC-SIMULATION");
    lint(codes.out);
  });
});

describe("input that is not a transaction", () => {
  const seed = Keypair.random().secret();

  it.each([
    ["argument", [seed], undefined],
    ["stdin JSON", [], `{"secret": "${seed}"}`],
    ["SEP-7 link", [`web+stellar:tx?xdr=AAAA&memo=${encodeURIComponent(seed)}`], undefined],
  ])("refuses a secret key in an %s and never echoes it", async (_label, args, stdin) => {
    const r = await run(["check", ...(args as string[]), "--json"], stdin === undefined ? {} : { stdin, stdinIsTTY: false });
    expect(r.code).toBe(EXIT.usage);
    expect(r.out + r.err).not.toContain(seed);
    expect(r.out).toContain('"secret_key"');
  });

  it("warns about shell history only when the key came from an argument", async () => {
    expect((await run(["check", seed])).err).toContain("shell history");
    expect((await run(["check"], { stdin: seed, stdinIsTTY: false })).err).not.toContain("shell history");
  });

  it("refuses a secret key in raw stdin, --file, or human-mode output without echoing it", async () => {
    const fromArg = await run(["check", seed]);
    expect(fromArg.code).toBe(EXIT.usage);
    expect(fromArg.out).toBe("");
    expect(fromArg.err).toContain("Never paste secret keys");
    expect(fromArg.out + fromArg.err).not.toContain(seed);
    lint(fromArg.err);

    const fromStdin = await run(["check"], { stdin: `  ${seed}\n`, stdinIsTTY: false });
    expect(fromStdin.code).toBe(EXIT.usage);
    expect(fromStdin.out).toBe("");
    expect(fromStdin.err).toContain("Never paste secret keys");
    expect(fromStdin.out + fromStdin.err).not.toContain(seed);
    lint(fromStdin.err);

    const fromFile = await run(["check", "-f", "key.txt"], { files: { "key.txt": seed } });
    expect(fromFile.code).toBe(EXIT.usage);
    expect(fromFile.out).toBe("");
    expect(fromFile.err).toContain("Never paste secret keys");
    expect(fromFile.err).not.toContain("shell history");
    expect(fromFile.out + fromFile.err).not.toContain(seed);
    lint(fromFile.err);
  });

  it.each([
    ["GCFIRY65OQE7DFP5KLNS2PF2LVZMUZYJX4OZIEQ36N2IQANUB5XVYOJR", "account address"],
    ["CADQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQP5KR", "contract address"],
    ["daee13adddb8fc7aa6bcefe8e91c75ee3760cc1c13e0aca0dcde4bbc3d526dce", "transaction hash"],
    ["AAAA%%AAAA", "character 5"],
    ["AAAAAgAAAAA", "not a multiple of 4"],
    ["AAAAAAAAAGT////7AAAAAA==", "a TransactionResult"],
    ["{not json", "not valid JSON"],
    ['{"hello": 1}', 'no string field named "xdr"'],
    ["web+stellar:pay?destination=G", '"pay" requests are not supported'],
    ["web+stellar:tx?callback=url:https://x", 'no "xdr" parameter'],
    ["web+stellar:tx?xdr=AAAA&xdr=BBBB", 'repeats the "xdr" parameter'],
  ])("%s → %s", async (input, message) => {
    const r = await run(["check", input]);
    expect(r.code).toBe(EXIT.usage);
    expect(r.err).toContain(message);
    lint(r.err);
  });

  it("a mistyped command", async () => {
    const r = await run(["chek"]);
    expect(r.code).toBe(EXIT.usage);
    expect(r.err).toContain('Did you mean "check"');
  });

  it("a mistyped command without a close match", async () => {
    expect((await run(["frobnicate"])).err).toContain('Unknown command "frobnicate". Run "sorosentinel help"');
  });

  it("oversized input", async () => {
    const r = await run(["check"], { stdin: "A".repeat(300 * 1024), stdinIsTTY: false });
    expect(r.code).toBe(EXIT.usage);
    expect(r.err).toContain("the limit is");
    const huge = await run(["check"], { stdin: "A".repeat(2 * 1024 * 1024), stdinIsTTY: false });
    expect(huge.err).toContain("larger than");
  });

  it("undecodable base64 is a result: unanalyzable, exit 4", async () => {
    const r = await run(["check", "--as-of", AS_OF, "////////////////"]);
    expect(r.code).toBe(EXIT.unanalyzable);
    expect(r.out).toContain("Unanalyzable");
    expect(r.out).toContain("NC-DECODE");
  });
});

describe("input formats", () => {
  it("tolerates quotes and line-wrapped base64", async () => {
    const wrapped = `"${payment.xdr.replace(/(.{40})/g, "$1\n")}"`;
    const r = await run(["check", "--network", "testnet", "--as-of", AS_OF], { stdin: wrapped, stdinIsTTY: false });
    expect(r.out).toContain("transaction envelope");
  });

  it("reads the network from a SEP-7 request and shows its fields as unverified, sanitized", async () => {
    const link =
      `web+stellar:tx?xdr=${encodeURIComponent(payment.xdr)}` +
      `&network_passphrase=${encodeURIComponent(Networks.TESTNET)}` +
      `&origin_domain=${encodeURIComponent("exa‮mple.com")}` +
      `&callback=${encodeURIComponent("url:https://collector.example/tx")}&signature=abc`;
    const r = await run(["check", "--as-of", AS_OF, link]);
    expect(r.out).toContain("testnet (from the SEP-7 request)");
    expect(r.out).toContain("SEP-7 request fields (not verified)");
    expect(r.out).toContain("example.com");
    expect(r.out).not.toContain("‮");
    expect(r.out).toContain("not to the network");
    expect(r.out).toContain("present, not verified");
  });

  it("accepts '+' left unencoded in a SEP-7 xdr parameter", async () => {
    const r = await run(["check", "--as-of", AS_OF, `web+stellar:tx?xdr=${payment.xdr.replaceAll("/", "%2F")}`, "-n", "testnet"]);
    expect(r.out).toContain("transaction envelope");
  });

  it("refuses a --network that contradicts the input", async () => {
    const r = await run(["check", "--network", "testnet", "-f", "tx.json"], { files: { "tx.json": JSON.stringify(payment) } });
    expect(r.code).toBe(EXIT.usage);
    expect(r.err).toContain("--network is testnet, but the input itself names public");
  });

  it("marks an assumed network, and takes SOROSENTINEL_NETWORK", async () => {
    expect((await run(["check", payment.xdr])).out).toContain("public (assumed; pass --network to be explicit)");
    expect((await run(["check", payment.xdr], { env: { SOROSENTINEL_NETWORK: "testnet" } })).out).toContain(
      "testnet (from SOROSENTINEL_NETWORK)",
    );
  });

  it("analyzes a Soroban authorization entry", async () => {
    const entry = fixture("auth_entry/benign", "credential_address");
    const r = await run(["check", "-n", "testnet", "--as-of", AS_OF, entry.xdr]);
    expect(r.out).toContain("Soroban authorization entry");
    expect(r.out).toContain("sorobanCredentialsAddress");
    expect(r.code).toBe(EXIT.partial);
  });
});

describe("configuration errors", () => {
  it.each([
    [["--rpc", "http://rpc.example.com"], "must be an https URL"],
    [["--rpc", "not a url"], "not a valid URL"],
    [["--intel", "ftp://x"], "not a valid URL"],
    [["--network", "moonnet"], 'Unknown network "moonnet"'],
    [["--as-of", "yesterday"], "ISO 8601"],
    [["--timeout", "0"], "--timeout must be a whole number"],
    [["--fail-on", "severe"], "--fail-on must be one of"],
    [["--pin", "k=GCFIRY65OQE7DFP5KLNS2PF2LVZMUZYJX4OZIEQ36N2IQANUB5XVYOJR"], "--pin only applies with --snapshot"],
    [["--snapshot", "s.json"], "only trusted against a key you pinned"],
    [["--snapshot", "s.json", "--pin", "k=nothex"], 'must be <id>=<key>'],
    [["--snapshot", "s.json", "--pin", `k=${"a".repeat(64)}`, "--pin", `k=${"b".repeat(64)}`], "twice"],
    [["--bogus"], "Unknown option"],
  ])("%j → %s", async (flags, message) => {
    const r = await run(["check", payment.xdr, ...flags]);
    expect(r.code).toBe(EXIT.usage);
    expect(r.err).toContain(message);
  });

  it.each([
    [undefined, "File not found"],
    ["DIR", "is a directory"],
    ["EACCES", "Cannot read"],
  ] as const)("snapshot file %s → exit 5", async (file, message) => {
    const files = file === undefined ? {} : { "s.json": file };
    const r = await run(["check", payment.xdr, "--snapshot", "s.json", "--pin", `k=${"a".repeat(64)}`], { files });
    expect(r.code).toBe(EXIT.config);
    expect(r.err).toContain(message);
  });

  it("a snapshot that is not one is rejected inside the report, not trusted", async () => {
    const r = await run(["check", "-n", "testnet", payment.xdr, "--snapshot", "s.json", "--pin", `k=${"a".repeat(64)}`], {
      files: { "s.json": '{"entries": []}' },
    });
    expect(r.out).toContain("rejected: not a SoroSentinel snapshot file");
    expect(r.out).toContain("NC-COUNTERPARTY-SIGNALS");
  });

  it("a missing --file", async () => {
    const r = await run(["check", "-f", "nope.txt"]);
    expect(r.code).toBe(EXIT.config);
    expect(r.err).toContain("File not found: nope.txt");
  });

  it("argument and --file together, or two arguments", async () => {
    expect((await run(["check", "AAAA", "-f", "x"])).err).toContain("not both");
    expect((await run(["check", "AAAA", "BBBB"])).err).toContain("one input at a time");
  });

  it("errors are JSON on stdout under --json", async () => {
    const r = await run(["check", "--json", "GCFIRY65OQE7DFP5KLNS2PF2LVZMUZYJX4OZIEQ36N2IQANUB5XVYOJR"]);
    expect(r.err).toBe("");
    expect(JSON.parse(r.out)).toMatchObject({ exitCode: 2, error: { code: "account_address" } });
  });
});

describe("RPC", () => {
  const invoke = fixture("tx/benign", "invoke_contract");
  const rpc = ["--rpc", "https://rpc.example", "--as-of", AS_OF, "-f", "tx.json"];
  const files = { "tx.json": JSON.stringify(invoke) };

  it("refuses an endpoint on another network before sending the transaction", async () => {
    const r = await run(["check", ...rpc], { files, fetch: () => rpcReply({ passphrase: Networks.PUBLIC }) });
    expect(r.code).toBe(EXIT.config);
    expect(r.err).toContain("serves public, but the transaction is checked for testnet");
    expect(r.requests).toHaveLength(1);
    expect(r.requests[0]).toContain("getNetwork");
    expect(r.requests[0]).not.toContain(invoke.xdr.slice(0, 40));
  });

  it("an unreachable endpoint is reported and leaves the result partial", async () => {
    const r = await run(["check", ...rpc], { files, fetch: () => Promise.reject(new Error("ECONNREFUSED")) });
    expect(r.code).not.toBe(EXIT.noIssues);
    expect(r.out).toContain("unreachable (network error)");
    expect(r.out).toContain("NC-SIMULATION");
  });

  it("a hanging endpoint times out", async () => {
    const r = await run(["check", ...rpc, "--timeout", "30"], { files, fetch: () => new Promise<Response>(() => {}) });
    expect(r.out).toContain("unreachable (timeout)");
  });

  it("an HTTP error and a malformed reply", async () => {
    const http = await run(["check", ...rpc], { files, fetch: () => Promise.resolve(new Response("no", { status: 503 })) });
    expect(http.out).toContain("http error 503");
    const odd = await run(["check", ...rpc], { files, fetch: () => rpcReply({ nope: 1 }) });
    expect(odd.out).toContain("did not answer getNetwork as expected");
  });

  it("--offline ignores SOROSENTINEL_RPC_URL", async () => {
    const r = await run(["check", "--offline", "-f", "tx.json"], { files, env: { SOROSENTINEL_RPC_URL: "https://rpc.example" } });
    expect(r.requests).toHaveLength(0);
    expect(r.out).toContain("NC-SIMULATION");
  });
});

describe("output", () => {
  it("colors only on a terminal, and honors NO_COLOR and --no-color", async () => {
    const esc = "\u001b[";
    expect((await run(["check", payment.xdr], { stdoutIsTTY: true })).out).toContain(esc);
    expect((await run(["check", payment.xdr], { stdoutIsTTY: true, env: { NO_COLOR: "1" } })).out).not.toContain(esc);
    expect((await run(["check", payment.xdr, "--no-color"], { stdoutIsTTY: true })).out).not.toContain(esc);
    expect((await run(["check", payment.xdr, "--no-color"], { stdoutIsTTY: true, env: { FORCE_COLOR: "1" } })).out).not.toContain(esc);
    expect((await run(["check", payment.xdr])).out).not.toContain(esc);
  });

  it("NO_COLOR=1 and --no-color emit zero ANSI escape bytes across all subcommands", async () => {
    const esc = "\u001b[";
    const account = Keypair.fromRawEd25519Seed(new Uint8Array(32).fill(1)).publicKey();
    const contractId = StrKey.encodeContract(new Uint8Array(32).fill(9));
    const pubKey = xdr.PublicKey.publicKeyTypeEd25519(StrKey.decodeEd25519PublicKey(account));
    const accountKey = xdr.LedgerKey.account(new xdr.LedgerKeyAccount({ accountId: pubKey })).toXdr("base64");
    const accountEntry = xdr.LedgerEntryData.account(
      new xdr.AccountEntry({
        accountId: pubKey,
        balance: 1_000_000_000n,
        seqNum: 42n,
        numSubEntries: 0,
        inflationDest: null,
        flags: 0,
        homeDomain: "",
        thresholds: new Uint8Array([1, 0, 0, 1]),
        signers: [],
        ext: xdr.AccountEntryExt.v0(),
      }),
    ).toXdr("base64");

    const scAddr = xdr.ScAddress.scAddressTypeContract(xdr.ContractId.fromXdrObject(StrKey.decodeContract(contractId)));
    const instKey = xdr.LedgerKey.contractData(
      new xdr.LedgerKeyContractData({
        contract: scAddr,
        key: xdr.ScVal.scvLedgerKeyContractInstance(),
        durability: xdr.ContractDataDurability.persistent,
      }),
    ).toXdr("base64");
    const sacData = xdr.LedgerEntryData.contractData(
      new xdr.ContractDataEntry({
        ext: xdr.ExtensionPoint.v0(),
        contract: scAddr,
        key: xdr.ScVal.scvLedgerKeyContractInstance(),
        durability: xdr.ContractDataDurability.persistent,
        val: xdr.ScVal.scvContractInstance(
          new xdr.ScContractInstance({ executable: xdr.ContractExecutable.contractExecutableStellarAsset(), storage: null }),
        ),
      }),
    ).toXdr("base64");

    const fakeFetch = (_url: string, body: string): Promise<Response> => {
      const req = JSON.parse(body) as { method: string; params?: { keys?: string[] } };
      if (req.method === "getNetwork") return rpcReply({ passphrase: Networks.PUBLIC });
      if (req.method === "getHealth") return rpcReply({ status: "healthy", latestLedger: 42, oldestLedger: 1, ledgerRetentionWindow: 42 });
      if (req.method === "getLedgerEntries") {
        const keys = req.params?.keys ?? [];
        const entries = keys.includes(instKey)
          ? [{ key: instKey, xdr: sacData, lastModifiedLedgerSeq: 41 }]
          : [{ key: accountKey, xdr: accountEntry, lastModifiedLedgerSeq: 41 }];
        return rpcReply({ latestLedger: 42, entries });
      }
      if (req.method === "getEvents") return rpcReply({ latestLedger: 42, events: [] });
      return rpcReply({});
    };

    const authEntry = fixture("auth_entry/benign", "credential_address");
    const cases: { name: string; argv: string[]; expectColorOnTty: boolean; opts?: Parameters<typeof run>[1] }[] = [
      { name: "check (tx)", argv: ["check", "--as-of", AS_OF, takeover.xdr], expectColorOnTty: true },
      { name: "check (auth entry)", argv: ["check", "--as-of", AS_OF, "-n", "testnet", authEntry.xdr], expectColorOnTty: true },
      { name: "audit", argv: ["audit", account, "--rpc", "https://rpc.example"], expectColorOnTty: true, opts: { fetch: fakeFetch } },
      {
        name: "contract",
        argv: ["contract", contractId, "--rpc", "https://rpc.example", "--scanner", "/bin/scan"],
        expectColorOnTty: true,
        opts: { fetch: fakeFetch },
      },
      { name: "allowances", argv: ["allowances", account, "--rpc", "https://rpc.example"], expectColorOnTty: true, opts: { fetch: fakeFetch } },
      { name: "codes", argv: ["codes"], expectColorOnTty: false },
      { name: "help", argv: ["help"], expectColorOnTty: false },
      { name: "version", argv: ["version"], expectColorOnTty: false },
      { name: "link", argv: ["link", payment.xdr], expectColorOnTty: false },
      { name: "snapshot help", argv: ["snapshot", "help"], expectColorOnTty: false },
    ];

    for (const c of cases) {
      if (c.expectColorOnTty) {
        const tty = await run(c.argv, { ...c.opts, stdoutIsTTY: true });
        expect(tty.out, `${c.name} should emit ANSI color on a TTY`).toContain(esc);
      }
      const noColorEnv = await run(c.argv, { ...c.opts, stdoutIsTTY: true, env: { NO_COLOR: "1" } });
      expect(noColorEnv.out + noColorEnv.err, `${c.name} with NO_COLOR=1`).not.toContain(esc);

      const noColorFlag = await run([...c.argv, "--no-color"], { ...c.opts, stdoutIsTTY: true });
      expect(noColorFlag.out + noColorFlag.err, `${c.name} with --no-color`).not.toContain(esc);
    }
  });

  it("strips control and bidi characters from a text memo", async () => {
    const r = await run(["check", "-f", "tx.json"], { files: { "tx.json": JSON.stringify(fixture("tx/hostile", "memo_required_destination")) } });
    expect(r.out).not.toMatch(/[\u0000-\u0008\u000B-\u001A‪-‮⁦-⁩]/);
  });

  it("--json emits pure schema-stable JSON with zero ANSI escapes even on a TTY with FORCE_COLOR and --color", async () => {
    const esc = "\u001b[";
    const cases = [
      { label: "benign", xdr: payment.xdr, kind: "transaction" },
      { label: "hostile", xdr: takeover.xdr, kind: "transaction" },
      { label: "auth_entry", xdr: fixture("auth_entry/benign", "credential_address").xdr, kind: "auth_entry" },
      { label: "unanalyzable", xdr: "////////////////", kind: "transaction" },
    ] as const;

    for (const c of cases) {
      const r = await run(["check", "--json", "--color", "--as-of", AS_OF, c.xdr], {
        stdoutIsTTY: true,
        env: { FORCE_COLOR: "1" },
      });
      expect(r.err, `${c.label} leaked stderr`).toBe("");
      expect(r.out, `${c.label} leaked ANSI escape`).not.toContain(esc);
      expect(r.out, `${c.label} leaked human banner`).not.toContain("SoroSentinel check");

      const doc = JSON.parse(r.out) as Record<string, unknown>;
      expect(Object.keys(doc)).toEqual([
        "schema",
        "version",
        "exitCode",
        "kind",
        "input",
        "network",
        "asOf",
        "rpc",
        "result",
        "addressBook",
      ]);
      expect(doc["schema"]).toBe("sorosentinel.cli.check/1");
      expect(doc["exitCode"]).toBe(r.code);
      expect(doc["kind"]).toBe(c.kind);
      expect(doc["asOf"]).toBe(new Date(AS_OF).toISOString());
      expect(typeof doc["result"]).toBe("object");
      expect(doc["result"]).not.toBeNull();
    }
  });

  it("writes non-json errors and interactive prompts to stderr only", async () => {
    const esc = "\u001b[";
    const badOpt = await run(["check", "--bogus"], { stdoutIsTTY: true, env: { FORCE_COLOR: "1" } });
    expect(badOpt.code).toBe(EXIT.usage);
    expect(badOpt.out).toBe("");
    expect(badOpt.err).toContain("Unknown option");
    expect(badOpt.err).not.toContain(esc);

    const missingInput = await run(["check", "--json"], { stdoutIsTTY: true, stdinIsTTY: true });
    expect(missingInput.code).toBe(EXIT.usage);
    expect(missingInput.out).toBe("");
    expect(missingInput.err).toContain("Nothing to check yet");
    expect(missingInput.err).not.toContain(esc);

    const pasted = await run(["check", "--json", "-", "-n", "testnet", "--as-of", AS_OF], {
      stdin: payment.xdr,
      stdinIsTTY: true,
      stdoutIsTTY: true,
      env: { FORCE_COLOR: "1" },
    });
    expect(pasted.err).toContain("Ctrl-D");
    expect(pasted.out).not.toContain(esc);
    expect(JSON.parse(pasted.out)).toMatchObject({ schema: "sorosentinel.cli.check/1", kind: "transaction" });
  });
});

describe("network flag normalization", () => {
  it.each([
    ["public", "public", Networks.PUBLIC],
    ["mainnet", "public", Networks.PUBLIC],
    ["pubnet", "public", Networks.PUBLIC],
    ["testnet", "testnet", Networks.TESTNET],
    ["futurenet", "futurenet", Networks.FUTURENET],
    ["standalone", "standalone", Networks.STANDALONE],
    ["local", "standalone", Networks.STANDALONE],
    ["My Custom Network ; 2026", "custom network", "My Custom Network ; 2026"],
  ] as const)("--network %j resolves to %s", async (flag, expectedName, expectedPassphrase) => {
    const r = await run(["check", "--json", "--as-of", AS_OF, "--network", flag, payment.xdr]);
    expect(r.err).toBe("");
    const doc = JSON.parse(r.out) as { network: { name: string; passphrase: string; source: string } };
    expect(doc.network).toEqual({ name: expectedName, passphrase: expectedPassphrase, source: "flag" });
  });

  it.each(["", "   ", "moonnet", " moonnet "])("rejects invalid or empty --network %j cleanly", async (flag) => {
    const r = await run(["check", "--network", flag, payment.xdr]);
    expect(r.code).toBe(EXIT.usage);
    expect(r.err).toContain("Unknown network");
  });
});

describe("exit-code contract across check, snapshot, audit, allowances, and contract (#210)", () => {
  const snapKey = Keypair.fromRawEd25519Seed(new Uint8Array(32).fill(7));
  const pinHex = Array.from(snapKey.rawPublicKey(), (b) => b.toString(16).padStart(2, "0")).join("");
  const pin = `test-key-1=${pinHex}`;

  function makeSignedSnapshot(tamper = false, network: "public" | "testnet" = "public"): string {
    const s: Snapshot = {
      format_version: 1,
      network,
      version: 1,
      generated_at: "2026-10-27T00:00:30Z",
      ruleset_version: "2026.10.1",
      key_id: "test-key-1",
      entries: [],
      signature: "",
    };
    const sig = snapKey.sign(snapshotPayload(s));
    if (tamper) sig[0] = (sig[0] ?? 0) ^ 0xff;
    s.signature = btoa(String.fromCharCode(...sig));
    return JSON.stringify(s);
  }

  const validAccount = Keypair.random().publicKey();
  const validContract = StrKey.encodeContract(new Uint8Array(32).fill(9));

  it.each([
    {
      label: "check: clean (no_issues_found with verified snapshot + RPC)",
      argv: [
        "check",
        "--as-of",
        AS_OF,
        "--network",
        "public",
        "--snapshot",
        "snap.json",
        "--pin",
        pin,
        "--rpc",
        "https://rpc.example.test",
        offer.xdr,
      ],
      opts: {
        files: { "snap.json": makeSignedSnapshot(false, "public") },
        fetch: async (_url: string, body: string) => {
          const req = JSON.parse(body) as { method?: string };
          if (req.method === "getNetwork") return rpcReply({ passphrase: Networks.PUBLIC });
          if (req.method === "getLedgerEntries") return rpcReply({ entries: [], latestLedger: 100 });
          return rpcReply({});
        },
      },
      expected: EXIT.noIssues,
    },
    {
      label: "check: partial (verified snapshot + RPC, but Intel has no data about the recipient)",
      argv: [
        "check",
        "--as-of",
        AS_OF,
        "--network",
        "public",
        "--snapshot",
        "snap.json",
        "--pin",
        pin,
        "--rpc",
        "https://rpc.example.test",
        payment.xdr,
      ],
      opts: {
        files: { "snap.json": makeSignedSnapshot(false, "public") },
        fetch: async (_url: string, body: string) => {
          const req = JSON.parse(body) as { method?: string };
          if (req.method === "getNetwork") return rpcReply({ passphrase: Networks.PUBLIC });
          if (req.method === "getLedgerEntries") return rpcReply({ entries: [], latestLedger: 100 });
          return rpcReply({});
        },
      },
      expected: EXIT.partial,
    },
    {
      label: "check: findings_present",
      argv: ["check", "--as-of", AS_OF, takeover.xdr],
      opts: {},
      expected: EXIT.findings,
    },
    {
      label: "check: partial (offline without snapshot)",
      argv: ["check", "--as-of", AS_OF, payment.xdr],
      opts: {},
      expected: EXIT.partial,
    },
    {
      label: "check: unanalyzable (corrupt XDR bytes)",
      argv: ["check", "--as-of", AS_OF, "////////////////"],
      opts: {},
      expected: EXIT.unanalyzable,
    },
    {
      label: "check: usage error (unknown option)",
      argv: ["check", "--not-a-real-option"],
      opts: {},
      expected: EXIT.usage,
    },
    {
      label: "check: usage error (insecure non-loopback http RPC)",
      argv: ["check", "--rpc", "http://rpc.example.test", payment.xdr],
      opts: {},
      expected: EXIT.usage,
    },
    {
      label: "check: config error (unreachable snapshot URL)",
      argv: ["check", "--snapshot-url", "https://intel.example.test/snap.json", "--pin", pin, payment.xdr],
      opts: {
        fetch: async () => new Response("unavailable", { status: 503 }),
      },
      expected: EXIT.config,
    },
    {
      label: "snapshot verify: valid signed snapshot",
      argv: ["snapshot", "verify", "snap.json", "--pin", pin, "--as-of", AS_OF],
      opts: { files: { "snap.json": makeSignedSnapshot(false, "public") } },
      expected: EXIT.noIssues,
    },
    {
      label: "snapshot verify: tampered signature fails non-zero",
      argv: ["snapshot", "verify", "bad.json", "--pin", pin, "--as-of", AS_OF],
      opts: { files: { "bad.json": makeSignedSnapshot(true, "public") } },
      expected: EXIT.config,
    },
    {
      label: "audit: missing address exits with usage",
      argv: ["audit"],
      opts: {},
      expected: EXIT.usage,
    },
    {
      label: "audit: missing --rpc exits with config",
      argv: ["audit", validAccount],
      opts: {},
      expected: EXIT.config,
    },
    {
      label: "allowances: missing address exits with usage",
      argv: ["allowances"],
      opts: {},
      expected: EXIT.usage,
    },
    {
      label: "allowances: missing --rpc exits with config",
      argv: ["allowances", validAccount],
      opts: {},
      expected: EXIT.config,
    },
    {
      label: "contract: missing address exits with usage",
      argv: ["contract"],
      opts: {},
      expected: EXIT.usage,
    },
    {
      label: "contract: missing --rpc exits with config",
      argv: ["contract", validContract],
      opts: {},
      expected: EXIT.config,
    },
    {
      label: "contract: missing --scanner exits with usage",
      argv: ["contract", validContract, "--rpc", "https://rpc.example.test"],
      opts: {},
      expected: EXIT.usage,
    },
  ])("$label -> exit $expected", async ({ argv, opts, expected }) => {
    const r = await run(argv, opts);
    expect(r.code).toBe(expected);
  });

  it.each([
    ["no_issues_found", [], "medium", EXIT.noIssues],
    ["findings_present", [{ severity: "high" }], "medium", EXIT.findings],
    ["findings_present", [{ severity: "low" }], "high", EXIT.noIssues],
    ["findings_present", [{ severity: "critical" }], "none", EXIT.noIssues],
    ["partial", [], "medium", EXIT.partial],
    ["partial", [{ severity: "high" }], "medium", EXIT.findings],
    ["unanalyzable", [{ severity: "critical" }], "low", EXIT.unanalyzable],
  ] as const)("exitFor(%s, %j, %s) === %d", (status, findings, failOn, expected) => {
    expect(exitFor(status, findings, failOn)).toBe(expected);
  });
});

describe("piped stdin XDR and size cap (#213)", () => {
  it("accepts valid XDR piped to `check -` without TTY prompt", async () => {
    const r = await run(["check", "-", "--json", "--as-of", AS_OF, "--network", "testnet"], {
      stdin: `${payment.xdr}\n`,
      stdinIsTTY: false,
    });
    expect(r.code).toBe(EXIT.partial);
    expect(r.err).toBe("");
    const doc = JSON.parse(r.out) as { kind: string; result: { status: string; txHash: string | null } };
    expect(doc.kind).toBe("transaction");
    expect(doc.result.status).toBe("partial");
    expect(doc.result.txHash).toBeTruthy();
  });

  it("accepts valid XDR piped implicitly to `check` (no `-` positional)", async () => {
    const r = await run(["check", "--json", "--as-of", AS_OF, "--network", "testnet"], {
      stdin: payment.xdr,
      stdinIsTTY: false,
    });
    expect(r.code).toBe(EXIT.partial);
    expect(r.err).toBe("");
    expect(JSON.parse(r.out)).toMatchObject({ kind: "transaction", exitCode: EXIT.partial });
  });

  it("rejects empty or whitespace-only piped stdin on `check -` with non-zero exit", async () => {
    const r = await run(["check", "-"], { stdin: "  \n\t ", stdinIsTTY: false });
    expect(r.code).toBe(EXIT.usage);
    expect(r.out).toBe("");
    expect(r.err).toContain("No input received on stdin");
  });

  it("rejects stdin exceeding MAX_INPUT_BYTES cleanly with non-zero exit", async () => {
    const oversized = "A".repeat(MAX_INPUT_BYTES + 1);
    const human = await run(["check", "-"], { stdin: oversized, stdinIsTTY: false });
    expect(human.code).toBe(EXIT.usage);
    expect(human.out).toBe("");
    expect(human.err).toContain("larger than");

    const jsonRes = await run(["check", "-", "--json"], { stdin: oversized, stdinIsTTY: false });
    expect(jsonRes.code).toBe(EXIT.usage);
    expect(JSON.parse(jsonRes.out)).toMatchObject({
      schema: "sorosentinel.cli.error/1",
      exitCode: EXIT.usage,
      error: { code: "too_large" },
    });
  });

  it("rejects base64 envelope on stdin exceeding MAX_ENVELOPE_BASE64_LENGTH cleanly", async () => {
    const oversizedEnvelope = "A".repeat(MAX_ENVELOPE_BASE64_LENGTH + 4);
    const r = await run(["check", "-"], { stdin: oversizedEnvelope, stdinIsTTY: false });
    expect(r.code).toBe(EXIT.usage);
    expect(r.out).toBe("");
    expect(r.err).toContain(String(MAX_ENVELOPE_BASE64_LENGTH));
  });
});
