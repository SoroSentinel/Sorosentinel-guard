import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

import { Keypair, Networks, StrKey, xdr } from "@stellar/stellar-sdk/base";
import { describe, expect, it } from "vitest";

import { compileBlocklist, findBlockedTerms, parseBlocklistYaml } from "../../core/src/wording/blocklist.ts";
import type { RunRequest } from "../src/io.ts";
import { EXIT } from "../src/main.ts";
import { AS_OF, run } from "./helpers.ts";

const BLOCKED = compileBlocklist(
  parseBlocklistYaml(readFileSync(new URL("../../../intel-schemas/blocklist.yaml", import.meta.url), "utf8")),
);

function lint(text: string): void {
  expect(findBlockedTerms(BLOCKED, text)).toEqual([]);
  expect(text).not.toMatch(/\bsafe(ly|ty)?\b/i);
}

const CONTRACT = StrKey.encodeContract(new Uint8Array(32).fill(9));
const WASM_HASH = new Uint8Array(32).fill(5);
const WASM = new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0]);
const RPC = "https://rpc.example";
const sha256 = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");

const scAddress = () => xdr.ScAddress.scAddressTypeContract(xdr.ContractId.fromXdrObject(StrKey.decodeContract(CONTRACT)));

function instanceKey(): string {
  return xdr.LedgerKey.contractData(
    new xdr.LedgerKeyContractData({
      contract: scAddress(),
      key: xdr.ScVal.scvLedgerKeyContractInstance(),
      durability: xdr.ContractDataDurability.persistent,
    }),
  ).toXdr("base64");
}

function codeKey(): string {
  return xdr.LedgerKey.contractCode(new xdr.LedgerKeyContractCode({ hash: WASM_HASH })).toXdr("base64");
}

function instanceEntry(): string {
  const instance = new xdr.ScContractInstance({
    executable: xdr.ContractExecutable.contractExecutableWasm(WASM_HASH),
    storage: null,
  });
  const entry = new xdr.ContractDataEntry({
    ext: xdr.ExtensionPoint.v0(),
    contract: scAddress(),
    key: xdr.ScVal.scvLedgerKeyContractInstance(),
    durability: xdr.ContractDataDurability.persistent,
    val: xdr.ScVal.scvContractInstance(instance),
  });
  return xdr.LedgerEntryData.contractData(entry).toXdr("base64");
}

function sacEntry(): string {
  const instance = new xdr.ScContractInstance({ executable: xdr.ContractExecutable.contractExecutableStellarAsset(), storage: null });
  const entry = new xdr.ContractDataEntry({
    ext: xdr.ExtensionPoint.v0(),
    contract: scAddress(),
    key: xdr.ScVal.scvLedgerKeyContractInstance(),
    durability: xdr.ContractDataDurability.persistent,
    val: xdr.ScVal.scvContractInstance(instance),
  });
  return xdr.LedgerEntryData.contractData(entry).toXdr("base64");
}

function codeEntry(code: Uint8Array): string {
  const entry = new xdr.ContractCodeEntry({ ext: xdr.ContractCodeEntryExt.v0(), hash: WASM_HASH, code });
  return xdr.LedgerEntryData.contractCode(entry).toXdr("base64");
}

function report(overrides: Record<string, unknown> = {}): string {
  return JSON.stringify({
    wasm_sha256: sha256(WASM),
    ruleset_version: "1.0.0",
    indicators: [{ code: "S-UPGRADEABLE", informational: true, facts: { note: "admin entry present" } }],
    not_checked: ["NC-DYNAMIC"],
    claimed_meta: { spec_present: true, sdk_version: "22.0.0", protocol_version: 23 },
    ...overrides,
  });
}

interface Reply {
  latestLedger: number;
  entries: { key: string; xdr: string; lastModifiedLedgerSeq: number }[];
}

function rpc(instance: string | null, code: string | null = codeEntry(WASM)): (url: string, body: string) => Promise<Response> {
  const reply = (result: unknown) => Promise.resolve(new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result }), { status: 200 }));
  return (_url, body) => {
    const req = JSON.parse(body) as { method: string; params: { keys?: string[] } };
    if (req.method === "getNetwork") return reply({ passphrase: Networks.PUBLIC });
    const key = req.params.keys?.[0];
    if (key === instanceKey()) {
      const entries: Reply["entries"] = instance === null ? [] : [{ key: instanceKey(), xdr: instance, lastModifiedLedgerSeq: 60 }];
      return reply({ latestLedger: 100, entries } satisfies Reply);
    }
    if (key === codeKey()) {
      const entries: Reply["entries"] = code === null ? [] : [{ key: codeKey(), xdr: code, lastModifiedLedgerSeq: 55 }];
      return reply({ latestLedger: 100, entries } satisfies Reply);
    }
    return reply({ latestLedger: 100, entries: [] });
  };
}

function scanner(stdout: string, requests: RunRequest[] = []): (req: RunRequest) => Promise<{ ok: true; status: number; stdout: string }> {
  return (req) => {
    requests.push(req);
    return Promise.resolve({ ok: true, status: 0, stdout });
  };
}

const argv = (...extra: string[]) => ["contract", CONTRACT, "--rpc", RPC, "--scanner", "/bin/scan", "--as-of", AS_OF, ...extra];

describe("sorosentinel contract", () => {
  it("reads WASM and the scanner report, prints indicators and not-checked, exit 0", async () => {
    const requests: RunRequest[] = [];
    const r = await run(argv(), { fetch: rpc(instanceEntry(), codeEntry(WASM)), run: scanner(report(), requests) });
    expect(r.err).toBe("");
    expect(r.code).toBe(EXIT.noIssues);
    expect(r.out).toContain(`Contract: ${CONTRACT}`);
    expect(r.out).toContain("S-UPGRADEABLE (informational)");
    expect(r.out).toContain("NC-DYNAMIC");
    expect(r.out).toContain("never run");
    expect(requests).toHaveLength(1);
    expect(requests[0]?.stdin).toEqual(WASM);
    expect(requests[0]?.args).toEqual(["-", "--format", "json"]);
    lint(r.out + r.err);
  });

  it("emits the contract JSON document", async () => {
    const r = await run([...argv(), "--json"], { fetch: rpc(instanceEntry(), codeEntry(WASM)), run: scanner(report()) });
    interface Doc {
      schema: string;
      exitCode: number;
      kind: string;
      wasm: { sha256: string; bytes: number };
      scan: { indicators: { code: string }[]; notChecked: string[] };
    }
    const doc = JSON.parse(r.out) as Doc;
    expect(doc.schema).toBe("sorosentinel.cli.contract/1");
    expect(doc.exitCode).toBe(r.code);
    expect(doc.kind).toBe("wasm");
    expect(doc.wasm).toEqual({ sha256: sha256(WASM), bytes: WASM.byteLength });
    expect(doc.scan.indicators[0]?.code).toBe("S-UPGRADEABLE");
    expect(doc.scan.notChecked).toEqual(["NC-DYNAMIC"]);
  });

  it("reports a Stellar Asset Contract as kind sac without running a scanner", async () => {
    const r = await run(argv(), {
      fetch: rpc(sacEntry()),
      run: () => {
        throw new Error("scanner must not run for a SAC");
      },
    });
    expect(r.code).toBe(EXIT.noIssues);
    expect(r.out).toContain("Stellar Asset Contract");
    const j = await run([...argv(), "--json"], { fetch: rpc(sacEntry()) });
    expect((JSON.parse(j.out) as { kind: string }).kind).toBe("sac");
  });

  it("exits 4 with a restore note when the instance entry is missing", async () => {
    const r = await run(argv(), { fetch: rpc(null), run: scanner(report()) });
    expect(r.code).toBe(EXIT.unanalyzable);
    expect(r.err).toContain("No contract instance ledger entry on public");
    expect(r.err).toContain("archived");
  });

  it("exits 4 when the code entry is missing", async () => {
    const r = await run(argv(), { fetch: rpc(instanceEntry(), null), run: scanner(report()) });
    expect(r.code).toBe(EXIT.unanalyzable);
    expect(r.err).toContain("No contract code entry");
  });

  it("exits 4 for WASM over the scanner's cap without running it", async () => {
    const big = new Uint8Array((1 << 20) + 1);

    const r = await run(argv(), {
      fetch: rpc(instanceEntry(), codeEntry(big)),
      run: () => {
        throw new Error("scanner must not run above the cap");
      },
    });
    expect(r.code).toBe(EXIT.unanalyzable);
    expect(r.err).toContain("cap is 1048576");
  });

  it("exits 5 when the scanner binary is missing, with an install hint", async () => {
    const r = await run(argv(), { fetch: rpc(instanceEntry(), codeEntry(WASM)), run: () => Promise.resolve({ ok: false, reason: "not_found", status: null, stderr: "" }) });
    expect(r.code).toBe(EXIT.config);
    expect(r.err).toContain("was not found");
    expect(r.err).toContain("--scanner");
  });

  it("exits 5 when docker is missing, with a docker hint", async () => {
    const r = await run(
      ["contract", CONTRACT, "--rpc", RPC, "--scanner", "docker:sorosentinel-scan"],
      { fetch: rpc(instanceEntry(), codeEntry(WASM)), run: () => Promise.resolve({ ok: false, reason: "not_found", status: null, stderr: "" }) },
    );
    expect(r.code).toBe(EXIT.config);
    expect(r.err).toContain("Docker was not found");
  });

  it("runs a docker image without letting docker download it", async () => {
    const calls: { command: string; args: readonly string[] }[] = [];
    const r = await run(["contract", CONTRACT, "--rpc", RPC, "--scanner", "docker:sorosentinel-scan"], {
      fetch: rpc(instanceEntry(), codeEntry(WASM)),
      run: (c) => {
        calls.push(c);
        return Promise.resolve({ ok: false, reason: "failed", status: 125, stderr: "Unable to find image 'sorosentinel-scan:latest' locally" });
      },
    });
    expect(calls.map((c) => [c.command, ...c.args].join(" "))).toEqual([
      "docker run --rm -i --pull never --network none --read-only sorosentinel-scan - --format json",
    ]);
    expect(r.code).toBe(EXIT.config);
    expect(r.err).toContain("make sandbox");
  });

  it("refuses an image name that docker would read as an option", async () => {
    const r = await run(["contract", CONTRACT, "--rpc", RPC, "--scanner", "docker:--privileged"], {
      fetch: rpc(instanceEntry(), codeEntry(WASM)),
      run: () => {
        throw new Error("docker must not run");
      },
    });
    expect(r.code).toBe(EXIT.config);
    expect(r.err).toContain("docker:<image>");
  });

  it("returns partial (3) when the sandbox times out", async () => {
    const r = await run(argv(), { fetch: rpc(instanceEntry(), codeEntry(WASM)), run: () => Promise.resolve({ ok: false, reason: "timeout", status: null, stderr: "" }) });
    expect(r.code).toBe(EXIT.partial);
    expect(r.err).toContain("partial");
  });

  it("exits 4 with the scanner's error code when it refuses the module", async () => {
    const r = await run(argv(), {
      fetch: rpc(instanceEntry(), codeEntry(WASM)),
      run: () => Promise.resolve({ ok: false, reason: "failed", status: 1, stderr: '{"error":"invalid_wasm"}' }),
    });
    expect(r.code).toBe(EXIT.unanalyzable);
    expect(r.err).toContain("invalid_wasm");
  });

  it("exits 4 when the report names a different WASM hash", async () => {
    const r = await run(argv(), { fetch: rpc(instanceEntry(), codeEntry(WASM)), run: scanner(report({ wasm_sha256: "0".repeat(64) })) });
    expect(r.code).toBe(EXIT.unanalyzable);
    expect(r.err).toContain("different WASM hash");
  });

  it("exits 4 on output that is not the documented ScanReport", async () => {
    const r = await run(argv(), { fetch: rpc(instanceEntry(), codeEntry(WASM)), run: scanner("not json") });
    expect(r.code).toBe(EXIT.unanalyzable);
    expect(r.err).toContain("documented ScanReport");
  });

  it("verifies the scanner's sha256 before running it", async () => {
    const binary = new Uint8Array([1, 2, 3]);
    const mismatch = await run([...argv(), "--scanner-sha256", "a".repeat(64)], {
      fetch: rpc(instanceEntry(), codeEntry(WASM)),
      filesBytes: { "/bin/scan": binary },
      run: () => {
        throw new Error("scanner must not run after a checksum mismatch");
      },
    });
    expect(mismatch.code).toBe(EXIT.config);
    expect(mismatch.err).toContain("not the expected");

    const good = await run([...argv(), "--scanner-sha256", sha256(binary)], {
      fetch: rpc(instanceEntry(), codeEntry(WASM)),
      filesBytes: { "/bin/scan": binary },
      run: scanner(report()),
    });
    expect(good.code).toBe(EXIT.noIssues);
  });

  it("exits 2 for a malformed contract address and never sends anything", async () => {
    const r = await run(["contract", "GNOTACONTRACT", "--rpc", RPC, "--scanner", "/bin/scan"]);
    expect(r.code).toBe(EXIT.usage);
    expect(r.err).toContain("is not a C... contract address");
    expect(r.requests).toEqual([]);
  });

  it("refuses a secret seed without echoing it", async () => {
    const seed = Keypair.random().secret();
    const r = await run(["contract", seed, "--rpc", RPC, "--scanner", "/bin/scan"]);
    expect(r.code).toBe(EXIT.usage);
    expect(r.out + r.err).not.toContain(seed);
    expect(r.err).toContain("secret key");
    expect(r.requests).toEqual([]);
  });

  it("requires --rpc and --scanner", async () => {
    const noRpc = await run(["contract", CONTRACT, "--scanner", "/bin/scan"]);
    expect(noRpc.code).toBe(EXIT.config);
    expect(noRpc.err).toContain("--rpc is required");
    const noScanner = await run(["contract", CONTRACT, "--rpc", RPC]);
    expect(noScanner.code).toBe(EXIT.usage);
    expect(noScanner.err).toContain("--scanner is required");
  });

  it("strips bidi characters from the WASM's claimed metadata", async () => {
    const r = await run(argv(), {
      fetch: rpc(instanceEntry(), codeEntry(WASM)),
      run: scanner(report({ claimed_meta: { spec_present: true, sdk_version: "22\u202E.0.0", protocol_version: 23 } })),
    });
    expect(r.out).not.toContain("\u202E");
    expect(r.out).toContain("22.0.0");
  });

  it("exits 5 when the host cannot run processes at all, and still analyzes a SAC", async () => {
    const wasmCase = await run(argv(), { fetch: rpc(instanceEntry(), codeEntry(WASM)) });
    expect(wasmCase.code).toBe(EXIT.config);
    expect(wasmCase.err).toContain("cannot start a scanner process");

    const sacCase = await run(argv(), { fetch: rpc(sacEntry()) });
    expect(sacCase.code).toBe(EXIT.noIssues);
    expect(sacCase.out).toContain("Stellar Asset Contract");
  });

  it("keeps JSON errors on stdout for a bad address", async () => {
    const r = await run(["contract", "bad", "--json"]);
    const doc = JSON.parse(r.out) as { schema: string; error: { code: string } };
    expect(doc.schema).toBe("sorosentinel.cli.error/1");
    expect(doc.error.code).toBe("invalid_contract");
  });

  it("rejects valid G... and M... account addresses and malformed C... addresses before making RPC calls", async () => {
    const account = Keypair.fromRawEd25519Seed(new Uint8Array(32).fill(1)).publicKey();
    const raw = StrKey.decodeEd25519PublicKey(account);
    const muxedBytes = new Uint8Array(40);
    muxedBytes.set(raw, 0);
    muxedBytes.set([1, 2, 3, 4, 5, 6, 7, 8], 32);
    const muxed = StrKey.encodeMed25519PublicKey(muxedBytes);
    const badChecksum = `${CONTRACT.slice(0, -1)}${CONTRACT.endsWith("A") ? "B" : "A"}`;
    const poisoned = `C\u202E\u0007BAD`;

    for (const bad of [account, muxed, badChecksum, poisoned]) {
      const r = await run(["contract", bad, "--rpc", RPC, "--scanner", "/bin/scan"]);
      expect(r.code).toBe(EXIT.usage);
      expect(r.err).toContain("is not a C... contract address");
      expect(r.err).not.toContain("\u202E");
      expect(r.err).not.toContain("\u0007");
      expect(r.requests).toEqual([]);
      lint(r.out + r.err);
    }
  });

  it("exits 2 when the contract address argument is missing and sends nothing", async () => {
    const r = await run(["contract", "--rpc", RPC, "--scanner", "/bin/scan"]);
    expect(r.code).toBe(EXIT.usage);
    expect(r.err).toContain("Usage: sorosentinel contract");
    expect(r.requests).toEqual([]);
    lint(r.out + r.err);
  });

  it("exits 5 cleanly when RPC returns HTTP 404, HTTP 500, or fails/times out", async () => {
    const http404 = await run(argv(), {
      fetch: () => Promise.resolve(new Response("not found", { status: 404 })),
      run: scanner(report()),
    });
    expect(http404.code).toBe(EXIT.config);
    expect(http404.err).toContain("could not read the ledger");
    expect(http404.err).toContain("404");
    lint(http404.out + http404.err);

    const http500 = await run(argv(), {
      fetch: () => Promise.resolve(new Response("server error", { status: 500 })),
      run: scanner(report()),
    });
    expect(http500.code).toBe(EXIT.config);
    expect(http500.err).toContain("could not read the ledger");
    expect(http500.err).toContain("500");
    lint(http500.out + http500.err);

    const timeout = await run(argv(), {
      fetch: () => Promise.reject(Object.assign(new Error("aborted"), { name: "AbortError" })),
      run: scanner(report()),
    });
    expect(timeout.code).toBe(EXIT.config);
    expect(timeout.err).toContain("could not read the ledger");
    lint(timeout.out + timeout.err);
  });

  it("exits 5 when the RPC endpoint serves a different network", async () => {
    const r = await run(argv(), {
      fetch: (_url, body) => {
        const req = JSON.parse(body) as { method: string };
        const result = req.method === "getNetwork" ? { passphrase: Networks.TESTNET } : { latestLedger: 100, entries: [] };
        return Promise.resolve(new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result }), { status: 200 }));
      },
      run: scanner(report()),
    });
    expect(r.code).toBe(EXIT.config);
    expect(r.err).toContain("serves testnet, not public");
    lint(r.out + r.err);
  });

  it("reports missing contract instance and missing code in JSON mode with exit 4", async () => {
    const missingInstance = await run([...argv(), "--json"], { fetch: rpc(null), run: scanner(report()) });
    expect(missingInstance.code).toBe(EXIT.unanalyzable);
    const docInstance = JSON.parse(missingInstance.out) as { schema: string; exitCode: number; error: { code: string; note: string | null } };
    expect(docInstance.schema).toBe("sorosentinel.cli.error/1");
    expect(docInstance.exitCode).toBe(EXIT.unanalyzable);
    expect(docInstance.error.code).toBe("contract_not_found");
    expect(docInstance.error.note).toContain("archived");
    lint(missingInstance.out + missingInstance.err);

    const missingCode = await run([...argv(), "--json"], { fetch: rpc(instanceEntry(), null), run: scanner(report()) });
    expect(missingCode.code).toBe(EXIT.unanalyzable);
    const docCode = JSON.parse(missingCode.out) as { schema: string; exitCode: number; error: { code: string } };
    expect(docCode.schema).toBe("sorosentinel.cli.error/1");
    expect(docCode.exitCode).toBe(EXIT.unanalyzable);
    expect(docCode.error.code).toBe("contract_code_not_found");
    lint(missingCode.out + missingCode.err);
  });
});
