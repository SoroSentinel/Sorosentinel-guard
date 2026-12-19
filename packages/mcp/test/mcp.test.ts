import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import { containsSecretSeed } from "@sorosentinel/cli";

import type { ServerConfig } from "../src/config.ts";
import { createServer } from "../src/server.ts";

const AS_OF = "2026-10-27T00:01:00Z";

interface Fixture {
  name: string;
  network_passphrase: string;
  xdr: string;
  expected?: { source?: string; tx_hash?: string; network?: string };
}

function fixture(kind: "tx/benign" | "tx/hostile" | "auth_entry/benign", name: string): Fixture {
  return JSON.parse(readFileSync(new URL(`../../../fixtures/${kind}/${name}.json`, import.meta.url), "utf8")) as Fixture;
}

/** Any network call is a test failure: this server must stay offline by default. */
function offline(): typeof fetch {
  return (async (input: string | URL | Request) => {
    throw new Error(`unexpected network call to ${String(input)}`);
  }) as typeof fetch;
}

const cfg: ServerConfig = {
  rpc: null,
  intel: null,
  timeoutMs: 10_000,
  failOn: "info",
  now: () => new Date(AS_OF),
  fetch: offline(),
};

const payment = fixture("tx/benign", "payment_native");
const entry = fixture("auth_entry/benign", "credential_address");
const truncated = fixture("tx/hostile", "truncated_xdr");
const notBase64 = fixture("tx/hostile", "malformed_base64");

interface RpcReply {
  jsonrpc: string;
  id: unknown;
  result?: unknown;
  error?: { code: number; message: string };
}

function parse(reply: string | null): RpcReply | null {
  return reply === null ? null : (JSON.parse(reply) as RpcReply);
}

async function call(server: ReturnType<typeof createServer>, message: unknown): Promise<RpcReply | null> {
  return parse(await server.handleLine(JSON.stringify(message)));
}

function request(id: number, method: string, params?: unknown): Record<string, unknown> {
  return params === undefined ? { jsonrpc: "2.0", id, method } : { jsonrpc: "2.0", id, method, params };
}

interface ToolResult {
  content: Array<{ type: string; text: string }>;
  isError?: true;
}

function toolResult(reply: RpcReply | null): ToolResult {
  expect(reply?.error).toBeUndefined();
  return reply?.result as ToolResult;
}

function toolText(reply: RpcReply | null): string {
  const content = toolResult(reply).content;
  expect(content).toHaveLength(1);
  return content[0]?.text ?? "";
}

interface ErrorDoc {
  schema: string;
  exitCode: number;
  error: { code: string; message: string; note: string | null };
}

function errorDoc(reply: RpcReply | null): ErrorDoc {
  const result = toolResult(reply);
  expect(result.isError).toBe(true);
  return JSON.parse(result.content[0]?.text ?? "") as ErrorDoc;
}

interface CheckDoc {
  schema: string;
  exitCode: number;
  kind: string;
  network: { name: string; source: string };
  asOf: string;
  result: {
    status: string;
    txHash: string | null;
    network: string;
    operationCount: number;
    findings: unknown[];
    notChecked: string[];
  };
  addressBook: null | { entries: number; matches: Array<{ address: string; status: string; label: string }> };
  rpc: null;
}

function checkDoc(reply: RpcReply | null): CheckDoc {
  return JSON.parse(toolText(reply)) as CheckDoc;
}

async function checkTransaction(args: Record<string, unknown>): Promise<RpcReply | null> {
  return call(createServer(cfg), request(1, "tools/call", { name: "check_transaction", arguments: args }));
}

async function checkAuthEntry(args: Record<string, unknown>): Promise<RpcReply | null> {
  return call(createServer(cfg), request(1, "tools/call", { name: "check_auth_entry", arguments: args }));
}

// --- A Stellar secret seed, built in the test, so no seed is ever committed. ---

const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function base32(bytes: Uint8Array): string {
  let out = "";
  let bits = 0;
  let value = 0;
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

function crc16xmodem(data: Uint8Array): number {
  let crc = 0;
  for (const b of data) {
    crc ^= b << 8;
    for (let i = 0; i < 8; i++) crc = (crc & 0x8000) !== 0 ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
  }
  return crc;
}

/** SEP-23 ed25519 secret seed: version byte, 32-byte payload, little-endian CRC16. */
function seed(): string {
  const raw = new Uint8Array(35);
  raw[0] = 18 << 3;
  for (let i = 0; i < 32; i++) raw[i + 1] = (i * 7 + 11) & 0xff;
  const crc = crc16xmodem(raw.subarray(0, 33));
  raw[33] = crc & 0xff;
  raw[34] = (crc >> 8) & 0xff;
  return base32(raw);
}

describe("MCP lifecycle (legacy initialize handshake)", () => {
  it("echoes a supported protocol version", async () => {
    const server = createServer(cfg);
    for (const version of ["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"]) {
      const reply = await call(server, request(1, "initialize", { protocolVersion: version, capabilities: {}, clientInfo: { name: "t", version: "0" } }));
      expect((reply?.result as { protocolVersion: string }).protocolVersion).toBe(version);
    }
  });

  it("answers an unsupported version with its own preferred one", async () => {
    const reply = await call(createServer(cfg), request(1, "initialize", { protocolVersion: "2099-01-01" }));
    const result = reply?.result as { protocolVersion: string; serverInfo: { name: string; version: string }; capabilities: unknown; instructions: string };
    expect(result.protocolVersion).toBe("2025-11-25");
    expect(result.serverInfo.name).toBe("sorosentinel-guard");
    expect(result.serverInfo.version).toMatch(/^\d+\.\d+\.\d+$/);
    expect(result.capabilities).toEqual({ tools: {} });
    expect(result.instructions).toContain("partial");
  });

  it("does not answer notifications", async () => {
    const server = createServer(cfg);
    expect(await server.handleLine(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }))).toBeNull();
    expect(await server.handleLine(JSON.stringify({ jsonrpc: "2.0", method: "notifications/cancelled", params: { requestId: 1 } }))).toBeNull();
    expect(await server.handleLine(JSON.stringify({ jsonrpc: "2.0", method: "tools/list" }))).toBeNull();
  });

  it("answers ping", async () => {
    const reply = await call(createServer(cfg), request(1, "ping"));
    expect(reply?.result).toEqual({});
  });

  it("lists exactly the three tools with schemas", async () => {
    const reply = await call(createServer(cfg), request(1, "tools/list"));
    const tools = (reply?.result as { tools: Array<{ name: string; description: string; inputSchema: Record<string, unknown> }> }).tools;
    expect(tools.map((t) => t.name)).toEqual(["check_transaction", "check_auth_entry", "explain_codes"]);
    for (const t of tools) {
      expect(t.description.length).toBeGreaterThan(40);
      expect(t.inputSchema["type"]).toBe("object");
    }
  });
});

describe("JSON-RPC framing", () => {
  it("rejects a parse error", async () => {
    const reply = parse(await createServer(cfg).handleLine("{nope"));
    expect(reply?.error?.code).toBe(-32700);
    expect(reply?.id).toBeNull();
  });

  it("rejects a non-2.0 message and keeps a valid id", async () => {
    expect(parse(await createServer(cfg).handleLine(JSON.stringify({ id: 7, method: "ping" })))?.error?.code).toBe(-32600);
    expect(parse(await createServer(cfg).handleLine(JSON.stringify({ jsonrpc: "2.0", id: {}, method: "ping" })))?.error?.code).toBe(-32600);
    expect(parse(await createServer(cfg).handleLine(JSON.stringify([1, 2])))?.error?.code).toBe(-32600);
  });

  it("returns method not found", async () => {
    const reply = await call(createServer(cfg), request(3, "resources/list"));
    expect(reply?.error).toEqual({ code: -32601, message: "Method not found" });
    expect(reply?.id).toBe(3);
  });

  it("rejects tools/call without a name", async () => {
    expect((await call(createServer(cfg), request(1, "tools/call", {})))?.error?.code).toBe(-32602);
    expect((await call(createServer(cfg), request(1, "tools/call")))?.error?.code).toBe(-32602);
  });

  it("rejects an unknown tool", async () => {
    const reply = await call(createServer(cfg), request(1, "tools/call", { name: "check_anything", arguments: {} }));
    expect(reply?.error).toEqual({ code: -32602, message: "Unknown tool." });
  });
});

describe("MCP secret seed refusal", () => {
  it("rejects seeds without echoing them anywhere in the reply for every advertised tool", async () => {
    const server = createServer(cfg);
    const listing = await call(server, request(1, "tools/list"));
    const { tools } = listing?.result as { tools: Array<{ name: string }> };
    expect(tools.length).toBeGreaterThan(0);

    const secret = seed();
    // Percent-encode the prefix explicitly since encodeURIComponent leaves base32 unchanged.
    const encoded = "%53" + secret.slice(1);
    for (const { name } of tools) {
      for (const args of [{ xdr: secret }, { extra: [{ value: encoded }] }]) {
        const line = await server.handleLine(JSON.stringify(request(2, "tools/call", { name, arguments: args })));
        expect(line, name).not.toBeNull();
        expect(line?.includes(secret), name).toBe(false);
        expect(line?.includes(encoded), name).toBe(false);
        expect(errorDoc(parse(line)), name).toMatchObject({
          schema: "sorosentinel.cli.error/1",
          exitCode: 2,
          error: { code: "secret_key" },
        });
      }
    }
  });
});

describe("check_transaction", () => {
  it("returns the CLI document for a payment, offline and partial", async () => {
    const doc = checkDoc(await checkTransaction({ xdr: payment.xdr }));
    expect(doc.schema).toBe("sorosentinel.cli.check/1");
    expect(doc.kind).toBe("transaction");
    expect(doc.exitCode).toBe(3);
    expect(doc.network.name).toBe("public");
    expect(doc.network.source).toBe("default");
    expect(doc.asOf).toBe("2026-10-27T00:01:00.000Z");
    expect(doc.rpc).toBeNull();
    expect(doc.result.status).toBe("partial");
    expect(doc.result.txHash).toBe(payment.expected?.tx_hash);
    expect(doc.result.operationCount).toBe(1);
    expect(doc.result.notChecked).toContain("NC-COUNTERPARTY-SIGNALS");
    // AGENTS.md §3.9: unverified counterparties and expiry can never read as clean.
    expect(doc.result.status).not.toBe("no_issues_found");
  });

  it("accepts a SEP-7 link and reads the network from it", async () => {
    const doc = checkDoc(await checkTransaction({ sep7_uri: `web+stellar:tx?xdr=${encodeURIComponent(payment.xdr)}` }));
    expect(doc.network.source).toBe("default");
    expect(doc.result.txHash).toBe(payment.expected?.tx_hash);
  });

  it("reports a network conflict from a SEP-7 link", async () => {
    const uri = `web+stellar:tx?xdr=${encodeURIComponent(payment.xdr)}&network_passphrase=${encodeURIComponent(payment.network_passphrase)}`;
    const doc = errorDoc(await checkTransaction({ sep7_uri: uri, network: "testnet" }));
    expect(doc.schema).toBe("sorosentinel.cli.error/1");
    expect(doc.exitCode).toBe(2);
    expect(doc.error.code).toBe("network_conflict");
  });

  it("checks for the network it was told to", async () => {
    const doc = checkDoc(await checkTransaction({ xdr: payment.xdr, network: "testnet" }));
    expect(doc.network.name).toBe("testnet");
    expect(doc.network.source).toBe("flag");
    // A different passphrase signs different bytes, so the reported hash differs.
    expect(doc.result.txHash).not.toBe(payment.expected?.tx_hash);
  });

  it("requires exactly one of xdr and sep7_uri", async () => {
    expect(errorDoc(await checkTransaction({})).error.code).toBe("invalid_params");
    expect(errorDoc(await checkTransaction({ xdr: payment.xdr, sep7_uri: `web+stellar:tx?xdr=${encodeURIComponent(payment.xdr)}` })).error.code).toBe("invalid_params");
    expect(errorDoc(await checkTransaction({ xdr: 42 })).error.code).toBe("invalid_params");
    expect(errorDoc(await checkTransaction({ xdr: payment.xdr, network: 5 })).error.code).toBe("invalid_params");
    expect(errorDoc(await checkTransaction({ xdr: payment.xdr, as_of: "yesterday" })).error.code).toBe("bad_as_of");
  });

  it("rejects arguments that are not an object", async () => {
    const reply = await call(createServer(cfg), request(1, "tools/call", { name: "check_transaction", arguments: "xdr=..." }));
    expect(errorDoc(reply).error.code).toBe("invalid_params");
  });

  it("reports oversized input as too_large", async () => {
    const doc = errorDoc(await checkTransaction({ xdr: "A".repeat(1_100_000) }));
    expect(doc.error.code).toBe("too_large");
    expect(doc.exitCode).toBe(2);
  });

  it("treats a truncated envelope as unanalyzable, not a clean result", async () => {
    const doc = checkDoc(await checkTransaction({ xdr: truncated.xdr }));
    expect(doc.result.status).toBe("unanalyzable");
    expect(doc.result.notChecked).toEqual(["NC-DECODE"]);
    expect(doc.exitCode).toBe(4);
  });

  it("refuses input that is not base64 at all", async () => {
    expect(errorDoc(await checkTransaction({ xdr: notBase64.xdr })).error.code).toBe("not_base64");
  });

  it("auto-detects an authorization entry passed to check_transaction", async () => {
    const doc = checkDoc(await checkTransaction({ xdr: entry.xdr, network: "testnet" }));
    expect(doc.kind).toBe("auth_entry");
    expect(doc.result.status).toBe("partial");
  });

  it("marks a known address from the address book", async () => {
    const source = payment.expected?.source ?? "";
    const doc = checkDoc(await checkTransaction({ xdr: payment.xdr, known_addresses: [source] }));
    expect(doc.addressBook?.entries).toBe(1);
    expect(doc.addressBook?.matches.find((m) => m.address === source)?.status).toBe("known");
  });

  it("rejects a malformed known-address entry", async () => {
    expect(errorDoc(await checkTransaction({ xdr: payment.xdr, known_addresses: ["not-an-address"] })).error.code).toBe("bad_address");
    expect(errorDoc(await checkTransaction({ xdr: payment.xdr, known_addresses: "G..." })).error.code).toBe("invalid_params");
  });

  it("refuses secret seeds in any argument, and never echoes them", async () => {
    const secret = seed();
    expect(containsSecretSeed(secret)).toBe(true);
    for (const args of [{ xdr: secret }, { xdr: payment.xdr, known_addresses: [secret] }, { xdr: payment.xdr, network: encodeURIComponent(secret) }]) {
      const reply = await checkTransaction(args);
      const doc = errorDoc(reply);
      expect(doc.error.code).toBe("secret_key");
      expect(toolText(reply)).not.toContain(secret);
    }
  });

  it("reports an account address as the wrong input", async () => {
    expect(errorDoc(await checkTransaction({ xdr: payment.expected?.source ?? "" })).error.code).toBe("account_address");
  });

  it("fails closed on bidi characters, never throwing", async () => {
    const doc = errorDoc(await checkTransaction({ xdr: `${payment.xdr.slice(0, 40)}\u202E${payment.xdr.slice(40)}` }));
    expect(doc.error.code).toBe("not_base64");
    expect(doc.exitCode).toBe(2);
  });
});

describe("check_auth_entry", () => {
  it("analyzes an authorization entry as one", async () => {
    const doc = checkDoc(await checkAuthEntry({ xdr: entry.xdr, network: "testnet" }));
    expect(doc.kind).toBe("auth_entry");
    expect(doc.result.status).toBe("partial");
    expect(doc.result.notChecked).toEqual(expect.arrayContaining(["NC-SIMULATION", "NC-OPERATION-EFFECTS"]));
    expect(doc.result.findings).toBeInstanceOf(Array);
  });

  it("never reports a clean result for an entry", async () => {
    const doc = checkDoc(await checkAuthEntry({ xdr: entry.xdr, network: "testnet" }));
    expect(["partial", "unanalyzable"]).toContain(doc.result.status);
  });

  it("rejects an envelope with unanalyzable, not a guess", async () => {
    const doc = checkDoc(await checkAuthEntry({ xdr: payment.xdr }));
    expect(doc.kind).toBe("auth_entry");
    expect(doc.result.status).toBe("unanalyzable");
  });

  it("requires xdr", async () => {
    expect(errorDoc(await checkAuthEntry({})).error.code).toBe("invalid_params");
  });
});

describe("explain_codes", () => {
  it("returns the codes document", async () => {
    const reply = await call(createServer(cfg), request(1, "tools/call", { name: "explain_codes" }));
    const doc = JSON.parse(toolText(reply)) as { schema: string; findings: Record<string, string>; notChecked: Record<string, string>; exitCodes: Record<string, number> };
    expect(doc.schema).toBe("sorosentinel.cli.codes/1");
    expect(Object.keys(doc.findings).length).toBeGreaterThan(3);
    expect(doc.notChecked["NC-DECODE"]).toBeTypeOf("string");
    expect(doc.exitCodes["partial"]).toBe(3);
  });
});
