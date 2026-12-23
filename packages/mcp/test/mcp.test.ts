import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import { MAX_ENVELOPE_BASE64_LENGTH } from "@sorosentinel/guard-core";
import { containsSecretSeed } from "@sorosentinel/cli";

import { parseEndpoint, resolveEndpoints, type ServerConfig } from "../src/config.ts";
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
  it.each([
    { line: "{nope", id: null, code: -32700, message: "Parse error" },
    { line: JSON.stringify(request(3, "resources/list")), id: 3, code: -32601, message: "Method not found" },
    { line: JSON.stringify(request(4, "tools/call", { name: 42 })), id: 4, code: -32602, message: "Invalid params" },
  ])("returns $code and handles the next request on the same server", async ({ line, id, code, message }) => {
    const server = createServer(cfg);
    expect(parse(await server.handleLine(line))).toEqual({ jsonrpc: "2.0", id, error: { code, message } });
    expect(await call(server, request(5, "ping"))).toEqual({ jsonrpc: "2.0", id: 5, result: {} });
  });

  it("rejects a non-2.0 message and keeps a valid id", async () => {
    expect(parse(await createServer(cfg).handleLine(JSON.stringify({ id: 7, method: "ping" })))?.error?.code).toBe(-32600);
    expect(parse(await createServer(cfg).handleLine(JSON.stringify({ jsonrpc: "2.0", id: {}, method: "ping" })))?.error?.code).toBe(-32600);
    expect(parse(await createServer(cfg).handleLine(JSON.stringify([1, 2])))?.error?.code).toBe(-32600);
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

  it("reports oversized input as too_large and keeps serving", async () => {
    const server = createServer(cfg);
    const oversized = "A".repeat(MAX_ENVELOPE_BASE64_LENGTH + 1);
    const reply = await call(server, request(1, "tools/call", { name: "check_transaction", arguments: { xdr: oversized } }));
    const doc = errorDoc(reply);
    expect(doc.schema).toBe("sorosentinel.cli.error/1");
    expect(doc.exitCode).toBe(2);
    expect(doc.error.code).toBe("too_large");
    expect(doc.error.message).toContain(String(MAX_ENVELOPE_BASE64_LENGTH + 1));
    expect(toolText(reply)).not.toContain(oversized);
    // The server stays alive and answers the next request after refusing the oversized one.
    expect((await call(server, request(2, "ping")))?.result).toEqual({});
  });

  it("bounds oversized auth-entry XDR arguments the same way", async () => {
    const oversized = "A".repeat(MAX_ENVELOPE_BASE64_LENGTH + 1);
    const reply = await checkAuthEntry({ xdr: oversized });
    const doc = errorDoc(reply);
    expect(doc.schema).toBe("sorosentinel.cli.error/1");
    expect(doc.exitCode).toBe(2);
    expect(doc.error.code).toBe("too_large");
    expect(toolText(reply)).not.toContain(oversized);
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

describe("endpoint config validation", () => {
  it("accepts HTTPS endpoints and displays only the origin", () => {
    const rpc = parseEndpoint("--rpc", "https://rpc.example.com/path?token=secret");
    expect(rpc).toEqual({
      url: "https://rpc.example.com/path?token=secret",
      display: "https://rpc.example.com",
    });
    expect(rpc?.display).not.toContain("secret");
    expect(parseEndpoint("--intel", "https://intel.example.com/api")).toEqual({
      url: "https://intel.example.com/api",
      display: "https://intel.example.com",
    });
  });

  it("rejects remote http:// RPC and Intel URLs loudly", () => {
    expect(() => parseEndpoint("--rpc", "http://rpc.example.com")).toThrow(/--rpc must be an https URL/);
    expect(() => parseEndpoint("--intel", "http://intel.example.com")).toThrow(/--intel must be an https URL/);
    expect(() => resolveEndpoints({ rpc: "http://10.0.0.5:8000", intel: undefined })).toThrow(/--rpc/);
    expect(() => resolveEndpoints({ rpc: "https://rpc.example.com", intel: "http://intel.example.com" })).toThrow(/--intel/);
    expect(() => parseEndpoint("--rpc", "ftp://rpc.example.com")).toThrow(/--rpc must be an https URL/);
  });

  it("allows http only for loopback hosts", () => {
    expect(parseEndpoint("--rpc", "http://localhost:8000")?.url).toBe("http://localhost:8000/");
    expect(parseEndpoint("--rpc", "http://127.0.0.1:8000")?.display).toBe("http://127.0.0.1:8000");
    expect(parseEndpoint("--rpc", "http://[::1]:8000")?.display).toBe("http://[::1]:8000");
    expect(() => parseEndpoint("--rpc", "http://localhost.example.com")).toThrow(/--rpc must be an https URL/);
  });

  it("starts offline cleanly when endpoints are omitted or blank", () => {
    expect(resolveEndpoints({})).toEqual({ rpc: null, intel: null });
    expect(resolveEndpoints({ rpc: "", intel: "   " })).toEqual({ rpc: null, intel: null });
    const offlineCfg: ServerConfig = { ...cfg, ...resolveEndpoints({}) };
    expect(offlineCfg.rpc).toBeNull();
    expect(offlineCfg.intel).toBeNull();
    expect(createServer(offlineCfg)).toBeDefined();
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

// --- JSON-RPC error-code matrix and survival (#249) --------------------------

describe("JSON-RPC error codes", () => {
  async function line(server: ReturnType<typeof createServer>, text: string): Promise<RpcReply | null> {
    return parse(await server.handleLine(text));
  }

  /** After any bad input the same server instance must still answer a valid request. */
  async function stillAlive(server: ReturnType<typeof createServer>): Promise<void> {
    expect((await call(server, request(99, "ping")))?.result).toEqual({});
    const tools = await call(server, request(100, "tools/list"));
    expect((tools?.result as { tools: unknown[] }).tools).toHaveLength(3);
    const check = checkDoc(await call(server, request(101, "tools/call", { name: "check_transaction", arguments: { xdr: payment.xdr } })));
    expect(check.result.txHash).toBe(payment.expected?.tx_hash);
  }

  it("answers -32700 with a null id for text that is not JSON, and keeps serving", async () => {
    const server = createServer(cfg);
    for (const bad of ["{nope", "", "   ", "nul", '{"jsonrpc":"2.0","id":1,"method":"ping"', "\u0000", "undefined", "{'jsonrpc':'2.0'}", '{"a":1}}']) {
      const reply = await line(server, bad);
      expect(reply?.error?.code, JSON.stringify(bad)).toBe(-32700);
      expect(reply?.error?.message).toBe("Parse error");
      expect(reply?.id).toBeNull();
      expect(reply?.result).toBeUndefined();
      await stillAlive(server);
    }
  });

  it("answers -32600 for JSON that is not a valid request, and keeps serving", async () => {
    const server = createServer(cfg);
    const invalid: unknown[] = [
      42,
      "ping",
      null,
      true,
      [],
      [{ jsonrpc: "2.0", id: 1, method: "ping" }],
      {},
      { jsonrpc: "2.0", id: 1 },
      { jsonrpc: "2.0", id: 1, method: 7 },
      { jsonrpc: "2.0", id: 1, method: null },
      { jsonrpc: "1.0", id: 1, method: "ping" },
      { id: 1, method: "ping" },
      { jsonrpc: "2.0", id: true, method: "ping" },
      { jsonrpc: "2.0", id: [1], method: "ping" },
      { jsonrpc: "2.0", id: {}, method: "ping" },
    ];
    for (const message of invalid) {
      const reply = await line(server, JSON.stringify(message));
      expect(reply?.error?.code, JSON.stringify(message)).toBe(-32600);
      expect(reply?.error?.message).toBe("Invalid Request");
      await stillAlive(server);
    }
  });

  it("keeps a valid id on an invalid request, and uses null otherwise", async () => {
    const server = createServer(cfg);
    expect((await line(server, JSON.stringify({ id: 7, method: "ping" })))?.id).toBe(7);
    expect((await line(server, JSON.stringify({ id: "abc", method: "ping" })))?.id).toBe("abc");
    expect((await line(server, JSON.stringify({ id: {}, method: "ping" })))?.id).toBeNull();
    expect((await line(server, JSON.stringify([])))?.id).toBeNull();
  });

  it("answers -32601 for an unknown method and echoes the request id", async () => {
    const server = createServer(cfg);
    for (const method of ["resources/list", "prompts/list", "tools/call/extra", "TOOLS/LIST", "tools/list ", "", "rpc.discover", "initialize/", "__proto__"]) {
      for (const id of [0, 3, "req-1", null]) {
        const reply = await call(server, { jsonrpc: "2.0", id, method });
        expect(reply?.error, `${method} ${String(id)}`).toEqual({ code: -32601, message: "Method not found" });
        expect(reply?.id).toBe(id);
      }
      await stillAlive(server);
    }
  });

  it("answers -32602 for malformed tools/call params, and keeps serving", async () => {
    const server = createServer(cfg);
    const malformed: unknown[] = [undefined, null, "check_transaction", 5, [], ["check_transaction"], {}, { name: 42 }, { name: null }, { name: ["x"] }, { name: {} }, { arguments: {} }];
    for (const params of malformed) {
      const reply = await call(server, request(5, "tools/call", params));
      expect(reply?.error?.code, JSON.stringify(params)).toBe(-32602);
      expect(reply?.error?.message).toBe("Invalid params");
      expect(reply?.id).toBe(5);
      await stillAlive(server);
    }
  });

  it("answers -32602 for an unknown tool name, whatever the arguments", async () => {
    const server = createServer(cfg);
    for (const name of ["", "check_anything", "CHECK_TRANSACTION", "check_transaction ", "../etc/passwd", "explain_codes\n"]) {
      const reply = await call(server, request(6, "tools/call", { name, arguments: {} }));
      expect(reply?.error, JSON.stringify(name)).toEqual({ code: -32602, message: "Unknown tool." });
    }
    await stillAlive(server);
  });

  it("reports invalid arguments to a known tool in the tool result, with the CLI error document", async () => {
    // Bad arguments are not a protocol failure: the tool ran and refused them, so
    // the server answers with an `isError` tool result (not a JSON-RPC error) that
    // carries the same document the CLI prints. Pinned here so a change is deliberate.
    const server = createServer(cfg);
    const cases: Array<{ tool: string; args: unknown; code: string }> = [
      { tool: "check_transaction", args: {}, code: "invalid_params" },
      { tool: "check_transaction", args: { xdr: 42 }, code: "invalid_params" },
      { tool: "check_transaction", args: { xdr: payment.xdr, network: false }, code: "invalid_params" },
      { tool: "check_transaction", args: { xdr: payment.xdr, as_of: "not a date" }, code: "bad_as_of" },
      { tool: "check_transaction", args: { xdr: payment.xdr, known_addresses: "G" }, code: "invalid_params" },
      { tool: "check_transaction", args: [1, 2], code: "invalid_params" },
      { tool: "check_transaction", args: "xdr", code: "invalid_params" },
      { tool: "check_auth_entry", args: {}, code: "invalid_params" },
      { tool: "check_auth_entry", args: { xdr: ["a"] }, code: "invalid_params" },
    ];
    for (const c of cases) {
      const reply = await call(server, request(8, "tools/call", { name: c.tool, arguments: c.args }));
      expect(reply?.error, JSON.stringify(c)).toBeUndefined();
      const doc = errorDoc(reply);
      expect(doc.schema).toBe("sorosentinel.cli.error/1");
      expect(doc.error.code, JSON.stringify(c)).toBe(c.code);
      expect(doc.exitCode).toBe(2);
    }
    await stillAlive(server);
  });

  it("answers -32603 without leaking the cause when something unexpected fails", async () => {
    const broken: ServerConfig = {
      ...cfg,
      now: () => {
        throw new Error("boom: internal detail /srv/secret/path");
      },
    };
    const server = createServer(broken);
    const raw = await server.handleLine(JSON.stringify(request(9, "tools/call", { name: "check_transaction", arguments: { xdr: payment.xdr } })));
    const reply = parse(raw);
    expect(reply?.error).toEqual({ code: -32603, message: "Internal error" });
    expect(reply?.id).toBe(9);
    expect(raw).not.toContain("boom");
    expect(raw).not.toContain("/srv/secret");
    // The server object is still usable afterwards.
    expect((await call(server, request(10, "ping")))?.result).toEqual({});
  });

  it("stays silent for notifications, even bad ones, and still serves afterwards", async () => {
    const server = createServer(cfg);
    for (const message of [
      { jsonrpc: "2.0", method: "no/such/method" },
      { jsonrpc: "2.0", method: "tools/call", params: {} },
      { jsonrpc: "2.0", method: "tools/call", params: { name: "check_anything" } },
      { jsonrpc: "2.0", method: "notifications/initialized" },
    ]) {
      expect(await server.handleLine(JSON.stringify(message)), JSON.stringify(message)).toBeNull();
    }
    await stillAlive(server);
  });

  it("answers a burst of mixed good and bad lines in order, one reply per request", async () => {
    const server = createServer(cfg);
    const lines = [
      JSON.stringify(request(1, "ping")),
      "{broken",
      JSON.stringify(request(2, "nope")),
      JSON.stringify(request(3, "tools/call", { name: "nope" })),
      JSON.stringify(request(4, "ping")),
    ];
    const replies = [];
    for (const l of lines) replies.push(parse(await server.handleLine(l)));
    expect(replies.map((r) => r?.error?.code ?? "ok")).toEqual(["ok", -32700, -32601, -32602, "ok"]);
    expect(replies.map((r) => r?.id)).toEqual([1, null, 2, 3, 4]);
  });
});

// --- Secret seeds never get in and never come back out (#250) ----------------

describe("secret seeds in tool input", () => {
  const secret = seed();
  const encoded = encodeURIComponent(secret);
  const PARTIAL = secret.slice(0, 12);

  /** A seed anywhere in the raw reply is a leak; so is a recognisable piece of it. */
  function expectNoLeak(raw: string | null): void {
    expect(raw).not.toBeNull();
    const text = raw ?? "";
    expect(text).not.toContain(secret);
    expect(text).not.toContain(PARTIAL);
    expect(text).not.toContain(secret.toLowerCase());
    expect(text).not.toContain(encoded);
    expect(text).not.toContain(btoa(secret));
    expect(containsSecretSeed(text)).toBe(false);
  }

  async function refuse(name: string, args: unknown): Promise<void> {
    const raw = await createServer(cfg).handleLine(JSON.stringify(request(1, "tools/call", { name, arguments: args })));
    expectNoLeak(raw);
    const reply = parse(raw);
    // A structured tool refusal, not a crash and not a protocol error.
    expect(reply?.error, `${name} ${JSON.stringify(args).replaceAll(secret, "<seed>")}`).toBeUndefined();
    const doc = errorDoc(reply);
    expect(doc.schema).toBe("sorosentinel.cli.error/1");
    expect(doc.error.code).toBe("secret_key");
    expect(doc.exitCode).toBe(2);
  }

  it("is a valid seed, so these tests exercise the real detector", () => {
    expect(containsSecretSeed(secret)).toBe(true);
    expect(containsSecretSeed(`prefix ${secret} suffix`)).toBe(true);
  });

  it("refuses a seed passed to check_transaction in any text argument", async () => {
    for (const key of ["xdr", "sep7_uri", "network", "as_of"]) {
      await refuse("check_transaction", { xdr: payment.xdr, [key]: secret });
    }
  });

  it("refuses a seed passed to check_auth_entry in any text argument", async () => {
    for (const key of ["xdr", "network", "as_of"]) {
      await refuse("check_auth_entry", { xdr: entry.xdr, [key]: secret });
    }
    await refuse("check_auth_entry", { xdr: secret });
  });

  it("refuses a seed passed to explain_codes, which takes no arguments", async () => {
    await refuse("explain_codes", { anything: secret });
    await refuse("explain_codes", { nested: { deeper: [secret] } });
  });

  it("refuses a seed however it is wrapped", async () => {
    for (const wrapped of [
      secret,
      ` ${secret} `,
      `before ${secret} after`,
      `{"secret":"${secret}"}`,
      `web+stellar:tx?xdr=AAAA&memo=${encoded}`,
      encoded,
      `${payment.xdr}\n${secret}`,
    ]) {
      await refuse("check_transaction", { xdr: wrapped });
    }
  });

  it("refuses a seed hidden in an array, a nested object or the address book", async () => {
    await refuse("check_transaction", { xdr: payment.xdr, known_addresses: [payment.expected?.source ?? "", secret] });
    await refuse("check_transaction", { xdr: payment.xdr, extra: { a: { b: [{ c: secret }] } } });
    await refuse("check_transaction", { xdr: payment.xdr, known_addresses: [`label ${secret}`] });
  });

  it("refuses a seed even sent to an unknown tool, before the tool name is looked at", async () => {
    await refuse("not_a_tool", { xdr: secret });
  });

  it("does not echo a seed used as a tool name, a method name or a malformed line", async () => {
    const server = createServer(cfg);
    for (const text of [
      JSON.stringify(request(1, "tools/call", { name: secret, arguments: {} })),
      JSON.stringify(request(2, secret)),
      JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: 5, extra: secret } }),
      `{"jsonrpc":"2.0","id":4,"method":"${secret}"`,
      secret,
      JSON.stringify([secret]),
    ]) {
      expectNoLeak(await server.handleLine(text));
    }
  });

  it("still analyses public keys, contract ids and transactions: only seeds are refused", async () => {
    const source = payment.expected?.source ?? "";
    expect(source.startsWith("G")).toBe(true);
    const doc = checkDoc(await checkTransaction({ xdr: payment.xdr, known_addresses: [source] }));
    expect(doc.result.txHash).toBe(payment.expected?.tx_hash);
    // A public key where a transaction is expected is a different error, not a secret one.
    expect(errorDoc(await checkTransaction({ xdr: source })).error.code).toBe("account_address");
    // A string that merely starts with S and looks like a seed but fails its checksum is not one.
    const notASeed = `${secret.slice(0, -1)}${secret.endsWith("A") ? "B" : "A"}`;
    expect(containsSecretSeed(notASeed)).toBe(false);
    expect(toolText(await checkTransaction({ xdr: notASeed }))).not.toContain("secret_key");
  });

  it("makes no network call and runs no analysis for a refused call", async () => {
    let calls = 0;
    const counting: ServerConfig = {
      ...cfg,
      fetch: (async () => {
        calls++;
        throw new Error("network call");
      }) as typeof fetch,
    };
    const raw = await createServer(counting).handleLine(
      JSON.stringify(request(1, "tools/call", { name: "check_transaction", arguments: { xdr: secret, network: "testnet" } })),
    );
    expectNoLeak(raw);
    expect(calls).toBe(0);
  });

  it("keeps serving after a refusal, and the next call is unaffected", async () => {
    const server = createServer(cfg);
    const refused = await server.handleLine(JSON.stringify(request(1, "tools/call", { name: "check_transaction", arguments: { xdr: secret } })));
    expectNoLeak(refused);
    const next = checkDoc(await call(server, request(2, "tools/call", { name: "check_transaction", arguments: { xdr: payment.xdr } })));
    expect(next.result.txHash).toBe(payment.expected?.tx_hash);
  });
});
