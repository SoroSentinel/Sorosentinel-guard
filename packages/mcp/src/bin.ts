#!/usr/bin/env node
// Entry point: binds the server to the real process. All logic lives in server.ts/tools.ts.
import { parseArgs } from "node:util";

import { MAX_SIMULATION_TIMEOUT_MS } from "@sorosentinel/guard-core";
import { EXIT, VERSION, checkEndpoint } from "@sorosentinel/cli";

import type { EndpointConfig, ServerConfig } from "./config.ts";
import { errorResponse } from "./protocol.ts";
import { createServer } from "./server.ts";
import { T } from "./text.ts";

const DEFAULT_TIMEOUT_MS = 10_000;
/** One request line, before parsing. Generous next to Guard's 256 KiB envelope cap. */
const MAX_LINE_BYTES = 4 * 1024 * 1024;

const OPTIONS = {
  rpc: { type: "string" },
  intel: { type: "string" },
  timeout: { type: "string" },
  help: { type: "boolean", short: "h" },
  version: { type: "boolean", short: "v" },
} as const;

process.stdout.on("error", (e) => {
  if (e.code === "EPIPE") process.exit(0);
});

interface Startup {
  rpc: EndpointConfig | null;
  intel: EndpointConfig | null;
  timeoutMs: number;
  help: boolean;
  version: boolean;
}

function startup(argv: readonly string[]): Startup {
  let parsed: ReturnType<typeof parseArgs>;
  try {
    parsed = parseArgs({ args: [...argv], options: { ...OPTIONS }, allowPositionals: false, strict: true });
  } catch {
    throw new Error("invalid option; run with --help");
  }
  const { values } = parsed;
  const str = (name: string): string | undefined => {
    const v = values[name];
    return typeof v === "string" ? v : undefined;
  };
  const timeoutRaw = str("timeout");
  const timeoutMs = timeoutRaw === undefined ? DEFAULT_TIMEOUT_MS : Number(timeoutRaw);
  if (timeoutRaw !== undefined && (!/^\d+$/.test(timeoutRaw) || !Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > MAX_SIMULATION_TIMEOUT_MS)) {
    throw new Error(T.badTimeout(1, MAX_SIMULATION_TIMEOUT_MS));
  }
  return {
    rpc: endpoint("--rpc", str("rpc"), T.badRpc),
    intel: endpoint("--intel", str("intel"), T.badIntel),
    timeoutMs,
    help: values["help"] === true,
    version: values["version"] === true,
  };
}

function endpoint(flag: string, raw: string | undefined, message: string): EndpointConfig | null {
  if (raw === undefined || raw.trim() === "") return null;
  const checked = checkEndpoint(raw.trim());
  if (!checked.ok) throw new Error(`${flag}: ${message}`);
  return { url: checked.url, display: checked.display };
}

function write(line: string): void {
  process.stdout.write(line + "\n");
}

let opts: Startup;
try {
  opts = startup(process.argv.slice(2));
} catch (e) {
  process.stderr.write(`sorosentinel-mcp: ${e instanceof Error ? e.message : "configuration error"}\n`);
  process.exit(EXIT.config);
}
if (opts.version) {
  process.stdout.write(`sorosentinel-mcp ${VERSION}\n`);
  process.exit(EXIT.noIssues);
}
if (opts.help) {
  process.stdout.write(T.usage + "\n");
  process.exit(EXIT.noIssues);
}

const cfg: ServerConfig = {
  rpc: opts.rpc,
  intel: opts.intel,
  timeoutMs: opts.timeoutMs,
  failOn: "info",
  now: () => new Date(),
  fetch: globalThis.fetch.bind(globalThis),
};
const server = createServer(cfg);

// Sequential on purpose: replies stay ordered and analysis never interleaves.
const decoder = new TextDecoder();
let buffer = "";
let skipping = false;
for await (const chunk of process.stdin) {
  const bytes = typeof chunk === "string" ? new TextEncoder().encode(chunk) : chunk;
  buffer += decoder.decode(bytes, { stream: true });
  let nl = buffer.indexOf("\n");
  while (nl !== -1) {
    const line = buffer.slice(0, nl).replace(/\r$/, "");
    buffer = buffer.slice(nl + 1);
    if (skipping) {
      skipping = false;
    } else if (line.trim() !== "") {
      if (line.length > MAX_LINE_BYTES) write(errorResponse(null, -32700, "Request too large"));
      else {
        const reply = await server.handleLine(line);
        if (reply !== null) write(reply);
      }
    }
    nl = buffer.indexOf("\n");
  }
  if (!skipping && buffer.length > MAX_LINE_BYTES) {
    buffer = "";
    skipping = true;
    write(errorResponse(null, -32700, "Request too large"));
  }
}
if (!skipping && buffer.trim() !== "") {
  if (buffer.length > MAX_LINE_BYTES) write(errorResponse(null, -32700, "Request too large"));
  else {
    const reply = await server.handleLine(buffer);
    if (reply !== null) write(reply);
  }
}
