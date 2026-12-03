import {
  CLI_TEXT,
  CliError,
  EXIT,
  checkDocument,
  codesDocument,
  containsSecretSeed,
  jsonify,
  parseBook,
  runCheck,
  type CheckBook,
  type CheckRequest,
} from "@sorosentinel/cli";

import type { ServerConfig } from "./config.ts";
import { RpcError, isRecord } from "./protocol.ts";
import { T } from "./text.ts";

/** Matches the CLI address book's ceiling; the same parser enforces it. */
const MAX_KNOWN_ENTRIES = 10_000;
const MAX_KNOWN_BYTES = 1_000_000;

export interface ToolDefinition {
  readonly name: string;
  readonly description: string;
  readonly inputSchema: Record<string, unknown>;
}

export interface ToolResult {
  content: Array<{ type: "text"; text: string }>;
  isError?: true;
}

export const TOOLS: readonly ToolDefinition[] = [
  {
    name: "check_transaction",
    description: T.checkTransaction,
    inputSchema: {
      type: "object",
      properties: {
        xdr: { type: "string", description: T.argXdr },
        sep7_uri: { type: "string", description: T.argSep7 },
        network: { type: "string", description: T.argNetwork },
        known_addresses: {
          type: "array",
          items: { type: "string" },
          maxItems: MAX_KNOWN_ENTRIES,
          description: T.argKnown,
        },
        as_of: { type: "string", description: T.argAsOf },
      },
      oneOf: [{ required: ["xdr"] }, { required: ["sep7_uri"] }],
    },
  },
  {
    name: "check_auth_entry",
    description: T.checkAuthEntry,
    inputSchema: {
      type: "object",
      properties: {
        xdr: { type: "string", description: T.argXdr },
        network: { type: "string", description: T.argNetwork },
        as_of: { type: "string", description: T.argAsOf },
      },
      required: ["xdr"],
    },
  },
  {
    name: "explain_codes",
    description: T.explainCodes,
    inputSchema: { type: "object", properties: {} },
  },
];

export async function callTool(cfg: ServerConfig, name: string, rawArguments: unknown): Promise<ToolResult> {
  try {
    rejectSecretSeeds(rawArguments);
    switch (name) {
      case "check_transaction":
        return await checkTransaction(cfg, argsObject(rawArguments));
      case "check_auth_entry":
        return await checkAuthEntry(cfg, argsObject(rawArguments));
      case "explain_codes":
        return textResult(jsonify(codesDocument()));
      default:
        throw new RpcError(-32602, T.unknownTool);
    }
  } catch (e) {
    if (e instanceof CliError) return errorResult(e);
    throw e;
  }
}

async function checkTransaction(cfg: ServerConfig, args: Record<string, unknown>): Promise<ToolResult> {
  const xdr = stringArg(args, "xdr");
  const sep7 = stringArg(args, "sep7_uri");
  let text: string;
  if (xdr !== undefined && sep7 === undefined) text = xdr;
  else if (sep7 !== undefined && xdr === undefined) text = sep7;
  else throw new CliError(EXIT.usage, "invalid_params", T.missingInput);

  return textResult(jsonify(checkDocument(await runCheck(request(cfg, args, text)))));
}

async function checkAuthEntry(cfg: ServerConfig, args: Record<string, unknown>): Promise<ToolResult> {
  const xdr = stringArg(args, "xdr");
  if (xdr === undefined) throw new CliError(EXIT.usage, "invalid_params", T.missingXdr);
  return textResult(jsonify(checkDocument(await runCheck({ ...request(cfg, args, xdr), expect: "auth_entry" }))));
}

function request(cfg: ServerConfig, args: Record<string, unknown>, text: string): CheckRequest {
  return {
    text,
    fromArgs: true,
    networkFlag: stringArg(args, "network"),
    envNetwork: undefined,
    asOf: dateArg(cfg, args),
    timeoutMs: cfg.timeoutMs,
    failOn: cfg.failOn,
    rpc: cfg.rpc,
    intel: cfg.intel,
    snapshot: null,
    book: bookFrom(args["known_addresses"]),
    fetch: cfg.fetch,
  };
}

function argsObject(value: unknown): Record<string, unknown> {
  if (value === undefined || value === null) return {};
  if (!isRecord(value)) throw new CliError(EXIT.usage, "invalid_params", T.badArguments);
  return value;
}

function stringArg(args: Record<string, unknown>, key: string): string | undefined {
  const value = args[key];
  if (value === undefined) return undefined;
  if (typeof value !== "string") throw new CliError(EXIT.usage, "invalid_params", T.badParamType(key));
  return value;
}

function dateArg(cfg: ServerConfig, args: Record<string, unknown>): Date {
  const raw = stringArg(args, "as_of");
  if (raw === undefined) return cfg.now();
  const date = new Date(raw);
  if (!Number.isFinite(date.getTime()) || !/^\d{4}-\d{2}-\d{2}/.test(raw)) throw new CliError(EXIT.usage, "bad_as_of", T.badAsOf);
  return date;
}

/** Reuses the CLI's address-book parser so lookalike and seed rules cannot drift. */
function bookFrom(value: unknown): CheckBook | null {
  if (value === undefined) return null;
  if (!Array.isArray(value) || value.some((v) => typeof v !== "string")) {
    throw new CliError(EXIT.usage, "invalid_params", T.badKnownList);
  }
  const lines = value as string[];
  if (lines.length > MAX_KNOWN_ENTRIES) throw new CliError(EXIT.usage, "too_many", T.tooManyKnown(MAX_KNOWN_ENTRIES));
  const text = lines.join("\n");
  if (new TextEncoder().encode(text).byteLength > MAX_KNOWN_BYTES) {
    throw new CliError(EXIT.usage, "too_large", T.knownTooLarge(MAX_KNOWN_BYTES));
  }
  const parsed = parseBook(text);
  if (parsed.ok) return parsed;
  switch (parsed.error) {
    case "secret_key":
      throw new CliError(EXIT.usage, "secret_key", CLI_TEXT.secretKey, CLI_TEXT.secretKeyInArgs);
    case "bad_line":
      throw new CliError(EXIT.usage, "bad_address", T.badKnownAddress);
    case "too_many":
      throw new CliError(EXIT.usage, "too_many", T.tooManyKnown(parsed.max));
  }
}

/** A seed anywhere in the arguments stops the call before anything else looks at it. */
function rejectSecretSeeds(value: unknown): void {
  if (typeof value === "string") {
    if (containsSecretSeed(value) || containsSecretSeed(looseDecode(value))) {
      throw new CliError(EXIT.usage, "secret_key", CLI_TEXT.secretKey, CLI_TEXT.secretKeyInArgs);
    }
    return;
  }
  if (Array.isArray(value)) {
    for (const v of value) rejectSecretSeeds(v);
    return;
  }
  if (isRecord(value)) {
    for (const v of Object.values(value)) rejectSecretSeeds(v);
  }
}

function looseDecode(s: string): string {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

function textResult(text: string): ToolResult {
  return { content: [{ type: "text", text }] };
}

/** The same error document the CLI prints under `--json`, so agents see one shape. */
function errorResult(e: CliError): ToolResult {
  return {
    isError: true,
    content: [
      {
        type: "text",
        text: jsonify({ schema: "sorosentinel.cli.error/1", exitCode: e.exitCode, error: { code: e.code, message: e.message, note: e.note } }),
      },
    ],
  };
}
