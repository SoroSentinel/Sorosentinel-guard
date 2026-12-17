/**
 * The little of JSON-RPC 2.0 and the MCP stdio binding that this server needs.
 * MCP frames stdio messages as newline-delimited JSON, so one line in is one
 * message and one line out is one reply.
 */

export type RequestId = string | number | null;

export function isId(value: unknown): value is RequestId {
  return value === null || typeof value === "string" || (typeof value === "number" && Number.isFinite(value));
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** A protocol-level failure: not a tool result, but a JSON-RPC error object. */
export class RpcError extends Error {
  readonly code: number;
  constructor(code: number, message: string) {
    super(message);
    this.code = code;
  }
}

export function response(id: RequestId, result: unknown): string {
  return JSON.stringify({ jsonrpc: "2.0", id, result });
}

export function errorResponse(id: RequestId, code: number, message: string): string {
  return JSON.stringify({ jsonrpc: "2.0", id, error: { code, message } });
}
