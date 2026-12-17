import { VERSION } from "@sorosentinel/cli";

import type { ServerConfig } from "./config.ts";
import { RpcError, errorResponse, isId, isRecord, response, type RequestId } from "./protocol.ts";
import { SERVER_NAME, T } from "./text.ts";
import { TOOLS, callTool } from "./tools.ts";

/**
 * A legacy (initialize-handshake) MCP server over newline-delimited JSON-RPC.
 * Modern revisions (2026-07-28 and later) carry the protocol version in
 * per-request `_meta` metadata and speak to dual-era servers; this server
 * implements the 2025-11-25-and-earlier handshake that legacy clients use.
 * Versioned 2026-12-03 against modelcontextprotocol.io/specification (versioning).
 */
const LEGACY_VERSIONS: readonly string[] = ["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"];
const PREFERRED_VERSION = "2025-11-25";

const NO_RESPONSE = Symbol("no response");

export interface McpServer {
  /** Handles one JSON-RPC message. Returns the reply line, or null for a notification. */
  handleLine(line: string): Promise<string | null>;
}

export function createServer(cfg: ServerConfig): McpServer {
  async function dispatch(method: string, params: unknown): Promise<unknown> {
    switch (method) {
      case "initialize":
        return initialize(params);
      case "notifications/initialized":
      case "notifications/cancelled":
        return NO_RESPONSE;
      case "ping":
        return {};
      case "tools/list":
        return { tools: TOOLS };
      case "tools/call": {
        if (!isRecord(params) || typeof params["name"] !== "string") throw new RpcError(-32602, "Invalid params");
        return callTool(cfg, params["name"], params["arguments"]);
      }
      default:
        throw new RpcError(-32601, "Method not found");
    }
  }

  function initialize(params: unknown): Record<string, unknown> {
    const requested = isRecord(params) && typeof params["protocolVersion"] === "string" ? params["protocolVersion"] : "";
    return {
      protocolVersion: LEGACY_VERSIONS.includes(requested) ? requested : PREFERRED_VERSION,
      capabilities: { tools: {} },
      serverInfo: { name: SERVER_NAME, version: VERSION },
      instructions: T.instructions,
    };
  }

  return {
    async handleLine(line: string): Promise<string | null> {
      let message: unknown;
      try {
        message = JSON.parse(line);
      } catch {
        return errorResponse(null, -32700, "Parse error");
      }
      if (!isRecord(message) || message["jsonrpc"] !== "2.0" || typeof message["method"] !== "string") {
        const id = isRecord(message) && isId(message["id"]) ? message["id"] : null;
        return errorResponse(id, -32600, "Invalid Request");
      }

      const hasId = Object.hasOwn(message, "id");
      const rawId = message["id"];
      if (hasId && !isId(rawId)) return errorResponse(null, -32600, "Invalid Request");
      const id: RequestId = hasId ? (rawId as RequestId) : null;

      try {
        const result = await dispatch(message["method"], message["params"]);
        if (result === NO_RESPONSE || !hasId) return null;
        return response(id, result);
      } catch (e) {
        if (!hasId) return null;
        // Only protocol errors carry a message; anything unexpected stays generic.
        return e instanceof RpcError ? errorResponse(id, e.code, e.message) : errorResponse(id, -32603, "Internal error");
      }
    },
  };
}
