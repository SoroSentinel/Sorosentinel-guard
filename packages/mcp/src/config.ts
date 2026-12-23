import { checkEndpoint, type FailOn } from "@sorosentinel/cli";

import { T } from "./text.ts";

export interface EndpointConfig {
  /** Normalized URL sent requests. */
  url: string;
  /** Origin only, safe to show. */
  display: string;
}

/**
 * What the server was started with. Endpoints are opt-in at startup, so a tool
 * call never reaches the network unless the operator passed `--rpc`/`--intel`.
 */
export interface ServerConfig {
  rpc: EndpointConfig | null;
  intel: EndpointConfig | null;
  timeoutMs: number;
  failOn: FailOn;
  now: () => Date;
  fetch: typeof fetch;
}

/** The two optional endpoint flags accepted at startup. */
export type EndpointFlag = "--rpc" | "--intel";

/**
 * Validates one optional endpoint flag. Remote endpoints must use HTTPS; HTTP
 * is allowed only for loopback, matching the CLI transport. A missing or blank
 * flag means offline for that endpoint.
 */
export function parseEndpoint(flag: EndpointFlag, raw: string | undefined): EndpointConfig | null {
  if (raw === undefined || raw.trim() === "") return null;
  const checked = checkEndpoint(raw.trim());
  if (!checked.ok) throw new Error(flag === "--rpc" ? T.badRpc : T.badIntel);
  return { url: checked.url, display: checked.display };
}

/** Resolves both endpoint flags together, failing loudly on any invalid one. */
export function resolveEndpoints(options: { rpc?: string | undefined; intel?: string | undefined }): {
  rpc: EndpointConfig | null;
  intel: EndpointConfig | null;
} {
  return {
    rpc: parseEndpoint("--rpc", options.rpc),
    intel: parseEndpoint("--intel", options.intel),
  };
}
