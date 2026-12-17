import type { FailOn } from "@sorosentinel/cli";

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
