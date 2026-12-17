/**
 * Endpoint checks done before any analysis, so a misconfiguration is reported
 * as such instead of surfacing later as a vague "partial".
 */

export type EndpointCheck = { ok: true; url: string; display: string } | { ok: false; reason: "invalid" | "insecure" };

const LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]"]);

/**
 * Same rule as Guard's transport: https, or http only to a loopback host.
 * `display` is the origin only, so credentials or tokens in a path or query
 * never reach the output.
 */
export function checkEndpoint(raw: string): EndpointCheck {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return { ok: false, reason: "invalid" };
  }
  if (u.hostname === "") return { ok: false, reason: "invalid" };
  if (u.protocol === "https:" || (u.protocol === "http:" && LOOPBACK.has(u.hostname))) {
    return { ok: true, url: u.toString(), display: `${u.protocol}//${u.host}` };
  }
  return { ok: false, reason: u.protocol === "http:" ? "insecure" : "invalid" };
}

export type NetworkProbe =
  | { ok: true; passphrase: string }
  | { ok: false; reason: "timeout" | "network error" | "http error" | "unexpected reply"; httpStatus?: number };

const MAX_REPLY_BYTES = 64 * 1024;

/**
 * Asks the RPC endpoint which network it serves (`getNetwork`), so the CLI can
 * refuse to simulate a public transaction on a testnet node. Sends nothing
 * about the transaction.
 */
export async function probeNetwork(url: string, fetchImpl: typeof fetch, timeoutMs: number): Promise<NetworkProbe> {
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<NetworkProbe>((resolve) => {
    timer = setTimeout(() => {
      controller.abort();
      resolve({ ok: false, reason: "timeout" });
    }, timeoutMs);
  });
  const exchange = (async (): Promise<NetworkProbe> => {
    let res: Response;
    try {
      res = await fetchImpl(url, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getNetwork" }),
        signal: controller.signal,
        redirect: "error",
      });
    } catch {
      return { ok: false, reason: "network error" };
    }
    if (!res.ok) return { ok: false, reason: "http error", httpStatus: res.status };
    let text: string;
    try {
      text = await res.text();
    } catch {
      return { ok: false, reason: "network error" };
    }
    if (text.length > MAX_REPLY_BYTES) return { ok: false, reason: "unexpected reply" };
    try {
      const body: unknown = JSON.parse(text);
      const result = typeof body === "object" && body !== null ? (body as Record<string, unknown>)["result"] : undefined;
      const passphrase = typeof result === "object" && result !== null ? (result as Record<string, unknown>)["passphrase"] : undefined;
      return typeof passphrase === "string" && passphrase.length > 0 && passphrase.length <= 256
        ? { ok: true, passphrase }
        : { ok: false, reason: "unexpected reply" };
    } catch {
      return { ok: false, reason: "unexpected reply" };
    }
  })();
  try {
    return await Promise.race([exchange, deadline]);
  } finally {
    clearTimeout(timer);
  }
}
