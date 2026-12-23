/**
 * Endpoint checks done before any analysis, so a misconfiguration is reported
 * as such instead of surfacing later as a vague "partial".
 */

export type EndpointCheck = { ok: true; url: string; display: string } | { ok: false; reason: "invalid" | "insecure" };

const LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]"]);

/**
 * Rejects literal private, link-local, CGNAT, unspecified, and cloud-metadata
 * SSRF targets while still permitting explicit local loopback hosts.
 */
function isPrivateOrSsrfHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  if (lower === "metadata.google.internal" || lower === "metadata.goog") return true;

  // IPv6 literal in URL.hostname is bracketed, e.g. "[fe80::1]" or "[::ffff:10.0.0.1]".
  if (lower.startsWith("[") && lower.endsWith("]")) {
    const inner = lower.slice(1, -1);
    if (inner === "::" || inner === "0:0:0:0:0:0:0:0") return true;
    if (/^f[cd][0-9a-f]{2}:/.test(inner)) return true; // fc00::/7 unique local
    if (/^fe[89ab][0-9a-f]:/.test(inner)) return true; // fe80::/10 link-local
    if (inner.startsWith("::ffff:")) {
      const mapped = inner.slice("::ffff:".length);
      if (mapped.includes(".")) return isPrivateIpv4(mapped);
      // Node URL normalizes ::ffff:10.0.0.1 to ::ffff:a00:1 (two 16-bit hex groups)
      const hexParts = mapped.split(":");
      if (hexParts.length === 2) {
        const hi = Number.parseInt(hexParts[0] ?? "", 16);
        const lo = Number.parseInt(hexParts[1] ?? "", 16);
        if (!Number.isNaN(hi) && !Number.isNaN(lo)) {
          const ipv4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
          return isPrivateIpv4(ipv4);
        }
      }
    }
    return false;
  }

  return isPrivateIpv4(lower);
}

function isPrivateIpv4(host: string): boolean {
  const parts = host.split(".");
  if (parts.length !== 4) return false;
  const nums = parts.map((p) => (/^\d{1,3}$/.test(p) ? Number(p) : -1));
  if (nums.some((n) => n < 0 || n > 255)) return false;
  const [a = -1, b = -1] = nums;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8 RFC 1918
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC 1918
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC 1918
  return false;
}

/**
 * Same rule as Guard's transport: https, or http only to a loopback host.
 * Rejects private/link-local/metadata SSRF targets.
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
  if (isPrivateOrSsrfHost(u.hostname)) return { ok: false, reason: "invalid" };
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
