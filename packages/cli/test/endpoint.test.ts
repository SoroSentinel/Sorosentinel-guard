import { describe, expect, it } from "vitest";

import { checkEndpoint, probeNetwork } from "../src/endpoint.ts";

function fakeFetch(impl: (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>): typeof fetch {
  return impl as unknown as typeof fetch;
}

describe("checkEndpoint security rules (#211)", () => {
  it("accepts https URLs and strips path/query/credentials from display", () => {
    const res = checkEndpoint("https://user:secret@rpc.example.test:8443/v1?api_key=leak");
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.display).toBe("https://rpc.example.test:8443");
      expect(res.display).not.toContain("secret");
      expect(res.display).not.toContain("leak");
    }
  });

  it.each([
    "http://localhost:8000",
    "http://127.0.0.1:8000/rpc",
    "http://[::1]:8000/",
  ])("permits explicit local loopback %s for testing", (url) => {
    const res = checkEndpoint(url);
    expect(res.ok).toBe(true);
  });

  it.each([
    "http://rpc.example.test",
    "http://1.1.1.1/rpc",
    "http://soroban-testnet.stellar.org",
  ])("rejects non-loopback http:// target %s as insecure", (url) => {
    expect(checkEndpoint(url)).toEqual({ ok: false, reason: "insecure" });
  });

  it.each([
    "file:///etc/passwd",
    "ftp://rpc.example.test/data",
    "javascript:alert(1)",
    "data:text/plain,hello",
    "not-a-url",
    "",
  ])("rejects non-http(s) scheme or malformed URL %j as invalid", (url) => {
    expect(checkEndpoint(url)).toEqual({ ok: false, reason: "invalid" });
  });

  it.each([
    "https://169.254.169.254/latest/meta-data/",
    "http://169.254.169.254/latest/meta-data/",
    "https://metadata.google.internal/computeMetadata/v1/",
    "https://10.0.0.1/rpc",
    "https://172.16.0.5/rpc",
    "https://192.168.1.10/rpc",
    "https://100.64.0.1/rpc",
    "https://0.0.0.0/rpc",
    "https://[fe80::1]/rpc",
    "https://[fc00::1]/rpc",
    "https://[fd12:3456::1]/rpc",
    "https://[::]/rpc",
    "https://[::ffff:169.254.169.254]/",
  ])("rejects private/link-local/metadata SSRF target %s", (url) => {
    expect(checkEndpoint(url)).toEqual({ ok: false, reason: "invalid" });
  });
});

describe("probeNetwork size caps, redirect blocking, and timeout (#211)", () => {
  it("returns passphrase on a valid getNetwork reply and sets redirect: error", async () => {
    let seenRedirect: RequestRedirect | undefined;
    const res = await probeNetwork(
      "https://rpc.example.test",
      fakeFetch(async (_url, init) => {
        seenRedirect = init?.redirect;
        return new Response(
          JSON.stringify({ jsonrpc: "2.0", id: 1, result: { passphrase: "Test SDF Network ; September 2015" } }),
          { status: 200 },
        );
      }),
      1_000,
    );
    expect(seenRedirect).toBe("error");
    expect(res).toEqual({ ok: true, passphrase: "Test SDF Network ; September 2015" });
  });

  it("caps oversized response bodies (> 64 KiB)", async () => {
    const oversized = JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      result: { passphrase: "Test SDF Network ; September 2015", pad: "x".repeat(70 * 1024) },
    });
    const res = await probeNetwork(
      "https://rpc.example.test",
      fakeFetch(async () => new Response(oversized, { status: 200 })),
      1_000,
    );
    expect(res).toEqual({ ok: false, reason: "unexpected reply" });
  });

  it("rejects non-2xx HTTP responses with status", async () => {
    const res = await probeNetwork(
      "https://rpc.example.test",
      fakeFetch(async () => new Response("Service Unavailable", { status: 503 })),
      1_000,
    );
    expect(res).toEqual({ ok: false, reason: "http error", httpStatus: 503 });
  });

  it("enforces request timeout and aborts the underlying fetch", async () => {
    let aborted = false;
    const res = await probeNetwork(
      "https://rpc.example.test",
      fakeFetch(
        (_url, init) =>
          new Promise<Response>((_resolve, reject) => {
            init?.signal?.addEventListener("abort", () => {
              aborted = true;
              reject(new Error("aborted"));
            });
          }),
      ),
      25,
    );
    expect(res).toEqual({ ok: false, reason: "timeout" });
    expect(aborted).toBe(true);
  });
});

