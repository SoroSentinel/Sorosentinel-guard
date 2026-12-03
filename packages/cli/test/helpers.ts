import { readFileSync, readdirSync } from "node:fs";

import type { BytesResult, Io, ReadResult, RunOutcome, RunRequest } from "../src/io.ts";
import { main } from "../src/main.ts";

export interface Run {
  code: number;
  out: string;
  err: string;
  requests: string[];
}

export interface FakeOptions {
  stdin?: string | null;
  stdinIsTTY?: boolean;
  stdoutIsTTY?: boolean;
  env?: Record<string, string>;
  files?: Record<string, string | "DIR" | "EACCES">;
  filesBytes?: Record<string, Uint8Array | "EACCES">;
  fetch?: (url: string, body: string) => Promise<Response>;
  /** Fake scanner; without it, `contract` reports that this build cannot spawn. */
  run?: (req: RunRequest) => Promise<RunOutcome>;
  /** Fake state writer; without it, `watch` reports that this build cannot write. */
  writeFile?: (path: string, text: string) => boolean;
  /** Registers the stop handler so a test can end a watch loop. */
  onStop?: (handler: () => void) => void;
  /** Watch's poll sleep; immediate by default so tests do not wait. */
  sleep?: (ms: number) => Promise<void>;
  /** Sees every write as it happens, including output after `main` returns. */
  outSink?: (text: string) => void;
}

export const AS_OF = "2026-10-27T00:01:00Z";

/** Runs the CLI against a fake environment. The default fetch fails the test if anything is sent. */
export async function run(argv: string[], o: FakeOptions = {}): Promise<Run> {
  let out = "";
  let err = "";
  const requests: string[] = [];
  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const body = typeof init?.body === "string" ? init.body : "";
    requests.push(body);
    if (o.fetch === undefined) throw new Error(`unexpected network call to ${url}`);
    return o.fetch(url, body);
  }) as typeof fetch;
  const io: Io = {
    argv,
    env: o.env ?? {},
    stdinIsTTY: o.stdinIsTTY ?? (o.stdin === undefined || o.stdin === null),
    stdoutIsTTY: o.stdoutIsTTY ?? false,
    readStdin: async (max): Promise<ReadResult> => {
      const text = o.stdin ?? "";
      const bytes = new TextEncoder().encode(text).byteLength;
      return bytes > max ? { ok: false, reason: "too_large" } : { ok: true, text, bytes };
    },
    readFile: (path, max): ReadResult => {
      const f = o.files?.[path];
      if (f === undefined) return { ok: false, reason: "not_found" };
      if (f === "DIR") return { ok: false, reason: "is_directory" };
      if (f === "EACCES") return { ok: false, reason: "unreadable" };
      const bytes = new TextEncoder().encode(f).byteLength;
      return bytes > max ? { ok: false, reason: "too_large" } : { ok: true, text: f, bytes };
    },
    readFileBytes: (path, max): BytesResult => {
      const f = o.filesBytes?.[path];
      if (f === undefined) return { ok: false, reason: "not_found" };
      if (f === "EACCES") return { ok: false, reason: "unreadable" };
      return f.byteLength > max ? { ok: false, reason: "too_large" } : { ok: true, bytes: f };
    },
    ...(o.run === undefined ? {} : { run: o.run }),
    ...(o.writeFile === undefined ? {} : { writeFile: o.writeFile }),
    ...(o.onStop === undefined ? {} : { onStop: o.onStop }),
    sleep: o.sleep ?? (() => Promise.resolve()),
    out: (t) => {
      out += t;
      o.outSink?.(t);
    },
    err: (t) => {
      err += t;
    },
    now: () => new Date(AS_OF),
    fetch: fetchImpl,
  };
  const code = await main(io);
  return { code, out, err, requests };
}

export interface Fixture {
  name: string;
  path: string;
  xdr: string;
  network_passphrase: string;
}

const ROOT = new URL("../../../fixtures/", import.meta.url);

export function fixtures(dir: string): Fixture[] {
  const base = new URL(`${dir}/`, ROOT);
  return readdirSync(base)
    .filter((f) => f.endsWith(".json"))
    .sort()
    .map((f) => {
      const path = new URL(f, base);
      return { ...(JSON.parse(readFileSync(path, "utf8")) as Omit<Fixture, "path">), path: path.pathname };
    });
}

export function fixture(dir: string, name: string): Fixture {
  const f = fixtures(dir).find((x) => x.name === name);
  if (f === undefined) throw new Error(`no fixture ${dir}/${name}`);
  return f;
}

export function rpcReply(result: unknown): Promise<Response> {
  return Promise.resolve(new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result }), { status: 200 }));
}
