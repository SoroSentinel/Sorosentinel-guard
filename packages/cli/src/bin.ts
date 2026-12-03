#!/usr/bin/env node
// Entry point: binds `main` to the real process. All logic lives in main.ts.
import { readFileSync, statSync } from "node:fs";

import type { Io, ReadResult } from "./io.ts";
import { main } from "./main.ts";

// `sorosentinel check ... | head` closes the pipe early; that is not an error.
process.stdout.on("error", (e) => {
  if (e.code === "EPIPE") process.exit(0);
});

async function readStdin(maxBytes: number): Promise<ReadResult> {
  const chunks: Uint8Array[] = [];
  let bytes = 0;
  const encoder = new TextEncoder();
  for await (const chunk of process.stdin) {
    const b = typeof chunk === "string" ? encoder.encode(chunk) : chunk;
    bytes += b.byteLength;
    if (bytes > maxBytes) {
      process.stdin.destroy();
      return { ok: false, reason: "too_large" };
    }
    chunks.push(b);
  }
  const all = new Uint8Array(bytes);
  let at = 0;
  for (const c of chunks) {
    all.set(c, at);
    at += c.byteLength;
  }
  return { ok: true, text: new TextDecoder().decode(all), bytes };
}

function readFile(path: string, maxBytes: number): ReadResult {
  try {
    const st = statSync(path);
    if (st.isDirectory()) return { ok: false, reason: "is_directory" };
    if (st.size > maxBytes) return { ok: false, reason: "too_large" };
    const data = readFileSync(path);
    if (data.byteLength > maxBytes) return { ok: false, reason: "too_large" };
    return { ok: true, text: new TextDecoder().decode(data), bytes: data.byteLength };
  } catch (e) {
    const code = (e as { code?: string }).code;
    return { ok: false, reason: code === "ENOENT" || code === "ENOTDIR" ? "not_found" : "unreadable" };
  }
}

const io: Io = {
  argv: process.argv.slice(2),
  env: process.env,
  stdinIsTTY: process.stdin.isTTY === true,
  stdoutIsTTY: process.stdout.isTTY === true,
  readStdin,
  readFile,
  out: (t) => void process.stdout.write(t),
  err: (t) => void process.stderr.write(t),
  now: () => new Date(),
  fetch: globalThis.fetch.bind(globalThis),
};

process.exitCode = await main(io);
