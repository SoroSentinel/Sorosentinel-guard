#!/usr/bin/env node
// Entry point: binds `main` to the real process. All logic lives in main.ts.
import { mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { spawn } from "node:child_process";

import type { BytesResult, Io, ReadResult, RunOutcome, RunRequest } from "./io.ts";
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

function readFileBytes(path: string, maxBytes: number): BytesResult {
  try {
    const st = statSync(path);
    if (st.isDirectory()) return { ok: false, reason: "is_directory" };
    if (st.size > maxBytes) return { ok: false, reason: "too_large" };
    const data = readFileSync(path);
    if (data.byteLength > maxBytes) return { ok: false, reason: "too_large" };
    return { ok: true, bytes: data };
  } catch (e) {
    const code = (e as { code?: string }).code;
    return { ok: false, reason: code === "ENOENT" || code === "ENOTDIR" ? "not_found" : "unreadable" };
  }
}

const MAX_STDOUT_BYTES = 4 * 1024 * 1024;
const MAX_STDERR_BYTES = 64 * 1024;

/** No shell, capped output, and a kill on timeout: the scanner is hostile-input code too. */
function run(req: RunRequest): Promise<RunOutcome> {
  return new Promise((resolve) => {
    const child = spawn(req.command, [...req.args], { stdio: ["pipe", "pipe", "pipe"] });
    const outChunks: Uint8Array[] = [];
    let outBytes = 0;
    const errChunks: Uint8Array[] = [];
    let errBytes = 0;
    let settled = false;
    const finish = (outcome: RunOutcome) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(outcome);
    };
    const concat = (chunks: Uint8Array[], bytes: number): Uint8Array => {
      const all = new Uint8Array(bytes);
      let at = 0;
      for (const c of chunks) {
        all.set(c, at);
        at += c.byteLength;
      }
      return all;
    };
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      finish({ ok: false, reason: "timeout", status: null, stderr: "" });
    }, req.timeoutMs);
    child.on("error", (e) => finish({ ok: false, reason: e.code === "ENOENT" ? "not_found" : "failed", status: null, stderr: "" }));
    child.stdout.on("data", (chunk) => {
      if (outBytes + chunk.byteLength > MAX_STDOUT_BYTES) {
        child.kill("SIGKILL");
        finish({ ok: false, reason: "too_large", status: null, stderr: "" });
        return;
      }
      outChunks.push(chunk);
      outBytes += chunk.byteLength;
    });
    child.stderr.on("data", (chunk) => {
      if (errBytes < MAX_STDERR_BYTES) {
        errChunks.push(chunk);
        errBytes += chunk.byteLength;
      }
    });
    child.on("close", (status) => {
      if (status === 0) finish({ ok: true, status: 0, stdout: new TextDecoder().decode(concat(outChunks, outBytes)) });
      else finish({ ok: false, reason: "failed", status, stderr: new TextDecoder().decode(concat(errChunks, Math.min(errBytes, MAX_STDERR_BYTES))) });
    });
    // A child may exit or close stdin before reading it all; its exit status is
    // the result, so an unhandled EPIPE must not end this process.
    child.stdin.on("error", () => undefined);
    child.stdin.write(req.stdin);
    child.stdin.end();
  });
}

/** Creates the parent directory so `watch --state` works on a first run. */
function writeFile(path: string, text: string): boolean {
  try {
    const slash = path.lastIndexOf("/");
    if (slash > 0) mkdirSync(path.slice(0, slash), { recursive: true });
    writeFileSync(path, text, "utf8");
    return true;
  } catch {
    return false;
  }
}

const io: Io = {
  argv: process.argv.slice(2),
  env: process.env,
  stdinIsTTY: process.stdin.isTTY === true,
  stdoutIsTTY: process.stdout.isTTY === true,
  readStdin,
  readFile,
  readFileBytes,
  run,
  writeFile,
  onStop: (handler) => {
    process.on("SIGINT", handler);
    process.on("SIGTERM", handler);
  },
  sleep: (ms, signal) =>
    new Promise((resolve) => {
      const done = (): void => {
        clearTimeout(timer);
        signal?.removeEventListener("abort", done);
        resolve();
      };
      // A pending timer would keep the process alive after `watch` was stopped.
      const timer = setTimeout(done, ms);
      signal?.addEventListener("abort", done);
    }),
  out: (t) => void process.stdout.write(t),
  err: (t) => void process.stderr.write(t),
  now: () => new Date(),
  fetch: globalThis.fetch.bind(globalThis),
};

process.exitCode = await main(io);
