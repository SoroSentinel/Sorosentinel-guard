/**
 * Everything the CLI needs from its environment. `bin.ts` supplies the real
 * process; tests supply a fake, so every empty and error state is testable
 * without a terminal, a file system or a network.
 */

export type ReadFailure = "not_found" | "is_directory" | "unreadable" | "too_large";

export type ReadResult = { ok: true; text: string; bytes: number } | { ok: false; reason: ReadFailure };
export type BytesResult = { ok: true; bytes: Uint8Array } | { ok: false; reason: ReadFailure };

/** One sandboxed process run: the scanner gets the WASM on stdin and prints one JSON document. */
export interface RunRequest {
  readonly command: string;
  readonly args: readonly string[];
  readonly stdin: Uint8Array;
  readonly timeoutMs: number;
}

export type RunOutcome =
  | { ok: true; status: number; stdout: string }
  | { ok: false; reason: "not_found" | "timeout" | "too_large" | "failed"; status: number | null; stderr: string };

export interface Io {
  readonly argv: readonly string[];
  readonly env: Readonly<Record<string, string | undefined>>;
  readonly stdinIsTTY: boolean;
  readonly stdoutIsTTY: boolean;
  readStdin(maxBytes: number): Promise<ReadResult>;
  readFile(path: string, maxBytes: number): ReadResult;
  /** Raw bytes, for hashing a scanner binary; text decoding would corrupt it. */
  readFileBytes?(path: string, maxBytes: number): BytesResult;
  /** Runs a process with no shell; absent in fakes that must not spawn anything. */
  run?(req: RunRequest): Promise<RunOutcome>;
  /** Writes a state file, creating its directory; false when it could not be written. */
  writeFile?(path: string, text: string): boolean;
  /** Registers a handler for SIGINT/SIGTERM so `watch` can flush and exit 0. */
  onStop?(handler: () => void): void;
  /** Real time by default; fakes resolve immediately so watch tests stay fast. Aborting ends the wait and releases its timer. */
  sleep?(ms: number, signal?: AbortSignal): Promise<void>;
  out(text: string): void;
  err(text: string): void;
  /** Only `main` reads the clock, to default `--as-of`; Guard itself never does. */
  now(): Date;
  readonly fetch: typeof fetch;
}

/** Largest input read from stdin or a file: comfortably above Guard's 256 KiB envelope cap. */
export const MAX_INPUT_BYTES = 1024 * 1024;
