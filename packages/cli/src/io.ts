/**
 * Everything the CLI needs from its environment. `bin.ts` supplies the real
 * process; tests supply a fake, so every empty and error state is testable
 * without a terminal, a file system or a network.
 */

export type ReadFailure = "not_found" | "is_directory" | "unreadable" | "too_large";

export type ReadResult = { ok: true; text: string; bytes: number } | { ok: false; reason: ReadFailure };

export interface Io {
  readonly argv: readonly string[];
  readonly env: Readonly<Record<string, string | undefined>>;
  readonly stdinIsTTY: boolean;
  readonly stdoutIsTTY: boolean;
  readStdin(maxBytes: number): Promise<ReadResult>;
  readFile(path: string, maxBytes: number): ReadResult;
  out(text: string): void;
  err(text: string): void;
  /** Only `main` reads the clock, to default `--as-of`; Guard itself never does. */
  now(): Date;
  readonly fetch: typeof fetch;
}

/** Largest input read from stdin or a file: comfortably above Guard's 256 KiB envelope cap. */
export const MAX_INPUT_BYTES = 1024 * 1024;
