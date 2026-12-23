// Minimal declarations for the Node built-ins the CLI uses, instead of adding
// @types/node as a dependency (same approach as packages/core/types). Only
// src/bin.ts and the tests touch Node; everything else goes through `Io`.
declare module "node:fs" {
  export function readFileSync(path: string | URL): Uint8Array;
  export function readFileSync(path: string | URL, encoding: "utf8"): string;
  export function readdirSync(path: string | URL): string[];
  export function statSync(path: string): { isDirectory(): boolean; size: number };
  export function mkdirSync(path: string, options: { recursive: boolean }): string | undefined;
  export function writeFileSync(path: string, data: string, encoding: "utf8"): void;
}

declare module "node:crypto" {
  export function createHash(algorithm: "sha256"): {
    update(data: Uint8Array | string): { digest(encoding: "hex"): string };
  };
}

declare module "node:child_process" {
  interface ChildStream {
    on(event: "data", listener: (chunk: Uint8Array) => void): void;
  }
  export interface ChildProcess {
    readonly stdin: { on(event: "error", listener: (e: Error) => void): unknown; write(chunk: Uint8Array): boolean; end(): void };
    readonly stdout: ChildStream;
    readonly stderr: ChildStream;
    on(event: "error", listener: (err: { code?: string }) => void): void;
    on(event: "close", listener: (code: number | null) => void): void;
    kill(signal: string): void;
  }
  export function spawn(command: string, args: string[], options: { stdio: ["pipe", "pipe", "pipe"] }): ChildProcess;
}

declare module "node:util" {
  export interface ParseArgsOption {
    type: "string" | "boolean";
    short?: string;
    multiple?: boolean;
  }
  export function parseArgs(config: {
    args: string[];
    options: Record<string, ParseArgsOption>;
    allowPositionals: boolean;
    strict: boolean;
  }): {
    values: Record<string, string | boolean | Array<string | boolean> | undefined>;
    positionals: string[];
  };
}

interface NodeReadable extends AsyncIterable<Uint8Array | string> {
  readonly isTTY?: boolean;
  destroy(): void;
}

interface NodeWritable {
  readonly isTTY?: boolean;
  write(chunk: string): boolean;
  on(event: "error", listener: (err: { code?: string }) => void): void;
}

interface NodeProcessSignals {
  on(event: "SIGINT" | "SIGTERM", listener: () => void): void;
}

declare const process: {
  readonly argv: string[];
  readonly version: string;
  readonly env: Readonly<Record<string, string | undefined>>;
  readonly stdin: NodeReadable;
  readonly stdout: NodeWritable;
  readonly stderr: NodeWritable;
  on: NodeProcessSignals["on"];
  exitCode: number | undefined;
  exit(code: number): never;
};
