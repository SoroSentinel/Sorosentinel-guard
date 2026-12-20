// Minimal declarations for the Node built-ins the extension's tests use,
// following packages/cli/types/node.d.ts: no @types/node dependency just for
// fixtures. Nothing in src/ imports a Node built-in, so the bundle stays
// browser-only.

declare module "node:fs" {
  export function readFileSync(path: string | URL, encoding: "utf8"): string;
  export function readdirSync(path: string | URL, options: { recursive: true }): string[];
  export function readdirSync(path: string | URL): string[];
}

declare module "node:crypto" {
  export function createHash(algorithm: "sha256"): {
    update(data: string): { digest(encoding: "hex"): string };
  };
}

declare module "node:child_process" {
  export function spawnSync(
    command: string,
    args: readonly string[],
    options: { cwd: string; encoding: "utf8" },
  ): { status: number | null; stdout: string; stderr: string };
}

declare module "node:url" {
  export function fileURLToPath(url: string | URL): string;
}

declare const process: { readonly execPath: string };
