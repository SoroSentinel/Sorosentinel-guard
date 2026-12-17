/**
 * Builds the publishable `sorosentinel` npm package into packages/cli/dist.
 *
 * Why a build step: Node does not strip types from files under node_modules,
 * and the workspace packages export TypeScript source. The build bundles the
 * CLI, the MCP server and guard-core into plain ESM. `@stellar/stellar-sdk`
 * stays an ordinary pinned dependency, so `npm audit` and lockfiles see it.
 *
 * The output is checked here, not assumed: every entry starts with a Node
 * shebang, no `.ts` or workspace import survives, no `eval`/`new Function`,
 * and the CLI's VERSION constant equals the package version.
 *
 * Publish with: npm publish packages/cli/dist --access public
 */
import { chmod, cp, mkdir, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "rolldown";

const here = dirname(fileURLToPath(import.meta.url));
const pkgRoot = resolve(here, "..");
const repoRoot = resolve(pkgRoot, "../..");
const dist = join(pkgRoot, "dist");

const cliPkg = JSON.parse(await readFile(join(pkgRoot, "package.json"), "utf8"));
const SDK = "@stellar/stellar-sdk";
const sdkVersion = cliPkg.dependencies[SDK];

const fail = (msg) => {
  console.error(`build: ${msg}`);
  process.exit(1);
};

if (!/^\d+\.\d+\.\d+$/.test(sdkVersion)) fail(`${SDK} must be pinned exactly, got ${sdkVersion}`);

const checkSrc = await readFile(join(pkgRoot, "src/check.ts"), "utf8");
const versionMatch = checkSrc.match(/export const VERSION = "([^"]+)"/);
if (versionMatch?.[1] !== cliPkg.version) {
  fail(`VERSION in src/check.ts (${versionMatch?.[1]}) differs from package.json (${cliPkg.version})`);
}

await rm(dist, { recursive: true, force: true });
await mkdir(dist, { recursive: true });

const BINS = {
  sorosentinel: join(pkgRoot, "src/bin.ts"),
  "sorosentinel-mcp": resolve(pkgRoot, "../mcp/src/bin.ts"),
};

await build({
  input: BINS,
  platform: "node",
  external: (id) => id.startsWith("node:") || id === SDK || id.startsWith(`${SDK}/`),
  output: {
    dir: join(dist, "bin"),
    format: "esm",
    entryFileNames: "[name].js",
    chunkFileNames: "[name]-[hash].js",
    sourcemap: false,
    minify: false,
  },
});

// Checks over every emitted file.
const files = await readdir(join(dist, "bin"));
for (const name of files) {
  const path = join(dist, "bin", name);
  const code = await readFile(path, "utf8");
  if (/from\s+["'][^"']+\.ts["']|import\(["'][^"']+\.ts["']\)/.test(code)) fail(`${name} still imports a .ts file`);
  if (/["']@sorosentinel\//.test(code)) fail(`${name} still imports a workspace package`);
  if (/\beval\s*\(|new\s+Function\s*\(/.test(code)) fail(`${name} contains eval or new Function`);
  const external = [...code.matchAll(/(?:from|import)\s*\(?\s*["']([^"'.][^"']*)["']/g)].map((m) => m[1]);
  for (const id of external) {
    if (!id.startsWith("node:") && id !== SDK && !id.startsWith(`${SDK}/`)) fail(`${name} imports ${id}, which is not a declared dependency`);
  }
}
for (const bin of Object.keys(BINS)) {
  const path = join(dist, "bin", `${bin}.js`);
  const code = await readFile(path, "utf8");
  if (!code.startsWith("#!/usr/bin/env node\n")) fail(`bin/${bin}.js does not start with a node shebang`);
  await chmod(path, 0o755);
}

const manifest = {
  name: "sorosentinel",
  version: cliPkg.version,
  description: "Check a Stellar transaction before you sign it: effects, findings and what was not checked. Also audits accounts, scans contracts and watches for changes.",
  license: "Apache-2.0",
  type: "module",
  bin: Object.fromEntries(Object.keys(BINS).map((b) => [b, `bin/${b}.js`])),
  files: ["bin", "README.md", "LICENSE"],
  engines: { node: ">=22.12.0" },
  dependencies: { [SDK]: sdkVersion },
  repository: { type: "git", url: "git+https://github.com/SoroSentinel/Sorosentinel-guard.git", directory: "packages/cli" },
  homepage: "https://github.com/SoroSentinel/Sorosentinel-guard/tree/main/packages/cli#readme",
  bugs: "https://github.com/SoroSentinel/Sorosentinel-guard/issues",
  keywords: ["stellar", "soroban", "transaction", "security", "cli", "mcp"],
};
await writeFile(join(dist, "package.json"), `${JSON.stringify(manifest, null, 2)}\n`);
await cp(join(pkgRoot, "README.md"), join(dist, "README.md"));
await cp(join(repoRoot, "LICENSE"), join(dist, "LICENSE"));

console.log(`build: dist/ ready (sorosentinel@${cliPkg.version}; ${files.length} file(s) in bin/)`);
