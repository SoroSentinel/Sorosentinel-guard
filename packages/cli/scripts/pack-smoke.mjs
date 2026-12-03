/**
 * Installs the packed `sorosentinel` tarball into an empty directory, as a user
 * would with `npm install -g` or `npx`, and runs the installed binaries.
 * Needs the network once, to fetch the pinned @stellar/stellar-sdk.
 *
 * Run after scripts/build.mjs: node scripts/pack-smoke.mjs
 */
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const pkgRoot = resolve(here, "..");
const repoRoot = resolve(pkgRoot, "../..");
const dist = join(pkgRoot, "dist");

let failures = 0;
const expect = (ok, what) => {
  console.log(`${ok ? "ok  " : "FAIL"} ${what}`);
  if (!ok) failures++;
};

const work = await mkdtemp(join(tmpdir(), "sorosentinel-smoke-"));
try {
  const packed = JSON.parse(execFileSync("npm", ["pack", dist, "--json", "--pack-destination", work], { encoding: "utf8" }));
  const files = packed[0].files.map((f) => f.path).sort();
  expect(files.includes("bin/sorosentinel.js") && files.includes("bin/sorosentinel-mcp.js"), `tarball has both bins (${files.length} files)`);
  expect(!files.some((f) => f.endsWith(".ts") || f.startsWith("src/") || f.startsWith("test/")), "tarball has no TypeScript source or tests");

  await writeFile(join(work, "package.json"), JSON.stringify({ name: "smoke", private: true }));
  execFileSync("npm", ["install", "--no-audit", "--no-fund", "--ignore-scripts", join(work, packed[0].filename)], { cwd: work, stdio: "inherit" });

  const bin = (name) => join(work, "node_modules", ".bin", name);
  const run = (name, args, input) => spawnSync(bin(name), args, { input, encoding: "utf8", env: { ...process.env, SOROSENTINEL_KNOWN: "", SOROSENTINEL_NETWORK: "" } });

  const v = run("sorosentinel", ["--version"]);
  expect(v.status === 0 && v.stdout.trim() === `sorosentinel ${packed[0].version}`, `--version prints ${v.stdout.trim()}`);

  const codes = run("sorosentinel", ["codes"]);
  expect(codes.status === 0 && codes.stdout.includes("G-SIGNER-ADDED"), "codes lists finding codes");

  const fixture = JSON.parse(await readFile(join(repoRoot, "fixtures/tx/benign/payment_native.json"), "utf8"));
  const check = run("sorosentinel", ["check", "--json"], fixture.xdr);
  const doc = check.stdout ? JSON.parse(check.stdout) : {};
  expect(check.status === 3 && doc.schema === "sorosentinel.cli.check/1", `check on a payment is partial offline (exit ${check.status})`);
  expect(!/\bsafe\b/i.test(run("sorosentinel", ["check"], fixture.xdr).stdout), "check output never says safe");

  // A fresh random seed, generated with the installed SDK; never used for anything.
  const seed = execFileSync(process.execPath, ["--input-type=module", "-e", `import { Keypair } from "@stellar/stellar-sdk"; process.stdout.write(Keypair.random().secret());`], { cwd: work, encoding: "utf8" });
  const secret = run("sorosentinel", ["check"], seed);
  expect(secret.status === 2 && !(secret.stdout + secret.stderr).includes(seed), "a secret key is refused and never echoed");

  const empty = run("sorosentinel", ["check"], "");
  expect(empty.status === 2, "empty input is a usage error");

  const init = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "smoke", version: "0" } } });
  const list = JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" });
  const mcp = run("sorosentinel-mcp", [], `${init}\n${list}\n`);
  const replies = mcp.stdout.trim().split("\n").filter(Boolean).map((l) => JSON.parse(l));
  const tools = replies.find((r) => r.id === 2)?.result?.tools?.map((t) => t.name) ?? [];
  expect(tools.includes("check_transaction"), `sorosentinel-mcp answers tools/list (${tools.join(", ")})`);
} finally {
  await rm(work, { recursive: true, force: true });
}

if (failures > 0) {
  console.error(`pack-smoke: ${failures} check(s) failed`);
  process.exit(1);
}
console.log("pack-smoke: installed package works");
