/**
 * Bundles the two extension entry points and copies the static files.
 *
 * Why a build step at all: an MV3 page cannot load TypeScript or bare workspace
 * imports. `rolldown` was already in the lockfile (pinned 1.2.13, via Vite), so
 * the build adds no downloaded dependency. The output is checked here, not
 * assumed: no `eval`, no `new Function`, no `node:` imports, no remote script
 * URLs, and the manifest's name/description must equal the strings module's.
 */
import { cp, mkdir, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "rolldown";

const here = dirname(fileURLToPath(import.meta.url));
const pkgRoot = resolve(here, "..");
const src = join(pkgRoot, "src");
const staticDir = join(pkgRoot, "static");
const dist = join(pkgRoot, "dist");

const STATIC_FILES = ["manifest.json", "popup.html", "popup.css"];

await rm(dist, { recursive: true, force: true });
await mkdir(dist, { recursive: true });

// One build per entry point: no shared chunk, so the service worker does not
// parse the Stellar SDK the popup needs (and each file stays self-contained).
for (const name of ["background", "popup"]) {
  await build({
    input: join(src, "browser", `${name}.ts`),
    platform: "browser",
    output: {
      dir: dist,
      format: "esm",
      entryFileNames: `${name}.js`,
      sourcemap: false,
      minify: false,
    },
  });
}

for (const name of STATIC_FILES) {
  await cp(join(staticDir, name), join(dist, name));
}

// Optional icons, if they are ever added.
try {
  await cp(join(staticDir, "icons"), join(dist, "icons"), { recursive: true });
} catch {
  // No icons yet.
}

const manifest = JSON.parse(await readFile(join(dist, "manifest.json"), "utf8"));
const problems = [];
if (manifest.manifest_version !== 3) problems.push("manifest_version must be 3");
if (manifest.background?.type !== "module") problems.push("background must be an ES module");
if (!manifest.content_security_policy?.extension_pages?.includes("script-src 'self'")) {
  problems.push("extension_pages CSP must restrict script-src to 'self'");
}
if (JSON.stringify(manifest).includes("eval")) problems.push("manifest mentions eval");

// The manifest is read before any script runs, so its text is duplicated there.
// Keep it equal to the strings module instead of trusting a hand copy.
const stringsSource = await readFile(join(src, "strings.ts"), "utf8");
for (const field of ["name", "description"]) {
  const escaped = manifest[field].replaceAll(/[.*+?^${}()|[\]\\]/g, "\\$&");
  if (!new RegExp(`"${escaped}"`).test(stringsSource)) {
    problems.push(`manifest ${field} is not present verbatim in src/strings.ts`);
  }
}

const entries = await readdir(dist);
for (const entry of entries.filter((name) => name.endsWith(".js"))) {
  const text = await readFile(join(dist, entry), "utf8");
  if (/\beval\s*\(/.test(text)) problems.push(`${entry} contains eval(`);
  if (/new\s+Function\s*\(/.test(text)) problems.push(`${entry} contains new Function(`);
  if (/from\s*["']node:/.test(text) || /require\(\s*["']node:/.test(text)) problems.push(`${entry} imports a node: module`);
  // Remote code would need one of these; a plain URL in a string (docs links in the SDK) is not one.
  if (/importScripts\s*\(/.test(text)) problems.push(`${entry} calls importScripts(`);
  if (/import\s*\(\s*["'`]https?:/i.test(text)) problems.push(`${entry} imports a remote module`);
  if (/<script[^>]+src=["']https?:/i.test(text)) problems.push(`${entry} injects a remote script tag`);
  if (/\.src\s*=\s*["'`]https?:/i.test(text)) problems.push(`${entry} sets a remote script src`);
}

if (problems.length > 0) {
  for (const problem of problems) console.error(`build: ${problem}`);
  process.exit(1);
}

await writeFile(join(dist, "BUILD.txt"), "Built by packages/extension/scripts/build.mjs. Generated; do not edit.\n");
console.log(`extension: built ${entries.length} files into packages/extension/dist`);
