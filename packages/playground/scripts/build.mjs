/**
 * Builds the playground into packages/playground/dist: one ESM bundle plus the
 * static page. The output is checked, not assumed: no eval or new Function, no
 * remote module, script or stylesheet, a bundle under 3 MiB, and the page keeps
 * its CSP with connect-src 'none', so the browser itself blocks any request.
 */
import { cp, mkdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "rolldown";

const here = dirname(fileURLToPath(import.meta.url));
const pkgRoot = resolve(here, "..");
const dist = join(pkgRoot, "dist");
const MAX_BUNDLE_BYTES = 3 * 1024 * 1024;

const fail = (msg) => {
  console.error(`playground: ${msg}`);
  process.exit(1);
};

await rm(dist, { recursive: true, force: true });
await mkdir(dist, { recursive: true });

await build({
  input: join(pkgRoot, "src/page.ts"),
  platform: "browser",
  output: { dir: dist, format: "esm", entryFileNames: "playground.js", sourcemap: false, minify: true },
});

for (const name of ["index.html", "style.css"]) await cp(join(pkgRoot, "static", name), join(dist, name));
// GitHub Pages: serve files as-is, no Jekyll processing.
await cp(join(pkgRoot, "static/index.html"), join(dist, "404.html"));
await writeFile(join(dist, ".nojekyll"), "");

const bundle = await readFile(join(dist, "playground.js"), "utf8");
const size = (await stat(join(dist, "playground.js"))).size;
if (size > MAX_BUNDLE_BYTES) fail(`bundle is ${size} bytes, over ${MAX_BUNDLE_BYTES}`);
if (/\beval\s*\(|new\s+Function\s*\(/.test(bundle)) fail("bundle contains eval or new Function");
if (/import\s*\(\s*["']https?:/.test(bundle) || /from\s*["']https?:/.test(bundle)) fail("bundle imports a remote module");

const html = await readFile(join(dist, "index.html"), "utf8");
if (!html.includes("connect-src 'none'")) fail("index.html lost its connect-src 'none' CSP");
if (/<(script|link)[^>]+(src|href)=["']https?:/i.test(html)) fail("index.html loads a remote script or stylesheet");

console.log(`playground: built dist/ (${Math.round(size / 1024)} KiB bundle)`);
