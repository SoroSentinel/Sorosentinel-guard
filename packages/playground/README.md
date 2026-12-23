# SoroSentinel Guard playground

**Live:** https://sorosentinel.github.io/Sorosentinel-guard/

One page where anyone can check a Stellar transaction without installing
anything. Paste a base64 envelope, a `web+stellar:tx` link or JSON with an
`xdr` field, or pick an example. The fourteen examples are the repository's own
test fixtures:

| Group | Examples |
|---|---|
| Everyday transactions | a plain XLM payment, closing an account, a `web+stellar` link |
| Transactions built to mislead | a signer change after 49 small payments, an operation that spends another account, a lookalike address against an address book, a hash(x) signer, no expiry, a payment with no memo, a fee bump whose fee another account pays, a network passphrase Intel does not cover |
| Input mistakes | a cut-off paste, a secret key (a fresh random one), an address where a transaction belongs |

It runs the same analysis as the CLI and the [extension](../extension/README.md)
by calling the extension's `inspect()`, and draws the result with the
extension's renderer.

## What it guarantees

| It never… | How |
|---|---|
| sends what you paste anywhere | The page's CSP is `connect-src 'none'`, so the browser blocks every request. `test/text.test.ts` also fails if the source calls `fetch`, `XMLHttpRequest`, `WebSocket` or `sendBeacon`. |
| shows a secret key | `classify()` refuses any valid `S…` seed before parsing; the key is not echoed and never goes into the share link. |
| turns data into markup | Results are rendered by the extension's `render.ts`, which writes every value with `textContent`. |
| says "safe" | Every string goes through Intel's blocklist and the "safe" lint, as the CLI and extension catalogs do. Without a snapshot the best status is `partial`, with counterparty checks listed under Not checked. |
| treats an empty result as a pass | Empty input, a cut-off paste, an address instead of an envelope and a secret key each get their own message. A test runs every example and checks that it shows a visible state. |

## Signed snapshot (opt-in)

The page has a **Use Intel's signed snapshot** checkbox, off by default. When it
is on, the page downloads Intel's signed snapshot once per check, verifies the
signature against a key pinned in the page, and only then uses it; a failed
download, a tampered file or a key mismatch leaves the result `partial` with a
banner, never a clean result.

After each check made with the toggle on, one line under the checkbox says which
of four states applies (`describeSnapshot` in `src/run.ts`; the text is in
`src/strings.ts`):

| State | When | What the line says |
|---|---|---|
| `off` | toggle off, or no usable pin | no snapshot is in use; counterparties were not looked up |
| `verified` | Guard accepted the signature and freshness | the entry count and the file's `generated_at` time |
| `stale` | validly signed but older than the maximum age | the snapshot was not used |
| `error` | download failed, verification failed, or the file was unreadable | the snapshot was not used, with the reason |

`verified` is reported only when Guard itself said so; anything the page cannot
read becomes `error`, never a quiet `off`.

The toggle stays disabled until `src/snapshot-config.ts` holds a pin. That
needs two things first: Intel publishing its snapshot signing key, and a copy of
the snapshot on a host that sends `Access-Control-Allow-Origin` (GitHub release
assets, the CLI's default source, do not; a GitHub Pages copy can). Setting the
config also requires widening the CSP's `connect-src` to exactly that one
origin — `test/text.test.ts` enforces that the CSP and the config agree and
allow nothing else. Until then `connect-src 'none'` stands.

## Share links

After a check, the address bar holds `#tx=<envelope>&network=<choice>`, and
opening that link repeats the check. Browsers never send the part after `#` to
a server. Only an envelope or a SEP-7 link is written there; any other input
clears it. A wallet or dApp can link users straight to a check the same way.

## Check in SoroSentinel links

Any wallet, dApp, explorer or bug report can link straight to a check:

```text
https://sorosentinel.github.io/Sorosentinel-guard/#tx=<URL-encoded envelope or web+stellar:tx link>&network=<public|testnet|futurenet|standalone>
```

`network` is optional; without it the page uses the input's own passphrase,
then public. Build the URL with `sorosentinel link` from a terminal; it refuses anything the
page would refuse. In code, put only an envelope or a SEP-7 link in `tx` and
build the fragment with `URLSearchParams`. (`checkUrl()` in
`packages/cli/src/link.ts` does this inside the workspace, but the npm package
ships only the command-line tools, so it can't be imported from `sorosentinel`
yet.) A badge to put next to the link:

```markdown
[![Check in SoroSentinel](https://raw.githubusercontent.com/SoroSentinel/Sorosentinel-guard/main/media/check-in-sorosentinel.svg)](https://sorosentinel.github.io/Sorosentinel-guard/#tx=…)
```

```html
<a href="https://sorosentinel.github.io/Sorosentinel-guard/#tx=…"><img src="https://raw.githubusercontent.com/SoroSentinel/Sorosentinel-guard/main/media/check-in-sorosentinel.svg" alt="Check in SoroSentinel" width="186" height="20"></a>
```

## Build and test

```bash
make playground                   # bundles into packages/playground/dist
pnpm --filter @sorosentinel/guard-playground test
python3 packages/playground/scripts/browser-check.py packages/playground/dist /tmp/shots   # optional, needs Playwright
python3 packages/playground/scripts/record-demo.py packages/playground/dist                # re-record media/playground-demo.mp4 + poster
```

`browser-check.py` serves `dist/`, clicks every example in light mode, dark mode
and at a 390 px phone width, and fails on any console error or any request
beyond the page's own files.

`.github/workflows/playground-pages.yml` builds the page on every push to
`main` and publishes `dist/` to GitHub Pages. A maintainer has to set Settings →
Pages → Source to "GitHub Actions" once; until then the deploy step fails.
