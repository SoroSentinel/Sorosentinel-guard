# SoroSentinel Guard playground

**Live:** https://sorosentinel.github.io/Sorosentinel-guard/

A single page where anyone can check a Stellar transaction without installing
anything. Paste a base64 envelope, a `web+stellar:tx` link or JSON with an
`xdr` field, or pick one of the examples, which are the repository's own test
fixtures.

## What it guarantees

| It never… | How |
|---|---|
| sends what you paste anywhere | The page's CSP is `connect-src 'none'`, so the browser blocks every request. `test/text.test.ts` also fails if the source calls `fetch`, `XMLHttpRequest`, `WebSocket` or `sendBeacon`. |
| shows a secret key | `classify()` refuses any valid `S…` seed before parsing; the key is not echoed and never goes into the share link. |
| turns data into markup | Results are rendered by the extension's `render.ts`, which writes every value with `textContent`. |
| says "safe" | Every string goes through Intel's blocklist and the "safe" lint, like the CLI and extension catalogs. Offline, the best status is `partial`, with counterparty checks listed under Not checked. |
| reports an empty page as a pass | Empty input, a cut-off paste, an address instead of an envelope and a secret key each have their own message; a test runs every example and asserts a visible state. |

## Share links

After a check, the address bar holds `#tx=<envelope>&network=<choice>`. The
part after `#` is never sent to a server. Only an envelope or SEP-7 link goes
in; anything else clears the fragment.

## Build and test

```bash
make playground                   # bundles into packages/playground/dist
pnpm --filter @sorosentinel/guard-playground test
python3 packages/playground/scripts/browser-check.py packages/playground/dist /tmp/shots   # optional, needs Playwright
```

Deployment: `.github/workflows/playground-pages.yml` builds on every push to
`main` and publishes `dist/` to GitHub Pages. Pages must be set to "GitHub
Actions" once under Settings → Pages.
