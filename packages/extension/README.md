# SoroSentinel Guard extension

A Manifest V3 companion for the SoroSentinel Guard SDK. You paste a
transaction, a `web+stellar:tx` link or JSON with an `xdr` field, or right-click
one on a page, and it shows the same analysis the CLI prints. It only inspects.
It does not sign, submit or block anything, it does not hook into another
wallet, and it never touches a private key.

The project owner approved it in writing as BUILD_PLAN #10 on 2026-12-03 (ADR 0007).

## Build and load

Prerequisites: the repository's Node and pnpm versions (`make deps` at the root).

```bash
make extension                      # typecheck + bundle + tests, from the repo root
# or, from this directory:
pnpm run build && pnpm run test
```

Then in Chrome (or another Chromium browser):

1. Open `chrome://extensions` and turn on **Developer mode**.
2. Choose **Load unpacked** and select `packages/extension/dist` (generated, and ignored by git).
3. After a rebuild, reload the extension.

`make verify` builds and tests the extension, so a broken bundle fails CI.

## Permissions, and why each exists

| Permission | Why |
|---|---|
| `storage` | Keeps settings and the address book in `chrome.storage.local` only. The book is never written to `storage.sync` and never leaves the device. |
| `contextMenus` | Adds a "Check with SoroSentinel" item for a selection or a `web+stellar:` link. |
| `activeTab` + `scripting` | Reads the `href` attributes in the current tab, **only** when you press "Find Stellar links on this page". |
| `optional_host_permissions: https://*/*` | Nothing is granted up front. When you configure an https snapshot URL and press **Allow access**, Chrome asks for that one host. |

There are no default host permissions, no content scripts, no telemetry, no
remote code, and no `eval`. The popup runs under
`script-src 'self'; object-src 'none'; base-uri 'none'` (see `static/manifest.json`).

## What it analyzes

The extension calls the CLI's shared analysis path (`runCheck` from
`packages/cli`), which calls Guard's `analyze` or `analyzeAuthEntry`. Findings,
effects (integer stroops, worst case first), account changes, status labels and
not-checked codes all come from Guard and the CLI. This package adds no finding
codes and no analysis rules. The statuses are `findings_present`,
`no_issues_found`, `partial` and `unanalyzable`; it never says "safe".

The RPC and Intel API paths are switched off, so the extension never contacts an
RPC node and never sends an address to Intel. The only network request it can
make is an optional download of a signed snapshot from the https host you set.

The result view is drawn by `src/browser/render.ts`, which the
[web playground](../playground/README.md) also uses, so the two always show the
same thing.

## States you will see

| State | What is shown |
|---|---|
| Empty input | "Paste a transaction envelope…"; nothing is analyzed |
| Not base64, address, hash, cut-off base64, unknown network | The CLI's refusal, by name; no status is invented |
| `S…` seed anywhere | Refused; the value is not stored, echoed, or analyzed, and nothing is fetched |
| Repeated SEP-7 parameter | Refused (`sep7_ambiguous`), because wallets disagree on which value wins |
| No snapshot configured | Banner "No snapshot configured", status `partial`, `NC-COUNTERPARTY-SIGNALS` listed |
| Snapshot host permission denied | Banner explaining paste mode; envelope-only analysis, `partial` |
| Offline | Banner "Offline"; envelope-only analysis, `partial` |
| Snapshot stale or unverifiable | Banner "Protection data stale" or "Snapshot not verified"; never a clean result |
| Verified snapshot | No banner; `snapshot: verified` |

Every result ends with Guard's standard attribution: an indicator, not a
determination of intent or wrongdoing.

## Address book

The format and parser are the CLI's `--known` ones: one public `G…`, `M…` or
`C…` address per line, an optional label, and `#` for comments. Each address in
a transaction is marked `known`, `unlisted` or `LOOKALIKE`. A lookalike is a
different address with the same first and last three characters as an entry;
lookalikes are listed first and shown in full.

## Text

Every visible string lives in `src/strings.ts`. The manifest repeats the name
and description, because Chrome reads them before any script runs, and a test
keeps the two copies equal. `test/text.test.ts` runs every string through
Intel's `intel-schemas/blocklist.yaml` and rejects "safe". Untrusted values
(addresses, labels, memos, SEP-7 fields, snapshot data) go through Guard's
`sanitizeUntrusted`, are written with `textContent` only, and never become links.

## Unverified

- The extension has not yet been loaded in a real Chrome build. The bundle and
  the pure logic are tested; the browser wiring is not. (The shared renderer
  has been checked in Chromium through the playground.)
- `chrome.action.openPopup()` (Chrome 127+) is tried after a context-menu click;
  if it is refused, the extension opens `popup.html` in a standalone popup
  window, and failing that the badge shows and the next toolbar click reads the
  pending value.
- A host-permission request that throws (for example because a managed
  enterprise policy disables the prompt) is shown as "will not ask for host
  access" and paste mode remains available; it never claims access was granted.
- `TODO(verify)`: `chrome.permissions.contains`/`request` behavior on managed
  enterprise policies, and whether Chrome keeps `storage.session` across an
  extension reload in every supported version. The hand-off is designed to
  survive service-worker restarts while the browser stays open and to be
  cleared when the browser closes.
