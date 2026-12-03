# SoroSentinel Guard extension

A Manifest V3 companion for the SoroSentinel Guard SDK. It **inspects and never
intercepts**: you paste a transaction, a `web+stellar:tx` link or JSON with an
`xdr` field (or right-click one), and it shows the same analysis the CLI prints.
It does not sign, submit, block, or hook another wallet, and it never touches a
private key.

Approved: Manifest V3 inspection companion (written approval for BUILD_PLAN #10, 2026-12-03)

## Build and load

Prerequisites: the repository's Node and pnpm versions (`make deps` at the root).

```bash
make extension                      # typecheck + bundle + tests, from the repo root
# or, from this directory:
pnpm run build && pnpm run test
```

Then in Chrome (or another Chromium browser):

1. Open `chrome://extensions`, enable **Developer mode**.
2. **Load unpacked** and select `packages/extension/dist` (generated; ignored by git).
3. Reload the extension after a rebuild.

`make verify` builds and tests the extension, so a broken bundle fails CI.

## Permissions, and why each exists

| Permission | Why |
|---|---|
| `storage` | Settings and the address book in `chrome.storage.local` only. The book is never written to `storage.sync`, never leaves the device, and is not sent anywhere. |
| `contextMenus` | A "Check with SoroSentinel" item for a selection or a `web+stellar:` link. |
| `activeTab` + `scripting` | Reads `href` attributes of the current tab **only** when you press "Find Stellar links on this page". |
| `optional_host_permissions: https://*/*` | Nothing is granted up front. When you configure an https snapshot URL and press **Allow access**, Chrome asks for that one host. |

There are no default host permissions, no content scripts, no telemetry, no
remote code, and no `eval`. The popup runs under
`script-src 'self'; object-src 'none'; base-uri 'none'` (see `static/manifest.json`).

## What it analyzes

The extension calls the CLI's shared analysis path (`runCheck` from
`packages/cli`), which calls Guard's `analyze` / `analyzeAuthEntry`. Findings,
effects (integer stroops, worst case first), account changes, status labels and
not-checked codes all come from Guard and the CLI; this package adds no finding
codes and no analysis rules. Statuses are `findings_present`, `no_issues_found`,
`partial` or `unanalyzable` — never "safe".

The RPC and Intel API paths are disabled: the extension never contacts an RPC
node and never sends an address to Intel. The only optional egress is a signed
snapshot download from the https host you configured.

## States you will see

| State | What is shown |
|---|---|
| Empty input | "Paste a transaction envelope…" — nothing is analyzed |
| Not base64, address, hash, cut-off base64, unknown network | The CLI's refusal, by name; no status is invented |
| `S…` seed anywhere | Refused; the value is not stored, echoed, or analyzed, and nothing is fetched |
| Repeated SEP-7 parameter | Refused (`sep7_ambiguous`) rather than guessing which value a wallet would use |
| No snapshot configured | Banner "No snapshot configured", status `partial`, `NC-COUNTERPARTY-SIGNALS` listed |
| Snapshot host permission denied | Banner explaining paste mode; envelope-only analysis, `partial` |
| Offline | Banner "Offline"; envelope-only analysis, `partial` |
| Snapshot stale or unverifiable | Banner "Protection data stale" / "Snapshot not verified"; never a clean result |
| Verified snapshot | No banner; `snapshot: verified` |

Every result ends with Guard's standard attribution: an indicator, not a
determination of intent or wrongdoing.

## Address book

One public `G…`, `M…` or `C…` address per line, optional label, `#` comments —
the CLI's `--known` format and parser. Addresses in a transaction are marked
`known`, `unlisted`, or `LOOKALIKE` (same first and last three characters as an
entry but a different address), with lookalikes shown first and in full.

## Text

Every visible string lives in `src/strings.ts` (the manifest's name and
description duplicate it because Chrome reads them first; a test keeps them
equal). `test/text.test.ts` runs all of it through Intel's
`intel-schemas/blocklist.yaml` and refuses "safe". Untrusted values (addresses,
labels, memos, SEP-7 fields, snapshot data) are sanitized by Guard's
`sanitizeUntrusted` before display, written with `textContent` only, and never
turned into links.

## Unverified

- The extension has not been loaded in a real Chrome build in this environment;
  the bundle and the pure logic are tested, not the browser wiring.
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
