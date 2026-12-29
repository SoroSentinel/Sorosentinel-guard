# Changelog

All notable changes to this repository. Versions follow [Semantic Versioning](https://semver.org/); until 1.0, minor versions may add findings and patch versions fix bugs.

## [Unreleased]

## [0.3.0] - 2026-12-29

First version with signed build provenance. A transaction that names another
account or a contract is now `partial`, even with a verified snapshot, because
Intel covers assets only so far.

- Fixed: when a webhook delivery fails, `watch` prints the webhook's host instead of its full URL, whose path or query is often the secret.
- Changed: `contract --scanner docker:<image>` runs with `--pull never`, so Docker no longer downloads a missing image. The README named an image SoroSentinel does not publish; build one with `make sandbox` in Sorosentinel-scan and pass `docker:sorosentinel-scan`.
- CLI releases: `cli-release` only builds a tag whose commit is on `main`, builds in a job that can only read, and signs build provenance in a separate job that runs no dependency code. Check a download with `gh attestation verify sorosentinel.tgz --repo SoroSentinel/Sorosentinel-guard`.
- Fixed: `analyzeAsync` uses a simulation only after the RPC endpoint confirms, with `getNetwork`, that it serves the transaction's network. Otherwise `simulation` is `{ status: "error", reason: "network_unconfirmed" }` and `NC-SIMULATION` stays. The CLI already checked this; SDK integrators did not get it. One more small request per contract call.
- Fixed: every contract inside a transaction's authorization entries is looked up, at any depth, not only the contract it calls. An authorization too large to read, or one that creates a contract, leaves `NC-COUNTERPARTY-SIGNALS`.
- Fixed: `createClaimableBalance` now shows who can claim the balance (`create_claimable_balance`, with each claimant and whether the claim has conditions). Claimants are looked up like any other counterparty and checked against the address book; before, only the sender's loss was shown.
- Fixed: account merges, claims and clawbacks of claimable balances, liquidity-pool deposits and withdrawals, and revoked sponsorship of a claimable balance now carry `NC-OPERATION-EFFECTS` and are `partial`. Their asset or amount is only on the ledger, and the result printed `not_checked` for it while its status said every check ran.
- Fixed: an account or contract that a verified snapshot (or Intel's API) does not name no longer counts as checked. Intel's detectors cover assets only so far, so a transaction that names another account or a contract carries `NC-COUNTERPARTY-SIGNALS` and is `partial`; before, a payment to an unknown account could read `no_issues_found`.
- Fixed: `allowances` without an Intel index missed most approvals. It asked RPC only for three-topic `approve` events, but Stellar Asset Contracts emit four, and it stopped at the first short page although one `getEvents` call covers only about 10,000 ledgers. It now asks for both shapes and follows the cursor to the latest ledger; a scan cut short reports `NC-EVENT-CAP` and the ledger it reached. It also retries when the node drops its oldest ledger between two calls, instead of failing with `events_unreachable`.
- Fixed: `watch` now stops at once on Ctrl-C or SIGTERM instead of waiting out the rest of `--every`.
- Fixed: a `--scanner` or `--exec` program that exits without reading its input no longer crashes the CLI.
- Effects for `clawback`, `clawbackClaimableBalance`, `claimClaimableBalance` and `liquidityPoolDeposit`. `clawback`: the target account loses exactly `amount` and the issuer (the operation source) takes it back, both with `ledger` assurance in integer stroops; the native asset, a zero amount and a clawback from the source itself are `invalid_operation`. `clawbackClaimableBalance` and `claimClaimableBalance`: a new account effect carries the balance ID and `amount: "not_checked"`, because the amount and asset live in the ledger entry, not in the transaction; an unknown amount is never reported as 0. `liquidityPoolDeposit`: a new account effect carries the pool ID, the worst-case `maxAmountA` and `maxAmountB` and the price bounds; the pool's assets are not in the transaction, so no balance effect is derived for them. Zero amounts or non-positive prices are `invalid_operation`. The CLI, extension and UI show the new fields. Closes #128, #129, #130, #131.
- Playground: after a check, the status line announces the result in one sentence (`role="status"`, polite) and focus moves to the labelled result region. The result is no longer a second live region, so it is not read twice. Every control, including checkboxes and the result region, has a visible focus ring in light and dark mode. (#234)
- Playground: a collapsed **Raw technical details** panel (`<details>`) under each transaction result lists the transaction hash, the inner hash of a fee bump, the envelope type, the sequence number, the fee in stroops and the operation count. A transaction that did not decode shows "Not available" instead of zeros. (#236)
- Playground: a checkbox reads the input only as a Soroban authorization entry, so input that does not decode as one is `unanalyzable`; entries are still recognised without it. `inspect()` in the extension takes an optional `expect` for this, with the default unchanged. (#237)
- Playground: after a check with the snapshot toggle on, the page shows one line for the snapshot state: `off`, `verified` (entry count and generation time), `stale` or `error` (download, verification or unreadable). `snapshot-config.ts` is still `null`, so the shipped page stays `off` with `connect-src 'none'` (#239).
- Fixed: on screens narrower than 900px the playground was wider than the screen (879px at a 390px phone width), because the one-column layout could not shrink below the long install command in the terminal box. That line now scrolls inside its own box.

## [0.2.0] - 2026-12-03

First version released through the `cli-release` workflow.

- Effects for DEX offers and claimable balances. `manageSellOffer` and `createPassiveSellOffer`: the source sells at most `amount` and receives 0 to unbounded of the other asset. `manageBuyOffer`: receives at most `buyAmount`, pays at most `buyAmount × price` plus a 1% rounding margin, rounded up (`TODO(verify)` the exact bound; the margin errs toward over-stating the worst case). Amount 0 on an existing offer (a delete) changes no balance. `createClaimableBalance`: the source loses exactly `amount`; claimants gain nothing until they claim. Zero or negative prices, same-asset offers, amount 0 on a new offer and a claimable balance without claimants are `invalid_operation`. On the 12,000-transaction mainnet replay, transactions with `NC-OPERATION-EFFECTS` drop from 8,181 (68%) to 4,910 (41%); nearly all of the rest are contract calls that need simulation. No finding, schema or output shape changes.
- CI: `cli-release` workflow. Pushing a `cli-v<version>` tag that matches `packages/cli/package.json` runs `make verify` and `make package-check`, then publishes `sorosentinel.tgz` with its SHA-256 on a GitHub release. No new action: it uses the runner's `gh`.
- The `sorosentinel` package is released as `sorosentinel.tgz` on GitHub releases (`cli-v0.1.0`) and installs with `npm install -g https://github.com/SoroSentinel/Sorosentinel-guard/releases/latest/download/sorosentinel.tgz`; the READMEs now say so instead of "npm release pending".
- Fixed: the README embedded the playground clip twice with two different lengths; it now appears once, under "Try it". `packages/playground/dist/` is no longer tracked (it was already in `.gitignore`; the Pages workflow builds it).
- `sorosentinel link`: prints a web playground URL that repeats a check, with the transaction in the URL fragment. JSON is reduced to its envelope, custom network passphrases are refused, and everything `check` refuses is refused the same way. `checkUrl()` is exported from the workspace package (not from the npm package, which ships only the binaries). Includes a "Check in SoroSentinel" badge (`media/check-in-sorosentinel.svg`) and snippets in the playground README.
- CLI: `sorosentinel snapshot fetch --pin <id>=<key>` downloads Intel's published snapshot, verifies the signature against the pinned key, checks freshness and `--min-version`, and saves only after it verifies; `check --snapshot-url <https url>` does the same download for one run. Both require a pin, use https with a 40 MiB streaming cap and a timeout, and refuse redirects that leave https. A failed download is exit 5; a snapshot that downloads but does not verify is carried into the result as `snapshot: stale`/rejection with status `partial` and `NC-COUNTERPARTY-SIGNALS` (BUILD_PLAN_SOLID S1 step 4).
- Playground: opt-in "Use Intel's signed snapshot" toggle (off by default, BUILD_PLAN_SOLID S1.5). When on and a pin is configured, the page downloads the signed snapshot once per check and Guard verifies its signature against the pinned key; a failed download, tampered file or key mismatch stays `partial` with a banner. The toggle renders disabled until `src/snapshot-config.ts` holds a pin, and the CSP rule in `test/text.test.ts` requires `connect-src 'none'` unless the config names exactly one origin.

- Experiment E2 output now measures the checks: `replay.ts` also prints findings per code, statuses and not-checked counts, p50/p95/p99 offline `analyze` latency, the input ledger range and the SDK version, and takes `--as-of` (`ANALYZE_AS_OF` in `make replay`) so a run is reproducible, and accepts the replay-set shape `{hash, envelope_xdr, ledger}` (BUILD_PLAN_SOLID S2 phase 1, steps 1–2). `export-rpc-txs.ts` records `hash` and `ledger` and takes `--seed` for a reproducible reservoir sample. `make replay-smoke` runs a committed 200-transaction offline sample (synthetic test-key fixtures, not a network capture) in its own CI job and fails above the PRD's 2% unanalyzable rate. `docs/measurements.md` is not included: it needs the G4 review first.

- 28-second playground clip (`media/playground-demo.mp4` + poster), recorded from the built page by `packages/playground/scripts/record-demo.py` (Playwright + ffmpeg, no new dependency) and embedded under README "Try it". The script fails instead of saving a clip if the page or an example renders nothing (BUILD_PLAN_SOLID S4).

- Web playground (`packages/playground`, `make playground`), deployed to GitHub Pages: paste a transaction, SEP-7 link or JSON and see effects, findings and not-checked codes, with eleven examples taken from the test fixtures. It reuses the extension's `inspect()` and renderer (now shared in `packages/extension/src/browser/render.ts`), runs entirely in the browser with `connect-src 'none'`, refuses secret keys without echoing them, and puts only envelopes into share links (in the URL fragment).

- npm package `sorosentinel` (`make package`): bundles the CLI, the MCP server (`sorosentinel-mcp`) and guard-core into plain ESM with `rolldown`, depending only on the pinned `@stellar/stellar-sdk`, so `npx sorosentinel check` works once published. `make package-check` (also in CI) installs the packed tarball in an empty folder and runs both binaries.

- Browser extension (`packages/extension`): a Manifest V3 inspection companion that never intercepts. Paste a base64 envelope, a `web+stellar:tx` link or JSON with an `xdr` field (or right-click one) and it runs the CLI's shared analysis path, so findings, effects, statuses and not-checked codes are Guard's own. A page detector lists `web+stellar:` links and offers "Check before opening" without fetching them; an address book in `chrome.storage.local` marks known, unlisted and LOOKALIKE addresses; an optional signed-snapshot download (per-host permission, verified with pinned keys) shows a "Protection data stale" banner instead of ever implying safety. No default host permissions, no telemetry, no remote code, and `S…` seeds are refused without echoing. `make extension` (wired into `make verify`) typechecks, bundles and tests it.

  Approved: Manifest V3 inspection companion (written approval for BUILD_PLAN #10, 2026-12-03)

- CLI `allowances <G…> --rpc <https url>`: lists an account's SEP-41 allowances from Intel's `GET /v1/allowances/{account}` index, then re-checks each row live by simulating the token's `allowance(from, spender)`; the live reply wins. Expired rows are shown as expired, a non-answering token is `unanalyzable`, a failed simulation keeps the indexed value as `not_verified`, and an unreachable index falls back to RPC events across the node's retained window with `NC-OLDER-HISTORY` and exit 3. `--build-revoke C…:G…` builds an unsigned `approve(from, spender, 0, 0)` envelope; it is never signed or submitted. `--json` prints `sorosentinel.cli.allowances/1`.

- CLI `watch <G…> --rpc <https url>`: polls an account's ledger entry (60 s default, 15 s minimum) and prints one JSON event line per signer, threshold, flag, home-domain or requested-trustline change, with a local baseline so restarts do not repeat alerts. Emits `watch_degraded`/`watch_recovered`, reports `history_gap` beyond RPC's retention window, keeps watching when the entry is gone, POSTs events to an https `--webhook` with retries without blocking polling, and runs `--exec` with the event on stdin and no arguments. Corrupt or mismatched state is refused (exit 5); SIGINT flushes and exits 0.

- CLI `contract <C…> --rpc <https url> --scanner <path|docker:image>`: reads a deployed contract's instance and code from Stellar RPC, verifies the WASM hash, and runs the pinned Scan binary over stdin (`docker:` images run with `--network none --read-only`). Prints Scan's static indicators and not-checked codes, or `--json` as `sorosentinel.cli.contract/1`. The WASM is never executed; a Stellar Asset Contract is reported as such; code above Scan's 1 MiB cap, missing entries and invalid scanner output are `unanalyzable`; a scanner timeout is `partial`; `--scanner-sha256` pins a local binary.

- CLI `audit <G…> --rpc <https url>`: reads an account's ledger entry from Stellar RPC and reports thresholds, signers (ed25519, pre-auth tx, hash(x), signed payload), authorization flags, home domain (sanitized), sponsorship, and lookalike signers against `--known`. Observations are structured facts about control, never a judgment. Trustlines are reported as not enumerated (`NC-TRUSTLINES`) unless `--asset CODE:ISSUER` reads them; `--json` prints `sorosentinel.cli.audit/1`. Refuses `S…` seeds without echoing them.

- MCP server (`packages/mcp`, `sorosentinel-mcp`): stdio JSON-RPC exposing `check_transaction`, `check_auth_entry` and `explain_codes` over the CLI's analysis path, with no dependency beyond the workspace. Offline unless started with `--rpc`/`--intel`; refuses secret keys without echoing them.

- CLI `--known <file>` (or `SOROSENTINEL_KNOWN`): compares every address in a transaction with your address book and flags lookalikes that share an entry's first and last characters (address poisoning). Exits 1 on a lookalike.

- `sorosentinel` CLI (`packages/cli`): `check` analyzes a base64 envelope, an authorization entry, a SEP-7 `tx` link or JSON, and prints effects, findings and not-checked codes, or `--json`. It refuses secret keys without echoing them, explains addresses, hashes and other XDR types pasted by mistake, checks that `--rpc` serves the transaction's network before sending anything, and has distinct exit codes for findings, partial, unanalyzable, input and configuration errors. `codes` lists every finding and not-checked code.

- Code of conduct and changelog.
- README and CONTRIBUTING: removed dead community links.

## [0.1.0] - 2026-11-01

First release. Not yet published to npm.

- `analyze()` decodes exactly the bytes being signed, including fee-bump envelopes, per-operation sources and muxed accounts.
- Worst-case balance and account effects per affected account (`delta_min`, `delta_max`, `assurance`), in integer stroops.
- `analyzeAsync()` adds Soroban simulation through the caller's RPC endpoint, with a timeout.
- Client-side verification of Intel's signed snapshot, a stale-data state, and an opt-in Intel API fallback.
- Findings: `G-ACCOUNT-CONTROL`, `G-SIGNER-ADDED`, `G-NO-EXPIRY`, `G-NETWORK-UNKNOWN`, `G-MEMO-REQUIRED`, `G-DEST-FLAGGED`, `G-TRUST-FLAGGED`, `G-CONTRACT-FLAGGED`.
- SEP-43 signature replies checked against the analyzed entry.
- Untrusted strings sanitized before display. Statuses are `findings_present`, `no_issues_found`, `partial` or `unanalyzable`, never "safe".
- Latency benchmark (`make bench`) and the E2 replay harness over 12,000+ testnet transactions.

[Unreleased]: https://github.com/SoroSentinel/Sorosentinel-guard/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/SoroSentinel/Sorosentinel-guard/releases/tag/v0.1.0
