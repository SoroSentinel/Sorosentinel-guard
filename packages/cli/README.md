# `sorosentinel`: check a Stellar transaction before you sign it

A command-line front end for Guard. Paste a transaction (base64 XDR, a SEP-7
`web+stellar:tx?…` link, or JSON with an `xdr` field) and see what it does to
each account, which checks fired, and what was **not** checked. No wallet
integration needed.

```bash
npm install -g sorosentinel        # or run once: npx sorosentinel check …
pbpaste | sorosentinel check
sorosentinel check -f tx.txt --network testnet
sorosentinel check 'web+stellar:tx?xdr=…&network_passphrase=…'
sorosentinel codes          # what every finding code means
sorosentinel audit G… --rpc https://…   # how an account is controlled today
sorosentinel contract C… --rpc https://… --scanner sorosentinel-scan
sorosentinel contract C… --rpc https://… --scanner docker:sorosentinel/scan:0.1.0
sorosentinel watch G… --rpc https://… --webhook https://…/events
```

Needs Node 22.12 or later. The package also installs `sorosentinel-mcp`, the
stdio MCP server, so an AI assistant can run the same checks
(`npx -p sorosentinel sorosentinel-mcp`). Its only dependency is the pinned
`@stellar/stellar-sdk`.

From a clone, without installing: `node packages/cli/src/bin.ts …` (Node
22.18+ or 23.6+ runs the TypeScript directly; on 22.12–22.17 add
`--experimental-strip-types`).

### Building the npm package

```bash
make package          # bundles into packages/cli/dist and checks the output
make package-check    # packs it, installs the tarball in an empty folder, runs the binaries
npm publish packages/cli/dist --access public
```

The build bundles the CLI, the MCP server and guard-core into plain ESM and
refuses to finish if any `.ts` or workspace import is left, if a file uses
`eval`, if a bin has no shebang, or if the CLI's `VERSION` differs from
`package.json`.

## What it guarantees

| It never… | Which means |
|---|---|
| says "safe" | The best status is `No issues found`, always next to the list of what was not checked. A test lints every string the CLI can print against Intel's blocklist and the word "safe". |
| sends anything by default | It is offline unless you pass `--rpc` or `--intel`. With `--rpc` it first asks the node which network it serves (`getNetwork`), and refuses to simulate on the wrong one. |
| accepts a secret key | Any `S…` seed in the input, including inside JSON or a SEP-7 link, stops processing. The key is never echoed. If it came from a command-line argument, the CLI also warns about shell history. |
| shortens an address | Lookalike-address attacks rely on truncated addresses, so every address is printed in full. |
| hides findings | All findings, most severe first, with the operation number (it reports a signer change buried at operation 49 of 50). |
| trusts an unpinned snapshot | `--snapshot` requires `--pin <id>=<key>`. Any rejection (stale, bad signature, rollback, wrong network…) is shown along with how to fix it. |

## Lookalike addresses (`--known`)

Address poisoning: someone sends you a tiny payment from an address whose
first and last characters match one you use, hoping you copy it from your
history later. Keep your own list and pass it:

```text
# ~/.stellar-known.txt — one address per line, label optional
GCATS5YOVB6ROX2WUNKGNQ2MP3GMXDMKSG2O4N5CLX3A6W4PZGZZI55U  Exchange deposit
GCFIRY65OQE7DFP5KLNS2PF2LVZMUZYJX4OZIEQ36N2IQANUB5XVYOJR  me
```

```bash
export SOROSENTINEL_KNOWN=~/.stellar-known.txt   # or -k <file> per run
```

Every address in the transaction (balance changes, signers, merge
destinations, contracts, finding facts) is marked `known`, `unlisted`, or
`LOOKALIKE`. An address counts as a lookalike when it differs from a book entry
but shares at least 3 characters after the version letter at the start and 3
at the end. The shared ends are bracketed so the differing middle stands out.
A lookalike exits 1 like a finding (unless `--fail-on none`). The check runs
locally, sends nothing, and says nothing about who controls an address. A
book that contains a secret key is refused without echoing it. A bad line is
reported with its line number. An empty book is shown as such, never as a pass.

## Account audit (`audit`)

`sorosentinel audit <G…> --rpc <https url>` reads the account's ledger entry
from Stellar RPC (`getLedgerEntries`) and reports how the account can be
authorized today: thresholds (master/low/medium/high), signers with their
weights and types, authorization flags, home domain (sanitized), sponsorship
counts, and structured observations — master weight 0 with signers, a signer
whose weight alone meets the high threshold, pre-authorized-transaction and
hash(x) signers, signed-payload signers, and signers that are lookalikes of
`--known` entries. It does not use Horizon.

RPC cannot list trustlines without their keys, so the output says trustlines
were **not enumerated** (`NC-TRUSTLINES`). Pass repeatable
`--asset CODE:ISSUER` to read specific ones; each is reported as present with
its balance and limit, or `not found on this account`.

Exits 1 when an observation is marked as caution (unless `--fail-on none`),
2 for a malformed address or asset, 4 when no ledger entry exists on that
network (with a hint to try the other network) or the entry cannot be decoded,
and 5 when `--rpc` is missing, unreachable, or serves a different network.
`--json` prints a `sorosentinel.cli.audit/1` document. As with `check`, an
`S…` seed in the address or an asset is refused and never echoed.

## Contract scan (`contract`)

`sorosentinel contract <C…> --rpc <https url> --scanner <path|docker:image>` reads
the contract's instance entry and code from Stellar RPC (`getLedgerEntries`),
verifies the code hash, and runs the pinned Scan binary on the WASM over stdin.
The WASM is read, never executed. Output is Scan's static indicators plus what it
did not check; informational indicators never raise a level alone, and nothing
here is a verdict about the contract's intent.

A Stellar Asset Contract has no WASM to scan and is reported as such (exit 0).
A code entry larger than Scan's 1 MiB module cap is refused before the scanner
runs (`unanalyzable`). With `--scanner docker:<image>` the scanner runs as
`docker run --rm -i --network none --read-only`, so it cannot reach the network.

`--scanner-sha256 <hex>` pins the scanner binary by hash (local paths only, not
docker images); a mismatch stops before anything is scanned. `--json` prints a
`sorosentinel.cli.contract/1` document with the WASM SHA-256, size, ruleset
version, indicators, not-checked codes and the WASM's claimed metadata
(sanitized). Exits 3 when the scanner times out, 4 for a missing or oversized
code entry, undecodable entries or scanner output that fails validation, and 5
when RPC or the scanner is unreachable or misconfigured.

## Account watch (`watch`)

`sorosentinel watch <G…> --rpc <https url>` polls the account's ledger entry
(every 60 s by default, 15 s minimum) and prints one JSON event line per change:
a signer added, removed or reweighted, a threshold, an authorization flag, the
home domain, and any `--asset CODE:ISSUER` trustline that appears, disappears
or changes. The first run records a baseline and says so; it writes a local
state file (`--state <path>`, default under `$XDG_CONFIG_HOME/sorosentinel/watch/`)
so a restart does not repeat alerts. A corrupt state file, or one for another
address or network, is refused rather than reset (exit 5).

`sorosentinel watch` keeps polling when the endpoint fails, emits
`watch_degraded` after three failed polls and `watch_recovered` when it answers
again, and emits `history_gap` when the ledger advances beyond RPC's retention
window so changes in the gap are known to be missed. A missing account entry
(maybe merged) is reported and polling continues.

`--webhook <https url>` POSTs each event (https only) with retries and backoff
and never blocks polling; a delivery failure is reported as `webhook_failed`.
`--exec <path>` runs one program per event with the event on stdin and no
arguments (no shell). An `S…` seed is refused everywhere and never echoed.

Events use `sorosentinel.cli.watch-event/1`; the state file uses
`sorosentinel.cli.watch-state/1`. SIGINT flushes state and exits 0.

## Token allowances (`allowances`)

`sorosentinel allowances <G…> --rpc <https url> [--intel <https url>]` lists the
SEP-41 allowances the account has granted. It reads Intel's index
(`GET /v1/allowances/{account}`), then re-checks every row live by simulating
the token's `allowance(from, spender)`; the live reply wins over the index.

With no index configured, or when the index is unreachable or unreadable, it
scans RPC contract events for about 7 days (`approve` topics) and marks the
result `partial` with `NC-OLDER-HISTORY`, because older allowances may be
missing. An empty list always states its coverage window and says that absence
of data is not a guarantee.

Each row is `live`, `expired` (its expiration ledger has passed, even if the
live amount is positive), `not_live` (the live check returns 0), `not_verified`
(the live check failed; the indexed amount is shown) or `unanalyzable` (the
token did not answer `allowance` as an `i128`). Anything not live-checked is
listed as not checked; nothing is truncated. `--json` prints
`sorosentinel.cli.allowances/1` with amounts as decimal strings.

`--build-revoke C…:G…` builds an **unsigned** `approve(from, spender, 0,
current_ledger)` envelope for one listed row and prints it as XDR. It is never
signed, submitted, or sent anywhere; review it and sign in your wallet. The CLI
never asks for a key, and an `S…` seed is refused without being echoed.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | No issues found (every check ran) |
| 1 | Findings at or above `--fail-on` (default: any), a lookalike address, or a caution observation from `audit` |
| 2 | Usage or input error: empty input, not base64, an account address or tx hash instead of an envelope, a secret key, conflicting `--network`… |
| 3 | Partial: some checks did not run (offline without a snapshot, this is the usual result) |
| 4 | Unanalyzable: base64 that does not decode as an envelope or authorization entry; no ledger entry for the account; an entry that cannot be decoded |
| 5 | Configuration error: snapshot, address book or input file missing or unreadable, a bad address-book line, RPC on another network, RPC missing/unreachable for `audit` |

`--json` prints a `sorosentinel.cli.check/1` document (or `sorosentinel.cli.error/1`
for errors) on stdout, with the same exit code. Amounts are strings.

## Input handling

| You pasted | What happens |
|---|---|
| Base64 envelope, with line breaks or quotes | Analyzed |
| Soroban authorization entry | Analyzed as an entry (always `partial`: an entry cannot be simulated alone) |
| `web+stellar:tx?xdr=…` | Analyzed; `network_passphrase` is used; `origin_domain`, `callback`, `msg` and `signature` are shown, sanitized and marked "not verified" |
| SEP-7 with a repeated parameter | Refused: wallets disagree on which copy wins |
| SEP-7 `pay` | Not supported yet |
| `G…` / `M…` / `C…` / 64-hex hash | Explains that this is an address or hash and asks for the envelope |
| A `TransactionResult`, `TransactionMeta`, `LedgerEntry` or `LedgerKey` | Names the type and explains why there is nothing to sign |
| Cut-off base64 | Reports the bad character position, or the length that is not a multiple of 4 |

Network precedence: `--network`, then the input's own passphrase, then
`SOROSENTINEL_NETWORK`, then public, marked "assumed" in the output. A
`--network` that contradicts the input is an error.

## Not done yet

- The first npm release. The package builds and its install test passes; it
  is published by a maintainer with `npm publish` (see above).
- Fetching the latest snapshot from a URL (only a local file is supported).
- Prose for findings: findings show facts until Guard's wording templates are
  counsel-approved, as in the SDK's findings view.
