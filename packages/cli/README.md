# `sorosentinel`: check a Stellar transaction before you sign it

The command-line front end for Guard. Paste a transaction (base64 XDR, a SEP-7
`web+stellar:tx?…` link, or JSON with an `xdr` field) and it shows what the
transaction does to each account, which checks fired, and what was **not**
checked. You don't need a wallet integration. The same checks also run in the
[web playground](https://sorosentinel.github.io/Sorosentinel-guard/), with
nothing to install.

```bash
npm install -g https://github.com/SoroSentinel/Sorosentinel-guard/releases/latest/download/sorosentinel.tgz
# or run once without installing:
# npx -y --package=https://github.com/SoroSentinel/Sorosentinel-guard/releases/latest/download/sorosentinel.tgz sorosentinel check -f tx.txt
pbpaste | sorosentinel check
sorosentinel check -f tx.txt --network testnet
sorosentinel check 'web+stellar:tx?xdr=…&network_passphrase=…'
sorosentinel codes          # what every finding code means
sorosentinel audit G… --rpc https://…   # how an account is controlled today
sorosentinel contract C… --rpc https://… --scanner sorosentinel-scan
sorosentinel contract C… --rpc https://… --scanner docker:sorosentinel-scan   # an image you built, see below
sorosentinel watch G… --rpc https://… --webhook https://…/events
sorosentinel allowances G… --rpc https://… --intel https://…
sorosentinel link -f tx.txt   # a web playground URL that repeats this check
sorosentinel snapshot fetch --pin snapshot-2026=<G… or 64 hex>
```

The package is published as `sorosentinel.tgz` on this repo's
[GitHub releases](https://github.com/SoroSentinel/Sorosentinel-guard/releases/latest),
not on the npm registry; npm installs it straight from the URL. Each release
lists the file's SHA-256, and releases after 0.2.0 carry build provenance: `gh
attestation verify sorosentinel.tgz --repo SoroSentinel/Sorosentinel-guard`
shows that this repo's release workflow built the file. From a clone you can also run
`node packages/cli/src/bin.ts …` (Node 22.18+ and 23.6+ run the TypeScript
directly; on 22.12 to 22.17, add `--experimental-strip-types`).

The installed package needs Node 22.12 or later. It also installs
`sorosentinel-mcp`, the stdio MCP server, so an AI assistant can run the same
checks. Its only dependency is the
pinned `@stellar/stellar-sdk`.

### Building and releasing the package

```bash
make package          # bundles into packages/cli/dist and checks the output
make package-check    # packs it, installs the tarball in an empty folder, runs the binaries
```

To release, bump `version` in `packages/cli/package.json` and `VERSION` in
`src/check.ts` (the build fails if they differ), merge, then push a tag
`cli-v<version>` on that commit. `.github/workflows/cli-release.yml` checks that
the tag matches and that its commit is on `main`, and runs `make verify` and
`make package-check`. A second job, which runs no project or dependency code,
signs the provenance and attaches `sorosentinel.tgz` with its SHA-256 to a new
GitHub release marked latest.

The build bundles the CLI, the MCP server and guard-core into plain ESM. It
stops with an error if a `.ts` or workspace import is left over, if a file
uses `eval`, if a bin has no shebang, or if the CLI's `VERSION` differs from
`package.json`. `make package-check` runs in CI on every pull request.

## What it guarantees

| It never… | So |
|---|---|
| says "safe" | The best status is `No issues found`, always next to the list of what was not checked. A test lints every string the CLI can print against Intel's blocklist and the word "safe". |
| sends anything by default | It is offline unless you pass `--rpc`, `--intel` or `--snapshot-url`. With `--rpc` it first asks the node which network it serves (`getNetwork`), and refuses to simulate on the wrong one. |
| accepts a secret key | Any `S…` seed in the input, including inside JSON or a SEP-7 link, stops processing. The key is never echoed. If it came from a command-line argument, the CLI also warns about shell history. |
| shortens an address | Lookalike-address attacks rely on truncated addresses, so every address is printed in full. |
| hides findings | It prints every finding, most severe first, with the operation number. A signer change buried at operation 49 of 50 is reported at operation 49. |
| trusts an unpinned snapshot | `--snapshot` and `--snapshot-url` require `--pin <id>=<key>`. Any rejection (stale, bad signature, rollback, wrong network…) is shown along with how to fix it. |

## Lookalike addresses (`--known`)

In address poisoning, someone sends you a tiny payment from an address whose
first and last characters match one you use, hoping you'll copy it from your
history later. Keep a list of the addresses you use and pass it in:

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
`LOOKALIKE`. An address is a lookalike when it differs from a book entry but
shares at least 3 characters after the version letter at the start and 3 at
the end. The shared ends are bracketed so the different middle stands out. A
lookalike exits 1, like a finding, unless you pass `--fail-on none`.

The check runs locally and sends nothing. It says nothing about who controls
an address. A book containing a secret key is refused without echoing the
key, a bad line is reported by line number, and an empty book is shown as
empty, never as a pass.

## Downloading the snapshot (`snapshot fetch`)

`sorosentinel snapshot fetch --pin <id>=<key>` downloads Intel's published
snapshot for the network (public by default), verifies the Ed25519 signature
against the key you pinned, checks it is fresh (`--max-age`, default 900 s) and
not below `--min-version`, and only then saves it as
`snapshot-<network>-latest.json` (`--out <path>`, or `-` for stdout). A file
that fails any check is never written and the exit code is 5.

`check --snapshot-url <https url> --pin <id>=<key>` does the download in the
same run and hands the bytes to the same verification code. If the download
fails (timeout, HTTP error, wrong size), `check` stops with exit 5 because you
asked for the snapshot explicitly. If it downloads but does not verify or is
stale, the result carries `snapshot: stale` (or the rejection reason),
`NC-COUNTERPARTY-SIGNALS` and status `partial`: the snapshot is not used at all
and the output says so.

`--snapshot` (a local file) and `--snapshot-url` are alternatives; passing both
is an error. The URL must be https, the response is capped at 40 MiB while it
is read, and redirects must stay on https.

## Account audit (`audit`)

`sorosentinel audit <G…> --rpc <https url>` reads the account's ledger entry
from Stellar RPC (`getLedgerEntries`) and reports how the account can be
authorized today. It does not use Horizon. The report covers:

- thresholds (master, low, medium, high);
- signers, with their weights and types;
- authorization flags;
- the home domain (sanitized);
- sponsorship counts;
- observations about how the account is controlled:
  - master weight 0 while other signers exist;
  - a signer whose weight alone meets the high threshold;
  - pre-authorized-transaction and hash(x) signers;
  - signed-payload signers;
  - signers that are lookalikes of `--known` entries.

RPC cannot list trustlines without their keys, so the output says trustlines
were **not enumerated** (`NC-TRUSTLINES`). Pass repeatable
`--asset CODE:ISSUER` to read specific ones; each is reported as present with
its balance and limit, or `not found on this account`.

Exit codes: 1 when an observation is marked as caution (unless `--fail-on
none`); 2 for a malformed address or asset; 4 when the account has no ledger
entry on that network (with a hint to try the other one) or the entry can't be
decoded; 5 when `--rpc` is missing, unreachable, or serves a different network.
`--json` prints a `sorosentinel.cli.audit/1` document. As with `check`, an
`S…` seed in the address or an asset is refused and never echoed.

## Contract scan (`contract`)

`sorosentinel contract <C…> --rpc <https url> --scanner <path|docker:image>` reads
the contract's instance entry and code from Stellar RPC (`getLedgerEntries`),
verifies the code hash, and runs the pinned Scan binary on the WASM over stdin.
The WASM is read and never executed. The output is Scan's static indicators
plus what Scan did not check. Informational indicators never raise a level on
their own, and nothing here is a verdict about the contract's intent.

A Stellar Asset Contract has no WASM to scan and is reported as such (exit 0).
A code entry larger than Scan's 1 MiB module cap is refused before the scanner
runs (`unanalyzable`). With `--scanner docker:<image>` the scanner runs as
`docker run --rm -i --pull never --network none --read-only`, so it cannot reach
the network and Docker never downloads the image. SoroSentinel does not publish
one: run `make sandbox` in a
[Sorosentinel-scan](https://github.com/SoroSentinel/Sorosentinel-scan) checkout,
which builds it as `sorosentinel-scan`.

`--scanner-sha256 <hex>` pins the scanner binary by hash (local paths only, not
docker images); a mismatch stops before anything is scanned. `--json` prints a
`sorosentinel.cli.contract/1` document with the WASM SHA-256, size, ruleset
version, indicators, not-checked codes and the WASM's claimed metadata
(sanitized).

Exit codes: 3 when the scanner times out; 4 for a missing or oversized code
entry, an undecodable entry, or scanner output that fails validation; 5 when
RPC or the scanner is unreachable or misconfigured.

## Account watch (`watch`)

`sorosentinel watch <G…> --rpc <https url>` polls the account's ledger entry
(every 60 s by default, 15 s minimum) and prints one JSON event line per change.
It watches for signers added, removed or reweighted; changes to thresholds,
authorization flags or the home domain; and any `--asset CODE:ISSUER` trustline
that appears, disappears or changes. The first run records a baseline and says
so. It keeps a local state file (`--state <path>`, default under `$XDG_CONFIG_HOME/sorosentinel/watch/`)
so a restart does not repeat alerts. A corrupt state file, or one for another
address or network, is refused rather than reset (exit 5).

When the endpoint fails, `watch` keeps polling. It emits `watch_degraded`
after three failed polls and `watch_recovered` when the endpoint answers again.
If the ledger moves past RPC's retention window between polls, it emits
`history_gap`, so you know changes in that gap were missed. A missing account entry
(maybe merged) is reported and polling continues.

`--webhook <https url>` POSTs each event (https only) with retries and backoff
and never blocks polling; a delivery failure is reported as `webhook_failed`,
which names the webhook's host but not the rest of its URL.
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
scans RPC `approve` events across the node's retained window (about 7 days) and marks the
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
0)` envelope for one listed row and prints it as XDR. It is never
signed, submitted, or sent anywhere; review it and sign in your wallet. The CLI
never asks for a key, and an `S…` seed is refused without being echoed.

## Playground links (`link`)

`sorosentinel link <input>` prints a URL to the
[web playground](https://sorosentinel.github.io/Sorosentinel-guard/) that
repeats the check when opened. Paste it in an issue, a support chat or a
review, and the other person sees the same result without installing anything.

The transaction goes after the `#`, which browsers never send to a server. JSON
input is reduced to its envelope, so other fields in the JSON never appear in
the URL. A SEP-7 link is kept whole. The network comes from `--network` or from
the input's own passphrase; a custom passphrase is refused, because the page
would otherwise assume public. Everything `check` refuses (a secret key, an
address, a hash, broken base64) is refused here with the same message, and no
URL is printed. `--json` prints a `sorosentinel.cli.link/1` document.
`checkUrl()` builds the same link in code inside this workspace. The npm
package ships only the command-line tools, so it is not importable from
`sorosentinel` yet; outside the workspace, build the fragment with
`URLSearchParams` as the playground README shows.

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

- A release on the npm registry, so `npx sorosentinel` works by name. The
  package installs from GitHub releases instead (see above).
- Prose for findings: findings show facts until Guard's wording templates are
  counsel-approved, as in the SDK's findings view.
