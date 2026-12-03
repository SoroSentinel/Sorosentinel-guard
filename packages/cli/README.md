# `sorosentinel`: check a Stellar transaction before you sign it

A command-line front end for Guard. Paste a transaction (base64 XDR, a SEP-7
`web+stellar:tx?…` link, or JSON with an `xdr` field) and see what it does to
each account, which checks fired, and what was **not** checked. No wallet
integration needed.

```bash
pbpaste | node packages/cli/src/bin.ts check
node packages/cli/src/bin.ts check -f tx.txt --network testnet
node packages/cli/src/bin.ts check 'web+stellar:tx?xdr=…&network_passphrase=…'
node packages/cli/src/bin.ts codes          # what every finding code means
```

Node 22.18+ or 23.6+ runs the TypeScript directly. On 22.12–22.17, add
`--experimental-strip-types`. There is no build step yet, so the package is
not published to npm (see *Not done yet*).

## What it guarantees

| It never… | Which means |
|---|---|
| says "safe" | The best status is `No issues found`, always next to the list of what was not checked. A test lints every string the CLI can print against Intel's blocklist and the word "safe". |
| sends anything by default | It is offline unless you pass `--rpc` or `--intel`. With `--rpc` it first asks the node which network it serves (`getNetwork`), and refuses to simulate on the wrong one. |
| accepts a secret key | Any `S…` seed in the input, including inside JSON or a SEP-7 link, stops processing. The key is never echoed. If it came from a command-line argument, the CLI also warns about shell history. |
| shortens an address | Lookalike-address attacks rely on truncated addresses, so every address is printed in full. |
| hides findings | All findings, most severe first, with the operation number (it reports a signer change buried at operation 49 of 50). |
| trusts an unpinned snapshot | `--snapshot` requires `--pin <id>=<key>`. Any rejection (stale, bad signature, rollback, wrong network…) is shown along with how to fix it. |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | No issues found (every check ran) |
| 1 | Findings at or above `--fail-on` (default: any) |
| 2 | Usage or input error: empty input, not base64, an account address or tx hash instead of an envelope, a secret key, conflicting `--network`… |
| 3 | Partial: some checks did not run (offline without a snapshot, this is the usual result) |
| 4 | Unanalyzable: base64 that does not decode as an envelope or authorization entry |
| 5 | Configuration error: snapshot or input file missing or unreadable, RPC on another network |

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

- A build step and npm publishing (`npx sorosentinel`). Node will not strip
  types from files under `node_modules`, so publishing needs compiled JS.
- Fetching the latest snapshot from a URL (only a local file is supported).
- Prose for findings: findings show facts until Guard's wording templates are
  counsel-approved, as in the SDK's findings view.
