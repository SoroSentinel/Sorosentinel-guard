# Example: analyze a transaction before signing

The smallest real use of `analyze(xdr, ctx)` from `packages/core`. It takes one
base64 transaction envelope, Intel's signed snapshot file, and the snapshot's
public key pinned by key id. It prints the status, the effects (amounts in
stroops, worst case first) and the findings (most severe first, never
truncated).

It reads only local files, sends nothing anywhere and needs no private key. The
envelope can be unsigned, and usually is.

## Run

Run `pnpm install` at the repo root first. You need Node 23.6 or newer, because
the example and Guard's source run through Node's built-in TypeScript type
stripping.

```sh
node examples/analyze-transaction/analyze.mts \
  --network testnet \
  --snapshot snapshot-testnet-latest.json \
  --key-id <snapshot key id> \
  --public-key <32-byte Ed25519 public key, hex> \
  --xdr-file tx.b64
```

| Flag | Meaning |
|---|---|
| `--network` | `testnet` or `public`; picks the passphrase the transaction is analyzed for. |
| `--snapshot` | Snapshot JSON as Intel publishes it (`GET /v1/snapshots/latest`). |
| `--key-id`, `--public-key` | The pinned key. A snapshot signed by any other key is not used. |
| `--xdr` / `--xdr-file` | The base64 envelope, inline or from a file. |
| `--as-of` | Reference time (ISO 8601) for snapshot freshness and expiry checks. Default: now. Guard itself never reads the clock; the caller passes it. |
| `--json` | Print the whole `AnalysisResult` as JSON (bigint amounts as strings). |

Exit code 0 means the analysis ran, whatever the status. Exit code 2 means bad
arguments or an unreadable file.

## Output

```text
status: findings_present
tx_hash: <hash of exactly the bytes to be signed>
network: testnet
operations: 1
snapshot: verified
effects: 1
  G... native delta_min=-100 delta_max=0 assurance=ledger
findings: 1
  high G-TRUST-FLAGGED op=0 ...
not_checked: NC-EXECUTION-TIME
```

The output is codes and facts meant for developers. A wallet turns findings
into user-facing text through the wording renderer. If `snapshot` is anything
other than `verified`, counterparties were not checked and the result carries
`NC-COUNTERPARTY-SIGNALS`, so it never reads as clean.

Intel's local demo (`make demo` in `sorosentinel-intel`, see its
`docs/runbooks/local-demo.md`) calls this example against a live testnet stack.

## States a host must not drop

A wallet that shows `findings` only when the status is `findings_present`
throws away every guarantee above. ADR 0005 (draft,
`sorosentinel-intel/docs/adr/0005-guard-integrator-contract.md`) lists the six
things a host must show. This example is the reference host and prints all six.
`packages/core/test/example.test.ts` runs it over the fixtures, so it can't
quietly shrink to the easy case:

| Must not be dropped | Where it is printed | Covered by |
|---|---|---|
| A snapshot that is not `verified` | `snapshot: <status>`: `stale`, `unknown_key`, `bad_signature`, `malformed`, `network_mismatch`, `from_future`, `no_as_of` | *an aged-out snapshot reads as stale and never as a clean result*, *with the wrong pinned key…* |
| `NC-COUNTERPARTY-SIGNALS` when lookup did not run | `not_checked:` | same two tests |
| `partial` and `unanalyzable` | `status:`, plus `unanalyzable_reason:` | *an operation Guard only decodes keeps its partial status*, *an undecodable transaction says so and still exits 0* |
| Findings in full, most severe first, with the operation count | `findings:` + `operations:` | *prints every finding, most severe first* |
| The hash of exactly the bytes to be signed | `tx_hash:` (inner hash for a fee bump) | *shows the hash and the operation count for a fee-bump* |
| No destination beyond the configured RPC endpoint and Intel | reads local files and calls nothing (see above) | n/a |

`--network` is checked before anything is decoded. Ask for a network Guard
doesn't know and the example exits 2 instead of guessing a passphrase.
