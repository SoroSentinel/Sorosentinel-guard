![SoroSentinel Guard Banner](media/sorosentinel-guard.jpg)

# SoroSentinel Guard

[![CI](https://github.com/SoroSentinel/Sorosentinel-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/SoroSentinel/Sorosentinel-guard/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/SoroSentinel/Sorosentinel-guard/badge)](https://scorecard.dev/viewer/?uri=github.com/SoroSentinel/Sorosentinel-guard)
[![Try it](https://img.shields.io/badge/try_it-in_your_browser-0f5c63.svg)](https://sorosentinel.github.io/Sorosentinel-guard/)
[![Docs](https://img.shields.io/badge/docs-GitHub_Pages-blue.svg)](https://sorosentinel.github.io/Sorosentinel-intel/)
![TypeScript](https://img.shields.io/badge/TypeScript-strict-3178C6?logo=typescript)
![Stellar](https://img.shields.io/badge/Stellar-Soroban-black)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

Guard shows what a Stellar transaction will do before anyone signs it. It decodes the exact bytes being signed and works out what each operation does to each account: balances, signers, trustlines and contract authorizations. It checks counterparties against SoroSentinel's signed snapshot (or Intel's API, if the snapshot didn't settle them) and lists findings, most severe first.

Guard never sees a private key and never calls a transaction "safe". The best result it gives is "no issues found", always next to a list of what was not checked.

It is part of **SoroSentinel**, security tooling for the Stellar ecosystem. SoroSentinel advises. It does not control the network.

## Try it

| Where | How |
|---|---|
| In a browser | **[Open the playground](https://sorosentinel.github.io/Sorosentinel-guard/)**. Paste a transaction, or pick an example: a signer change hidden after 49 payments, a lookalike address, a secret key pasted by mistake. Everything runs in your browser and nothing is uploaded. |
| In a terminal | `npm install -g https://github.com/SoroSentinel/Sorosentinel-guard/releases/latest/download/sorosentinel.tgz`, then `sorosentinel check -f tx.txt` ([CLI docs](packages/cli/README.md)). It installs from the [GitHub release](https://github.com/SoroSentinel/Sorosentinel-guard/releases/latest), not the npm registry. The CLI also has `audit`, `contract`, `allowances`, `watch` and `link`. |
| From an AI assistant | `sorosentinel-mcp` (installed with the CLI) runs the same checks as MCP tools ([below](#use-it-from-an-ai-agent-mcp)). |
| In a wallet | Call `analyze()` before the signing prompt ([integrator guide](#wallet-integrator-guide)), or link users to a check with a [Check in SoroSentinel](packages/playground/README.md#check-in-sorosentinel-links) link. |
| As a browser extension | Load `packages/extension` unpacked ([extension docs](packages/extension/README.md)). |

[![A 28-second recording of the playground: a signer change found at operation 49 of 50, a lookalike address flagged against an address book, and a secret key refused](media/playground-demo.jpg)](media/playground-demo.mp4)

The recording is the real playground running the repository's own example fixtures. Re-record it with
`python3 packages/playground/scripts/record-demo.py packages/playground/dist`
(needs Python Playwright and ffmpeg).

## Watch it work

[![A 23-second film: the word "safe" struck through, then a decoded transaction's findings panel, then the terms on Guard's own blocklist struck through one by one](media/sorosentinel-guard.jpg)](media/sorosentinel-guard.mp4)

The film uses demo values, not a real account, contract or transaction. The card is what `analyze()` returns: a Critical and a High finding in severity order, the worst-case balance change for each account, and the list of what was not checked. The word struck through at the start is the one Guard may never output.

Music: ["Business Moves Vol. 12"](https://www.ende.app) by Sascha Ende, used under CC BY 4.0.

## How the pieces fit

| Repo | Language | Role |
|---|---|---|
| [Sorosentinel-intel](https://github.com/SoroSentinel/Sorosentinel-intel) | Go | Evidence, detectors, signals, API, signed snapshot, allowance history, `stellar.toml` linter, shared schemas |
| [Sorosentinel-guard](https://github.com/SoroSentinel/Sorosentinel-guard) | TypeScript | This repo: the SDK, CLI, MCP server, browser extension and web playground |
| [Sorosentinel-scan](https://github.com/SoroSentinel/Sorosentinel-scan) | Rust | Static triage of deployed Soroban WASM, plus a GitHub Action with SARIF output |

Data flows from Scan to Intel, then through the signed snapshot or API to Guard. The repos only talk through versioned schemas, and Intel owns those schemas.

## Status

Phase 1 is complete in code.

- `analyze()` and `analyzeAsync()` decode exactly the signed bytes and work out balance and account changes per account, worst case first.
- `analyzeAsync()` also simulates Soroban calls through an RPC endpoint you supply.
- Both verify Intel's signed snapshot and look up counterparties in it. When the snapshot doesn't settle a counterparty, `analyzeAsync()` can ask Intel's read API.
- Findings: `G-ACCOUNT-CONTROL`, `G-SIGNER-ADDED`, `G-NO-EXPIRY`, `G-NETWORK-UNKNOWN`, `G-MEMO-REQUIRED`, `G-DEST-FLAGGED`, `G-TRUST-FLAGGED`, `G-CONTRACT-FLAGGED`. They carry facts only, until their wording is approved by counsel.
- Protocol 30: done, on `@stellar/stellar-sdk` 17.4.0.

Experiment E2 ran over 12,000 mainnet and 12,000 testnet transactions. All of them decoded, and none came back `unanalyzable`. The [measurements page](https://sorosentinel.github.io/Sorosentinel-intel/measurements.html) has a later run of the full analysis over 12,000 mainnet and 11,518 testnet transactions: how often each finding fires, and latency (p95 0.3 to 0.8 ms). `make replay FILE=… ANALYZE_AS_OF=…` reproduces it. E2's benign-warning rate is still to come, because it needs the labelled corpus.

On top of the SDK, this repo now ships:

- **The `sorosentinel` CLI.** It has `check`, `audit`, `contract`, `watch`, `allowances` and `codes`, plus lookalike-address detection against your own address book.
- **An MCP server** for AI assistants.
- **A Manifest V3 browser extension.**
- **A web playground.**

## Quick start

You need Node.js 22.12 or later and pnpm 10.34.7 (`corepack enable pnpm` installs the pinned version and checks its hash).

```bash
git clone https://github.com/SoroSentinel/Sorosentinel-guard.git
cd Sorosentinel-guard
make deps
make verify
```

| Command | What it does |
|---|---|
| `make verify` | Strict typecheck, tests, fixture check, and the extension's build and tests |
| `make test` | Vitest across all packages |
| `make extension` | Typecheck, bundle and test the browser extension into `packages/extension/dist` |
| `make playground` | Build the web playground into `packages/playground/dist` |
| `make package` | Build the publishable `sorosentinel` npm package into `packages/cli/dist` |
| `make package-check` | Pack that package, install it in an empty folder, and run its commands (needs the network once) |
| `make gen` | Regenerate `fixtures/` (transactions and the replay sample; never edit fixtures by hand) |
| `make replay FILE=txs.jsonl` | Decode and analyze a file of transactions and print aggregate stats: unanalyzable count and reasons, findings per code, statuses, not-checked counts, p50/p95/p99 `analyze` latency, ledger range and SDK version |
| `make replay FILE=txs.jsonl ANALYZE_AS_OF=<ISO time>` | Supply the analysis reference time (`replay.ts --as-of`) so a run is reproducible |
| `make replay-smoke` | Run the committed 200-transaction offline sample (`fixtures/replay/smoke-200.jsonl`); fails above the PRD's 2% unanalyzable rate. Also a CI job |
| `make bench` | Measure `analyze` latency against the PRD §7 targets, local path only |
| `make bench RPC=https://…` | Also measure the full path with RPC simulation; this sends invocation envelopes to that endpoint |
| `node packages/core/scripts/export-rpc-txs.ts --url … [--seed N]` | Export recent transactions from an RPC endpoint for `make replay` (writes the gitignored `replay/`); a fixed ledger window plus `--seed` reproduces the same sample |

## Use it from an AI agent (MCP)

`packages/mcp` is a stdio MCP server, `sorosentinel-mcp`, that gives an agent the CLI's checks. It speaks newline-delimited JSON-RPC 2.0 with the MCP initialize handshake (protocol 2025-11-25 and earlier), and it depends on nothing outside the workspace.

| Tool | Input | Returns |
|---|---|---|
| `check_transaction` | `xdr` or `sep7_uri`, optional `network`, `known_addresses`, `as_of` | The same document as `sorosentinel check --json` |
| `check_auth_entry` | `xdr`, optional `network`, `as_of` | The same document, for one authorization entry |
| `explain_codes` | none | The same document as `sorosentinel codes --json` |

```json
{
  "mcpServers": {
    "sorosentinel-guard": {
      "command": "node",
      "args": ["/path/to/Sorosentinel-guard/packages/mcp/src/bin.ts"]
    }
  }
}
```

With the CLI installed from the release, the command can be `sorosentinel-mcp` with no path, or `npx` with args `["-y", "--package=https://github.com/SoroSentinel/Sorosentinel-guard/releases/latest/download/sorosentinel.tgz", "sorosentinel-mcp"]`.

Add `"--rpc", "https://…"` or `"--intel", "https://…"` to `args` only if the agent should simulate invocations or ask Intel's API; without them the server sends nothing anywhere. It refuses Stellar secret keys wherever they appear in the arguments and never echoes them. Its tool descriptions tell the agent not to sign when the status is `partial` or `unanalyzable`. A bad startup flag exits with code 5. Each request is one line, and so is each reply.

## Wallet integrator guide

This takes you from a fresh clone to a signing prompt. Every command and output below was run on 2026-10-29 on Node 26 (CI uses Node 24), with `main` at commit `1e894b1`, starting from nothing but the checked-out repository.

### What Guard never does

A wallet's threat model depends on these, so they come first.

| Guard never… | So |
|---|---|
| touches a private key | It takes an envelope, usually unsigned, and returns a struct. It does not sign, submit or block anything. The user decides. |
| phones home | `analyze()` makes **no** network calls. `analyzeAsync()` calls only the endpoints *you* configure: the RPC endpoint, and Intel's API if you set `intel`. There is no telemetry, no analytics and no built-in endpoint. |
| says "safe" | The best status is `no_issues_found`, and it always comes with `notChecked`. What wasn't examined is part of the answer. |
| truncates findings | You get every finding, most severe first. A host that shows only the top three has thrown that guarantee away. |
| reads the clock | The caller passes `asOf`, so the same input, `asOf` and ruleset give the same result. Leave `asOf` out and time-based checks are skipped. |
| sends your transaction anywhere | Counterparty checks run against a snapshot file you already downloaded. Nothing leaves the device unless you configure `rpc` or `intel`, and `intel` receives only the entity keys it is asked about: never the transaction, its XDR or its hash. |

### 1. Install

`@sorosentinel/guard-core` is `"private": true` in `packages/core/package.json` and is **not published to npm**. For now, use it from source: vendor the repo, or point your bundler at `packages/core/src/index.ts`, which is ESM TypeScript that Node runs through its built-in type stripping.

```bash
corepack enable pnpm          # pins pnpm 10.34.7 by sha512 from package.json
git clone https://github.com/SoroSentinel/Sorosentinel-guard.git
cd Sorosentinel-guard
make deps
make verify                   # typecheck + tests + Intel's pinned vectors
```

`package.json` declares `engines.node: >=22.12.0`, but not every 22.x strips types without a flag. If `node <file>.mts` fails on an unknown file extension, use Node 24, which CI runs, instead of adding a flag.

### 2. Run it once, from the artifacts in this repo

This needs no external services, keys or accounts. Intel's pinned signing vector supplies a real snapshot, and the committed fixtures supply a real envelope.

```bash
V=$(mktemp -d)
export TMPDIR_SNAP="$V/snapshot.json"
export TMPDIR_TX="$V/tx.b64"

node -e '
  const fs = require("node:fs");
  const v = JSON.parse(fs.readFileSync("intel-schemas/snapshot_signing.json", "utf8"));
  fs.writeFileSync(process.env.TMPDIR_SNAP, JSON.stringify(v.snapshot, null, 2));
  console.log("key_id=" + v.snapshot.key_id);
  console.log("public_key=" + v.public_key_hex);
'
node -e '
  const fs = require("node:fs");
  fs.writeFileSync(process.env.TMPDIR_TX,
    JSON.parse(fs.readFileSync("fixtures/tx/hostile/hashx_signer.json", "utf8")).xdr);
'
```

You should see `key_id=test-key-1` and `public_key=ea4a6c63e29c…`, the vector's own 64-hex public key. The vector's seed is documented as a test key, so the format and signature are real but the trust is not. A snapshot signed with a production key goes through exactly the same verification code.

```bash
node examples/analyze-transaction/analyze.mts \
  --network public --snapshot "$TMPDIR_SNAP" \
  --key-id test-key-1 --public-key ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c \
  --xdr-file "$TMPDIR_TX" --as-of 2026-10-27T00:01:00Z
```

```text
status: findings_present
tx_hash: e785adde762d0d03a687fdc36e6fccc452f19f01871f5e81c7db79a0f9bc0d60
network: public
operations: 1
snapshot: verified
effects: 1
  GCFIRY65… native delta_min=-100 delta_max=0 assurance=ledger
findings: 1
  critical G-SIGNER-ADDED op=0 account=GCFIRY65… signer=XAEQSCIJ… signer_type=hash_x weight=1
not_checked: NC-EXECUTION-TIME
```

The output above is verbatim except for the two account strings and the hash(x) signer. Those are the fixture's own test-vector keys, shortened here so the guide doesn't look like it carries a real user's address. `delta_min=-100` is the worst case in stroops: the most this transaction can take.

Run the same command without `--as-of` and you get `snapshot: stale`, `status: partial` and `not_checked: NC-COUNTERPARTY-SIGNALS, NC-EXECUTION-TIME`. The vector's snapshot was generated on 2026-10-27, and without `--as-of` the reference time is now. Your UI has to handle exactly this case, so it's worth seeing on purpose.

### 3. Configure a call

`analyze(xdr, ctx)` takes one `ctx`, and you have to decide every field in it:

```ts
import { analyze, analyzeAsync } from "./packages/core/src/index.ts";
import type { AnalyzeContext } from "./packages/core/src/index.ts";

const ctx: AnalyzeContext = {
  networkPassphrase: "Public Global Stellar Network ; September 2015",
  asOf: new Date(),
  snapshot: { data: snapshotJson, pinnedKeys: { "key-id": publicKeyBytes } },
  rpc: { url: "https://rpc.example", timeoutMs: 5_000 },   // analyzeAsync only
  intel: { url: "https://intel.example" },                  // analyzeAsync only, optional
};
```

| Field | Notes |
|---|---|
| `networkPassphrase` | The network you will sign **for**. Guard reads the passphrase off the envelope; this is the value you expect. A network it doesn't know (standalone, a fork) becomes `network: "unknown"` plus `G-NETWORK-UNKNOWN`, never a clean result. |
| `asOf` | The reference time, from the caller. Guard consults a snapshot only when this is set; without it `snapshotStatus` is `no_as_of` and counterparties go unchecked. |
| `snapshot.pinnedKeys` | Key id → 32 raw public-key bytes, pinned in **your** build. A snapshot whose `key_id` isn't in the map is not used. Guard verifies the Ed25519 signature itself and never trusts an unsigned snapshot. |
| `snapshot.maxAgeSeconds` | Optional; default 900 (15 minutes). Past that, `snapshotStatus` is `"stale"`. Show it as "protection data stale", never as silence. |
| `snapshot.data` | The snapshot as fetched. **Pass the raw bytes (`Uint8Array`) or the response text**, so Guard can refuse anything over `maxBytes` before parsing. An object you parsed yourself skips the byte cap; only the 1,000,000-entry cap applies. |
| `snapshot.minVersion` | Optional, for rollback protection. Store `result.snapshotVersion` (set when `snapshotStatus` is `verified`) and pass it back here; a lower version is rejected as `rollback`. Anything other than a positive integer is `invalid_options`, so a bad value can't quietly switch the check off. |
| `snapshot.maxBytes` | Optional; default 40 MiB (`MAX_SNAPSHOT_BYTES`). |
| `snapshot.declaredLength` | Optional: the response's `Content-Length`, if you parse the JSON yourself. Above `maxBytes`, the snapshot is refused unread. |
| `snapshot.revokedKeyIds` | Optional: key ids to refuse even though they're pinned (`revoked_key`). Like `pinnedKeys`, this is your own configuration and takes effect when you ship it. Intel does not publish a signed revocation list yet. |
| `rpc.url` | The endpoint `analyzeAsync` uses for simulation and SEP-29 lookups. Must be HTTPS (plain HTTP is allowed for loopback only). No other endpoint receives data. |
| `intel.url` | Optional: Intel's read API. `analyzeAsync` uses it **only** for counterparties the snapshot didn't settle; if a fresh snapshot named every entity, nothing is sent. HTTPS is enforced here too, and more strictly: a snapshot is signed but an API reply isn't, so the transport is the only proof the answer came from Intel. Guard sends one `POST /v1/entities:batchGet` with the network, type and key of each counterparty (at most 100) and nothing else. A timeout, HTTP error or unexpected reply leaves `NC-COUNTERPARTY-SIGNALS` in place: the fallback can add findings but can never close the gap. |
| `intel.timeoutMs` | Same rules as `rpc`: default 10 s, and anything above 60 s is refused rather than cut down. |

To fetch a snapshot from Intel, pass `network`, which is **required** (`schemas/openapi/intel.v1.yaml` in Intel, `/v1/snapshots/latest`, operation `getLatestSnapshot`):

```bash
curl -fsS 'https://<intel-host>/v1/snapshots/latest?network=public' -o snapshot.json
```

Intel currently signs snapshots with an interim key file. ADR 0006 chose Cloud KMS Ed25519, but the KMS signer (Intel issue #34) is still waiting for approval. Until then, pin the key id and public key Intel gives you out of band, and expect them to change.

The rotation design (ADR 0006, Intel ARCHITECTURE OE4) keeps **two active key ids**, with the keyset pinned in Guard and a revocation list in each release. That's why `pinnedKeys` is a map: you can pin the incoming key before the outgoing one retires, and a snapshot signed with a key you've revoked won't verify. There is no rotation runbook yet. Intel's `docs/project_structure.md` lists `runbooks/snapshot-key-rotation.md` as planned.

### 4. Handle every status

There are four statuses, and a host must render all four. [ADR 0005 (draft)](docs/adr/0005-guard-integrator-contract.md) sets out that contract: six things a host must show, none of which can be hidden. It's still a draft; one open question is who enforces it. The reference host is `examples/analyze-transaction/analyze.mts`. `packages/core/test/example.test.ts` runs it over the fixtures, which keeps the reference from shrinking to the easy case, so read that test as the executable version of this table.

| `status` | Meaning | What the UI must do |
|---|---|---|
| `findings_present` | At least one finding fired. | Show **every** finding, worst first, with `operationCount` and `txHash`. |
| `no_issues_found` | Everything that applied was checked, and nothing fired. | Show it **together with** `notChecked`. No data does not mean no risk. |
| `partial` | Something couldn't be checked: a stale snapshot, a failed simulation, an operation with no derived effects. | Still show the findings, and name the gap. Never collapse it into "no issues". |
| `unanalyzable` | The envelope didn't decode (`decode_failed`, `input_too_large`, `invalid_network_passphrase`). | Stop and tell the user it couldn't be analyzed. `txHash` is `null` and there is no operation count. |

Integrators most often get two things wrong:

- **Treating `partial` as `no_issues_found`.** If you show `findings.length === 0` as "all clear", a stale snapshot becomes false reassurance, which is the exact failure this product exists to prevent.
- **Letting `unanalyzable` through.** `analyze()` never throws, so there is no exception to catch. If you branch only on `findings_present`, an undecodable transaction passes straight through.

The `notChecked` codes you'll see:
- `NC-DECODE`
- `NC-EXECUTION-TIME`, always present, because behaviour when the transaction lands can differ from what was simulated
- `NC-COUNTERPARTY-SIGNALS`, unless Intel has an answer for every asset, account and contract. Its detectors cover assets only so far, so a transaction that names another account or a contract is `partial` at best, even with a verified snapshot
- `NC-OPERATION-EFFECTS`, when an operation's balance changes can't be worked out in full. That includes operations whose asset or amount is only on the ledger: account merges, claims and clawbacks of claimable balances, and liquidity-pool deposits and withdrawals. What is known about them is still listed
- `NC-SIMULATION`, when a contract call wasn't simulated, or the RPC endpoint didn't confirm that it serves the transaction's network
- `NC-NETWORK-COVERAGE`
- `NC-MEMO-REQUIRED`

On latency: `analyze` is synchronous and uses no network. Its p95 was **1.4 ms** over 35 fixtures with a verified snapshot. `analyzeAsync` adds the simulation round trip, and its p95 was **454 ms** in one testnet run, almost all of it network time. Intel's `docs/runbooks/guard-latency-baseline-2026-10.md` has the full record and its caveats.

### 5. Findings text: show facts for now

`Finding.statement` is typed `null` on purpose. Public prose comes only from the wording renderer (`packages/core/src/wording/render.ts`), which refuses any template counsel hasn't approved. As of 2026-10-29, **all twelve** Intel templates and the standard attribution are `status: draft` (`wording/templates/en/*.yaml`, Intel issue #32).

Give the real `tx.signer_added.v1` template to the renderer and you get exactly this:

```json
{"ok":false,"error":{"code":"not_approved","detail":"template tx.signer_added.v1 is draft"},
 "facts":{"account":"G…","signer":"X…","weight":"1","as_of":"2026-10-27T00:01:00Z"}}
```

So today the fail-closed path is the only path. Show `facts` as structured data, for example a table of account, signer and weight. **Do not write your own sentences about what the transaction means**: wording invented in the wallet is what G-12 exists to prevent. `statement` will start filling in when Intel #32 lands, without any change to your code.

When it does, the call is `Renderer.create(registry, { methodologyUrl, reviewUrl }).render({ templateId, severity, asOf, method, rulesetVersion, slots })`, with `slotValue(type, raw)` for typed slots. There is deliberately no free-text slot type.

You don't have to build the display yourself. `renderFindings(result, { doc, statementFor?, labels?, headingLevel? })` from `packages/core/src/ui/findings.ts` (exported from the package index) is the reference view for PRD G-12. It builds one plain-DOM `<section role="region">` and writes **no prose of its own**:

- Its only text is field names (`DEFAULT_LABELS`, which you can override).
- Every value goes through `sanitizeUntrusted` and reaches the DOM through `createTextNode`.
- Nothing untrusted becomes a link.
- `assurance` is shown as its code when it isn't `ledger`.
- If you omit `statementFor`, or a render fails, it falls back to the finding's structured facts, which is what the draft-template state produces.

`node packages/core/scripts/demo-findings.ts` writes a page showing every display state (many operations, a critical finding, an unbounded delta, a merge) under `$TMPDIR`, so you can read the markup in a browser. Pass a path to choose where it goes, or `--with-wording` to render the templates. `packages/core/test/ui-findings.test.ts` is the executable version of the contract.

### 6. Data handling in your UI

- **Amounts are `bigint` stroops**: 7-decimal fixed point, never a float. `deltaMax: null` means *unbounded*, which is the case a user most needs to see. Show the worst side first ("up to X").
- **`assurance`** is `"ledger"` or `"contract_reported"`. The second comes from contract events, not the ledger, and must never be shown as ledger truth.
- **Asset codes, memos, domains and every other string from the transaction are chosen by whoever built it.** Pass them through `sanitizeUntrusted` before they reach the DOM or a terminal (it strips control and bidi characters and caps the display length). Use `escapeHtml` for HTML, and never turn them into links.
- **Don't log raw XDR or user addresses by default** (AGENTS.md §6). The example prints them because it's a local CLI over fixtures; a production host should not.
- Findings are ordered and complete. Render `r.findings` in full, never `slice(0, 3)`.

### 7. Before you ship

- [ ] `partial` and `unanalyzable` each produce a visible state, and neither reads as "no issues".
- [ ] A `snapshotStatus` other than `verified` is shown to the user. `stale` is the "protection data stale" state.
- [ ] Every finding renders with `operationCount` and `txHash`. For a fee bump, that's the inner hash, the one that is actually signed.
- [ ] Your build pins the snapshot key id and public key, and you have a plan for rotating them.
- [ ] You configure and audit the RPC endpoint, and `intel` too if you set it. Nothing else leaves the device.
- [ ] Amounts are `bigint`, worst case first, and `assurance` is shown.
- [ ] Untrusted strings are sanitized, and none of your own wording describes a transaction. If you render the view yourself instead of using `renderFindings`, `packages/core/test/ui-findings.test.ts` lists what `renderFindings` already guarantees.
- [ ] `make verify` passes in your fork, and Intel's pinned vectors still pass, because they are the contract.

## Repository layout

| Path | What |
|---|---|
| `packages/core/src/decode/` | Envelope, operation and authorization-entry decoder |
| `packages/core/scripts/` | Fixture generator, replay harness, latency benchmark |
| `packages/cli/` | The `sorosentinel` CLI and the npm package build ([README](packages/cli/README.md)) |
| `packages/mcp/` | Stdio MCP server: `check_transaction`, `check_auth_entry`, `explain_codes` |
| `packages/extension/` | Manifest V3 browser extension, plus the DOM renderer it shares with the playground ([README](packages/extension/README.md)) |
| `packages/playground/` | Web playground deployed to GitHub Pages ([README](packages/playground/README.md)) |
| `packages/adapter-reference/` | Reference SEP-43 wallet wrapper: analyze, review, then sign |
| `fixtures/tx/` | Generated benign and hostile transaction fixtures |
| `fixtures/auth_entry/` | Generated benign and hostile authorization-entry fixtures |
| `examples/analyze-transaction/` | Reference host for the four statuses ([README](examples/analyze-transaction/README.md)) |
| `examples/wallet-adapter/` | Reference signing flow in front of a stub wallet ([README](examples/wallet-adapter/README.md)) |
| `examples/signing-check/` | An app's own list of what it may sign, checked before a raw-hash signature ([README](examples/signing-check/README.md)) |
| `docs/` | Generated copies of the canonical docs (edit them in Intel) |

## Contributing

Questions and coordination happen in [Issues](https://github.com/SoroSentinel/Sorosentinel-guard/issues). Every issue is labelled by difficulty, type and area, and `good first issue` is the place to start. Comment on one to be assigned, then follow [CONTRIBUTING.md](CONTRIBUTING.md) and the [code of conduct](CODE_OF_CONDUCT.md). Every PR must pass `make verify`. AI coding agents must follow [AGENTS.md](AGENTS.md).

## Security

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md), not in a public issue. This code has **not been audited**.

## Contributors

[![Contributors](https://contrib.rocks/image?repo=SoroSentinel/Sorosentinel-guard)](https://github.com/SoroSentinel/Sorosentinel-guard/graphs/contributors)

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
