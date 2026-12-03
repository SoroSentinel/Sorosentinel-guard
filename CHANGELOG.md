# Changelog

All notable changes to this repository. Versions follow [Semantic Versioning](https://semver.org/); until 1.0, minor versions may add findings and patch versions fix bugs.

## [Unreleased]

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
