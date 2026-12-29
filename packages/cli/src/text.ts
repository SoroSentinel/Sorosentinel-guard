/**
 * Every sentence the CLI can print, in one place, so `test/text.test.ts` can run
 * all of it through Intel's blocklist (AGENTS.md §5) and refuse the word "safe"
 * (§3.1).
 *
 * These strings describe the tool: its input, its configuration and which
 * checks ran. None of them says anything about an account, asset, contract or
 * domain. Statements about a transaction's counterparties stay structured
 * facts until their wording templates are counsel-approved, exactly as in the
 * SDK's findings view.
 */

import type { NotChecked, FindingCode, SnapshotStatus, AnalysisStatus, Severity } from "@sorosentinel/guard-core";

export const STATUS_LABEL: Record<AnalysisStatus, string> = {
  findings_present: "Findings present",
  no_issues_found: "No issues found",
  partial: "Partial",
  unanalyzable: "Unanalyzable",
};

/** Second half of the status line: what the status means for this analysis, never for an entity. */
export const STATUS_NOTE: Record<AnalysisStatus, string> = {
  findings_present: "every check ran",
  no_issues_found: "every check ran; this is not an assurance, see Not checked",
  partial: "some checks did not run, see Not checked",
  unanalyzable: "the input could not be analyzed",
};

export const SEVERITY_LABEL: Record<Severity, string> = {
  critical: "CRITICAL",
  high: "HIGH",
  medium: "MEDIUM",
  low: "LOW",
  info: "INFO",
};

/** What each check looks for. Methodology, written as transaction effects. */
export const FINDING_DESCRIPTION: Record<FindingCode, string> = {
  "G-ACCOUNT-CONTROL": "Changes who can authorize an account: master weight, signing thresholds, or a removed signer.",
  "G-SIGNER-ADDED": "Adds a signer to an account or changes its weight. hash(x) and pre-authorized signers rank highest.",
  "G-NO-EXPIRY": "Has no upper time bound, or one more than 7 days after the check, so a signed copy stays usable.",
  "G-NETWORK-UNKNOWN": "Is for a network SoroSentinel has no Intel data for.",
  "G-MEMO-REQUIRED": "Sends to an account whose SEP-29 data entry asks for a memo, and the transaction has none.",
  "G-DEST-FLAGGED": "Involves an account that appears in the verified Intel snapshot or API.",
  "G-TRUST-FLAGGED": "Involves an asset that appears in the verified Intel snapshot or API.",
  "G-CONTRACT-FLAGGED": "Invokes a contract that appears in the verified Intel snapshot or API.",
};

export const NOT_CHECKED_DESCRIPTION: Record<NotChecked, string> = {
  "NC-DECODE": "The input could not be decoded, so nothing else was checked.",
  "NC-EXECUTION-TIME": "Contract code or ledger state can change between this check and execution.",
  "NC-COUNTERPARTY-SIGNALS": "Some accounts, assets or contracts were not checked against Intel data.",
  "NC-OPERATION-EFFECTS": "The balance changes of some operations could not be worked out in full.",
  "NC-SIMULATION": "Soroban invocations were not simulated.",
  "NC-NETWORK-COVERAGE": "The network has no Intel coverage.",
  "NC-MEMO-REQUIRED": "Destinations were not checked for a SEP-29 memo requirement.",
};

/** How to clear a not-checked code, when a flag can. */
export const NOT_CHECKED_HINT: Partial<Record<NotChecked, string>> = {
  "NC-COUNTERPARTY-SIGNALS":
    "to check assets, pass --snapshot <file> --pin <id>=<key>, or --intel <https url>; Intel has no data about accounts or contracts yet",
  "NC-SIMULATION": "pass --rpc <https url> to simulate",
  "NC-MEMO-REQUIRED": "pass --rpc <https url> to read the destinations' data entries",
};

export const SNAPSHOT_LABEL: Record<SnapshotStatus, string> = {
  verified: "verified",
  not_provided: "not provided",
  no_as_of: "not used (no reference time)",
  not_applicable: "not applicable (no Intel coverage for this network)",
  malformed: "rejected: not a SoroSentinel snapshot file",
  unknown_key: "rejected: signed by a key that is not pinned",
  revoked_key: "rejected: signed by a revoked key",
  bad_signature: "rejected: signature does not verify",
  network_mismatch: "rejected: snapshot is for another network",
  stale: "rejected: older than the maximum age (protection data stale)",
  from_future: "rejected: dated after the reference time",
  rollback: "rejected: version is lower than --min-version",
  invalid_options: "rejected: snapshot options were invalid",
};

export const SNAPSHOT_HINT: Partial<Record<SnapshotStatus, string>> = {
  not_provided: "pass --snapshot <file> --pin <id>=<key> to check counterparties offline",
  malformed: "download the snapshot again from its publisher",
  unknown_key: "check that --pin uses the key id the snapshot names",
  revoked_key: "download a snapshot signed with a current key",
  bad_signature: "download the snapshot again; do not edit it",
  network_mismatch: "use the snapshot for the transaction's network",
  stale: "download a fresh snapshot, or raise --max-age",
  from_future: "check --as-of and the system clock",
  rollback: "a newer snapshot was seen before; download the latest one",
  invalid_options: "check that --max-age and --min-version are positive numbers",
};

const COMMANDS_HELP = `Commands
  check [input]   Check a transaction before you sign it (the default command)
  snapshot fetch  Download Intel's signed snapshot and verify it against a
                  key you pin (saved as snapshot-<network>-latest.json)
  audit <G...>    Report how an account can be authorized today
  contract <C...> Scan a deployed contract's WASM with the pinned scanner
  watch <G...>    Emit a JSON event whenever an account changes
  allowances <G...> List token allowances; optionally build an unsigned revoke
  link [input]    Print a web playground link that repeats this check
  codes           List every finding and not-checked code
  help            Show this help
  version         Print the version`;

export const T = {
  usage: `sorosentinel: see what a Stellar transaction does before you sign it

Usage
  sorosentinel check <xdr | web+stellar:tx?... | json>
  sorosentinel check -f tx.txt
  pbpaste | sorosentinel check

${COMMANDS_HELP}

Input
  A base64 transaction envelope, a Soroban authorization entry, a SEP-7
  "web+stellar:tx?xdr=..." request, or JSON with an "xdr" field. "-" or no
  argument reads stdin. Whitespace and line breaks are ignored.

Options
  -n, --network <name>    public (default), testnet, futurenet, standalone,
                          or a full network passphrase
      --rpc <url>         Stellar RPC endpoint (https); enables simulation
                          and SEP-29 memo checks. Env: SOROSENTINEL_RPC_URL
      --intel <url>       Intel API endpoint (https), asked only about
                          entity keys. Env: SOROSENTINEL_INTEL_URL
      --snapshot <file>   Signed Intel snapshot, checked offline
      --snapshot-url <u>  Download the signed snapshot from this https URL
                          instead (verify with --pin; default URL is Intel's)
      --pin <id>=<key>    Snapshot public key (G... or 64 hex); repeatable
      --min-version <n>   Refuse snapshots older than this version
      --max-age <sec>     Snapshot maximum age (default 900)
      --out <path>        "snapshot fetch": where to save it ("-" for stdout)
      --known <file>      Your address book: one address per line, optional
                          label after it. Flags lookalike addresses.
                          Env: SOROSENTINEL_KNOWN
      --asset CODE:ISSUER Read this trustline in "audit"; repeatable
      --scanner <path>    "contract": the pinned scan binary, or
                          docker:<image> to run a local image as a sandbox
      --scanner-sha256    "contract": expected sha256 of the local scan binary
      --every <dur>       "watch": poll interval (60s default, 15s minimum)
      --state <file>      "watch": where the baseline is kept
      --webhook <url>     "watch": POST each event to an https URL
      --exec <path>       "watch": run this program per event, event on stdin
      --build-revoke C:G  "allowances": build an unsigned revoke envelope
                          for this token:spender row (never signed)
      --as-of <time>      Reference time, ISO 8601 (default: now)
      --timeout <ms>      Per-request network timeout (default 10000)
      --offline           Ignore RPC and Intel settings from the environment
      --fail-on <level>   Exit 1 only for findings at or above: critical,
                          high, medium, low, info (default), none
      --json              Machine-readable output
      --no-color          Plain text (NO_COLOR is honored too)
  -f, --file <path>       Read the input from a file

Exit codes
  0 no issues found   1 findings   2 usage or input error
  3 partial           4 unanalyzable   5 configuration error

Nothing is sent anywhere unless you pass --rpc, --intel or --snapshot-url.
SoroSentinel never needs your secret key.`,

  welcome: `sorosentinel: see what a Stellar transaction does before you sign it

Nothing to check yet. Try one of these:

  sorosentinel check AAAAAgAAAA...            a base64 transaction envelope
  sorosentinel check 'web+stellar:tx?xdr=...' a SEP-7 signing request
  pbpaste | sorosentinel check                whatever is on your clipboard
  sorosentinel check -f tx.txt --network testnet

Run "sorosentinel help" for every option.`,

  pastePrompt: "Paste the transaction, then press Ctrl-D (Ctrl-Z then Enter on Windows).",

  // Input problems (exit 2). None of these echoes the input back.
  emptyInput: "No input: the argument or stdin was empty.",
  emptyStdin: "No input received on stdin.",
  secretKey:
    "Refused: the input contains a Stellar secret key (S...). Never paste secret keys; it was not processed or stored. " +
    "SoroSentinel only needs the unsigned transaction. Anyone who has seen that key can control the account: " +
    "if it was shared anywhere, move the funds to a new account.",
  secretKeyInArgs:
    "It was passed as a command-line argument, so it may be in your shell history. Clear it (for example: history -c).",
  account: "This is an account address, not a transaction. Pass the transaction envelope (base64 XDR) you were asked to sign.",
  accountMuxed: "This is a muxed account address (M...), not a transaction. Pass the transaction envelope (base64 XDR) you were asked to sign.",
  contract: "This is a contract address (C...), not a transaction. Pass the transaction envelope (base64 XDR) that invokes it.",
  txHash: "This looks like a transaction hash. A hash cannot be decoded; pass the transaction envelope (base64 XDR) instead.",
  sep7Unsupported: (op: string) => `SEP-7 "${op}" requests are not supported yet; only "web+stellar:tx?xdr=..." is.`,
  sep7MissingXdr: 'This SEP-7 request has no "xdr" parameter.',
  sep7Ambiguous: (param: string) =>
    `This SEP-7 request repeats the "${param}" parameter. Wallets disagree on which copy wins, so it was not analyzed.`,
  jsonInvalid: "The input starts with { but is not valid JSON.",
  jsonNoXdr: 'The JSON has no string field named "xdr", "envelope_xdr", "envelopeXdr", "tx" or "transaction".',
  notBase64Char: (position: number) =>
    `Not base64: character ${position} (ignoring whitespace) is outside the base64 alphabet. ` +
    "Check that the whole envelope was copied.",
  notBase64Length: (length: number) =>
    `Not base64: ${length} characters is not a multiple of 4, which usually means the envelope was cut off while copying.`,
  tooLarge: (length: number, max: number) => `Input is ${length} characters; the limit is ${max}.`,
  stdinTooLarge: (max: number) => `Input on stdin is larger than ${max} bytes.`,
  otherXdr: (type: string, note: string) => `This is valid XDR, but a ${type}, not a transaction envelope. ${note}`,
  otherXdrNote: {
    TransactionResult: "A result describes a transaction that already ran; there is nothing left to sign.",
    TransactionMeta: "Metadata describes a transaction that already ran; there is nothing left to sign.",
    LedgerEntry: "A ledger entry is account or contract state, not something you sign.",
    LedgerKey: "A ledger key names a piece of state, not something you sign.",
  } as Record<string, string>,
  notXdr: "The input is base64, but not a transaction envelope or authorization entry the decoder recognizes.",

  // Usage problems (exit 2).
  unknownCommand: (cmd: string, suggestion: string | null) =>
    `Unknown command "${cmd}".` + (suggestion === null ? ' Run "sorosentinel help".' : ` Did you mean "${suggestion}"?`),
  badOption: (detail: string) => `${detail}. Run "sorosentinel help".`,
  tooManyInputs: "Pass one input at a time.",
  inputAndFile: "Pass the input as an argument or with --file, not both.",
  unknownNetwork: (name: string) =>
    `Unknown network "${name}". Use public, testnet, futurenet, standalone, or a full passphrase.`,
  networkConflict: (flag: string, input: string) =>
    `--network is ${flag}, but the input itself names ${input}. Remove one so it is clear which network you will sign for.`,
  badAsOf: "--as-of must be an ISO 8601 time, for example 2026-12-03T12:00:00Z.",
  badInteger: (flag: string, min: number, max: number) => `${flag} must be a whole number from ${min} to ${max}.`,
  badFailOn: "--fail-on must be one of critical, high, medium, low, info, none.",
  pinWithoutSnapshot: "--pin only applies with --snapshot.",
  snapshotWithoutPin:
    "A snapshot is only trusted against a key you pinned. Add --pin <id>=<key> with the publisher's key.",
  badPin: (value: string) => `--pin "${value}" must be <id>=<key>, the key being a G... public key or 64 hex characters.`,
  duplicatePin: (id: string) => `--pin names key id "${id}" twice.`,
  insecureUrl: (flag: string) => `${flag} must be an https URL (http is allowed only for localhost).`,
  badUrl: (flag: string) => `${flag} is not a valid URL.`,
  snapshotUrlAndFile: "Pass --snapshot or --snapshot-url, not both.",
  snapshotFetchUsage:
    "Usage:\n  sorosentinel snapshot fetch --pin <id>=<key> [--network public] [--out <path>]\n  sorosentinel snapshot verify <file> --pin <id>=<key> [--network public] [--max-age <sec>]",
  snapshotVerifyUsage: "Usage: sorosentinel snapshot verify <file> --pin <id>=<key> [--network public] [--max-age <sec>]",
  snapshotUnknownSub: (sub: string) =>
    `Unknown "snapshot" subcommand "${sub}". Use "fetch" or "verify". Run "sorosentinel help".`,
  snapshotNeedsPin:
    "Pinning a key is required: without one the downloaded file cannot be verified, so it would not be trustworthy. Add --pin <id>=<key>.",
  snapshotNetworks: "Signed snapshots are published for public and testnet only.",
  snapshotUnreachable: (reason: string) =>
    `Could not download the signed snapshot (${reason}). Nothing was analyzed with it; check the URL and the connection.`,
  snapshotRejected: (label: string, hint: string | null) => `The downloaded snapshot was not used: ${label}.${hint === null ? "" : ` ${hint}`}`,
  snapshotFileRejected: (label: string, hint: string | null) => `The snapshot file was rejected: ${label}.${hint === null ? "" : ` ${hint}`}`,
  snapshotWrote: (path: string, version: number, keyId: string) =>
    `Saved ${path}: version ${version}, key ${keyId}, signature verified against your pinned key.`,
  snapshotVerified: (path: string, version: number, entries: number, keyId: string) =>
    `Verified ${path}: version ${version}, ${entries} ${entries === 1 ? "entry" : "entries"}, key ${keyId}, signature verified against your pinned key.`,
  snapshotNoWriter: "This build cannot write files; pass --out - to print the snapshot instead.",

  // Address book (--known).
  bookSecret: (path: string) =>
    `Refused: ${path} contains a Stellar secret key. An address book holds public addresses only; remove the key and move any funds it controls.`,
  bookBadLine: (path: string, line: number) =>
    `${path} line ${line} does not start with a valid G..., M... or C... address. Format: one address per line, optional label after it, # for comments.`,
  bookTooMany: (max: number) => `The address book has more than ${max} entries.`,
  bookNotProvided: "not provided; pass --known <file> to compare addresses with your own list",
  bookEmpty: "the file has no addresses, so nothing was compared",
  bookDuplicates: (n: number) => `${n} duplicate line${n === 1 ? "" : "s"} ignored`,
  bookLookalike:
    "shares its first and last characters with an address in your book but is a different address. Compare every character before sending.",
  bookNotListed: "not in your address book",

  // Configuration problems (exit 5).
  fileNotFound: (path: string) => `File not found: ${path}`,
  fileIsDirectory: (path: string) => `${path} is a directory, not a file.`,
  fileUnreadable: (path: string) => `Cannot read ${path} (permission denied or I/O error).`,
  fileTooLarge: (path: string, max: number) => `${path} is larger than ${max} bytes.`,
  rpcMismatch: (served: string, wanted: string) =>
    `The RPC endpoint serves ${served}, but the transaction is checked for ${wanted}. ` +
    "Simulating on the wrong network gives meaningless results; use an endpoint for the same network.",

  // Lines inside a report.
  rpcUnreachable: (reason: string) => `unreachable (${reason}); simulation and memo checks skipped`,
  rpcUnexpected: "did not answer getNetwork as expected; simulation and memo checks skipped",
  networkAssumed: "assumed; pass --network to be explicit",
  unverified: "not verified",
  callbackNote: "the signed transaction is sent to this URL, not to the network",
  noUpperBound: "no upper bound",
  none: "none",
  rawUnits: "raw units",
  allFindings: "most severe first, none omitted",
  authEntryNote: "An authorization entry is signed on its own, so its effects cannot be simulated here.",
} as const;

export const COMMANDS = ["check", "snapshot", "audit", "contract", "watch", "allowances", "link", "codes", "help", "version"] as const;

/** `sorosentinel link` output. */
export const LINK = {
  badNetwork: "--network for a link must be public, testnet, futurenet or standalone.",
  customNetwork:
    "This transaction is signed for a custom network passphrase, which a playground link cannot carry. Check it with sorosentinel check instead.",
  tooLong: (length: number, max: number) => `The link would be ${length} characters; the playground accepts at most ${max}.`,
  note: "Opening this link repeats the check in your browser. The transaction is after the #, which browsers never send to a server.",
} as const;

/** `sorosentinel audit` output. Facts read from one ledger entry, never a judgment. */
export const AUDIT = {
  title: "Account control:",
  muxed: "Input was a muxed M... address; this audit uses its underlying G... account.",
  network: "Network",
  ledger: "Latest ledger",
  lastModified: "entry last modified in ledger",
  thresholds: "Thresholds",
  master: "master",
  low: "low",
  medium: "medium",
  high: "high",
  flags: "Flags",
  homeDomain: "Home domain",
  sponsorship: "Sponsorship",
  sponsoredOut: "sponsoring",
  sponsoredIn: "sponsored",
  signers: "Signers",
  noSigners: "none beyond the master key",
  signerWeight: "weight",
  observations: "Observations",
  noObservations: "none",
  cautionMark: "!",
  infoMark: "-",
  observation: {
    master_weight_zero_with_signers: "Master weight is 0 and signers exist, so the listed signers authorize this account.",
    signer_alone_meets_high: "One signer's weight on its own meets the high threshold.",
    pre_auth_tx_signer: "A pre-authorized transaction hash is a signer; anyone holding the matching transaction can authorize it.",
    hash_x_signer: "A hash(x) signer is present; whoever knows the preimage can authorize.",
    signed_payload_signer: "An ed25519 signed-payload signer is present.",
    auth_flags: "Account authorization flags:",
    home_domain: "Home domain recorded on the account:",
    signer_lookalike:
      "A signer shares its first and last characters with an address-book entry but is a different address; it resembles",
  },
  trustlines: "Trustlines",
  trustlinesNotEnumerated:
    "Trustlines: not enumerated (RPC cannot list them without their keys); pass --asset CODE:ISSUER for each trustline to read.",
  trustlinesHint: "pass repeatable --asset CODE:ISSUER to read those trustlines",
  trustlineMissing: "not found on this account",
  trustlineBalance: "balance/limit",
  notChecked: "Not checked",
  notCheckedText: "NC-TRUSTLINES, trustlines were not enumerated",
  addressBook: "Address-book lookalike signers:",
  lookalikes: "share both ends with a book entry and are a different address",
  attribution: "Facts read from the ledger entry at the stated ledger; an indicator, not a determination of intent or wrongdoing.",
  none: "none",
  invalidAddress: (v: string) => `"${v}" is not a G... account or M... muxed address.`,
  accountNotFound: (n: string) => `No account ledger entry on ${n}.`,
  accountNotFoundHint: (n: string) =>
    n === "public" ? "Check that the address is right, or try --network testnet." : "Check that the address is right, or try --network public.",
  tooManyAssets: (max: number) => `--asset may be given at most ${max} times.`,
  badAsset: (v: string) => `"${v}" is not CODE:ISSUER (an asset code is 1-12 ASCII letters or digits).`,
  rpcFailure: (display: string, detail: string) => `The RPC endpoint ${display} could not read the ledger (${detail}).`,
  unanalyzable: (what: string) => `The endpoint's reply could not be read (${what}); nothing was assumed.`,
  needsRpc: "--rpc is required: audit reads the account's ledger entry. No ledger data is fetched without it.",
  auditNeedsAddress: 'Usage: sorosentinel audit <G...> --rpc <https url>',
} as const;

export const CONTRACT = {
  title: "Contract:",
  network: "Network",
  ledger: "Latest ledger",
  wasm: "WASM sha256",
  bytes: "bytes",
  ruleset: "Scanner ruleset",
  indicators: "Indicators",
  noIndicators: "none reported by the scanner",
  informational: "(informational)",
  notChecked: "Not checked",
  none: "none",
  claimedMeta: "Metadata claimed by the WASM, untrusted:",
  attribution:
    "Static indicators from the scanner; informational indicators never raise a level alone. The contract's code was read, never run. An indicator, not a determination of intent or wrongdoing.",
  sacNote: "This is a Stellar Asset Contract: its code is the protocol's, so there is no WASM to scan.",
  invalidContract: (v: string) => `"${v}" is not a C... contract address.`,
  secretKey: "That looks like a Stellar secret key (S...). It was refused and not shown; pass the contract address instead.",
  needsRpc: "--rpc is required: contract needs the contract's ledger entries. No ledger data is fetched without it.",
  contractNeedsAddress: "Usage: sorosentinel contract <C...> --rpc <https url> --scanner <path|docker:image>",
  notFound: (n: string) => `No contract instance ledger entry on ${n}.`,
  codeNotFound: (hash: string) => `No contract code entry for WASM sha256 ${hash}.`,
  restoreNote: "The entry may not exist on this network, or it may be archived and need a restore before it can be read.",
  rpcFailure: (display: string, detail: string) => `The RPC endpoint ${display} could not read the ledger (${detail}).`,
  rpcMismatch: (got: string, want: string) => `The RPC endpoint serves ${got}, not ${want}; nothing was fetched from it.`,
  unanalyzable: (what: string) => `The endpoint's reply could not be read (${what}); nothing was assumed.`,
  tooLarge: (bytes: number, max: number) => `The contract's WASM is ${bytes} bytes; the scanner's cap is ${max}. Nothing was scanned.`,
  needsRunner: "This build cannot start a scanner process.",
  needsScanner: "--scanner is required: pass the pinned scan binary's path, or docker:<image>.",
  badChecksum: "--scanner-sha256 must be 64 lowercase hex characters.",
  badScanner: '--scanner must be a path or "docker:<image>".',
  scannerMissing: (what: string) => `The scanner (${what}) was not found.`,
  scannerHint: "Install the pinned Scan release, or pass --scanner with its path.",
  dockerHint: "Docker was not found; install it, or pass --scanner with the scan binary's path.",
  dockerNotStarted: "Docker could not start the scanner image; the code was not scanned.",
  dockerImageHint: "The image must already be on this machine; it is never downloaded. Build it with `make sandbox` in a Sorosentinel-scan checkout.",
  scannerUnreadable: (p: string) => `Could not read the scanner binary ${p} for its checksum.`,
  scannerTooLarge: (max: number) => `The scanner binary is larger than ${max} bytes.`,
  checksumNeedsFile: "--scanner-sha256 checks a local binary; it cannot check a docker: image.",
  checksumUnsupported: "This build cannot read bytes for a checksum.",
  checksumMismatch: (actual: string, expected: string) => `The scanner binary is sha256 ${actual}, not the expected ${expected}; it was not run.`,
  scannerTimeout: (ms: number) => `The scanner sandbox did not finish within ${ms} ms; the result is partial.`,
  scannerFailed: (detail: string) => `The scanner reported an error (${detail}); the code was not scanned.`,
  scannerOutputUnreadable: "The scanner's output was not the documented ScanReport JSON; nothing was assumed.",
  scannerOutputMismatch: "The scanner's output names a different WASM hash than the ledger entry; nothing was assumed.",
  scannerOutputTooLarge: "The scanner's output was too large to read; nothing was assumed.",
} as const;

export const WATCH = {
  watchNeedsAddress: "Usage: sorosentinel watch <G...> --rpc <https url> [--every 60s] [--state <file>] [--webhook https://...] [--exec <path>]",
  needsRpc: "--rpc is required: watch polls the account's ledger entry. No ledger data is fetched without it.",
  badEvery: (min: number) => `--every must be a duration like 60s or 2m, and at least ${min}s.`,
  badWebhook: "--webhook must be an https URL; events describe an account and are never sent over plain http.",
  badExec: "--exec must be one program path; it is run without a shell and receives the event on stdin.",
  statePath: "Neither XDG_CONFIG_HOME nor HOME is set; pass --state <file>.",
  stateCorrupt: (p: string) => `The state file ${p} is not this CLI's watch state; refusing to replace it (delete it to start over).`,
  stateMismatch: (p: string) => `The state file ${p} keeps a different address or network; use --state to choose a separate file.`,
  stateUnreadable: (p: string) => `The state file ${p} could not be read.`,
  rpcMismatch: (got: string, want: string) => `The RPC endpoint serves ${got}, not ${want}; nothing was fetched from it.`,  stateWriteFailed: (p: string) => `Could not write the state file ${p}; stopping so changes are not silently missed.`,
  needsWriter: "This build cannot write a state file.",
  baseline: "baseline recorded, watching",
  degraded: (failures: number) => `No successful poll in ${failures} attempts; changes may be missed until the endpoint answers again.`,
  recovered: "The endpoint answers again; watching resumed.",
  historyGap: (missed: number) => `The ledger advanced ${missed} ledgers since the last poll, beyond the endpoint's retention window; changes in that gap may be missed.`,
  accountMissing: "No account ledger entry at this address; it may have been merged. Watching continues.",
  webhookFailed: (host: string, attempts: number) => `Could not deliver an event to ${host} after ${attempts} attempts; polling continues.`,
  execFailed: (cmd: string) => `Could not run ${cmd}; polling continues.`,
} as const;

/** `sorosentinel allowances` output. Index facts and live simulation results, never a judgment. */
export const ALLOWANCES = {
  title: "Token allowances:",
  muxed: "Input was a muxed M... address; this list uses its underlying G... account.",
  network: "Network",
  ledger: "Latest ledger",
  sourceIndex: "Allowance index",
  sourceEvents: "History source",
  coverage: (from: number, to: number) => `Indexed events cover ledgers ${from} to ${to}.`,
  coverageUnknown: "The index did not report its coverage window; older allowances may be missing.",
  none: (from: number) =>
    `None found in indexed history since ledger ${from}. Absence of data is not a guarantee: only the covered window and the live check ran.`,
  noneUnknown: "None found in the index. Absence of data is not a guarantee.",
  list: "Allowances",
  amount: "amount",
  expiration: "expiration ledger",
  never: "never",
  indexed: "indexed value; live check did not run",
  notChecked: "Not checked",
  statusLive: "live",
  statusExpired: "expired (the expiration ledger has passed)",
  statusNotLive: "not live (the live check returns 0)",
  statusNotVerified: "not verified (the live check failed; indexed value shown)",
  statusUnanalyzable: "unanalyzable (the token did not answer allowance as an i128)",
  noIndex: "No allowance index is configured, so only RPC events from the node's retained window were scanned.",
  indexUnreachable: (d: string) => `The allowance index at ${d} was unreachable; fell back to RPC events from the node's retained window.`,
  indexNotFound: (d: string) => `The allowance index at ${d} has no entry for this account; fell back to RPC events from the node's retained window.`,
  indexNoCoverage: (d: string) =>
    `The allowance index at ${d} has not covered any ledger yet; fell back to RPC events from the node's retained window.`,
  indexUnreadable: (d: string) => `The allowance index reply from ${d} could not be read; fell back to RPC events from the node's retained window.`,
  eventsUnavailable: (d: string) => `The RPC endpoint ${d} did not answer the event scan; no allowance list was produced.`,
  tooManyRows: (n: number, max: number) => `The index listed ${n} allowances; this build checks at most ${max}. Nothing was checked.`,
  rpcFailure: (display: string, detail: string) => `The RPC endpoint ${display} could not read the ledger (${detail}).`,
  rpcMismatch: (got: string, want: string) => `The RPC endpoint serves ${got}, not ${want}; nothing was fetched from it.`,
  unanalyzable: (what: string) => `The endpoint's reply could not be read (${what}); nothing was assumed.`,
  accountNotFound: (n: string) => `No account ledger entry on ${n}.`,
  accountNotFoundHint: "The live check and the revoke builder both need the account's sequence number; nothing was assumed.",
  needsRpc: "--rpc is required: allowances re-checks each row live and needs the account's ledger entry. No ledger data is fetched without it.",
  allowancesNeedsAddress: "Usage: sorosentinel allowances <G...> --rpc <https url> [--intel <https url>] [--build-revoke C...:G...]",
  badRevoke: "--build-revoke takes C...:G... (token:spender); both must be valid addresses.",
  secretKey: "That looks like a Stellar secret key (S...). It was refused and not shown; pass the token and spender instead.",
  noSuchAllowance: (v: string) => `No allowance row matches ${v}; nothing was built.`,
  revokeBuild: "The revoke envelope could not be built from this account entry; nothing was output.",
  revokeTitle: "Revoke transaction, unsigned:",
  revokeNote: "Review it and sign in your wallet. This tool never signs, submits, or asks for a key.",
  attribution:
    "Allowances are read from approve events and re-checked by simulation at the stated ledger; an observation, not a determination of intent or wrongdoing.",
} as const;
