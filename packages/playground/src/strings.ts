/**
 * Every sentence the playground adds, in one place, so `test/text.test.ts` runs
 * all of it through Intel's blocklist (AGENTS.md §5) and refuses the word
 * "safe" (§3.1). Result wording comes from the extension's catalog, which is
 * linted the same way, so the page and the extension cannot disagree.
 *
 * These strings describe the tool and how each example was built. They never
 * describe a counterparty: findings stay codes and facts.
 */

export const P = {
  title: "SoroSentinel Guard playground",
  heading: "Check a Stellar transaction before you sign it",
  lede:
    "Paste a transaction envelope, a web+stellar:tx link, or JSON with an \"xdr\" field. You will see what it does to each account, which checks fired, and what was not checked.",
  privacy:
    "Runs entirely in your browser. Nothing you paste is uploaded: no RPC call, no Intel lookup, no analytics. A secret key is refused and never shown.",
  examplesHeading: "Try an example",
  groups: {
    everyday: "Everyday transactions",
    tricky: "Transactions built to mislead",
    input: "Input mistakes",
  },
  bookSummary: "Address book (optional)",
  bookHelp:
    "One address per line, with an optional label. Any address in the transaction that differs from one here but shares its first and last characters is marked as a lookalike. Kept in this tab only.",
  bookPlaceholder: "GABC…XYZ  Exchange deposit",
  snapshotToggle: "Use Intel's signed snapshot",
  snapshotToggleHelp:
    "Downloads Intel's signed list of flagged accounts, assets and contracts, once per check, and verifies its signature against a key pinned in this page. Off by default; without it, counterparties are not looked up.",
  snapshotUnavailable: "Not available yet: Intel has not published its snapshot signing key.",
  authEntryToggle: "Read the input as a Soroban authorization entry",
  authEntryHelp:
    "Authorization entries are recognised automatically. Turn this on to read the input only as an authorization entry: anything that does not decode as one is reported as unanalyzable, never as a clean result.",
  /**
   * One line per snapshot state (`describeSnapshot` in run.ts). {count} and {time}
   * are filled from the verified snapshot's own metadata. Every line says what was
   * and was not looked up; none of them claims anything about a counterparty.
   */
  snapshotState: {
    off: "No Intel snapshot is in use, so accounts, assets and contracts were not looked up.",
    verified: "Intel's signed snapshot was verified and used: {count} entries, generated {time}.",
    stale: "Intel's snapshot is older than the maximum age and was not used, so accounts, assets and contracts were not looked up.",
    error: {
      download: "Intel's snapshot could not be downloaded, so accounts, assets and contracts were not looked up.",
      verification: "Intel's snapshot did not verify against the pinned key and was not used, so accounts, assets and contracts were not looked up.",
      unavailable: "Intel's snapshot could not be used, so accounts, assets and contracts were not looked up.",
    },
  },
  emptyResult: "Pick an example or paste a transaction, then choose Check.",
  working: "Checking…",
  resultLabel: "Result",
  /** Spoken by the status region when a check ends. `{…}` marks the values filled in. */
  announce: {
    transaction: "Check finished. Status: {status}. Findings: {findings}. Operations: {operations}.",
    authEntry: "Check finished. Status: {status}. Findings: {findings}. This is an authorization entry, not a transaction.",
    failure: "The check could not run. The reason is in the result panel.",
  },
  shareNote: "The link in your address bar now reproduces this check. The transaction is in the part after #, which browsers never send to a server.",
  noSnapshot: {
    title: "Offline: no Intel snapshot",
    detail:
      "This page does not load Intel's signed snapshot, so accounts, assets and contracts were not looked up. The result is partial until a snapshot is used; the CLI and SDK accept a pinned one.",
  },
  /** Replaces the extension's hints, which point at its Settings tab. Keyed by not-checked code. */
  notCheckedHints: {
    "NC-COUNTERPARTY-SIGNALS":
      "To check assets, from a terminal: sorosentinel check --snapshot <file> --pin <id>=<key>. Intel has no data about accounts or contracts yet.",
    "NC-SIMULATION": "This page makes no RPC call, so invocations are never simulated. The CLI simulates with --rpc <https url>.",
    "NC-MEMO-REQUIRED": "This page makes no RPC call, so the destinations' data entries were not read. The CLI reads them with --rpc <https url>.",
  },
  terminalHeading: "Same checks from a terminal",
  terminalCommands: [
    "npm install -g https://github.com/SoroSentinel/Sorosentinel-guard/releases/latest/download/sorosentinel.tgz",
    "sorosentinel check -f tx.txt",
    "pbpaste | sorosentinel check --json",
  ],
  terminalNote: "The first line installs the CLI from its GitHub release (it is not on the npm registry). The CLI adds account audits, contract scans, allowance checks and an MCP server for AI assistants.",
  links: {
    source: "Source on GitHub",
    cli: "CLI documentation",
    intel: "Intel documentation",
  },
  unexpected: "The page hit an unexpected error and checked nothing. Reload and try again; if it repeats, please open an issue.",
  secretKeyWarning: {
    message: "Refused: the input contains a Stellar secret key (S...). It was cleared and never stored or sent.",
    note: "SoroSentinel only needs the unsigned transaction. Anyone who has seen that key can control the account; if it was shared anywhere, move the funds to a new account.",
  },
  technicalDetails: {
    summary: "Raw technical details",
    txHash: "Signing tx hash",
    innerTxHash: "Inner tx hash",
    sequence: "Sequence number",
    fee: "Fee",
    opCount: "Operation count",
    envelope: "Envelope type",
    envelopeKinds: {
      tx_v0: "Transaction v0",
      tx: "Transaction v1",
      fee_bump: "Fee bump",
    },
    stroopsUnit: "stroops",
    innerFeeLabel: "inner",
    unavailable: "Unavailable (not decoded)",
  },
} as const;

export const EXAMPLE_TEXT = {
  payment: { label: "Plain XLM payment", detail: "One payment between two accounts." },
  merge: { label: "Close an account", detail: "Account merge: every lumen moves to another account." },
  buried: {
    label: "Signer change after 49 payments",
    detail: "An account-control change placed after 49 dust payments, where a reviewer scrolling a wallet prompt stops reading.",
  },
  otherSource: {
    label: "Spends another account",
    detail: "One operation names a different source account, so a second account's funds move too.",
  },
  hashx: { label: "Hash(x) signer", detail: "Adds a signer that is a hash preimage rather than a key." },
  noExpiry: { label: "No expiry", detail: "No upper time bound: valid until its sequence number is used." },
  noMemo: {
    label: "Payment without a memo",
    detail: "A payment with no memo to an account that may require one (SEP-29). This page makes no RPC call, so the destination is not read and the memo requirement is listed as not checked.",
  },
  feeBump: {
    label: "Fee paid by another account",
    detail: "A fee bump: an outer account pays the fee for a transaction that another account built. Effects are listed per account, so the fee payer appears next to the sender and the receiver.",
  },
  unknownNetwork: {
    label: "Unknown network",
    detail: "Signed for a network passphrase that Intel does not cover. The result stays partial and says the network is unknown, rather than judging the transaction.",
  },
  lookalike: {
    label: "Lookalike address",
    detail: "Your address book holds a saved address; the payment goes to a different one with the same first and last characters.",
  },
  sep7: { label: "web+stellar link", detail: "A SEP-7 link carrying a transaction and an origin domain (not verified)." },
  truncated: { label: "Cut-off paste", detail: "A valid envelope cut off mid-operation." },
  secret: { label: "Secret key by mistake", detail: "A randomly generated secret key: refused and never echoed." },
  address: { label: "Address instead of a transaction", detail: "An account address where an envelope belongs." },
} as const;
