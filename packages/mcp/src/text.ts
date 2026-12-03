/**
 * Every sentence the MCP server can show an agent or a human, in one place so
 * `test/text.test.ts` can run it through Intel's blocklist and refuse the word
 * "safe", exactly like the CLI catalog (AGENTS.md §3.1, §5). Statements here
 * describe the tool and a transaction's effects, never an entity's character.
 */

export const SERVER_NAME = "sorosentinel-guard";

export const T = {
  instructions:
    "Checks a Stellar transaction or Soroban authorization entry before it is signed, and explains the codes it reports. " +
    "Do not sign when the result status is partial or unanalyzable without asking the human. " +
    "This server refuses Stellar secret keys (S...) and never echoes them; pass only the unsigned transaction.",

  checkTransaction:
    "Checks the base64 XDR transaction envelope (or a SEP-7 web+stellar:tx link) exactly as given, before it is signed. " +
    "Returns the same document as `sorosentinel check --json`: status, integer-stroop effects, findings in severity order, " +
    "the checks that did not run, and the network and time it used. Do not sign when status is partial or unanalyzable " +
    "without asking the human.",
  checkAuthEntry:
    "Checks a base64 Soroban authorization entry (the value a SEP-43 signAuthEntry request carries) before it is signed. " +
    "The status is always partial or unanalyzable because an entry cannot be simulated on its own. " +
    "Do not sign when status is partial or unanalyzable without asking the human.",
  explainCodes:
    "Lists every finding code and not-checked code with a one-line description, as `sorosentinel codes --json` does.",

  argXdr: "Base64 XDR. Pass the unsigned transaction envelope or authorization entry, never a secret key.",
  argSep7: "A SEP-7 web+stellar:tx link. Pass it as the whole string, including the xdr parameter.",
  argNetwork: "public (default), testnet, futurenet, standalone, or a full network passphrase.",
  argKnown: "Public G..., M... or C... addresses you already use. Envelopes that name a lookalike of one are flagged.",
  argAsOf: "Reference time for time-relative checks, ISO 8601. Defaults to the server clock at call time.",

  missingInput: 'Provide exactly one of "xdr" or "sep7_uri".',
  missingXdr: 'Provide "xdr": a base64 transaction envelope or authorization entry.',
  badArguments: '"arguments" must be an object when given.',
  badKnownList: '"known_addresses" must be an array of address strings.',
  badKnownAddress:
    '"known_addresses" contains an entry that is not a public G..., M... or C... address. One address per item, optional label after a space.',
  tooManyKnown: (max: number) => `"known_addresses" has more than ${max} entries.`,
  knownTooLarge: (max: number) => `"known_addresses" is larger than ${max} bytes.`,
  badAsOf: '"as_of" must be an ISO 8601 time, for example 2026-12-03T12:00:00Z.',
  badParamType: (name: string) => `"${name}" must be a string.`,
  unknownTool: "Unknown tool.",

  badRpc: "--rpc must be an https URL (http is allowed only for localhost).",
  badIntel: "--intel must be an https URL (http is allowed only for localhost).",
  badTimeout: (min: number, max: number) => `--timeout must be a whole number from ${min} to ${max}.`,

  usage: `sorosentinel-mcp: a stdio MCP server that checks Stellar transactions before signing

Usage
  sorosentinel-mcp [--rpc <https url>] [--intel <https url>] [--timeout <ms>]

Tools
  check_transaction   Analyze a base64 envelope or SEP-7 tx link
  check_auth_entry    Analyze a Soroban authorization entry
  explain_codes       List finding and not-checked codes

Without --rpc or --intel nothing is sent anywhere. The server refuses secret
keys and never echoes them. Protocol: MCP legacy initialize handshake
(2025-11-25 and earlier) over newline-delimited JSON-RPC on stdin/stdout.`,
} as const;
