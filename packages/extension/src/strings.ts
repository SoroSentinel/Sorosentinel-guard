/**
 * Every sentence the extension can show, in one place, so `test/text.test.ts`
 * can run all of it through Intel's blocklist (AGENTS.md §5) and refuse the word
 * "safe" (§3.1). The manifest's name and description live in `static/manifest.json`
 * because Chrome reads them before any script runs; `test/text.test.ts` checks
 * that they equal `MANIFEST` here, so the two cannot drift.
 *
 * These strings describe the tool, its input and which checks ran. Statements
 * about counterparties stay structured facts (codes, facts, addresses), exactly
 * as in the CLI and the SDK's findings view.
 */

export const MANIFEST = {
  name: "SoroSentinel Guard - transaction inspector",
  description:
    "Inspects a Stellar transaction's effects before you sign. Never signs, submits, or intercepts another wallet.",
} as const;

export const T = {
  appName: "SoroSentinel Guard",
  tagline: "Inspect a Stellar transaction before you sign",
  intro:
    "SoroSentinel reports what a transaction does. It never signs, submits, or blocks anything, and it does not intercept other wallets.",

  tabs: { check: "Check", book: "Address book", settings: "Settings" },

  menu: { title: "Check with SoroSentinel" },

  check: {
    inputLabel: "Transaction envelope (base64), web+stellar:tx link, or JSON with an \"xdr\" field",
    inputPlaceholder: "Paste the request here. Never paste a secret key (S...).",
    networkLabel: "Network",
    networkHelp: "The network you will sign for. From the input is used unless you override it.",
    networkOptions: {
      input: "From the input (public if none)",
      public: "Public",
      testnet: "Testnet",
      futurenet: "Futurenet",
      standalone: "Standalone",
    },
    submit: "Check",
    busy: "Checking...",
    scanPage: "Find Stellar links on this page",
    scanPageHelp:
      "Reads this tab only when you press the button. It lists web+stellar: links; it never opens or fetches them.",
    scanPageNone: "No web+stellar: links found in this tab.",
    scanPageRestricted: "This page cannot be read by an extension. Open a normal web page and try again.",
    scanPageSkipped: (n: number) => `${n} link(s) were skipped: not a SEP-7 transaction request, or a secret key was found.`,
    scanPageSecret: "A link contained a Stellar secret key. It was refused and not shown.",
    sep7Title: (n: number) => `SEP-7 links on this page (${n})`,
    checkLink: "Check before opening",
    linkLabelFallback: "SEP-7 link",
    emptyInput: "Paste a transaction envelope, a web+stellar:tx link, or JSON with an \"xdr\" field first.",
    pendingFromMenu: "Filled from the context menu.",
    pendingSecret: "The selected text contains a Stellar secret key. It was refused and not stored or shown.",
    pendingNone: "Select a transaction, or right-click a web+stellar: link, to check it.",
  },

  result: {
    heading: "Result",
    status: "Status",
    reason: "Reason",
    txHash: "Transaction hash",
    network: "Network",
    networkNote: { input: "from the request", default: "assumed; choose a network to be explicit" },
    operations: "Operations",
    asOf: "As of",
    snapshot: "Snapshot",
    sep7: "SEP-7 request fields (unverified)",
    originDomain: "origin_domain",
    signature: "signature",
    signaturePresent: "present, not verified",
    callback: "callback",
    pubkey: "pubkey",
    message: "msg",
    findings: (n: number) => `Findings (${n})`,
    noFindings: "none",
    none: "none",
    facts: "Facts",
    effectRow: (n: number) => `Balance effects (${n}, worst case first)`,
    noEffects: "none",
    worstCase: "Worst case",
    upperBound: "Upper bound",
    unbounded: "no upper bound",
    assurance: "Assurance",
    accountChanges: (n: number) => `Account changes (${n})`,
    operation: (n: number) => `operation ${n}`,
    notChecked: (n: number) => `Not checked (${n})`,
    book: (entries: number, lookalikes: number) =>
      `Address book (${entries} ${entries === 1 ? "entry" : "entries"}, ${lookalikes} LOOKALIKE${lookalikes === 1 ? "" : "S"})`,
    bookNone: "No address book entries were compared.",
    bookUnavailable: "The address book could not be read, so no addresses were compared.",
    bookStatus: { known: "known", lookalike: "LOOKALIKE", unlisted: "unlisted" },
    bookResembles: (prefix: number, suffix: number) => `first ${prefix} and last ${suffix} characters match`,
    bookLookalike:
      "shares its first and last characters with an address in your book but is a different address. Compare every character before sending.",
    bookNotListed: "not in your address book",
    authEntryNote: "An authorization entry is signed on its own, so its effects cannot be simulated here.",
    contracts: (n: number) => `Contracts authorized (${n})`,
    credential: "Credential",
    signer: "Signer",
    nonce: "Nonce",
    expires: "Expires",
    delegates: "Delegates",
    callTree: "Call tree",
    ledger: (n: number) => `ledger ${n}`,
    nodes: (n: number) => `${n} node${n === 1 ? "" : "s"}`,
  },

  banner: {
    stale: {
      title: "Protection data stale",
      detail: "The signed snapshot is older than the maximum age, so counterparties were not checked against it.",
    },
    snapshotRejected: {
      title: "Snapshot not verified",
    },
    snapshotMissing: {
      title: "Counterparties not checked",
      detail: "No verified snapshot was available, so accounts, assets and contracts were not looked up in Intel data.",
    },
    offline: {
      title: "Offline",
      detail: "The envelope was analyzed on its own. Counterparty checks did not run, so the status is partial.",
    },
    permission: {
      title: "Snapshot host access not granted",
      detail:
        "This extension has no access to the snapshot host, so the snapshot was not fetched. " +
        "Paste the snapshot JSON in Settings, or allow access for that site. Without one, only the envelope is analyzed.",
    },
    fetchFailed: {
      title: "Snapshot not fetched",
      detail: (reason: string) => `The snapshot could not be downloaded (${reason}). Only the envelope was analyzed.`,
    },
    noSnapshot: {
      title: "No snapshot configured",
      detail:
        "Set an Intel snapshot URL in Settings, or paste a snapshot, to check counterparties. Until then the result is partial.",
    },
  },

  snapshotReason: {
    timeout: "timed out",
    http: (status: number) => `HTTP ${status}`,
    tooLarge: "larger than the size limit",
    readError: "the download failed",
    invalidUrl: "the URL is not a usable https URL",
  },

  notCheckedHint: {
    "NC-COUNTERPARTY-SIGNALS":
      "To check assets, provide a verified snapshot in Settings, or paste one. Intel has no data about accounts or contracts yet.",
    "NC-SIMULATION": "This extension does not use an RPC endpoint, so invocations are never simulated.",
    "NC-MEMO-REQUIRED": "This extension does not use an RPC endpoint, so the destinations' data entries were not read.",
    "NC-OPERATION-EFFECTS": "The transaction alone does not say which balances change, or by how much, for some operations.",
    "NC-DECODE": "The input could not be decoded.",
    "NC-EXECUTION-TIME": "Contract code or ledger state can change before execution.",
    "NC-NETWORK-COVERAGE": "SoroSentinel has no Intel coverage for this network.",
  } as const,

  settings: {
    heading: "Settings",
    intelUrl: "Intel snapshot URL (https)",
    intelUrlHelp:
      "Signed snapshot to verify and check counterparties against. Nothing is fetched unless you enable it and grant access to that host.",
    fetchToggle: "Fetch the snapshot when I check",
    fetchToggleHelp: "Off by default. Without a snapshot the envelope is still analyzed and the result is partial.",
    pins: "Pinned snapshot keys, one per line: <id>=<G... or 64 hex>",
    pinsHelp:
      "A snapshot is trusted only when its signature verifies against one of these keys. Get them from Intel out of band.",
    paste: "Snapshot JSON to use without fetching",
    pasteHelp:
      "Paste a signed snapshot file. It is verified with your pinned keys; an unverifiable or stale snapshot is not used.",
    allow: "Allow access to the snapshot host",
    allowHelp: "Chrome asks only for the host in the URL above, and only when you press this button.",
    granted: "Access granted for this host.",
    denied: "Access was not granted. Paste the snapshot JSON above to use a snapshot without network access.",
    policyBlocked:
      "This browser will not ask for host access, which a managed policy can cause. Paste the snapshot JSON above to use a snapshot without network access.",
    save: "Save settings",
    saved: "Settings saved.",
    badUrl: "The Intel snapshot URL must be an https URL without a username or password.",
    badPinLine: (line: number) => `Pinned key line ${line} must be <id>=<key>, with the key as a G... public key or 64 hex characters.`,
    duplicatePin: (id: string) => `Pinned key id "${id}" appears twice.`,
    secretInPaste: "The pasted snapshot contains a Stellar secret key. Snapshots are public data; remove it. Nothing was saved.",
    snapshotTooLarge: (max: number) => `The pasted snapshot is larger than ${max} bytes.`,
    badNetwork: "Choose one of the networks listed.",
  },

  book: {
    heading: "Address book",
    help:
      "One public G..., M... or C... address per line, optional label after it. Stored on this device only (chrome.storage.local); it is never synced.",
    placeholder: "G...  Exchange deposit",
    save: "Save address book",
    saved: (n: number) => `Saved ${n} ${n === 1 ? "entry" : "entries"} on this device.`,
    empty: "No addresses saved yet.",
    secret: "The address book text contains a Stellar secret key. It was refused and not saved.",
    badLine: (line: number) => `Line ${line} does not start with a valid G..., M... or C... address.`,
    tooMany: (max: number) => `The address book has more than ${max} entries.`,
  },

  error: {
    title: "Not analyzed",
    storage: "The extension could not read its local storage, so nothing was checked.",
    unexpected: "Something went wrong before an analysis was produced. Nothing was assumed.",
    pinsRequired: "A snapshot was provided but no pinned key is configured, so it cannot be verified.",
    book: "The address book could not be read.",
  },

  attribution: "An indicator, not a determination of intent or wrongdoing.",
} as const;
