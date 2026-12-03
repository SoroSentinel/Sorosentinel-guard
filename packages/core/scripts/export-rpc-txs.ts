// Experiment E2 input: export recent transactions from a configured Stellar RPC
// endpoint into the JSON Lines file `make replay` consumes.
// Run: node packages/core/scripts/export-rpc-txs.ts --url https://soroban-testnet.stellar.org [--seed 7]
//
// Writes public envelope XDR, the transaction hash and its ledger only. The
// default path is gitignored and no transaction file is ever committed. The
// summary prints counts only: the network is validated against the two known
// passphrases and refused if unknown, but never echoed, and no address, hash or
// transaction content is.
//
// Reproducibility: a run is pinned by --url plus the ledger window
// (--from-ledger / --ledgers). With --seed, `--count` transactions are selected
// from the whole window by a seeded reservoir sample, so the same window and
// seed over the same endpoint data select the same set. Without --seed the
// first `--count` transactions in ledger order are kept, as before.
import { mkdirSync, writeFileSync } from "node:fs";

import { Server } from "@stellar/stellar-sdk/rpc";

const DEFAULT_OUT = new URL("../../../replay/rpc-txs.jsonl", import.meta.url);
const PAGE_LIMIT = 100;
const MAX_PAGES = 500;
const MAX_TOTAL_BYTES = 256 << 20;

interface Options {
  url: string;
  out: string | URL;
  count: number;
  ledgers: number;
  fromLedger?: number;
  /** Reservoir-sample `count` transactions deterministically from the window. */
  seed?: number;
}

export interface ExportedTx {
  hash: string;
  envelope_xdr: string;
  ledger: number;
  network_passphrase: string;
}

interface Summary {
  requested: number;
  written: number;
  ledgerRange: [number, number];
  pages: number;
  bytes: number;
  stopped: "count" | "exhausted" | "max_pages" | "max_bytes";
  seed: number | null;
}

type NetworkLabel = "testnet" | "public" | "unknown";

const PASSPHRASES: Record<Exclude<NetworkLabel, "unknown">, string> = {
  testnet: "Test SDF Network ; September 2015",
  public: "Public Global Stellar Network ; September 2015",
};

export function networkLabel(passphrase: string): NetworkLabel {
  if (passphrase === PASSPHRASES.testnet) return "testnet";
  if (passphrase === PASSPHRASES.public) return "public";
  return "unknown";
}

const USAGE =
  "usage: export-rpc-txs.ts --url <https rpc endpoint> [--count 10000] [--ledgers 500] [--from-ledger N] [--seed N] [--out replay/rpc-txs.jsonl]";

export function parseArgs(argv: readonly string[]): Options | null {
  const opts: Partial<Options> = { count: 10_000, ledgers: 500, out: DEFAULT_OUT };
  for (let i = 0; i < argv.length; i += 2) {
    const flag = argv[i];
    const value = argv[i + 1];
    if (flag === undefined || value === undefined || !flag.startsWith("--")) return null;
    switch (flag) {
      case "--url":
        opts.url = value;
        break;
      case "--out":
        opts.out = value;
        break;
      case "--count":
        opts.count = positiveInt(value);
        break;
      case "--ledgers":
        opts.ledgers = positiveInt(value);
        break;
      case "--from-ledger":
        opts.fromLedger = positiveInt(value);
        break;
      case "--seed":
        opts.seed = uint32(value);
        break;
      default:
        return null;
    }
  }
  if (opts.url === undefined || !/^https:\/\//.test(opts.url)) return null;
  if (opts.count === undefined || opts.ledgers === undefined || opts.out === undefined) return null;
  return opts as Options;
}

function positiveInt(value: string): number {
  const n = Number(value);
  if (!Number.isSafeInteger(n) || n <= 0) throw new Error(`expected a positive integer, got ${value}`);
  return n;
}

function uint32(value: string): number {
  const n = Number(value);
  if (!Number.isSafeInteger(n) || n < 0 || n > 0xffff_ffff) throw new Error(`expected an integer in 0..4294967295, got ${value}`);
  return n;
}

/**
 * Deterministic reservoir sample (Algorithm R) over an in-memory window, using
 * xorshift32. The result preserves reservoir order, which depends only on the
 * seed and the input order, so the same seed and window reproduce the same set.
 */
export function sampleDeterministic<T>(items: readonly T[], n: number, seed: number): T[] {
  if (n >= items.length) return [...items];
  let x = (seed >>> 0) || 0x9e37_79b9;
  const next = (): number => {
    x ^= x << 13;
    x >>>= 0;
    x ^= x >>> 17;
    x ^= x << 5;
    x >>>= 0;
    return x / 0x1_0000_0000;
  };
  const out = items.slice(0, n);
  for (let i = n; i < items.length; i++) {
    const j = Math.floor(next() * (i + 1));
    if (j < n) out[j] = items[i] as T;
  }
  return out;
}

function parentOf(out: string | URL): string | URL {
  if (out instanceof URL) return new URL(".", out);
  const i = out.lastIndexOf("/");
  return i <= 0 ? "." : out.slice(0, i);
}

async function main(argv: readonly string[]): Promise<void> {
  const opts = parseArgs(argv);
  if (opts === null) {
    console.error(USAGE);
    process.exitCode = 2;
    return;
  }

  const server = new Server(opts.url);
  const { passphrase } = await server.getNetwork();
  // Checked, not printed: a sample from a network this repo does not know is
  // not an E2 sample, and the passphrase must not reach stdout either way.
  const label = networkLabel(passphrase);
  if (label === "unknown") {
    console.error("export-rpc-txs: endpoint reports a network this repo does not recognise; refusing to export");
    process.exitCode = 2;
    return;
  }
  // Export the canonical constant for the validated network, not the string the
  // endpoint returned.
  const exportedPassphrase = PASSPHRASES[label];
  const latest = (await server.getLatestLedger()).sequence;
  const start = opts.fromLedger ?? Math.max(1, latest - opts.ledgers);

  const fetched: ExportedTx[] = [];
  let fetchedBytes = 0;
  // With a seed the whole window must be seen before sampling; without one the
  // first `count` transactions are kept.
  const keepAtMost = opts.seed === undefined ? opts.count : Number.POSITIVE_INFINITY;
  let pages = 0;
  let cursor: string | undefined;
  let stopped: Summary["stopped"] = "exhausted";

  for (; pages < MAX_PAGES && fetched.length < keepAtMost; pages++) {
    const res =
      cursor === undefined
        ? await server.getTransactions({ startLedger: start, pagination: { limit: PAGE_LIMIT } })
        : await server.getTransactions({ pagination: { cursor, limit: PAGE_LIMIT } });
    if (res.transactions.length === 0) {
      stopped = "exhausted";
      break;
    }
    for (const tx of res.transactions) {
      if (fetched.length >= keepAtMost) {
        stopped = "count";
        break;
      }
      const xdr = tx.envelopeXdr.toXdr("base64");
      if (fetchedBytes + xdr.length > MAX_TOTAL_BYTES) {
        stopped = "max_bytes";
        break;
      }
      fetched.push({ hash: tx.txHash, envelope_xdr: xdr, ledger: tx.ledger, network_passphrase: exportedPassphrase });
      fetchedBytes += xdr.length;
    }
    if (res.cursor === "") {
      stopped = fetched.length >= opts.count ? "count" : "exhausted";
      break;
    }
    cursor = res.cursor;
    if (fetched.length >= keepAtMost) stopped = "count";
  }
  if (pages >= MAX_PAGES && stopped !== "count") stopped = "max_pages";

  const selected = opts.seed === undefined ? fetched : sampleDeterministic(fetched, opts.count, opts.seed);
  let low = Number.POSITIVE_INFINITY;
  let high = 0;
  for (const tx of selected) {
    low = Math.min(low, tx.ledger);
    high = Math.max(high, tx.ledger);
  }
  const body = selected.map((tx) => `${JSON.stringify(tx)}\n`).join("");

  mkdirSync(parentOf(opts.out), { recursive: true });
  writeFileSync(opts.out, body);
  const summary: Summary = {
    requested: opts.count,
    written: selected.length,
    ledgerRange: [Number.isFinite(low) ? low : 0, high],
    pages,
    bytes: body.length,
    stopped,
    seed: opts.seed ?? null,
  };
  console.log(JSON.stringify(summary, null, 2));
  if (selected.length === 0) {
    console.error("export-rpc-txs: no transactions exported");
    process.exitCode = 1;
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main(process.argv.slice(2)).catch((err: unknown) => {
    console.error(`export-rpc-txs: ${err instanceof Error ? err.message : String(err)}`);
    process.exitCode = 1;
  });
}
