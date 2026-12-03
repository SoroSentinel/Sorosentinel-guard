// Experiment E2: replay historical transactions through the decoder and the
// offline analyzer.
// Run: node packages/core/scripts/replay.ts <file.jsonl> [--max-unanalyzable-rate 0.02] [--network public]
//
// Input: JSON Lines. Each line is either the replay-set shape
// {"hash":"","envelope_xdr":"","ledger":0} or the older
// {"xdr":"","network_passphrase":""}. A line with no network_passphrase uses
// --network; if neither names a known network the line is counted as bad input.
//
// Output: aggregate statistics only. Raw XDR, hashes and addresses are never
// printed. `findings` counts how often each finding fires on the input; without
// a snapshot the snapshot-dependent codes cannot fire, and every result is at
// best partial (not checked codes list the rest).
import { readFileSync } from "node:fs";

import { Networks } from "@stellar/stellar-sdk/base";

import { analyze, decodeEnvelope } from "../src/index.ts";
import type { FindingCode, OperationType, UnanalyzableReason } from "../src/index.ts";

export type ReplayNetwork = "public" | "testnet" | "futurenet" | "standalone";

const NETWORKS: Record<ReplayNetwork, string> = {
  public: Networks.PUBLIC,
  testnet: Networks.TESTNET,
  futurenet: Networks.FUTURENET,
  standalone: Networks.STANDALONE,
};

// The dependency is pinned exactly in packages/core/package.json, so the
// declared version is the installed version. Reading the manifest keeps this
// offline and independent of the SDK's module layout.
const SDK_VERSION = (JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as {
  dependencies: Record<string, string>;
}).dependencies["@stellar/stellar-sdk"] ?? "unknown";

export interface ReplayStats {
  total: number;
  decoded: number;
  unanalyzable: number;
  unanalyzableRate: number;
  unanalyzableByReason: Partial<Record<UnanalyzableReason | "bad_input_line", number>>;
  /** 1-based input line numbers of the first failures (no content). */
  firstFailureLines: number[];
  envelopes: Record<string, number>;
  networks: Record<string, number>;
  operations: Partial<Record<OperationType, number>>;
  /** How often each finding code fired. Offline: no snapshot, no ledger data. */
  findings: Partial<Record<FindingCode, number>>;
  /** Offline analyze() wall time per decoded transaction, nearest-rank. */
  latencyMs: { p50: number | null; p95: number | null };
  /** Ledger range of the input lines that carried a ledger; null when none did. */
  ledgerRange: [number, number] | null;
  sdkVersion: string;
  /** Decoded transactions containing at least one decode-only operation (effects partial). */
  txWithDecodeOnlyOps: number;
  /** Requires effects and rules; reported once those exist. */
  benignWarningRate: "not_measured";
}

export interface ReplayOptions {
  /** Passphrase source for lines that do not carry network_passphrase. */
  network?: ReplayNetwork;
}

interface ParsedLine {
  xdr: string;
  passphrase: string;
  ledger?: number;
}

export function replay(lines: Iterable<string>, opts: ReplayOptions = {}): ReplayStats {
  const fallback = opts.network === undefined ? undefined : NETWORKS[opts.network];
  const s: ReplayStats = {
    total: 0, decoded: 0, unanalyzable: 0, unanalyzableRate: 0, unanalyzableByReason: {},
    firstFailureLines: [], envelopes: {}, networks: {}, operations: {}, findings: {},
    latencyMs: { p50: null, p95: null }, ledgerRange: null, sdkVersion: SDK_VERSION,
    txWithDecodeOnlyOps: 0, benignWarningRate: "not_measured",
  };
  const latencies: number[] = [];
  let low = Number.POSITIVE_INFINITY;
  let high = Number.NEGATIVE_INFINITY;
  let lineNo = 0;
  for (const raw of lines) {
    const line = raw.trim();
    if (line === "") continue;
    s.total++;
    lineNo++;
    const input = parseLine(line, fallback);
    if (input === null) {
      fail(s, "bad_input_line", lineNo);
      continue;
    }
    const res = decodeEnvelope(input.xdr, input.passphrase);
    if (!res.ok) {
      fail(s, res.reason, lineNo);
      continue;
    }
    s.decoded++;
    bump(s.envelopes, res.tx.envelope);
    bump(s.networks, res.tx.network);
    for (const op of res.tx.operations) bump(s.operations, op.type);
    if (res.tx.operations.some((op) => op.support === "decode_only")) s.txWithDecodeOnlyOps++;
    if (input.ledger !== undefined) {
      low = Math.min(low, input.ledger);
      high = Math.max(high, input.ledger);
    }
    const t0 = performance.now();
    const analyzed = analyze(input.xdr, { networkPassphrase: input.passphrase });
    latencies.push(performance.now() - t0);
    for (const finding of analyzed.findings) bump(s.findings, finding.code);
  }
  s.unanalyzableRate = s.total === 0 ? 0 : s.unanalyzable / s.total;
  latency(latencies, s.latencyMs);
  if (Number.isFinite(low)) s.ledgerRange = [low, high];
  return s;
}

const MAX_FAILURE_LINES = 20;

function fail(s: ReplayStats, reason: UnanalyzableReason | "bad_input_line", lineNo: number): void {
  s.unanalyzable++;
  s.unanalyzableByReason[reason] = (s.unanalyzableByReason[reason] ?? 0) + 1;
  if (s.firstFailureLines.length < MAX_FAILURE_LINES) s.firstFailureLines.push(lineNo);
}

function parseLine(line: string, fallback: string | undefined): ParsedLine | null {
  let v: unknown;
  try {
    v = JSON.parse(line);
  } catch {
    return null;
  }
  if (typeof v !== "object" || v === null) return null;
  const r = v as Record<string, unknown>;
  const xdr = typeof r.envelope_xdr === "string" ? r.envelope_xdr : typeof r.xdr === "string" ? r.xdr : null;
  const passphrase =
    typeof r.network_passphrase === "string"
      ? r.network_passphrase
      : typeof r.network === "string" && r.network in NETWORKS
        ? NETWORKS[r.network as ReplayNetwork]
        : fallback;
  const ledger = Number.isSafeInteger(r.ledger) && (r.ledger as number) >= 1 ? (r.ledger as number) : undefined;
  if (xdr === null || passphrase === undefined) return null;
  return ledger === undefined ? { xdr, passphrase } : { xdr, passphrase, ledger };
}

/** Nearest-rank percentile over the measured times; null when nothing was measured. */
function latency(times: number[], out: { p50: number | null; p95: number | null }): void {
  if (times.length === 0) return;
  const sorted = [...times].sort((a, b) => a - b);
  const rank = (p: number) => sorted[Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1)] ?? null;
  out.p50 = rank(50);
  out.p95 = rank(95);
}

function bump<K extends string>(m: Partial<Record<K, number>>, k: K): void {
  m[k] = (m[k] ?? 0) + 1;
}

const USAGE =
  "usage: replay.ts <file.jsonl> [--max-unanalyzable-rate <0..1>] [--network public|testnet|futurenet|standalone]";

function main(argv: readonly string[]): void {
  const file = argv[0];
  let limit: number | undefined;
  let network: ReplayNetwork | undefined;
  for (let i = 1; i < argv.length; i += 2) {
    const flag = argv[i];
    const value = argv[i + 1];
    if (flag === "--max-unanalyzable-rate" && value !== undefined) {
      limit = Number(value);
      if (!Number.isFinite(limit) || limit < 0 || limit > 1) limit = Number.NaN;
    } else if (flag === "--network" && value !== undefined && value in NETWORKS) {
      network = value as ReplayNetwork;
    } else {
      console.error(USAGE);
      process.exitCode = 2;
      return;
    }
  }
  if (file === undefined || Number.isNaN(limit)) {
    console.error(USAGE);
    process.exitCode = 2;
    return;
  }
  const stats = replay(readFileSync(file, "utf8").split("\n"), network === undefined ? {} : { network });
  console.log(JSON.stringify(stats, null, 2));
  if (limit !== undefined && stats.unanalyzableRate > limit) {
    console.error(`unanalyzable rate ${stats.unanalyzableRate.toFixed(4)} exceeds ${limit}`);
    process.exitCode = 1;
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main(process.argv.slice(2));
}
