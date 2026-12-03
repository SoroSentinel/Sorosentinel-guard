// Experiment E2: replay historical transactions through the decoder.
// Run: node packages/core/scripts/replay.ts <file.jsonl> [--max-unanalyzable-rate 0.02]
//      node packages/core/scripts/replay.ts <file.jsonl> --analyze --as-of <ISO time>
//
// Input: JSON Lines, one {"xdr": "<base64 envelope>", "network_passphrase": "..."} per line.
// Output: aggregate statistics only. Raw XDR, hashes and addresses are never printed.
//
// --analyze also runs the full offline analyze() on every decoded transaction,
// with no snapshot (so counterparty checks are not run), and reports how often
// each status, finding code and not-checked code occurs, plus latency. These are
// firing rates on real traffic, not false-positive rates: nothing is labelled.
import { readFileSync } from "node:fs";

import { analyze, decodeEnvelope } from "../src/index.ts";
import type { AnalysisStatus, OperationType, UnanalyzableReason } from "../src/index.ts";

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
  /** Decoded transactions containing at least one decode-only operation (effects partial). */
  txWithDecodeOnlyOps: number;
  /** Requires effects and rules; reported once those exist. */
  benignWarningRate: "not_measured";
}

const MAX_FAILURE_LINES = 20;

export function replay(lines: Iterable<string>): ReplayStats {
  const s: ReplayStats = {
    total: 0, decoded: 0, unanalyzable: 0, unanalyzableRate: 0, unanalyzableByReason: {},
    firstFailureLines: [], envelopes: {}, networks: {}, operations: {}, txWithDecodeOnlyOps: 0,
    benignWarningRate: "not_measured",
  };
  let lineNo = 0;
  for (const raw of lines) {
    lineNo++;
    const line = raw.trim();
    if (line === "") continue;
    s.total++;
    const input = parseLine(line);
    const res = input ? decodeEnvelope(input.xdr, input.passphrase) : null;
    if (!res || !res.ok) {
      const reason = res ? res.reason : "bad_input_line";
      s.unanalyzable++;
      s.unanalyzableByReason[reason] = (s.unanalyzableByReason[reason] ?? 0) + 1;
      if (s.firstFailureLines.length < MAX_FAILURE_LINES) s.firstFailureLines.push(lineNo);
      continue;
    }
    s.decoded++;
    bump(s.envelopes, res.tx.envelope);
    bump(s.networks, res.tx.network);
    for (const op of res.tx.operations) bump(s.operations, op.type);
    if (res.tx.operations.some((op) => op.support === "decode_only")) s.txWithDecodeOnlyOps++;
  }
  s.unanalyzableRate = s.total === 0 ? 0 : s.unanalyzable / s.total;
  return s;
}

export interface AnalyzeStats {
  /** Reference time passed to analyze(); recorded so a run can be reproduced. */
  asOf: string;
  analyzed: number;
  statuses: Partial<Record<AnalysisStatus, number>>;
  /** Transactions on which each finding code fired at least once. */
  findingTxCounts: Record<string, number>;
  /** Transactions with at least one finding. */
  txWithFindings: number;
  /** Transactions listing each not-checked code. */
  notCheckedTxCounts: Record<string, number>;
  /** Wall time of analyze() per transaction, in milliseconds. */
  latencyMs: { p50: number; p95: number; p99: number; max: number };
}

export function replayAnalyze(lines: Iterable<string>, asOf: Date, now: () => number = () => globalThis.performance.now()): AnalyzeStats {
  const s: AnalyzeStats = {
    asOf: asOf.toISOString(), analyzed: 0, statuses: {}, findingTxCounts: {}, txWithFindings: 0, notCheckedTxCounts: {},
    latencyMs: { p50: 0, p95: 0, p99: 0, max: 0 },
  };
  const times: number[] = [];
  for (const raw of lines) {
    const line = raw.trim();
    if (line === "") continue;
    const input = parseLine(line);
    if (!input) continue;
    const start = now();
    const r = analyze(input.xdr, { networkPassphrase: input.passphrase, asOf });
    times.push(now() - start);
    s.analyzed++;
    bump(s.statuses, r.status);
    const codes = new Set(r.findings.map((f) => f.code));
    if (codes.size > 0) s.txWithFindings++;
    for (const c of codes) bump(s.findingTxCounts, c);
    for (const c of new Set(r.notChecked)) bump(s.notCheckedTxCounts, c);
  }
  times.sort((a, b) => a - b);
  const pct = (q: number) => (times.length === 0 ? 0 : round(times[Math.min(times.length - 1, Math.ceil(q * times.length) - 1)] ?? 0));
  s.latencyMs = { p50: pct(0.5), p95: pct(0.95), p99: pct(0.99), max: round(times[times.length - 1] ?? 0) };
  return s;
}

function round(ms: number): number {
  return Math.round(ms * 1000) / 1000;
}

function parseLine(line: string): { xdr: string; passphrase: string } | null {
  try {
    const v: unknown = JSON.parse(line);
    if (typeof v !== "object" || v === null) return null;
    const { xdr, network_passphrase } = v as Record<string, unknown>;
    return typeof xdr === "string" && typeof network_passphrase === "string" ? { xdr, passphrase: network_passphrase } : null;
  } catch {
    return null;
  }
}

function bump<K extends string>(m: Partial<Record<K, number>>, k: K): void {
  m[k] = (m[k] ?? 0) + 1;
}

const USAGE = "usage: replay.ts <file.jsonl> [--max-unanalyzable-rate <0..1>] [--analyze --as-of <ISO time>]";

function main(argv: string[]): void {
  const [file, ...rest] = argv;
  let value: string | undefined;
  let analyzeMode = false;
  let asOfRaw: string | undefined;
  for (let i = 0; i < rest.length; i++) {
    const flag = rest[i];
    if (flag === "--max-unanalyzable-rate") value = rest[++i];
    else if (flag === "--analyze") analyzeMode = true;
    else if (flag === "--as-of") asOfRaw = rest[++i];
    else {
      console.error(USAGE);
      process.exitCode = 2;
      return;
    }
  }
  const asOf = asOfRaw === undefined ? undefined : new Date(asOfRaw);
  if (!file || (analyzeMode && (asOf === undefined || Number.isNaN(asOf.getTime())))) {
    // --analyze needs an explicit --as-of: the script never guesses a reference time.
    console.error(USAGE);
    process.exitCode = 2;
    return;
  }
  const lines = readFileSync(file, "utf8").split("\n");
  const stats = replay(lines);
  console.log(JSON.stringify(analyzeMode && asOf ? { ...stats, analysis: replayAnalyze(lines, asOf) } : stats, null, 2));
  const limit = value === undefined ? undefined : Number(value);
  if (limit !== undefined && (!Number.isFinite(limit) || stats.unanalyzableRate > limit)) {
    console.error(`unanalyzable rate ${stats.unanalyzableRate.toFixed(4)} exceeds ${value}`);
    process.exitCode = 1;
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main(process.argv.slice(2));
}
