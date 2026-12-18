import type { AnalysisInput } from "../decode/envelope.ts";
import type { EffectsResult } from "../effects/types.ts";
import type { CounterpartyHit } from "../intel/lookup.ts";

/** Inputs a rule may read besides the transaction. Rules never read the clock or the network; ledger data is read beforehand and passed in. */
export interface RuleContext {
  /** Caller-supplied reference time (Unix seconds). Absent means time-relative checks are skipped. */
  asOf?: bigint;
  /** Entities found in a verified Intel snapshot. Absent when no snapshot was used. */
  hits?: CounterpartyHit[];
  /** Destinations whose SEP-29 data entry requires a memo. Absent when they were not read. */
  memoRequired?: ReadonlySet<string>;
  /** Signers the caller already expects; `G-SIGNER-ADDED` is suppressed for these. */
  trustedSigners?: readonly string[];
}

export type Severity = "critical" | "high" | "medium" | "low" | "info";

/** Finding codes implemented so far (ARCHITECTURE §5.2). */
export type FindingCode =
  | "G-ACCOUNT-CONTROL"
  | "G-CONTRACT-FLAGGED"
  | "G-DEST-FLAGGED"
  | "G-MEMO-REQUIRED"
  | "G-NETWORK-UNKNOWN"
  | "G-NO-EXPIRY"
  | "G-SIGNER-ADDED"
  | "G-TRUST-FLAGGED";

/**
 * A finding carries structured facts only. `statement` stays null until the
 * code's wording template is counsel-approved; consumers then show facts
 * without prose (fail closed, AGENTS.md §5).
 */
export interface Finding {
  code: FindingCode;
  severity: Severity;
  operationIndex: number | null;
  facts: Record<string, string>;
  statement: null;
}

/** A rule inspects the decoded transaction and its effects; it never reads the clock or the network. */
export type Rule = (input: AnalysisInput, effects: EffectsResult, ctx: RuleContext) => Finding[];

const SEVERITY_RANK: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

/** Most severe first, then by code, then by operation. Never truncated. */
export function orderFindings(findings: Finding[]): Finding[] {
  return [...findings].sort(
    (a, b) =>
      SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] ||
      (a.code < b.code ? -1 : a.code > b.code ? 1 : 0) ||
      (a.operationIndex ?? -1) - (b.operationIndex ?? -1),
  );
}
