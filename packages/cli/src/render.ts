import { sanitizeHexBytes, sanitizeUntrusted } from "@sorosentinel/guard-core";
import type {
  AccountEffect,
  AnalysisResult,
  AnalysisStatus,
  AuthEntryAnalysisResult,
  BalanceEffect,
  Finding,
  NotChecked,
  Severity,
  SimulationOutcome,
  SnapshotStatus,
} from "@sorosentinel/guard-core";
import type { DecodedTransaction } from "@sorosentinel/guard-core";

import type { AddressBookReport } from "./addressbook.ts";
import type { Sep7Context } from "./input.ts";
import {
  NOT_CHECKED_DESCRIPTION,
  NOT_CHECKED_HINT,
  SEVERITY_LABEL,
  SNAPSHOT_HINT,
  SNAPSHOT_LABEL,
  STATUS_LABEL,
  STATUS_NOTE,
  T,
} from "./text.ts";

/**
 * Plain-text report for a terminal. Like the SDK's findings view it writes no
 * statement about any entity: findings are shown as their code, severity and
 * facts. Every untrusted string passes through `sanitizeUntrusted`, addresses
 * are never shortened (a shortened address is what address poisoning relies
 * on), and findings are never truncated.
 */

export interface Style {
  bold(s: string): string;
  dim(s: string): string;
  red(s: string): string;
  yellow(s: string): string;
  cyan(s: string): string;
}

const wrap = (open: number, close: number) => (s: string) => `\u001b[${open}m${s}\u001b[${close}m`;

export const COLOR: Style = { bold: wrap(1, 22), dim: wrap(2, 22), red: wrap(31, 39), yellow: wrap(33, 39), cyan: wrap(36, 39) };
export const PLAIN: Style = { bold: (s) => s, dim: (s) => s, red: (s) => s, yellow: (s) => s, cyan: (s) => s };

/** Context the CLI adds around Guard's result. */
export interface ReportContext {
  networkName: string;
  networkNote: string | null;
  asOf: Date;
  rpc: { display: string; note: string | null } | null;
  sep7: Sep7Context | null;
  /** Decoded envelope fields Guard's result does not carry. Null for auth entries or failed decodes. */
  tx: DecodedTransaction | null;
}

const LABEL_WIDTH = 13;

class Report {
  private readonly lines: string[] = [];
  readonly s: Style;
  constructor(s: Style) {
    this.s = s;
  }

  title(text: string): void {
    this.lines.push(this.s.bold(text));
  }
  field(label: string, value: string): void {
    this.lines.push(`${this.s.dim(label.padEnd(LABEL_WIDTH))}${value}`);
  }
  section(text: string): void {
    this.lines.push("", this.s.bold(text));
  }
  line(text: string, indent = 2): void {
    this.lines.push(" ".repeat(indent) + text);
  }
  done(): string {
    return this.lines.join("\n") + "\n";
  }
}

export function renderTransaction(result: AnalysisResult, ctx: ReportContext, style: Style): string {
  const r = new Report(style);
  r.title("SoroSentinel check · transaction envelope");
  r.field("Status", statusLine(result.status, result.findings, style));
  if (result.unanalyzableReason !== undefined) r.field("Reason", result.unanalyzableReason);
  if (result.txHash !== null) r.field("Tx hash", result.txHash);
  r.field("Network", networkLine(ctx));
  if (ctx.tx !== null) envelopeFields(r, ctx.tx);
  r.field("Operations", String(result.operationCount));
  r.field("As of", ctx.asOf.toISOString());
  snapshotField(r, result.snapshotStatus);
  if (result.simulation !== undefined || ctx.rpc !== null) r.field("Simulation", simulationLine(result.simulation, ctx));
  sep7Section(r, ctx.sep7);
  findingsSection(r, result.findings);
  if (result.status !== "unanalyzable") {
    effectsSection(r, result.effects);
    accountSection(r, result.accountEffects);
  }
  notCheckedSection(r, result.notChecked);
  return r.done();
}

export function renderAuthEntry(result: AuthEntryAnalysisResult, ctx: ReportContext, style: Style): string {
  const r = new Report(style);
  r.title("SoroSentinel check · Soroban authorization entry");
  r.field("Status", statusLine(result.status, result.findings, style));
  if (result.unanalyzableReason !== undefined) r.field("Reason", result.unanalyzableReason);
  r.field("Network", networkLine(ctx));
  if (result.credential !== null) r.field("Credential", result.credential);
  if (result.address !== null) r.field("Signer", addressLine(result.address));
  if (result.nonce !== null) r.field("Nonce", result.nonce);
  if (result.signatureExpirationLedger !== null) r.field("Expires", `ledger ${result.signatureExpirationLedger}`);
  r.field("Delegates", String(result.delegateSignatures));
  r.field("Call tree", `${result.invocationNodes} node${result.invocationNodes === 1 ? "" : "s"}`);
  r.field("As of", ctx.asOf.toISOString());
  snapshotField(r, result.snapshotStatus);
  sep7Section(r, ctx.sep7);
  if (result.contracts.length > 0) {
    r.section(`Contracts authorized (${result.contracts.length})`);
    for (const c of result.contracts) r.line(sanitizeUntrusted(c));
  }
  findingsSection(r, result.findings);
  r.section("Note");
  r.line(T.authEntryNote);
  notCheckedSection(r, result.notChecked);
  return r.done();
}

function statusLine(status: AnalysisStatus, findings: readonly Finding[], s: Style): string {
  const label = STATUS_LABEL[status];
  const painted =
    status === "findings_present" ? s.red(s.bold(label)) : status === "no_issues_found" ? s.bold(label) : s.yellow(s.bold(label));
  const counts = findings.length > 0 ? ` · ${findingCounts(findings)}` : "";
  return `${painted}${counts} ${s.dim(`(${STATUS_NOTE[status]})`)}`;
}

function findingCounts(findings: readonly Finding[]): string {
  const order: Severity[] = ["critical", "high", "medium", "low", "info"];
  const parts = order
    .map((sev) => [sev, findings.filter((f) => f.severity === sev).length] as const)
    .filter(([, n]) => n > 0)
    .map(([sev, n]) => `${n} ${sev}`);
  return `${findings.length} finding${findings.length === 1 ? "" : "s"} (${parts.join(", ")})`;
}

function networkLine(ctx: ReportContext): string {
  return ctx.networkNote === null ? ctx.networkName : `${ctx.networkName} (${ctx.networkNote})`;
}

function envelopeFields(r: Report, tx: DecodedTransaction): void {
  r.field("Envelope", tx.envelope);
  r.field("Source", accountRef(tx.source.account, tx.source.muxedId));
  if (tx.feeSource !== undefined) r.field("Fee payer", accountRef(tx.feeSource.account, tx.feeSource.muxedId));
  r.field("Fee", `${tx.feeBumpFee ?? tx.fee} stroops${tx.feeBumpFee !== undefined ? ` (inner ${tx.fee})` : ""}`);
  if (tx.innerTxHash !== undefined) r.field("Inner hash", tx.innerTxHash);
  r.field("Sequence", tx.sequence);
  r.field("Time bounds", timeBounds(tx));
  r.field("Memo", memoLine(tx));
}

function accountRef(account: string, muxedId: string | undefined): string {
  return muxedId === undefined ? account : `${account} (muxed id ${muxedId})`;
}

function timeBounds(tx: DecodedTransaction): string {
  if (tx.timeBounds === null) return T.none;
  const { min, max } = tx.timeBounds;
  const from = min === "0" ? "any time" : unixTime(min);
  const until = max === "0" ? T.noUpperBound : unixTime(max);
  return `${from} → ${until}`;
}

function unixTime(seconds: string): string {
  const ms = Number(seconds) * 1000;
  return Number.isSafeInteger(ms) && Math.abs(ms) <= 8.64e15 ? new Date(ms).toISOString() : `${seconds} (unix seconds)`;
}

function memoLine(tx: DecodedTransaction): string {
  const m = tx.memo;
  switch (m.type) {
    case "none":
      return T.none;
    case "text":
      return `text "${sanitizeHexBytes(m.bytesHex)}"`;
    case "id":
      return `id ${m.id}`;
    case "hash":
      return `hash ${m.hashHex}`;
    case "return":
      return `return ${m.hashHex}`;
  }
}

function snapshotField(r: Report, status: SnapshotStatus): void {
  r.field("Snapshot", SNAPSHOT_LABEL[status]);
  const hint = SNAPSHOT_HINT[status];
  if (hint !== undefined) r.field("", r.s.dim(`→ ${hint}`));
}

function simulationLine(sim: SimulationOutcome | undefined, ctx: ReportContext): string {
  const via = ctx.rpc === null ? "" : ` via ${ctx.rpc.display}`;
  if (ctx.rpc?.note != null) return `${ctx.rpc.display}: ${ctx.rpc.note}`;
  if (sim === undefined) return `not run${via}`;
  switch (sim.status) {
    case "ok":
      return (
        `ok${via} · ledger ${sim.latestLedger} · min resource fee ${sim.minResourceFee} stroops · ` +
        `${sim.authRequired.length} auth entr${sim.authRequired.length === 1 ? "y" : "ies"} required` +
        (sim.restore === null ? "" : ` · archived state must be restored first (fee ${sim.restore.minResourceFee} stroops)`)
      );
    case "skipped":
      return sim.reason === "no_invoke_host_function" ? "not needed (no Soroban invocation)" : `skipped (${sim.reason})`;
    case "timeout":
      return `timed out after ${sim.timeoutMs} ms${via}`;
    case "error":
      return `failed${via}: ${sim.reason}${sim.httpStatus === undefined ? "" : ` (HTTP ${sim.httpStatus})`}${sim.rpcCode === undefined ? "" : ` (RPC code ${sim.rpcCode})`}`;
    case "malformed":
      return `reply rejected${via}: ${sim.reason}`;
  }
}

function sep7Section(r: Report, sep7: Sep7Context | null): void {
  if (sep7 === null) return;
  r.section(`SEP-7 request fields (${T.unverified})`);
  r.line(`${"origin_domain".padEnd(LABEL_WIDTH)}${sep7.originDomain === null ? T.none : sanitizeUntrusted(sep7.originDomain)}`);
  r.line(`${"signature".padEnd(LABEL_WIDTH)}${sep7.signed ? `present, ${T.unverified}` : T.none}`);
  if (sep7.callback !== null) {
    r.line(`${"callback".padEnd(LABEL_WIDTH)}${sanitizeUntrusted(sep7.callback)}`);
    r.line(r.s.yellow(`${"".padEnd(LABEL_WIDTH)}${T.callbackNote}`));
  }
  if (sep7.pubkey !== null) r.line(`${"pubkey".padEnd(LABEL_WIDTH)}${sanitizeUntrusted(sep7.pubkey)}`);
  if (sep7.message !== null) r.line(`${"msg".padEnd(LABEL_WIDTH)}"${sanitizeUntrusted(sep7.message)}"`);
}

function severityTag(sev: Severity, s: Style): string {
  const label = SEVERITY_LABEL[sev].padEnd(9);
  switch (sev) {
    case "critical":
    case "high":
      return s.red(s.bold(label));
    case "medium":
      return s.yellow(label);
    case "low":
      return s.cyan(label);
    case "info":
      return s.dim(label);
  }
}

function findingsSection(r: Report, findings: readonly Finding[]): void {
  r.section(`Findings (${findings.length}${findings.length > 0 ? `, ${T.allFindings}` : ""})`);
  if (findings.length === 0) {
    r.line(r.s.dim(T.none));
    return;
  }
  for (const f of findings) {
    const op = f.operationIndex === null ? "" : r.s.dim(`  operation ${f.operationIndex}`);
    r.line(`${severityTag(f.severity, r.s)}${r.s.bold(f.code)}${op}`);
    const keys = Object.keys(f.facts);
    const width = Math.max(0, ...keys.map((k) => k.length)) + 2;
    for (const k of keys) r.line(`${r.s.dim(sanitizeUntrusted(k).padEnd(width))}${sanitizeUntrusted(f.facts[k] ?? "")}`, 11);
  }
}

function effectsSection(r: Report, effects: readonly BalanceEffect[]): void {
  r.section(`Balance effects (${effects.length}, worst case first)`);
  if (effects.length === 0) {
    r.line(r.s.dim(T.none));
    return;
  }
  for (const e of effects) {
    const worst = amount(e.deltaMin, e);
    const best = e.deltaMax === null ? T.noUpperBound : amount(e.deltaMax, e);
    const paint = e.deltaMin < 0n ? r.s.red : (x: string) => x;
    r.line(sanitizeUntrusted(e.account));
    r.line(`${assetLabel(e.asset)}`, 4);
    r.line(`${r.s.dim("worst case ")}${paint(worst)}${r.s.dim("   upper bound ")}${best}${r.s.dim(`   ${e.assurance}`)}`, 4);
  }
}

/**
 * Seven-decimal formatting with integer arithmetic, only for amounts the
 * ledger itself reports for a classic asset. A contract-reported token may use
 * other decimals, so it stays in raw integer units (AGENTS.md §3.11).
 */
export function amount(v: bigint, e: Pick<BalanceEffect, "asset" | "assurance">): string {
  const sign = v < 0n ? "-" : v > 0n ? "+" : "";
  const abs = v < 0n ? -v : v;
  const classic = e.asset === "native" || e.asset.includes(":");
  if (e.assurance !== "ledger" || !classic) return `${sign}${abs} ${T.rawUnits}`;
  const whole = abs / 10_000_000n;
  const frac = (abs % 10_000_000n).toString().padStart(7, "0").replace(/0+$/, "");
  const code = e.asset === "native" ? "XLM" : sanitizeUntrusted(e.asset.split(":")[0] ?? "");
  return `${sign}${whole}${frac === "" ? "" : `.${frac}`} ${code}`;
}

export function assetLabel(asset: string): string {
  if (asset === "native") return "XLM (native)";
  const [code, issuer] = asset.split(":");
  if (issuer !== undefined) return `${sanitizeUntrusted(code ?? "")} · issuer ${sanitizeUntrusted(issuer)}`;
  return `token contract ${sanitizeUntrusted(asset)}`;
}

function accountSection(r: Report, changes: readonly AccountEffect[]): void {
  if (changes.length === 0) return;
  r.section(`Account changes (${changes.length}, in operation order)`);
  for (const c of changes) {
    r.line(`${r.s.dim(`operation ${c.operationIndex}`)}  ${r.s.bold(c.kind)}  ${sanitizeUntrusted(c.account)}`);
    const fields = accountFields(c);
    const width = Math.max(0, ...fields.map(([k]) => k.length)) + 2;
    for (const [k, v] of fields) r.line(`${r.s.dim(k.padEnd(width))}${sanitizeUntrusted(v)}`, 6);
  }
}

/**
 * Field names and values only, the same pairs the SDK's findings view shows
 * (packages/core/src/ui/findings.ts): no sentence describes the change.
 */
function accountFields(c: AccountEffect): [string, string][] {
  switch (c.kind) {
    case "trustline":
      return [
        ["asset", assetLabel(c.asset)],
        ["limit_stroops", c.limit.toString()],
      ];
    case "signer":
      return [
        ["signer", c.signer],
        ["signer_type", c.signerType],
        ["weight", String(c.weight)],
      ];
    case "thresholds": {
      const out: [string, string][] = [];
      if (c.masterWeight !== null) out.push(["master_weight", String(c.masterWeight)]);
      if (c.low !== null) out.push(["low_threshold", String(c.low)]);
      if (c.medium !== null) out.push(["medium_threshold", String(c.medium)]);
      if (c.high !== null) out.push(["high_threshold", String(c.high)]);
      return out;
    }
    case "flags": {
      const out: [string, string][] = [];
      if (c.set !== null) out.push(["flags_set", String(c.set)]);
      if (c.clear !== null) out.push(["flags_clear", String(c.clear)]);
      return out;
    }
    case "home_domain":
      return [["home_domain", sanitizeHexBytes(c.bytesHex)]];
    case "inflation_destination":
      return [["destination", c.destination]];
    case "merge":
      return [["destination", c.destination]];
    case "create_claimable_balance":
      return [
        ["asset", assetLabel(c.asset)],
        ["amount_stroops", c.amount.toString()],
        ...c.claimants.map((x): [string, string] => [x.conditional ? "claimant_with_conditions" : "claimant", x.account]),
      ];
    case "clawback_claimable_balance":
    case "claim_claimable_balance":
      return [
        ["balance_id", c.balanceId],
        ["amount", c.amount],
      ];
    case "liquidity_pool_deposit":
      return [
        ["pool_id", c.poolId],
        ["max_amount_a_stroops", c.maxAmountA.toString()],
        ["max_amount_b_stroops", c.maxAmountB.toString()],
        ["min_price", `${c.minPrice.n}/${c.minPrice.d}`],
        ["max_price", `${c.maxPrice.n}/${c.maxPrice.d}`],
      ];
    case "pool_withdraw":
      return [
        ["pool_id", c.poolId],
        ["shares_in_stroops", c.sharesIn.toString()],
        ["min_amount_a_stroops", c.minAmountA.toString()],
        ["min_amount_b_stroops", c.minAmountB.toString()],
      ];
    case "sponsorship": {
      const out: [string, string][] = [["change", c.change]];
      if (c.sponsored !== null) out.push(["sponsored", c.sponsored]);
      return out;
    }
    case "trustline_flags":
      return [
        ["trustor", c.trustor],
        ["asset", assetLabel(c.asset)],
        ["flags_set", String(c.set)],
        ["flags_clear", String(c.clear)],
      ];
    case "manage_data":
      return [
        ["data_name", sanitizeHexBytes(c.dataNameHex)],
        ["change", c.change],
      ];
    case "bump_sequence":
      return [["bump_to", c.bumpTo.toString()]];
    case "extend_footprint_ttl":
      return [
        ["extend_to_ledgers", String(c.extendTo)],
        ["footprint_key_count", String(c.footprintKeyCount)],
      ];
    case "restore_footprint":
      return [["footprint_key_count", String(c.footprintKeyCount)]];
    case "revoke_sponsorship": {
      const out: [string, string][] = [["target_type", c.target.type]];
      switch (c.target.type) {
        case "account":
          out.push(["sponsored_account", c.target.account]);
          break;
        case "trustline":
          out.push(["sponsored_account", c.target.account], ["asset", assetLabel(c.target.asset)]);
          break;
        case "trustline_pool_share":
          out.push(["sponsored_account", c.target.account], ["liquidity_pool_id", c.target.liquidityPoolId]);
          break;
        case "offer":
          out.push(["seller", c.target.seller], ["offer_id", c.target.offerId.toString()]);
          break;
        case "data":
          out.push(["sponsored_account", c.target.account], ["data_name", sanitizeHexBytes(c.target.dataNameHex)]);
          break;
        case "claimable_balance":
          out.push(["balance_id", c.target.balanceId]);
          break;
        case "signer":
          out.push(["sponsored_account", c.target.account], ["signer", c.target.signer], ["signer_type", c.target.signerType]);
          break;
      }
      out.push(["base_reserves", c.baseReserves === null ? "not_checked" : String(c.baseReserves)]);
      return out;
    }
  }
}

function addressLine(a: NonNullable<AuthEntryAnalysisResult["address"]>): string {
  switch (a.kind) {
    case "account":
      return accountRef(a.account, a.muxedId ?? undefined);
    case "contract":
      return a.contract;
    case "claimable_balance":
      return `claimable balance ${a.idHex}`;
    case "liquidity_pool":
      return `liquidity pool ${a.poolHex}`;
  }
}

function notCheckedSection(r: Report, codes: readonly NotChecked[]): void {
  r.section(`Not checked (${codes.length})`);
  for (const c of codes) {
    r.line(`${r.s.bold(c)}  ${NOT_CHECKED_DESCRIPTION[c]}`);
    const hint = NOT_CHECKED_HINT[c];
    if (hint !== undefined) r.line(r.s.dim(`→ ${hint}`), 4);
  }
}

/**
 * The address-book section. Every address is printed in full with the
 * matching characters marked, because the shortened form is exactly what the
 * lookalike was made to match.
 */
export function renderAddressBook(ab: AddressBookReport | null, duplicates: number, s: Style): string {
  const lines: string[] = [""];
  if (ab === null) {
    lines.push(`${s.bold("Address book")}  ${s.dim(T.bookNotProvided)}`);
    return lines.join("\n") + "\n";
  }
  const head = `Address book (${ab.entries} entr${ab.entries === 1 ? "y" : "ies"}${ab.lookalikes > 0 ? `, ${ab.lookalikes} lookalike${ab.lookalikes === 1 ? "" : "s"}` : ""})`;
  lines.push(s.bold(head));
  if (duplicates > 0) lines.push(`  ${s.dim(T.bookDuplicates(duplicates))}`);
  if (ab.entries === 0) {
    lines.push(`  ${s.yellow(T.bookEmpty)}`);
    return lines.join("\n") + "\n";
  }
  const order = { lookalike: 0, known: 1, not_in_book: 2 } as const;
  for (const m of [...ab.matches].sort((a, b) => order[a.status] - order[b.status])) {
    switch (m.status) {
      case "lookalike":
        lines.push(`  ${s.red(s.bold("LOOKALIKE"))} ${mark(m.address, m.prefix, m.suffix, s)}`);
        lines.push(`            ${s.dim("your book")} ${mark(m.resembles, m.prefix, m.suffix, s)}${m.label === "" ? "" : `  ${s.dim(`(${m.label})`)}`}`);
        lines.push(`            ${s.dim(`first ${m.prefix + 1} and last ${m.suffix} characters match; `)}${T.bookLookalike}`);
        break;
      case "known":
        lines.push(`  ${s.cyan("known    ")} ${m.address}${m.label === "" ? "" : `  ${s.dim(`(${m.label})`)}`}`);
        break;
      case "not_in_book":
        lines.push(`  ${s.dim("unlisted ")} ${m.address}  ${s.dim(T.bookNotListed)}`);
        break;
    }
  }
  return lines.join("\n") + "\n";
}

/** Brackets the shared ends so the differing middle stands out even without color. */
function mark(address: string, prefix: number, suffix: number, s: Style): string {
  const head = address.slice(0, prefix + 1);
  const tail = address.slice(address.length - suffix);
  return `${s.bold(head)}[${s.yellow(address.slice(prefix + 1, address.length - suffix))}]${s.bold(tail)}`;
}
