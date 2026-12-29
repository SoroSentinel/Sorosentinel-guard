import { xdr } from "@stellar/stellar-sdk/base";

import { decodeAuthEntry, type AuthEntryAddress } from "./decode/auth-entry.ts";
import { decodeForAnalysis, type AnalysisInput } from "./decode/envelope.ts";
import type { CredentialType, Network, UnanalyzableReason } from "./decode/types.ts";
import { contractEffects, type ContractEffects } from "./effects/contract.ts";
import { deriveEffects } from "./effects/derive.ts";
import type { AccountEffect, BalanceEffect, EffectsResult } from "./effects/types.ts";
import { lookupEntitySignals, type IntelApiConfig } from "./intel/api.ts";
import { collectEntities, everyCounterpartyAnswered, lookup, type ContractRole, type CounterpartyHit, type Entities } from "./intel/lookup.ts";
import { checkSnapshot, type SnapshotRejection } from "./intel/snapshot.ts";
import { lookupMemoRequired, memoDestinations, type MemoLookup } from "./memo/memo-required.ts";
import { accountControl } from "./rules/account-control.ts";
import { counterpartyFlagged, flaggedFindings } from "./rules/counterparty-flagged.ts";
import { memoRequired } from "./rules/memo-required.ts";
import { networkUnknown, networkUnknownFinding } from "./rules/network-unknown.ts";
import { noExpiry } from "./rules/no-expiry.ts";
import { signerAdded } from "./rules/signer-added.ts";
import { orderFindings, type Finding, type Rule, type RuleContext } from "./rules/types.ts";
import { servesNetwork } from "./rpc/network.ts";
import { runSimulation, type RpcConfig, type SimulationOutcome } from "./simulate/simulate.ts";

export type AnalysisStatus = "findings_present" | "no_issues_found" | "partial" | "unanalyzable";

/** Codes for what was not checked; every result carries at least one. */
export type NotChecked =
  /** The envelope could not be decoded. */
  | "NC-DECODE"
  /** Behavior when the transaction lands can differ if contract code or state changes. */
  | "NC-EXECUTION-TIME"
  /** Counterparties were not looked up in the Intel snapshot. */
  | "NC-COUNTERPARTY-SIGNALS"
  /** Some operations have no derived effects yet, carry invalid values, or move an amount only the ledger knows. */
  | "NC-OPERATION-EFFECTS"
  /** Soroban invocations were not simulated. */
  | "NC-SIMULATION"
  /** The network has no Intel coverage. */
  | "NC-NETWORK-COVERAGE"
  /** Destinations of a transaction without a memo were not checked for a SEP-29 memo requirement. */
  | "NC-MEMO-REQUIRED";

export interface AnalyzeContext {
  /** Passphrase of the network the transaction will be signed for. */
  networkPassphrase: string;
  /**
   * Reference time for time-relative checks (e.g. an expiry far in the future).
   * Supplied by the caller so results are reproducible; Guard never reads the clock.
   */
  asOf?: Date;
  /**
   * Intel's signed snapshot, already parsed from JSON, plus the public keys
   * pinned in the integrator's build. Used only when it verifies, matches the
   * network, and is fresh relative to `asOf`.
   */
  snapshot?: {
    data: unknown;
    pinnedKeys: Readonly<Record<string, Uint8Array>>;
    maxAgeSeconds?: number;
    minVersion?: number;
    declaredLength?: number;
    maxBytes?: number;
    revokedKeyIds?: ReadonlySet<string> | readonly string[];
  };
  /**
   * RPC endpoint chosen by the integrator (Guard has no default). Used only
   * by `analyzeAsync`: it receives the envelope of a Soroban invocation to
   * simulate, and the ledger keys of the SEP-29 data entries of the
   * destinations of a transaction without a memo. Nothing else is sent.
   */
  rpc?: RpcConfig;
  /**
   * Intel's public API endpoint, opt-in (Guard has no default). Used only by
   * `analyzeAsync`, and only when no snapshot settled the counterparties: it
   * receives the network, type and key of each counterparty, never the
   * transaction, its XDR or its hash.
   */
  intel?: IntelApiConfig;
  /**
   * Signers the caller already expects (multisig managers, known rotations).
   * `G-SIGNER-ADDED` is suppressed for these, so alert fatigue stays low;
   * unknown signers are still flagged. Empty/absent keeps the default behavior.
   */
  trustedSigners?: readonly string[];
}

/**
 * Whether counterparties were checked against the snapshot. Any value other
 * than `verified` means they were not, and the result carries
 * NC-COUNTERPARTY-SIGNALS. `stale` is the "protection data stale" state.
 */
export type SnapshotStatus = "verified" | "not_provided" | "no_as_of" | "not_applicable" | SnapshotRejection;

export interface AnalysisResult {
  status: AnalysisStatus;
  /** Hash of exactly the bytes being signed; null only when decoding failed. */
  txHash: string | null;
  network: Network;
  operationCount: number;
  effects: BalanceEffect[];
  accountEffects: AccountEffect[];
  /** Most severe first; never truncated. */
  findings: Finding[];
  notChecked: NotChecked[];
  snapshotStatus: SnapshotStatus;
  /** Version of the verified snapshot; present only when `snapshotStatus` is `verified`. Persist it as `snapshot.minVersion`. */
  snapshotVersion?: number;
  /** Present when status is `unanalyzable`. */
  unanalyzableReason?: UnanalyzableReason;
  /** Present only on `analyzeAsync` results. */
  simulation?: SimulationOutcome;
}

const RULES: readonly Rule[] = [accountControl, counterpartyFlagged, memoRequired, networkUnknown, noExpiry, signerAdded];

/**
 * Analyzes a base64 transaction envelope before signing. Never throws and
 * never reports a clean result for anything it did not fully check. Reads no
 * ledger data and makes no network call, so a transaction without a memo that
 * pays a plain account carries NC-MEMO-REQUIRED and counterparties are checked
 * only against `ctx.snapshot`.
 */
export function analyze(envelopeBase64: string, ctx: AnalyzeContext): AnalysisResult {
  const decoded = decodeForAnalysis(envelopeBase64, ctx.networkPassphrase);
  if (!decoded.ok) return undecodable(decoded.reason);
  const { input } = decoded;
  const effects = deriveEffects(input, undefined);
  const entities = collectEntities(input, effects);
  const cp = snapshotCounterparties(entities, ctx, input.tx.network);
  return evaluate(input, ctx, effects, null, memoWithoutLedger(input) ?? { ok: false }, cp);
}

/**
 * Runs `analyze` with ledger data from `ctx.rpc` and, when no snapshot settled
 * them, counterparty signals from `ctx.intel`: simulates Soroban invocations
 * and reads the destinations' SEP-29 memo requirement. Never throws. A
 * successful simulation clears NC-SIMULATION and supplies the invocation's
 * balance effects; NC-OPERATION-EFFECTS clears only when those are complete. A
 * successful memo lookup clears NC-MEMO-REQUIRED. Any failure keeps the
 * corresponding codes, so the result stays `partial`.
 */
export async function analyzeAsync(envelopeBase64: string, ctx: AnalyzeContext): Promise<AnalysisResult> {
  const decoded = decodeForAnalysis(envelopeBase64, ctx.networkPassphrase);
  if (!decoded.ok) return { ...undecodable(decoded.reason), simulation: { status: "skipped", reason: "not_decoded" } };
  const { input } = decoded;
  const [sim, memo] = await Promise.all([simulate(envelopeBase64, input, ctx), memoLookup(input, ctx)]);
  const effects = deriveEffects(input, sim.simulated?.contract);
  const entities = collectEntities(input, effects);
  const counterparties = await counterpartiesOf(entities, ctx, input.tx.network);
  return { ...evaluate(input, ctx, effects, sim.simulated, memo, counterparties), simulation: sim.outcome };
}

/** What an authorization entry is, and what Guard could and could not check about it. */
export interface AuthEntryAnalysisResult {
  /** Always `partial` or `unanalyzable`: see `notChecked` below. */
  status: AnalysisStatus;
  network: Network;
  /** Null when the entry did not decode. */
  credential: CredentialType | null;
  /** Address whose signature the entry requires; null for source-account credentials. */
  address: AuthEntryAddress | null;
  /** Decimal string; null unless the credential is address-based. */
  nonce: string | null;
  signatureExpirationLedger: number | null;
  /** Signatures the entry collects beyond its own (delegated credentials). */
  delegateSignatures: number;
  /** Nodes of the authorized invocation tree, the root included. */
  invocationNodes: number;
  /** `C…` contracts the tree calls, deduped and sorted. */
  contracts: string[];
  /** Most severe first; never truncated. */
  findings: Finding[];
  notChecked: NotChecked[];
  snapshotStatus: SnapshotStatus;
  /** Version of the verified snapshot; present only when `snapshotStatus` is `verified`. Persist it as `snapshot.minVersion`. */
  snapshotVersion?: number;
  /** Present when status is `unanalyzable`. */
  unanalyzableReason?: UnanalyzableReason;
}

/**
 * The entry-side counterpart of `analyze`, for SEP-43's `signAuthEntry`: it
 * analyzes one base64 `SorobanAuthorizationEntry`. Never throws, reads no
 * ledger data and makes no network call, so counterparties are checked only
 * against `ctx.snapshot`.
 *
 * An entry names no source account, carries no operations, cannot be simulated
 * on its own, and has no memo or destination, so `NC-OPERATION-EFFECTS`,
 * `NC-SIMULATION` and `NC-EXECUTION-TIME` are always carried and the status can
 * never be better than `partial` (AGENTS.md §3.9). The address is reported as
 * structured data rather than looked up: Guard has no finding code for a
 * flagged signing account, and inventing one needs approval (AGENTS.md §10).
 */
export function analyzeAuthEntry(authEntryBase64: string, ctx: AnalyzeContext): AuthEntryAnalysisResult {
  const decoded = decodeAuthEntry(authEntryBase64, ctx.networkPassphrase);
  if (!decoded.ok) {
    return {
      status: "unanalyzable",
      network: "unknown",
      credential: null,
      address: null,
      nonce: null,
      signatureExpirationLedger: null,
      delegateSignatures: 0,
      invocationNodes: 0,
      contracts: [],
      findings: [],
      notChecked: ["NC-DECODE"],
      snapshotStatus: "not_applicable",
      unanalyzableReason: decoded.reason,
    };
  }
  const entry = decoded.entry;
  const contracts = new Map<string, Set<ContractRole>>();
  for (const c of entry.contracts) contracts.set(c, new Set<ContractRole>(["invoked"]));
  const entities: Entities = { accounts: new Map(), assets: new Map(), contracts, contractsUnchecked: entry.contractsUnchecked };
  const cp = snapshotCounterparties(entities, ctx, entry.network);

  const notChecked = new Set<NotChecked>(["NC-EXECUTION-TIME", "NC-OPERATION-EFFECTS", "NC-SIMULATION"]);
  if (!cp.checked) notChecked.add("NC-COUNTERPARTY-SIGNALS");
  if (entry.network === "unknown") notChecked.add("NC-NETWORK-COVERAGE");

  return {
    status: "partial",
    network: entry.network,
    credential: entry.credential,
    address: entry.address,
    nonce: entry.nonce,
    signatureExpirationLedger: entry.signatureExpirationLedger,
    delegateSignatures: entry.delegateSignatures,
    invocationNodes: entry.invocationNodes,
    contracts: entry.contracts,
    findings: orderFindings([...networkUnknownFinding(entry.network), ...flaggedFindings(cp.hits)]),
    notChecked: [...notChecked].sort(),
    snapshotStatus: cp.status,
    ...(cp.version === undefined ? {} : { snapshotVersion: cp.version }),
  };
}

/** `simulated` is null when Soroban invocations were not simulated successfully. */
async function simulate(
  envelopeBase64: string,
  input: AnalysisInput,
  ctx: AnalyzeContext,
): Promise<{ outcome: SimulationOutcome; simulated: { contract: ContractEffects | undefined } | null }> {
  const invocations = input.tx.operations.filter((op) => op.type === "invokeHostFunction").length;
  if (invocations === 0) return { outcome: { status: "skipped", reason: "no_invoke_host_function" }, simulated: null };
  if (ctx.rpc === undefined) return { outcome: { status: "skipped", reason: "no_rpc" }, simulated: null };

  // Re-encoded from the decoded envelope: the endpoint simulates exactly what was analyzed.
  const envelope = xdr.TransactionEnvelope.fromXdr(envelopeBase64, "base64").toXdr("base64");
  const [{ outcome, trace }, sameNetwork] = await Promise.all([runSimulation(envelope, ctx.rpc), servesNetwork(ctx.rpc, ctx.networkPassphrase)]);
  if (outcome.status !== "ok" || trace === null) return { outcome, simulated: null };
  // On another network the same contract address can hold other code and other balances, or none.
  if (!sameNetwork) return { outcome: { status: "error", reason: "network_unconfirmed" }, simulated: null };

  // The network allows one invocation per transaction; anything else is not attributed.
  const contract = invocations === 1 ? contractEffects(trace, ctx.networkPassphrase) : undefined;
  return { outcome, simulated: { contract } };
}

/** Reads the SEP-29 data entries only when the answer depends on them. */
async function memoLookup(input: AnalysisInput, ctx: AnalyzeContext): Promise<MemoLookup> {
  const settled = memoWithoutLedger(input);
  if (settled !== null) return settled;
  if (ctx.rpc === undefined) return { ok: false };
  return lookupMemoRequired(
    memoDestinations(input).map((d) => d.account),
    ctx.rpc,
    ctx.networkPassphrase,
  );
}

/**
 * The SEP-29 result when no ledger data is needed: the transaction has a
 * memo, or no operation sends to a plain account. Null when it depends on
 * the destinations' data entries.
 */
function memoWithoutLedger(input: AnalysisInput): MemoLookup | null {
  return input.tx.memo.type !== "none" || memoDestinations(input).length === 0 ? { ok: true, required: new Set() } : null;
}

function undecodable(reason: UnanalyzableReason): AnalysisResult {
  return {
    status: "unanalyzable",
    txHash: null,
    network: "unknown",
    operationCount: 0,
    effects: [],
    accountEffects: [],
    findings: [],
    notChecked: ["NC-DECODE"],
    snapshotStatus: "not_applicable",
    unanalyzableReason: reason,
  };
}

/**
 * `simulated` is null when Soroban invocations were not simulated
 * successfully; `memo` is not ok when SEP-29 data entries were not read.
 * `effects`, `entities` and `cp` are computed by the caller so that the
 * counterparty lookup can use them before the rules run.
 */
function evaluate(
  input: AnalysisInput,
  ctx: AnalyzeContext,
  effects: EffectsResult,
  simulated: { contract: ContractEffects | undefined } | null,
  memo: MemoLookup,
  cp: Counterparties,
): AnalysisResult {
  const rc = ruleContext(ctx);
  if (memo.ok) rc.memoRequired = memo.required;
  rc.hits = cp.hits;

  const findings = orderFindings(RULES.flatMap((rule) => rule(input, effects, rc)));

  const notChecked = new Set<NotChecked>(["NC-EXECUTION-TIME"]);
  if (!cp.checked) notChecked.add("NC-COUNTERPARTY-SIGNALS");
  if (effects.uncovered.length > 0) notChecked.add("NC-OPERATION-EFFECTS");
  if (simulated === null && input.tx.operations.some((op) => op.type === "invokeHostFunction")) notChecked.add("NC-SIMULATION");
  if (input.tx.network === "unknown") notChecked.add("NC-NETWORK-COVERAGE");
  if (!memo.ok) notChecked.add("NC-MEMO-REQUIRED");

  return {
    status: statusOf([...notChecked], findings),
    txHash: input.tx.txHash,
    network: input.tx.network,
    operationCount: input.tx.operations.length,
    effects: effects.effects,
    accountEffects: effects.accountEffects,
    findings,
    notChecked: [...notChecked].sort(),
    snapshotStatus: cp.status,
    ...(cp.version === undefined ? {} : { snapshotVersion: cp.version }),
  };
}

/** What the counterparty checks found, and whether they could be run at all. */
interface Counterparties {
  status: SnapshotStatus;
  /** Version of the snapshot that verified; persist it as the next `snapshot.minVersion`. */
  version?: number;
  hits: CounterpartyHit[];
  checked: boolean;
}

/**
 * Counterparty lookup against the snapshot: only one that verifies, matches the
 * network and is fresh can settle them. Everything else leaves them unchecked,
 * which is what makes the fallback worth asking about.
 */
function snapshotCounterparties(entities: Entities, ctx: AnalyzeContext, network: Network): Counterparties {
  if (ctx.snapshot === undefined) return { status: "not_provided", hits: [], checked: false };
  if (network === "unknown") return { status: "not_applicable", hits: [], checked: false };
  if (ctx.asOf === undefined || !Number.isFinite(ctx.asOf.getTime())) return { status: "no_as_of", hits: [], checked: false };
  const check = checkSnapshot(ctx.snapshot.data, {
    pinnedKeys: ctx.snapshot.pinnedKeys,
    network,
    asOf: ctx.asOf,
    ...(ctx.snapshot.maxAgeSeconds === undefined ? {} : { maxAgeSeconds: ctx.snapshot.maxAgeSeconds }),
    ...(ctx.snapshot.minVersion === undefined ? {} : { minVersion: ctx.snapshot.minVersion }),
    ...(ctx.snapshot.declaredLength === undefined ? {} : { declaredLength: ctx.snapshot.declaredLength }),
    ...(ctx.snapshot.maxBytes === undefined ? {} : { maxBytes: ctx.snapshot.maxBytes }),
    ...(ctx.snapshot.revokedKeyIds === undefined ? {} : { revokedKeyIds: ctx.snapshot.revokedKeyIds }),
  });
  if (!check.ok) return { status: check.reason, hits: [], checked: false };
  const { hits, unresolved } = lookup(entities, network, check.entries);
  return { status: "verified", version: check.snapshot.version, hits, checked: everyCounterpartyAnswered(entities, hits, unresolved) };
}

/**
 * The snapshot first, and Intel's API only when the snapshot could not settle
 * the counterparties and the integrator configured an endpoint. A gap in a
 * verified snapshot (contract creation, an uncanonicalizable key, an entity type
 * Intel does not cover) is one the API cannot fill either, so it is not asked.
 * Any API failure leaves the snapshot's own answer: unchecked.
 */
async function counterpartiesOf(entities: Entities, ctx: AnalyzeContext, network: Network): Promise<Counterparties> {
  const fromSnapshot = snapshotCounterparties(entities, ctx, network);
  // A verified snapshot is the local answer even when a gap (an unnamed contract,
  // an uncanonicalizable key, an uncovered type) leaves counterparties unchecked.
  // The API cannot fill that gap, and a verified snapshot never sends user data anywhere.
  if (fromSnapshot.checked || fromSnapshot.status === "verified" || ctx.intel === undefined) return fromSnapshot;
  if (network === "unknown" || ctx.asOf === undefined || !Number.isFinite(ctx.asOf.getTime())) return fromSnapshot;
  const reply = await lookupEntitySignals(entities, network, ctx.intel, ctx.asOf);
  return reply.ok ? { ...fromSnapshot, hits: reply.hits, checked: reply.checked } : fromSnapshot;
}

// Only a complete check may report `findings_present` or `no_issues_found`.
// NC-EXECUTION-TIME is inherent to pre-signing analysis; any other gap (and
// any code added later) makes the result `partial`. Without a verified
// snapshot, counterparties are unchecked, so the result is `partial`.
function statusOf(notChecked: readonly NotChecked[], findings: readonly Finding[]): AnalysisStatus {
  const complete = notChecked.every((c) => c === "NC-EXECUTION-TIME");
  return !complete ? "partial" : findings.length > 0 ? "findings_present" : "no_issues_found";
}

function ruleContext(ctx: AnalyzeContext): RuleContext {
  const ms = ctx.asOf?.getTime();
  const base: RuleContext = ms === undefined || !Number.isFinite(ms) ? {} : { asOf: BigInt(Math.floor(ms / 1000)) };
  if (ctx.trustedSigners !== undefined) base.trustedSigners = [...ctx.trustedSigners];
  return base;
}

export type { CounterpartyHit };
