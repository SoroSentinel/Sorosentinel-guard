import {
  FINDING_DESCRIPTION,
  NOT_CHECKED_DESCRIPTION,
  SEVERITY_LABEL,
  SNAPSHOT_HINT,
  SNAPSHOT_LABEL,
  STATUS_LABEL,
  STATUS_NOTE,
  amount,
  assetLabel,
  networkName,
  type AddressMatch,
  type CheckRun,
} from "@sorosentinel/cli";
import {
  sanitizeHexBytes,
  sanitizeUntrusted,
  type AccountEffect,
  type AnalysisStatus,
  type AuthEntryAddress,
  type NotChecked,
  type Severity,
  type SnapshotStatus,
} from "@sorosentinel/guard-core";

import type { SnapshotLoad } from "./snapshot.ts";
import { T } from "./strings.ts";

/**
 * Turns one checked input into the strings and rows the popup renders. No DOM:
 * every state is testable in Node. Values are sanitized here, at the boundary
 * between hostile data and display, and no value ever becomes a link.
 */

export interface BannerView {
  readonly kind: "stale" | "snapshot_rejected" | "snapshot_missing" | "offline" | "permission" | "fetch_failed" | "no_snapshot";
  readonly title: string;
  readonly detail: string;
}

export interface FindingView {
  readonly severity: Severity;
  readonly severityLabel: string;
  readonly code: string;
  readonly description: string;
  readonly operation: number | null;
  readonly operationLabel: string | null;
  readonly facts: readonly { readonly name: string; readonly value: string }[];
}

export interface EffectView {
  readonly account: string;
  readonly asset: string;
  readonly worst: string;
  readonly upper: string;
  readonly assurance: string;
}

export interface AccountChangeView {
  readonly operationIndex: number;
  readonly operationLabel: string;
  readonly kind: string;
  readonly account: string;
  readonly fields: readonly { readonly name: string; readonly value: string }[];
}

export interface NotCheckedView {
  readonly code: NotChecked;
  readonly description: string;
  readonly hint: string | null;
}

export interface AddressMatchView {
  readonly address: string;
  readonly status: "known" | "lookalike" | "unlisted";
  readonly statusLabel: string;
  readonly label: string | null;
  readonly resembles: string | null;
  readonly matchNote: string | null;
}

export interface AddressBookView {
  readonly entries: number;
  readonly lookalikes: number;
  readonly duplicates: number;
  readonly lines: readonly AddressMatchView[];
}

export interface Sep7View {
  readonly originDomain: string | null;
  readonly signature: string;
  readonly callback: string | null;
  readonly pubkey: string | null;
  readonly message: string | null;
}

export interface AuthEntryView {
  readonly credential: string | null;
  readonly signer: string | null;
  readonly nonce: string | null;
  readonly expires: string | null;
  readonly delegates: string;
  readonly callTree: string;
  readonly contracts: readonly string[];
}

export interface ResultView {
  readonly kind: "transaction" | "auth_entry";
  readonly status: AnalysisStatus;
  readonly statusLabel: string;
  readonly statusNote: string;
  readonly reason: string | null;
  readonly txHash: string | null;
  readonly network: string;
  readonly networkNote: string | null;
  readonly operations: number;
  readonly asOf: string;
  readonly snapshotLabel: string;
  readonly banners: readonly BannerView[];
  readonly sep7: Sep7View | null;
  readonly findings: readonly FindingView[];
  readonly effects: readonly EffectView[];
  readonly accountChanges: readonly AccountChangeView[];
  readonly notChecked: readonly NotCheckedView[];
  readonly book: AddressBookView | null;
  readonly bookEmpty: boolean;
  readonly bookUnavailable: boolean;
  readonly authEntry: AuthEntryView | null;
  readonly note: string | null;
  readonly attribution: string;
}

export interface ViewOptions {
  readonly bookDuplicates: number;
  readonly load: SnapshotLoad;
}

const REJECTIONS: readonly SnapshotStatus[] = [
  "malformed",
  "unknown_key",
  "revoked_key",
  "bad_signature",
  "network_mismatch",
  "from_future",
  "rollback",
  "invalid_options",
];

export function buildView(run: CheckRun, opts: ViewOptions): ResultView {
  const result = run.result;
  const isTransaction = run.kind === "transaction";
  const sep7 = run.classified.sep7;
  const status = result.status;
  return {
    kind: run.kind,
    status,
    statusLabel: STATUS_LABEL[status],
    statusNote: STATUS_NOTE[status],
    reason: result.unanalyzableReason ?? null,
    txHash: isTransaction && "txHash" in result ? result.txHash : null,
    network: networkName(run.networkPassphrase),
    networkNote: networkNote(run.networkSource),
    operations: isTransaction && "operationCount" in result ? result.operationCount : 0,
    asOf: run.asOf.toISOString(),
    snapshotLabel: SNAPSHOT_LABEL[result.snapshotStatus],
    banners: banners(result.snapshotStatus, opts.load),
    sep7: sep7 === null ? null : {
      originDomain: sep7.originDomain === null ? null : sanitizeUntrusted(sep7.originDomain),
      signature: sep7.signed ? T.result.signaturePresent : T.result.none,
      callback: sep7.callback === null ? null : sanitizeUntrusted(sep7.callback),
      pubkey: sep7.pubkey === null ? null : sanitizeUntrusted(sep7.pubkey),
      message: sep7.message === null ? null : sanitizeUntrusted(sep7.message),
    },
    findings: result.findings.map((f) => ({
      severity: f.severity,
      severityLabel: SEVERITY_LABEL[f.severity],
      code: sanitizeUntrusted(f.code),
      description: FINDING_DESCRIPTION[f.code],
      operation: f.operationIndex,
      operationLabel: f.operationIndex === null ? null : T.result.operation(f.operationIndex),
      facts: Object.entries(f.facts).map(([name, value]) => ({ name: sanitizeUntrusted(name), value: sanitizeUntrusted(value) })),
    })),
    effects: isTransaction && "effects" in result ? result.effects.map(effectView) : [],
    accountChanges: isTransaction && "accountEffects" in result ? result.accountEffects.map(changeView) : [],
    notChecked: result.notChecked.map((code) => ({
      code,
      description: NOT_CHECKED_DESCRIPTION[code],
      hint: T.notCheckedHint[code] ?? null,
    })),
    book: run.addressBook === null ? null : bookView(run.addressBook.matches, run.addressBook.entries, run.addressBook.lookalikes, opts.bookDuplicates),
    bookEmpty: run.addressBook !== null && run.addressBook.entries === 0,
    bookUnavailable: run.addressBook === null,
    authEntry: isTransaction ? null : authEntryView(result),
    note: isTransaction ? null : T.result.authEntryNote,
    attribution: T.attribution,
  };
}

function networkNote(source: CheckRun["networkSource"]): string | null {
  switch (source) {
    case "flag":
      return null;
    case "input":
      return T.result.networkNote.input;
    case "env":
      return null;
    case "default":
      return T.result.networkNote.default;
  }
}

function banners(status: SnapshotStatus, load: SnapshotLoad): BannerView[] {
  if (status === "stale") {
    return [{ kind: "stale", title: T.banner.stale.title, detail: `${SNAPSHOT_LABEL.stale}. ${T.banner.stale.detail}` }];
  }
  if (REJECTIONS.includes(status)) {
    const hint = SNAPSHOT_HINT[status];
    return [{
      kind: "snapshot_rejected",
      title: T.banner.snapshotRejected.title,
      detail: hint === undefined ? SNAPSHOT_LABEL[status] : `${SNAPSHOT_LABEL[status]}. ${hint}`,
    }];
  }
  if (status === "verified") return [];
  // The snapshot was not used: say why, from the loader's own state.
  switch (load.state) {
    case "offline":
      return [{ kind: "offline", title: T.banner.offline.title, detail: T.banner.offline.detail }];
    case "permission_denied":
      return [{ kind: "permission", title: T.banner.permission.title, detail: T.banner.permission.detail }];
    case "timeout":
    case "http_error":
    case "too_large":
    case "read_error":
    case "invalid_url":
      return [{ kind: "fetch_failed", title: T.banner.fetchFailed.title, detail: T.banner.fetchFailed.detail(load.detail ?? load.state) }];
    case "no_url":
    case "disabled":
      return [{ kind: "no_snapshot", title: T.banner.noSnapshot.title, detail: T.banner.noSnapshot.detail }];
    case "pasted":
    case "fetched":
      // Bytes were supplied but Guard did not accept them (for example, no reference time).
      return [{ kind: "snapshot_missing", title: T.banner.snapshotMissing.title, detail: T.banner.snapshotMissing.detail }];
  }
}

function effectView(e: { account: string; asset: string; deltaMin: bigint; deltaMax: bigint | null; assurance: "ledger" | "contract_reported" }): EffectView {
  return {
    account: sanitizeUntrusted(e.account),
    asset: sanitizeUntrusted(assetLabel(e.asset)),
    worst: amount(e.deltaMin, e),
    upper: e.deltaMax === null ? T.result.unbounded : amount(e.deltaMax, e),
    assurance: e.assurance,
  };
}

function changeView(c: AccountEffect): AccountChangeView {
  return {
    operationIndex: c.operationIndex,
    operationLabel: T.result.operation(c.operationIndex),
    kind: c.kind,
    account: sanitizeUntrusted(c.account),
    fields: accountFields(c).map(([name, value]) => ({ name, value: sanitizeUntrusted(value) })),
  };
}

/** Field names are the SDK's own identifiers, as in the reference findings view. */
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

const BOOK_ORDER = { lookalike: 0, known: 1, not_in_book: 2 } as const;

function bookView(matches: readonly AddressMatch[], entries: number, lookalikes: number, duplicates: number): AddressBookView {
  const lines = [...matches]
    .sort((a, b) => BOOK_ORDER[a.status] - BOOK_ORDER[b.status])
    .map((m): AddressMatchView => {
      switch (m.status) {
        case "known":
          return {
            address: sanitizeUntrusted(m.address),
            status: "known",
            statusLabel: T.result.bookStatus.known,
            label: m.label === "" ? null : sanitizeUntrusted(m.label),
            resembles: null,
            matchNote: null,
          };
        case "lookalike":
          return {
            address: sanitizeUntrusted(m.address),
            status: "lookalike",
            statusLabel: T.result.bookStatus.lookalike,
            label: m.label === "" ? null : sanitizeUntrusted(m.label),
            resembles: sanitizeUntrusted(m.resembles),
            matchNote: `${T.result.bookResembles(m.prefix + 1, m.suffix)}; ${T.result.bookLookalike}`,
          };
        case "not_in_book":
          return {
            address: sanitizeUntrusted(m.address),
            status: "unlisted",
            statusLabel: T.result.bookStatus.unlisted,
            label: null,
            resembles: null,
            matchNote: T.result.bookNotListed,
          };
      }
    });
  return { entries, lookalikes, duplicates, lines };
}

function authEntryView(result: CheckRun["result"]): AuthEntryView | null {
  if (!("credential" in result)) return null;
  const address = result.address;
  return {
    credential: result.credential === null ? null : sanitizeUntrusted(result.credential),
    signer: address === null ? null : signerText(address),
    nonce: result.nonce === null ? null : sanitizeUntrusted(result.nonce),
    expires: result.signatureExpirationLedger === null ? null : T.result.ledger(result.signatureExpirationLedger),
    delegates: sanitizeUntrusted(String(result.delegateSignatures)),
    callTree: T.result.nodes(result.invocationNodes),
    contracts: result.contracts.map((c) => sanitizeUntrusted(c)),
  };
}

function signerText(a: AuthEntryAddress): string {
  switch (a.kind) {
    case "account":
      return sanitizeUntrusted(a.muxedId === undefined ? a.account : `${a.account} (muxed id ${a.muxedId})`);
    case "contract":
      return sanitizeUntrusted(a.contract);
    case "claimable_balance":
      return sanitizeUntrusted(`claimable balance ${a.idHex}`);
    case "liquidity_pool":
      return sanitizeUntrusted(`liquidity pool ${a.poolHex}`);
  }
}
