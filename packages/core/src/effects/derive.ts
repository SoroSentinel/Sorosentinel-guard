import { SignerKey, type xdr } from "@stellar/stellar-sdk/base";

import { assertNever } from "../assert-never.ts";
import { accountRef } from "../decode/account.ts";
import type { AnalysisInput } from "../decode/envelope.ts";
import { InvalidOperation, accountId, assetKey, creditKey } from "./asset.ts";
import type { ContractEffects, Delta } from "./contract.ts";
import type { AccountEffect, BalanceEffect, ClaimantRef, EffectsResult, PoolPrice, SignerType, UncoveredOperation, UncoveredReason } from "./types.ts";

type LedgerDelta = Omit<Delta, "assurance">;

interface OperationEffects {
  deltas: LedgerDelta[];
  account: AccountEffect[];
  /** Set when the effects say less than the operation does. */
  uncovered?: UncoveredReason;
}

// TODO(verify): the network rejects weights and thresholds above 255 (SetOptions
// out-of-range result). Treated as invalid here, which fails loud either way.
const MAX_WEIGHT = 255;

/**
 * Derives effects per affected account: balance changes (the fee, payment,
 * createAccount, both path payments, the three offer operations,
 * createClaimableBalance, clawback) and account changes (changeTrust,
 * setOptions, accountMerge, clawbackClaimableBalance,
 * claimClaimableBalance, revokeSponsorship, liquidityPoolDeposit,
 * liquidityPoolWithdraw, begin/endSponsoringFutureReserves,
 * setTrustLineFlags). With `contract`, the effects of the
 * transaction's single invokeHostFunction come from its simulation and it
 * stays uncovered unless they are complete. Every other operation is listed in
 * `uncovered`, and so is one whose asset or amount only the ledger knows
 * (accountMerge, claims and clawbacks of claimable balances, pool deposits and
 * withdrawals), so callers can never mistake missing effects for none.
 */
export function deriveEffects(input: AnalysisInput, contract?: ContractEffects): EffectsResult {
  const deltas: Delta[] = [{ ...feeDelta(input), assurance: "ledger" }];
  const accountEffects: AccountEffect[] = [];
  const uncovered: UncoveredOperation[] = [];

  const footprintKeyCount = input.footprintKeyCount ?? 0;
  input.operations.forEach((op, index) => {
    const source = input.tx.operations[index]?.source.account ?? input.tx.source.account;
    if (op.body.type === "invokeHostFunction" && contract !== undefined) {
      deltas.push(...contract.deltas);
      if (!contract.complete) uncovered.push({ index, reason: contract.reason });
      return;
    }
    try {
      const e = operationEffects(op.body, source, index, footprintKeyCount);
      if (e === null) {
        uncovered.push({ index, reason: "not_derived_yet" });
      } else {
        deltas.push(...e.deltas.map((d): Delta => ({ ...d, assurance: "ledger" })));
        accountEffects.push(...e.account);
        if (e.uncovered !== undefined) uncovered.push({ index, reason: e.uncovered });
      }
    } catch (err) {
      if (!(err instanceof InvalidOperation)) throw err;
      uncovered.push({ index, reason: "invalid_operation" });
    }
  });

  for (const open of unmatchedSponsorships(input)) {
    accountEffects.push({ kind: "sponsorship", operationIndex: open.index, account: open.account, change: "unclosed", sponsored: open.sponsored });
  }
  // The contract is operation order; the unclosed pass appends out of order, so a
  // stable sort by operation index restores it (ties keep insertion order).
  accountEffects.sort((a, b) => a.operationIndex - b.operationIndex);

  return { effects: aggregate(deltas), accountEffects, uncovered };
}

/**
 * Begin/end sponsoring form a stack within one transaction (CAP-33): each begin is
 * closed by a later end. Any begin still open at the end of the transaction is
 * unclosed and is surfaced so a signer sees the dangling sponsorship.
 */
function unmatchedSponsorships(input: AnalysisInput): { index: number; account: string; sponsored: string }[] {
  const open: { index: number; account: string; sponsored: string }[] = [];
  input.operations.forEach((op, index) => {
    if (op.body.type === "beginSponsoringFutureReserves") {
      const source = input.tx.operations[index]?.source.account ?? input.tx.source.account;
      open.push({ index, account: source, sponsored: accountId(op.body.beginSponsoringFutureReservesOp.sponsoredId) });
    } else if (op.body.type === "endSponsoringFutureReserves") {
      open.pop();
    }
  });
  return open;
}

/**
 * The account paying the fee loses at most the declared fee. For a fee bump the
 * outer fee source pays and the inner fee is not charged: CAP-15 requires the
 * fee source to cover `feeBump.tx.fee` and lets the inner source lack the balance.
 */
function feeDelta(input: AnalysisInput): LedgerDelta {
  const { tx } = input;
  if (tx.envelope === "fee_bump" && tx.feeSource && tx.feeBumpFee !== undefined) {
    return { account: tx.feeSource.account, asset: "native", min: -BigInt(tx.feeBumpFee), max: 0n };
  }
  return { account: tx.source.account, asset: "native", min: -BigInt(tx.fee), max: 0n };
}

const balances = (deltas: LedgerDelta[]): OperationEffects => ({ deltas, account: [] });
const changes = (account: AccountEffect[]): OperationEffects => ({ deltas: [], account });
/** Moves a balance whose asset or amount is only in a ledger entry: shown, but never a complete effect. */
const ledgerOnly = (effect: AccountEffect): OperationEffects => ({ ...changes([effect]), uncovered: "ledger_data_needed" });

/** Returns null when effects for this operation type are not derived yet. */
function operationEffects(body: xdr.OperationBody, source: string, index: number, footprintKeyCount: number): OperationEffects | null {
  switch (body.type) {
    case "payment": {
      const op = body.paymentOp;
      const amount = positive(op.amount);
      const asset = assetKey(op.asset);
      return balances([
        { account: source, asset, min: -amount, max: -amount },
        { account: accountRef(op.destination).account, asset, min: amount, max: amount },
      ]);
    }
    case "createAccount": {
      const op = body.createAccountOp;
      const amount = positive(op.startingBalance);
      return balances([
        { account: source, asset: "native", min: -amount, max: -amount },
        { account: accountId(op.destination), asset: "native", min: amount, max: amount },
      ]);
    }
    case "pathPaymentStrictReceive": {
      // The sender authorizes up to sendMax; the receiver gets exactly destAmount.
      const op = body.pathPaymentStrictReceiveOp;
      const sendMax = positive(op.sendMax);
      const destAmount = positive(op.destAmount);
      return balances([
        { account: source, asset: assetKey(op.sendAsset), min: -sendMax, max: 0n },
        { account: accountRef(op.destination).account, asset: assetKey(op.destAsset), min: destAmount, max: destAmount },
      ]);
    }
    case "pathPaymentStrictSend": {
      // The sender pays exactly sendAmount; the receiver gets at least destMin, with no upper bound.
      const op = body.pathPaymentStrictSendOp;
      const sendAmount = positive(op.sendAmount);
      const destMin = positive(op.destMin);
      return balances([
        { account: source, asset: assetKey(op.sendAsset), min: -sendAmount, max: -sendAmount },
        { account: accountRef(op.destination).account, asset: assetKey(op.destAsset), min: destMin, max: null },
      ]);
    }
    case "changeTrust":
      return changeTrust(body.changeTrustOp, source, index);
    case "setOptions":
      return changes(setOptions(body.setOptionsOp, source, index));
    case "accountMerge":
      // The entire native balance moves; its amount is unknown without ledger data,
      // so it is a merge effect, not a balance effect.
      return ledgerOnly({ kind: "merge", operationIndex: index, account: source, destination: accountRef(body.destination).account });
    case "manageSellOffer": {
      const op = body.manageSellOfferOp;
      return sellOffer(source, op.selling, op.buying, op.amount, op.price, op.offerId);
    }
    case "createPassiveSellOffer": {
      const op = body.createPassiveSellOfferOp;
      // A passive offer has no offer id and can't be a delete.
      return sellOffer(source, op.selling, op.buying, positive(op.amount), op.price, null);
    }
    case "manageBuyOffer":
      return buyOffer(body.manageBuyOfferOp, source);
    case "createClaimableBalance": {
      // The amount leaves the source now and sits in a claimable balance; no
      // claimant's balance changes until a later claim, so who can take it is an
      // account effect. The reserve per claimant is locked, not spent, so it is
      // not a balance change.
      const op = body.createClaimableBalanceOp;
      if (op.claimants.length === 0) throw new InvalidOperation("claimable balance without claimants");
      const amount = positive(op.amount);
      const asset = assetKey(op.asset);
      return {
        deltas: [{ account: source, asset, min: -amount, max: -amount }],
        account: [{ kind: "create_claimable_balance", operationIndex: index, account: source, asset, amount, claimants: op.claimants.map(claimant) }],
      };
    }
    case "clawback":
      return clawback(body.clawbackOp);
    case "clawbackClaimableBalance":
      return ledgerOnly({
        kind: "clawback_claimable_balance",
        operationIndex: index,
        account: source,
        balanceId: claimableBalanceIdHex(body.clawbackClaimableBalanceOp.balanceId),
        amount: "not_checked",
      });
    case "claimClaimableBalance":
      // The claimed asset and amount exist only on-chain; never emit a 0 balance delta.
      return ledgerOnly({
        kind: "claim_claimable_balance",
        operationIndex: index,
        account: source,
        balanceId: claimableBalanceIdHex(body.claimClaimableBalanceOp.balanceId),
        amount: "not_checked",
      });
    case "revokeSponsorship": {
      const effect = revokeSponsorship(body.revokeSponsorshipOp, source, index);
      // The reserves of a claimable balance depend on its number of claimants.
      return effect.baseReserves === null ? ledgerOnly(effect) : changes([effect]);
    }
    case "liquidityPoolDeposit": {
      // The pool's asset pair needs ledger data, so the maximums cannot be tied to an asset.
      const op = body.liquidityPoolDepositOp;
      return ledgerOnly({
        kind: "liquidity_pool_deposit",
        operationIndex: index,
        account: source,
        poolId: hex(op.liquidityPoolId.toBytes()),
        maxAmountA: positive(op.maxAmountA),
        maxAmountB: positive(op.maxAmountB),
        minPrice: poolPrice(op.minPrice),
        maxPrice: poolPrice(op.maxPrice),
      });
    }
    case "beginSponsoringFutureReserves": {
      // The source sponsors the reserves of `sponsoredId` until a matching end.
      const op = body.beginSponsoringFutureReservesOp;
      return changes([{ kind: "sponsorship", operationIndex: index, account: source, change: "begin", sponsored: accountId(op.sponsoredId) }]);
    }
    case "endSponsoringFutureReserves":
      // The source (the sponsored account) ends the sponsorship block it is in.
      return changes([{ kind: "sponsorship", operationIndex: index, account: source, change: "end", sponsored: null }]);
    case "setTrustLineFlags": {
      // The issuer (source) sets/clears flags on the trustor's trustline for one asset (PE3).
      const op = body.setTrustLineFlagsOp;
      return changes([
        { kind: "trustline_flags", operationIndex: index, account: source, trustor: accountId(op.trustor), asset: assetKey(op.asset), set: op.setFlags, clear: op.clearFlags },
      ]);
    }
    case "manageData": {
      // Data name and value are hostile bytes; only the name is surfaced (raw hex,
      // sanitized at display time) and the value itself is never copied out.
      const op = body.manageDataOp;
      const bytes = op.dataName.bytes;
      if (bytes.length === 0 || bytes.length > 64) throw new InvalidOperation("invalid data entry name");
      return changes([
        {
          kind: "manage_data",
          operationIndex: index,
          account: source,
          dataNameHex: hex(bytes),
          change: op.dataValue === null ? "delete" : "set",
        },
      ]);
    }
    case "bumpSequence": {
      const op = body.bumpSequenceOp;
      if (op.bumpTo < 0n) throw new InvalidOperation("negative sequence number");
      return changes([{ kind: "bump_sequence", operationIndex: index, account: source, bumpTo: op.bumpTo }]);
    }
    case "extendFootprintTtl": {
      const op = body.extendFootprintTtlOp;
      return changes([
        {
          kind: "extend_footprint_ttl",
          operationIndex: index,
          account: source,
          extendTo: op.extendTo,
          footprintKeyCount,
        },
      ]);
    }
    case "restoreFootprint":
      // Restoring moves no balance: it restores the archived entries in the transaction footprint.
      return changes([{ kind: "restore_footprint", operationIndex: index, account: source, footprintKeyCount }]);
    case "liquidityPoolWithdraw": {
      // Burns exactly `amount` pool shares for at least minAmountA/minAmountB of the
      // two pool assets. The pool's asset pair needs ledger data, so only the pool
      // id, the share outflow and the minimum received bounds are derived.
      const op = body.liquidityPoolWithdrawOp;
      return ledgerOnly({
        kind: "pool_withdraw",
        operationIndex: index,
        account: source,
        poolId: hex(op.liquidityPoolId.toBytes()),
        sharesIn: positive(op.amount),
        minAmountA: nonNegative(op.minAmountA),
        minAmountB: nonNegative(op.minAmountB),
      });
    }
    case "allowTrust":
    case "inflation":
    case "invokeHostFunction":
      return null;
    default:
      return assertNever(body);
  }
}

/**
 * Sell offer (manageSellOffer, createPassiveSellOffer). Over the offer's life
 * the source sells at most `amount` of `selling`, and receives an amount of
 * `buying` from nothing (never filled) to an unbounded maximum (crossing a
 * better-priced offer pays more than the limit price). The offer may rest on
 * the order book and fill after this transaction; the bounds cover that too.
 * Amount 0 with an offer id deletes that offer: no balance changes.
 */
function sellOffer(
  source: string,
  selling: xdr.Asset,
  buying: xdr.Asset,
  amount: bigint,
  price: xdr.Price,
  offerId: bigint | null,
): OperationEffects {
  const { sell, buy } = offerAssets(selling, buying, price);
  if (amount < 0n || (offerId !== null && offerId < 0n)) throw new InvalidOperation("negative offer amount or id");
  if (amount === 0n) {
    if (offerId === null || offerId === 0n) throw new InvalidOperation("zero amount on a new offer");
    return balances([]);
  }
  return balances([
    { account: source, asset: sell, min: -amount, max: 0n },
    { account: source, asset: buy, min: 0n, max: null },
  ]);
}

/**
 * Buy offer. The source receives at most `buyAmount` of `buying` and pays at
 * most `buyAmount × price` of `selling`, plus a 1% margin: when an offer
 * crosses, rounding may favour the offer already on the book by up to 1% of
 * the price (CAP-0004). TODO(verify): the exact bound; the margin keeps the
 * worst case an over-estimate rather than an under-estimate.
 */
function buyOffer(op: xdr.ManageBuyOfferOp, source: string): OperationEffects {
  const { sell, buy } = offerAssets(op.selling, op.buying, op.price);
  if (op.buyAmount < 0n || op.offerId < 0n) throw new InvalidOperation("negative offer amount or id");
  if (op.buyAmount === 0n) {
    if (op.offerId === 0n) throw new InvalidOperation("zero amount on a new offer");
    return balances([]);
  }
  const num = op.buyAmount * BigInt(op.price.n) * 101n;
  const den = BigInt(op.price.d) * 100n;
  const maxSell = (num + den - 1n) / den;
  return balances([
    { account: source, asset: sell, min: -maxSell, max: 0n },
    { account: source, asset: buy, min: 0n, max: op.buyAmount },
  ]);
}

function offerAssets(selling: xdr.Asset, buying: xdr.Asset, price: xdr.Price): { sell: string; buy: string } {
  if (price.n <= 0 || price.d <= 0) throw new InvalidOperation("non-positive offer price");
  const sell = assetKey(selling);
  const buy = assetKey(buying);
  if (sell === buy) throw new InvalidOperation("offer buys and sells the same asset");
  return { sell, buy };
}

/**
 * Clawback burns `amount` of a credit asset from `from`, reducing the issuer's
 * liability by the same amount. Native XLM and self-clawback from the issuer
 * are rejected by the network.
 */
function clawback(op: xdr.ClawbackOp): OperationEffects {
  const { asset, issuer } = creditAsset(op.asset);
  const amount = positive(op.amount);
  const from = accountRef(op.from).account;
  if (from === issuer) throw new InvalidOperation("clawback from the asset issuer");
  return balances([
    { account: from, asset, min: -amount, max: -amount },
    { account: issuer, asset, min: amount, max: amount },
  ]);
}

function creditAsset(asset: xdr.Asset): { asset: string; issuer: string } {
  switch (asset.type) {
    case "assetTypeNative":
      throw new InvalidOperation("clawback of the native asset");
    case "assetTypeCreditAlphanum4":
      return {
        asset: creditKey(asset.alphaNum4.assetCode.toBytes(), asset.alphaNum4.issuer),
        issuer: accountId(asset.alphaNum4.issuer),
      };
    case "assetTypeCreditAlphanum12":
      return {
        asset: creditKey(asset.alphaNum12.assetCode.toBytes(), asset.alphaNum12.issuer),
        issuer: accountId(asset.alphaNum12.issuer),
      };
    default:
      return assertNever(asset);
  }
}

function claimant(c: xdr.Claimant): ClaimantRef {
  switch (c.type) {
    case "claimantTypeV0":
      return { account: accountId(c.v0.destination), conditional: c.v0.predicate.type !== "claimPredicateUnconditional" };
    default:
      return assertNever(c.type);
  }
}

function claimableBalanceIdHex(id: xdr.ClaimableBalanceId): string {
  switch (id.type) {
    case "claimableBalanceIdTypeV0": {
      if (id.v0.toBytes().length !== 32) throw new InvalidOperation("invalid claimable balance id");
      return hex(id.toXdr());
    }
    default:
      return assertNever(id.type);
  }
}

/**
 * RevokeSponsorship shifts the reserve obligation of a ledger entry or signer
 * off the current sponsor (`source`). Only the five classic ledger entry types
 * (account, trustline, offer, data, claimableBalance) and signers can be
 * sponsored on Stellar; all other ledger key variants are rejected.
 */
function revokeSponsorship(op: xdr.RevokeSponsorshipOp, source: string, index: number): Extract<AccountEffect, { kind: "revoke_sponsorship" }> {
  switch (op.type) {
    case "revokeSponsorshipSigner":
      return {
        kind: "revoke_sponsorship",
        operationIndex: index,
        account: source,
        target: {
          type: "signer",
          account: accountId(op.signer.accountId),
          signer: SignerKey.encodeSignerKey(op.signer.signerKey),
          signerType: signerType(op.signer.signerKey),
        },
        baseReserves: 1,
      };
    case "revokeSponsorshipLedgerEntry": {
      const key = op.ledgerKey;
      switch (key.type) {
        case "account":
          return {
            kind: "revoke_sponsorship",
            operationIndex: index,
            account: source,
            target: { type: "account", account: accountId(key.account.accountId) },
            baseReserves: 2,
          };
        case "trustline": {
          const account = accountId(key.trustLine.accountId);
          const asset = key.trustLine.asset;
          switch (asset.type) {
            case "assetTypeNative":
              throw new InvalidOperation("trustline to the native asset");
            case "assetTypeCreditAlphanum4":
              return {
                kind: "revoke_sponsorship",
                operationIndex: index,
                account: source,
                target: {
                  type: "trustline",
                  account,
                  asset: creditKey(asset.alphaNum4.assetCode.toBytes(), asset.alphaNum4.issuer),
                },
                baseReserves: 1,
              };
            case "assetTypeCreditAlphanum12":
              return {
                kind: "revoke_sponsorship",
                operationIndex: index,
                account: source,
                target: {
                  type: "trustline",
                  account,
                  asset: creditKey(asset.alphaNum12.assetCode.toBytes(), asset.alphaNum12.issuer),
                },
                baseReserves: 1,
              };
            case "assetTypePoolShare":
              return {
                kind: "revoke_sponsorship",
                operationIndex: index,
                account: source,
                target: {
                  type: "trustline_pool_share",
                  account,
                  liquidityPoolId: hex(asset.liquidityPoolId.toBytes()),
                },
                baseReserves: 2,
              };
            default:
              return assertNever(asset);
          }
        }
        case "offer":
          return {
            kind: "revoke_sponsorship",
            operationIndex: index,
            account: source,
            target: {
              type: "offer",
              seller: accountId(key.offer.sellerId),
              offerId: positive(key.offer.offerId),
            },
            baseReserves: 1,
          };
        case "data": {
          const bytes = key.data.dataName.bytes;
          if (bytes.length === 0 || bytes.length > 64) {
            throw new InvalidOperation("invalid data entry name");
          }
          return {
            kind: "revoke_sponsorship",
            operationIndex: index,
            account: source,
            target: {
              type: "data",
              account: accountId(key.data.accountId),
              dataNameHex: hex(bytes),
            },
            baseReserves: 1,
          };
        }
        case "claimableBalance":
          return {
            kind: "revoke_sponsorship",
            operationIndex: index,
            account: source,
            target: {
              type: "claimable_balance",
              balanceId: claimableBalanceIdHex(key.claimableBalance.balanceId),
            },
            baseReserves: null,
          };
        case "liquidityPool":
        case "contractData":
        case "contractCode":
        case "configSetting":
        case "ttl":
          throw new InvalidOperation("ledger entry type cannot be sponsored");
        default:
          return assertNever(key);
      }
    }
    default:
      return assertNever(op);
  }
}

function changeTrust(op: xdr.ChangeTrustOp, source: string, index: number): OperationEffects | null {
  if (op.limit < 0n) {
    throw new InvalidOperation("negative trustline limit");
  }
  const line = op.line;
  switch (line.type) {
    case "assetTypeNative":
      throw new InvalidOperation("trustline to the native asset");
    case "assetTypeCreditAlphanum4": {
      const asset = creditKey(line.alphaNum4.assetCode.toBytes(), line.alphaNum4.issuer);
      return changes([{ kind: "trustline", operationIndex: index, account: source, asset, limit: op.limit }]);
    }
    case "assetTypeCreditAlphanum12": {
      const asset = creditKey(line.alphaNum12.assetCode.toBytes(), line.alphaNum12.issuer);
      return changes([{ kind: "trustline", operationIndex: index, account: source, asset, limit: op.limit }]);
    }
    case "assetTypePoolShare":
      // Liquidity-pool share trustlines have no canonical key yet.
      return null;
    default:
      return assertNever(line);
  }
}

function setOptions(op: xdr.SetOptionsOp, source: string, index: number): AccountEffect[] {
  const out: AccountEffect[] = [];
  const weights = [op.masterWeight, op.lowThreshold, op.medThreshold, op.highThreshold];
  if (weights.some((w) => w !== null && (w < 0 || w > MAX_WEIGHT))) {
    throw new InvalidOperation("threshold out of range");
  }
  if (op.signer) {
    if (op.signer.weight < 0 || op.signer.weight > MAX_WEIGHT) {
      throw new InvalidOperation("signer weight out of range");
    }
    out.push({
      kind: "signer",
      operationIndex: index,
      account: source,
      signer: SignerKey.encodeSignerKey(op.signer.key),
      signerType: signerType(op.signer.key),
      weight: op.signer.weight,
    });
  }
  if (weights.some((w) => w !== null)) {
    out.push({
      kind: "thresholds",
      operationIndex: index,
      account: source,
      masterWeight: op.masterWeight,
      low: op.lowThreshold,
      medium: op.medThreshold,
      high: op.highThreshold,
    });
  }
  if (op.setFlags !== null || op.clearFlags !== null) {
    out.push({ kind: "flags", operationIndex: index, account: source, set: op.setFlags, clear: op.clearFlags });
  }
  if (op.homeDomain !== null) {
    out.push({ kind: "home_domain", operationIndex: index, account: source, bytesHex: hex(op.homeDomain.bytes) });
  }
  if (op.inflationDest !== null) {
    out.push({ kind: "inflation_destination", operationIndex: index, account: source, destination: accountId(op.inflationDest) });
  }
  return out;
}

function signerType(key: xdr.SignerKey): SignerType {
  switch (key.type) {
    case "signerKeyTypeEd25519":
      return "ed25519";
    case "signerKeyTypePreAuthTx":
      return "pre_auth_tx";
    case "signerKeyTypeHashX":
      return "hash_x";
    case "signerKeyTypeEd25519SignedPayload":
      return "ed25519_signed_payload";
    default:
      return assertNever(key);
  }
}

function poolPrice(price: xdr.Price): PoolPrice {
  if (price.n <= 0 || price.d <= 0) throw new InvalidOperation("non-positive price");
  return { n: price.n, d: price.d };
}

function positive(amount: bigint): bigint {
  if (amount <= 0n) {
    throw new InvalidOperation("non-positive amount");
  }
  return amount;
}

function nonNegative(amount: bigint): bigint {
  if (amount < 0n) {
    throw new InvalidOperation("negative amount");
  }
  return amount;
}

function hex(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) {
    s += b.toString(16).padStart(2, "0");
  }
  return s;
}

/**
 * Nets deltas per (account, asset, assurance): contract-reported amounts are
 * never folded into ledger ones. Worst case first, ties broken deterministically.
 */
function aggregate(deltas: Delta[]): BalanceEffect[] {
  const byKey = new Map<string, Delta>();
  for (const d of deltas) {
    const key = `${d.account}|${d.asset}|${d.assurance}`;
    const prev = byKey.get(key);
    if (!prev) {
      byKey.set(key, { ...d });
    } else {
      prev.min += d.min;
      prev.max = prev.max === null || d.max === null ? null : prev.max + d.max;
    }
  }
  return [...byKey.values()]
    .map((d): BalanceEffect => ({ account: d.account, asset: d.asset, deltaMin: d.min, deltaMax: d.max, assurance: d.assurance }))
    .sort((a, b) => {
      if (a.deltaMin !== b.deltaMin) return a.deltaMin < b.deltaMin ? -1 : 1;
      const ka = `${a.account}|${a.asset}|${a.assurance}`;
      const kb = `${b.account}|${b.asset}|${b.assurance}`;
      return ka < kb ? -1 : ka > kb ? 1 : 0;
    });
}
