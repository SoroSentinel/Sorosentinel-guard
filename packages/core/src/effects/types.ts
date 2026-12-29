/** Where an effect's numbers come from. Contract-reported values are never presented as ledger truth. */
export type Assurance = "ledger" | "contract_reported";

/**
 * Net change to one account's balance of one asset, in stroops (integers only).
 * `deltaMin` is the worst case and is shown first ("up to X").
 */
export interface BalanceEffect {
  /** `G…` account or `C…` contract address. */
  account: string;
  /**
   * "native" or "CODE:ISSUER" in canonical form; for a token that is not a
   * Stellar Asset Contract, the token contract's address (`C…`).
   */
  asset: string;
  deltaMin: bigint;
  /** null when there is no upper bound (e.g. the receiver of a strict-send path payment). */
  deltaMax: bigint | null;
  assurance: Assurance;
}

export type UncoveredReason =
  /** Effects for this operation type are not derived yet (v1 scope grows op by op). */
  | "not_derived_yet"
  /** The operation carries values the network would reject (non-positive amount, malformed asset code). */
  | "invalid_operation"
  /** The operation's effect is listed, but its asset or amount is only in a ledger entry the transaction names. */
  | "ledger_data_needed"
  /** Simulation succeeded, but its events or state changes could not be read. */
  | "contract_events_malformed"
  /**
   * Simulation was read, but the invocation may change more than the balances
   * derived (custom-token or other contract state, unrecognized events).
   */
  | "contract_effects_incomplete";

export interface UncoveredOperation {
  index: number;
  reason: UncoveredReason;
}

/** Signer key kinds. hash_x and pre_auth_tx have no visible owner key. */
export type SignerType = "ed25519" | "pre_auth_tx" | "hash_x" | "ed25519_signed_payload";

/** Target of a `revokeSponsorship` operation (CAP-0033). */
export type RevokeSponsorshipTarget =
  | { type: "account"; account: string }
  | { type: "trustline"; account: string; asset: string }
  | { type: "trustline_pool_share"; account: string; liquidityPoolId: string }
  | { type: "offer"; seller: string; offerId: bigint }
  | { type: "data"; account: string; dataNameHex: string }
  | { type: "claimable_balance"; balanceId: string }
  | { type: "signer"; account: string; signer: string; signerType: SignerType };

/** Changes to an account other than balances. `operationIndex` points at the operation that causes it. */
export type AccountEffect =
  /** Trustline created or limit changed (`limit` > 0), or removed (`limit` = 0). */
  | { kind: "trustline"; operationIndex: number; account: string; asset: string; limit: bigint }
  /** Signer added or re-weighted (`weight` > 0), or removed (`weight` = 0). `signer` is the strkey. */
  | { kind: "signer"; operationIndex: number; account: string; signer: string; signerType: SignerType; weight: number }
  /** Only the fields the operation sets are non-null. */
  | {
      kind: "thresholds";
      operationIndex: number;
      account: string;
      masterWeight: number | null;
      low: number | null;
      medium: number | null;
      high: number | null;
    }
  | { kind: "flags"; operationIndex: number; account: string; set: number | null; clear: number | null }
  /** Raw bytes only: the home domain is untrusted and is sanitized at display time. */
  | { kind: "home_domain"; operationIndex: number; account: string; bytesHex: string }
  | { kind: "inflation_destination"; operationIndex: number; account: string; destination: string }
  /** The account is removed and its entire native balance moves to `destination` (amount unknown without ledger data). */
  | { kind: "merge"; operationIndex: number; account: string; destination: string }
  /**
   * Claimable balance created by `account`: `amount` of `asset` leaves it (also a
   * balance effect), and any of `claimants` can take all of it later. Order as in
   * the operation.
   */
  | {
      kind: "create_claimable_balance";
      operationIndex: number;
      account: string;
      asset: string;
      amount: bigint;
      claimants: ClaimantRef[];
    }
  /** Claimable balance clawed back by `account` (asset and amount are on-chain only, unknown without RPC lookup). */
  | { kind: "clawback_claimable_balance"; operationIndex: number; account: string; balanceId: string; amount: "not_checked" }
  /** Claimable balance claimed by `account` (asset and amount are on-chain only, unknown without RPC lookup; never misstated as 0). */
  | { kind: "claim_claimable_balance"; operationIndex: number; account: string; balanceId: string; amount: "not_checked" }
  /**
   * Sponsorship revoked by `account` (the operation source): reserve obligation
   * shifts back onto the sponsored account (or to a new sponsor if sandwiched),
   * or signer sponsorship is removed. `baseReserves` is the entry's base-reserve
   * multiplier, or null when it depends on on-chain state (claimable balance).
   */
  | {
      kind: "revoke_sponsorship";
      operationIndex: number;
      account: string;
      target: RevokeSponsorshipTarget;
      baseReserves: number | null;
    }
  /**
   * Deposit into a liquidity pool: up to `maxAmountA` and `maxAmountB` (stroops)
   * leave the source, and the pool's price must stay within [`minPrice`, `maxPrice`].
   * The pool's assets are in the ledger entry, not the transaction, so they are
   * only named by `poolId` (32-byte hex).
   */
  | {
      kind: "liquidity_pool_deposit";
      operationIndex: number;
      account: string;
      poolId: string;
      maxAmountA: bigint;
      maxAmountB: bigint;
      minPrice: PoolPrice;
      maxPrice: PoolPrice;
    }
  /** Liquidity-pool withdraw: `sharesIn` pool shares burned for at least `minAmountA`/`minAmountB` of the two pool assets, which are identified only by `poolId` without ledger data. */
  | {
      kind: "pool_withdraw";
      operationIndex: number;
      account: string;
      poolId: string;
      sharesIn: bigint;
      minAmountA: bigint;
      minAmountB: bigint;
    }
  /** Reserve sponsorship. `change` is `begin` (source sponsors `sponsored`), `end` (source leaves the block), or `unclosed` (a `begin` with no matching `end` in the transaction). */
  | { kind: "sponsorship"; operationIndex: number; account: string; change: "begin" | "end" | "unclosed"; sponsored: string | null }
  /** Issuer (`account`) sets or clears authorization/clawback flags on `trustor`'s trustline for `asset`. */
  | { kind: "trustline_flags"; operationIndex: number; account: string; trustor: string; asset: string; set: number; clear: number }
  /** Account data entry set (`change` = "set") or removed (`change` = "delete"). `dataNameHex` is raw bytes, sanitized at display time. */
  | { kind: "manage_data"; operationIndex: number; account: string; dataNameHex: string; change: "set" | "delete" }
  /** Sequence number raised to `bumpTo` (exact integer, no precision loss). */
  | { kind: "bump_sequence"; operationIndex: number; account: string; bumpTo: bigint }
  /** Soroban state TTL extension: every key in the transaction footprint gets `extendTo` more ledgers. */
  | { kind: "extend_footprint_ttl"; operationIndex: number; account: string; extendTo: number; footprintKeyCount: number }
  /** Soroban state restoration: `footprintKeyCount` archived keys in the transaction footprint are restored. */
  | { kind: "restore_footprint"; operationIndex: number; account: string; footprintKeyCount: number };

/** An account that can take a claimable balance. */
export interface ClaimantRef {
  account: string;
  /** The claim depends on a predicate (time limits, or never); false when the claimant can always claim. */
  conditional: boolean;
}

/** A price as the exact fraction the operation carries (both positive). */
export interface PoolPrice {
  n: number;
  d: number;
}

export interface EffectsResult {
  /** Aggregated per (account, asset), worst case first. */
  effects: BalanceEffect[];
  /** Non-balance changes, in operation order. */
  accountEffects: AccountEffect[];
  /**
   * Any entry here means the effects are incomplete: the analysis is at best
   * `partial`. An operation can be listed here and still have an account effect
   * that says what is known about it.
   */
  uncovered: UncoveredOperation[];
}
