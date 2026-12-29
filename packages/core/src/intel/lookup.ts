import { StrKey, type xdr } from "@stellar/stellar-sdk/base";

import { assertNever } from "../assert-never.ts";
import { canonicalKey, snapshotHash } from "../canonical/key.ts";
import { authorizedCalls } from "../decode/auth-entry.ts";
import type { AnalysisInput } from "../decode/envelope.ts";
import type { EffectsResult } from "../effects/types.ts";

export type AccountRole =
  | "source"
  | "fee_source"
  | "balance"
  | "signer"
  | "merge_destination"
  | "inflation_destination"
  | "sponsored"
  | "claimant";
export type AssetRole = "balance" | "trustline";
/** `invoked`: called by the transaction, or by an invocation it authorizes. `balance`: holds a balance that changes. `token`: a non-SAC token whose balances change. */
export type ContractRole = "invoked" | "balance" | "token";

/** The entity types Guard asks Intel about; a transaction never touches a `wasm_hash` or a `domain`. */
export type HitType = "account" | "asset" | "contract";

/**
 * Entity types Intel publishes flags about. Its worker runs detectors on assets
 * only, so an account or a contract that is missing from the snapshot, or that
 * the API answers `no_signals` for, is one Intel has no data about: a gap, never
 * a check that found nothing (AGENTS.md §3.9). Add a type here only once Intel
 * ships a detector that covers every entity of that type.
 */
const COVERED_TYPES: readonly HitType[] = ["asset"];

/** An entity in the transaction that appears in the verified snapshot. */
export type CounterpartyHit =
  | { type: "account"; key: string; roles: AccountRole[] }
  | { type: "asset"; key: string; roles: AssetRole[] }
  | { type: "contract"; key: string; roles: ContractRole[] };

/** `type` and `roles` are tied by construction in `eachEntity`; the union has no form TypeScript can infer here. */
type EntityParts = { type: HitType; key: string; roles: string[] };

export interface Entities {
  accounts: Map<string, Set<AccountRole>>;
  assets: Map<string, Set<AssetRole>>;
  contracts: Map<string, Set<ContractRole>>;
  /** Some invocation names no existing contract to look up (contract creation, Wasm upload), or an authorization is too large to read. */
  contractsUnchecked: boolean;
  /** The transaction's own source account: looked up like any other, but not a counterparty. */
  ownAccount?: string;
}

/** Every account, asset and contract the transaction touches, with the roles it plays. */
export function collectEntities(input: AnalysisInput, effects: EffectsResult): Entities {
  const accounts = new Map<string, Set<AccountRole>>();
  const assets = new Map<string, Set<AssetRole>>();
  const addAccount = (k: string, r: AccountRole) => (accounts.get(k) ?? accounts.set(k, new Set()).get(k))?.add(r);
  const contracts = new Map<string, Set<ContractRole>>();
  const addContract = (k: string, r: ContractRole) => (contracts.get(k) ?? contracts.set(k, new Set()).get(k))?.add(r);
  const addAsset = (k: string, r: AssetRole) => {
    if (k !== "native") (assets.get(k) ?? assets.set(k, new Set()).get(k))?.add(r);
  };
  let contractsUnchecked = false;

  addAccount(input.tx.source.account, "source");
  if (input.tx.feeSource) addAccount(input.tx.feeSource.account, "fee_source");
  for (const op of input.tx.operations) addAccount(op.source.account, "source");
  for (const op of input.operations) {
    if (op.body.type !== "invokeHostFunction") continue;
    const invoked = invokedContract(op.body.invokeHostFunctionOp.hostFunction);
    if (invoked === null) contractsUnchecked = true;
    else addContract(invoked, "invoked");
    // The called contract can be harmless and the ones it is authorized to call not.
    const authorized = authorizedCalls(op.body.invokeHostFunctionOp.auth);
    for (const c of authorized.contracts) addContract(c, "invoked");
    if (authorized.unchecked) contractsUnchecked = true;
  }
  // Contract-derived effects use contract addresses as holders and as token keys.
  for (const e of effects.effects) {
    if (isContract(e.account)) addContract(e.account, "balance");
    else addAccount(e.account, "balance");
    if (isContract(e.asset)) addContract(e.asset, "token");
    else addAsset(e.asset, "balance");
  }
  for (const e of effects.accountEffects) {
    switch (e.kind) {
      case "trustline":
        addAsset(e.asset, "trustline");
        break;
      case "signer":
        // Only ed25519 signers are accounts; hash(x), pre-auth and payload signers are not.
        if (e.signerType === "ed25519") addAccount(e.signer, "signer");
        break;
      case "merge":
        addAccount(e.destination, "merge_destination");
        break;
      case "inflation_destination":
        addAccount(e.destination, "inflation_destination");
        break;
      case "create_claimable_balance":
        for (const c of e.claimants) addAccount(c.account, "claimant");
        break;
      case "thresholds":
      case "flags":
      case "home_domain":
      case "clawback_claimable_balance":
      case "claim_claimable_balance":
      case "liquidity_pool_deposit":
      case "pool_withdraw":
      case "manage_data":
      case "bump_sequence":
      case "extend_footprint_ttl":
      case "restore_footprint":
        break;
      case "sponsorship":
        if (e.sponsored !== null) addAccount(e.sponsored, "balance");
        break;
      case "trustline_flags":
        addAccount(e.trustor, "balance");
        addAsset(e.asset, "trustline");
        break;
      case "revoke_sponsorship": {
        const t = e.target;
        switch (t.type) {
          case "account":
          case "trustline_pool_share":
          case "data":
            addAccount(t.account, "sponsored");
            break;
          case "trustline":
            addAccount(t.account, "sponsored");
            addAsset(t.asset, "trustline");
            break;
          case "offer":
            addAccount(t.seller, "sponsored");
            break;
          case "signer":
            addAccount(t.account, "sponsored");
            if (t.signerType === "ed25519") addAccount(t.signer, "signer");
            break;
          case "claimable_balance":
            break;
          default:
            assertNever(t);
        }
        break;
      }
      default: {
        const never: never = e;
        throw new Error(`unhandled account effect: ${String(never)}`);
      }
    }
  }
  return { accounts, assets, contracts, contractsUnchecked, ownAccount: input.tx.source.account };
}

/**
 * Whether a lookup answered for every counterparty. A hit is an answer; a miss
 * is one only for a type Intel covers. A contract nobody could name, or a key
 * that could not be looked up, has no answer.
 */
export function everyCounterpartyAnswered(entities: Entities, hits: readonly CounterpartyHit[], unresolved: number): boolean {
  if (entities.contractsUnchecked || unresolved > 0) return false;
  const answered = new Set(hits.map((h) => `${h.type}|${h.key}`));
  return eachEntity(entities).every(
    (e) => COVERED_TYPES.includes(e.type) || answered.has(`${e.type}|${e.key}`) || (e.type === "account" && e.key === entities.ownAccount),
  );
}

/** Address of the contract an invocation calls; null when it calls no existing contract. */
function invokedContract(fn: xdr.HostFunction): string | null {
  switch (fn.type) {
    case "hostFunctionTypeInvokeContract": {
      const a = fn.invokeContract.contractAddress;
      return a.type === "scAddressTypeContract" ? StrKey.encodeContract(a.contractId.toBytes()) : null;
    }
    case "hostFunctionTypeCreateContract":
    case "hostFunctionTypeCreateContractV2":
    case "hostFunctionTypeUploadContractWasm":
      return null;
    default:
      return assertNever(fn);
  }
}

function isContract(key: string): boolean {
  return key.startsWith("C");
}

/**
 * Looks every entity up in the snapshot entries. Entities whose key cannot be
 * canonicalized are reported as hits-unknown by the caller via `unresolved`.
 */
export function lookup(
  entities: Entities,
  network: "public" | "testnet",
  entries: ReadonlySet<string>,
): { hits: CounterpartyHit[]; unresolved: number } {
  let unresolved = 0;
  const hits: CounterpartyHit[] = [];
  for (const e of eachEntity(entities)) {
    try {
      if (entries.has(snapshotHash(canonicalKey(network, e.type, e.key)))) hits.push(hit(e));
    } catch {
      unresolved++;
    }
  }
  return { hits, unresolved };
}

/** The entities Intel flags, with the roles the transaction gives them. */
export function flaggedHits(entities: Entities, flagged: ReadonlySet<string>): CounterpartyHit[] {
  return eachEntity(entities)
    .filter((e) => flagged.has(`${e.type}|${e.key}`))
    .map(hit);
}

/** Every entity, accounts then assets then contracts, each group sorted by key: the order both lookups report in. */
export function eachEntity(entities: Entities): EntityParts[] {
  const collect = <R extends string>(type: HitType, map: ReadonlyMap<string, ReadonlySet<R>>): EntityParts[] =>
    [...map].sort(([a], [b]) => (a < b ? -1 : 1)).map(([key, roles]) => ({ type, key, roles: [...roles].sort() }));
  return [
    ...collect("account", entities.accounts),
    ...collect("asset", entities.assets),
    ...collect("contract", entities.contracts),
  ];
}

function hit(e: EntityParts): CounterpartyHit {
  return { type: e.type, key: e.key, roles: e.roles } as CounterpartyHit;
}
