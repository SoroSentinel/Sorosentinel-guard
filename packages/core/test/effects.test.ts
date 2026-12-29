import { readFileSync } from "node:fs";

import {
  Account,
  Keypair,
  MuxedAccount,
  Networks,
  Operation,
  SorobanDataBuilder,
  StrKey,
  TransactionBuilder,
  decodeAddressToMuxedAccount,
  xdr,
} from "@stellar/stellar-sdk/base";
import { describe, expect, it } from "vitest";

import { decodeForAnalysis, deriveEffects, sanitizeHexBytes } from "../src/index.ts";
import type { BalanceEffect, EffectsResult } from "../src/index.ts";

const FIXTURES = new URL("../../../fixtures/tx/", import.meta.url);

// Same fixed test-only keys as scripts/gen-fixtures.ts.
const key = (b: number) => Keypair.fromRawEd25519Seed(new Uint8Array(32).fill(b));
const S = key(1).publicKey();
const OTHER = key(2).publicKey();
const ISSUER = key(3).publicKey();
const FEE_PAYER = key(4).publicKey();
const USDC = `USDC:${ISSUER}`;

function effectsOf(fixture: string): EffectsResult {
  const f = JSON.parse(readFileSync(new URL(fixture, FIXTURES), "utf8")) as { xdr: string; network_passphrase: string };
  const res = decodeForAnalysis(f.xdr, f.network_passphrase);
  if (!res.ok) throw new Error(res.reason);
  return deriveEffects(res.input);
}

const eff = (account: string, asset: string, deltaMin: bigint, deltaMax: bigint | null): BalanceEffect => ({
  account,
  asset,
  deltaMin,
  deltaMax,
  assurance: "ledger",
});

describe("balance effects", () => {
  it("payment: sender loses amount plus up to the fee, receiver gains amount", () => {
    expect(effectsOf("benign/payment_native.json")).toEqual({
      effects: [eff(S, "native", -125_000_100n, -125_000_000n), eff(OTHER, "native", 125_000_000n, 125_000_000n)],
      accountEffects: [],
      uncovered: [],
    });
  });

  it("create account moves the starting balance", () => {
    expect(effectsOf("benign/create_account.json").effects).toEqual([
      eff(S, "native", -20_000_100n, -20_000_000n),
      eff(OTHER, "native", 20_000_000n, 20_000_000n),
    ]);
  });

  it("strict receive: sender authorizes up to sendMax (worst case first)", () => {
    expect(effectsOf("benign/path_payment_strict_receive.json").effects).toEqual([
      eff(S, "native", -1_000_000_100n, 0n),
      eff(OTHER, USDC, 100_000_000n, 100_000_000n),
    ]);
  });

  it("strict send: receiver gets at least destMin with no upper bound", () => {
    expect(effectsOf("benign/path_payment_strict_send.json").effects).toEqual([
      eff(S, USDC, -100_000_000n, -100_000_000n),
      eff(S, "native", -100n, 0n),
      eff(OTHER, "native", 500_000_000n, null),
    ]);
  });

  it("fee bump: the outer fee source pays the fee, the inner source only the payment", () => {
    const r = effectsOf("hostile/fee_bump.json");
    expect(r.effects.find((e) => e.account === S)).toEqual(eff(S, "native", -10_000_000n, -10_000_000n));
    const fee = r.effects.find((e) => e.account === FEE_PAYER);
    expect(fee?.deltaMax).toBe(0n);
    expect(fee?.deltaMin).toBeLessThan(0n);
  });

  it("an operation with its own source moves that account's funds, not the signer's", () => {
    expect(effectsOf("hostile/op_source_other_account.json").effects).toEqual([
      eff(ISSUER, USDC, -50_000_000n, -50_000_000n),
      eff(S, "native", -100n, 0n),
      eff(OTHER, USDC, 50_000_000n, 50_000_000n),
    ]);
  });

  it("muxed source is normalized to its G account", () => {
    expect(effectsOf("hostile/muxed_source.json").effects[0]?.account).toBe(S);
  });

  it("buried account-control change surfaces as signer and threshold effects", () => {
    const r = effectsOf("hostile/padding_buried_set_options.json");
    expect(r.uncovered).toEqual([]);
    // 49 one-stroop payments plus a fee of 100 stroops per operation (50 operations).
    expect(r.effects[0]).toEqual(eff(S, "native", -5_049n, -49n));
    expect(r.accountEffects).toEqual([
      { kind: "signer", operationIndex: 49, account: S, signer: OTHER, signerType: "ed25519", weight: 255 },
      { kind: "thresholds", operationIndex: 49, account: S, masterWeight: 0, low: null, medium: null, high: null },
    ]);
  });

  it("change trust adds a trustline with the default maximum limit", () => {
    const r = effectsOf("benign/change_trust.json");
    expect(r.uncovered).toEqual([]);
    expect(r.accountEffects).toEqual([
      { kind: "trustline", operationIndex: 0, account: S, asset: USDC, limit: 9_223_372_036_854_775_807n },
    ]);
  });

  it("set options reports the added ed25519 signer", () => {
    expect(effectsOf("benign/set_options_add_signer.json").accountEffects).toEqual([
      { kind: "signer", operationIndex: 0, account: S, signer: OTHER, signerType: "ed25519", weight: 1 },
    ]);
  });

  it("a hash(x) signer is typed as hash_x", () => {
    const [e] = effectsOf("hostile/hashx_signer.json").accountEffects;
    expect(e).toMatchObject({ kind: "signer", signerType: "hash_x", weight: 1 });
    expect(e?.kind === "signer" && e.signer.startsWith("X")).toBe(true);
  });

  it("account merge moves the whole native balance to the destination", () => {
    const r = effectsOf("benign/account_merge.json");
    expect(r.uncovered).toEqual([{ index: 0, reason: "ledger_data_needed" }]);
    expect(r.accountEffects).toEqual([{ kind: "merge", operationIndex: 0, account: S, destination: OTHER }]);
  });

  it("sell offer: the source sells up to amount and may receive any amount of the other asset", () => {
    expect(effectsOf("benign/decode_only_manage_sell_offer.json")).toEqual({
      effects: [eff(S, "native", -100_000_100n, 0n), eff(S, USDC, 0n, null)],
      accountEffects: [],
      uncovered: [],
    });
  });

  it("passive sell offer has the same bounds as a sell offer", () => {
    expect(effectsOf("benign/decode_only_create_passive_sell_offer.json").effects).toEqual([
      eff(S, USDC, -100_000_000n, 0n),
      eff(S, "native", -100n, null),
    ]);
  });

  it("buy offer: up to buyAmount received, up to buyAmount × price plus a 1% margin paid", () => {
    // 5 USDC at 0.5 XLM each is 2.5 XLM; the 1% rounding margin makes it 2.525 XLM.
    expect(effectsOf("benign/decode_only_manage_buy_offer.json").effects).toEqual([
      eff(S, "native", -25_250_100n, 0n),
      eff(S, USDC, 0n, 50_000_000n),
    ]);
  });

  it("create claimable balance: the amount leaves the source, no claimant gains yet", () => {
    expect(effectsOf("benign/decode_only_create_claimable_balance.json")).toEqual({
      effects: [eff(S, "native", -30_000_100n, -30_000_000n)],
      accountEffects: [
        {
          kind: "create_claimable_balance",
          operationIndex: 0,
          account: S,
          asset: "native",
          amount: 30_000_000n,
          claimants: [{ account: OTHER, conditional: false }],
        },
      ],
      uncovered: [],
    });
  });

  it("clawback: target loses the clawed-back asset and the issuer reclaims it", () => {
    expect(effectsOf("benign/decode_only_clawback.json")).toEqual({
      effects: [
        eff(OTHER, USDC, -10_000_000n, -10_000_000n),
        eff(S, "native", -100n, 0n),
        eff(ISSUER, USDC, 10_000_000n, 10_000_000n),
      ],
      accountEffects: [],
      uncovered: [],
    });
  });

  it("clawback claimable balance: surfaces the target balance ID from the signer's perspective", () => {
    expect(effectsOf("benign/decode_only_clawback_claimable_balance.json")).toEqual({
      effects: [eff(S, "native", -100n, 0n)],
      accountEffects: [
        {
          kind: "clawback_claimable_balance",
          operationIndex: 0,
          account: S,
          balanceId: `00000000${"11".repeat(32)}`,
          amount: "not_checked",
        },
      ],
      uncovered: [{ index: 0, reason: "ledger_data_needed" }],
    });
  });

  it("claim claimable balance: records balance ID with explicit not_checked amount and never misstates amount as 0", () => {
    const r = effectsOf("benign/decode_only_claim_claimable_balance.json");
    expect(r).toEqual({
      effects: [eff(S, "native", -100n, 0n)],
      accountEffects: [
        {
          kind: "claim_claimable_balance",
          operationIndex: 0,
          account: S,
          balanceId: `00000000${"11".repeat(32)}`,
          amount: "not_checked",
        },
      ],
      uncovered: [{ index: 0, reason: "ledger_data_needed" }],
    });
    // Only the fee delta appears in balance effects; never a fabricated 0-amount balance credit.
    expect(r.effects).toHaveLength(1);
    expect(r.effects.some((e) => e.deltaMin === 0n && e.deltaMax === 0n)).toBe(false);
  });

  it("revoke sponsorship: derives account sponsorship reserve-change effect", () => {
    expect(effectsOf("benign/decode_only_revoke_sponsorship.json")).toEqual({
      effects: [eff(S, "native", -100n, 0n)],
      accountEffects: [
        {
          kind: "revoke_sponsorship",
          operationIndex: 0,
          account: S,
          target: { type: "account", account: OTHER },
          baseReserves: 2,
        },
      ],
      uncovered: [],
    });
  });

  it("liquidityPoolDeposit: records the worst-case maximums and the price bounds as exact integers", () => {
    const r = effectsOf("benign/decode_only_liquidity_pool_deposit.json");
    expect(r.uncovered).toEqual([{ index: 0, reason: "ledger_data_needed" }]);
    expect(r.accountEffects).toEqual([
      {
        kind: "liquidity_pool_deposit",
        operationIndex: 0,
        account: S,
        poolId: "22".repeat(32),
        maxAmountA: 100_000_000n,
        maxAmountB: 100_000_000n,
        minPrice: { n: 9, d: 10 },
        maxPrice: { n: 11, d: 10 },
      },
    ]);
  });

  it("operations without derived effects are listed as uncovered", () => {
    for (const f of ["benign/invoke_contract.json", "benign/decode_only_allow_trust.json", "benign/decode_only_inflation.json"]) {
      expect(effectsOf(f).uncovered).toEqual([{ index: 0, reason: "not_derived_yet" }]);
    }
  });

  it("is deterministic", () => {
    expect(effectsOf("hostile/op_source_other_account.json")).toEqual(effectsOf("hostile/op_source_other_account.json"));
  });
});

const toHex = (text: string): string =>
  Array.from(new TextEncoder().encode(text), (b) => b.toString(16).padStart(2, "0")).join("");

describe("state and maintenance effects", () => {
  function effectsOfTx(tx: ReturnType<TransactionBuilder["build"]>): EffectsResult {
    const res = decodeForAnalysis(tx.toXDR(), Networks.TESTNET);
    if (!res.ok) throw new Error(res.reason);
    return deriveEffects(res.input);
  }

  it("manageData set surfaces the key name and set change, with no balance transfer", () => {
    expect(effectsOf("benign/manage_data_decode_only.json")).toEqual({
      effects: [eff(S, "native", -100n, 0n)],
      accountEffects: [{ kind: "manage_data", operationIndex: 0, account: S, dataNameHex: "6b", change: "set" }],
      uncovered: [],
    });
  });

  it("manageData delete reports change delete and never emits a balance delta", () => {
    const tx = new TransactionBuilder(new Account(S, "1"), { fee: "100", networkPassphrase: Networks.TESTNET })
      .setTimebounds(0, 1)
      .addOperation(Operation.manageData({ name: "cfg.memo_required", value: null }))
      .build();
    const r = effectsOfTx(tx);
    expect(r).toEqual({
      effects: [eff(S, "native", -100n, 0n)],
      accountEffects: [
        { kind: "manage_data", operationIndex: 0, account: S, dataNameHex: toHex("cfg.memo_required"), change: "delete" },
      ],
      uncovered: [],
    });
  });

  it("manageData key with control and bidi characters is stored raw hex and sanitized for display", () => {
    const tx = new TransactionBuilder(new Account(S, "1"), { fee: "100", networkPassphrase: Networks.TESTNET })
      .setTimebounds(0, 1)
      .addOperation(Operation.manageData({ name: `pay\u202epal\u0000`, value: "x" }))
      .build();
    const effect = effectsOfTx(tx).accountEffects[0];
    expect(effect?.kind).toBe("manage_data");
    if (effect?.kind !== "manage_data") throw new Error("expected manage_data effect");
    expect(effect.dataNameHex).toBe(toHex(`pay\u202epal\u0000`));
    expect(sanitizeHexBytes(effect.dataNameHex)).toBe("paypal");
  });

  it("bumpSequence captures bumpTo as an exact bigint without loss", () => {
    expect(effectsOf("benign/decode_only_bump_sequence.json")).toEqual({
      effects: [eff(S, "native", -100n, 0n)],
      accountEffects: [{ kind: "bump_sequence", operationIndex: 0, account: S, bumpTo: 123_456_800n }],
      uncovered: [],
    });
    const max = 2n ** 63n - 1n;
    const tx = new TransactionBuilder(new Account(S, "1"), { fee: "100", networkPassphrase: Networks.TESTNET })
      .setTimebounds(0, 1)
      .addOperation(Operation.bumpSequence({ bumpTo: max.toString() }))
      .build();
    expect(effectsOfTx(tx).accountEffects).toEqual([
      { kind: "bump_sequence", operationIndex: 0, account: S, bumpTo: max },
    ]);
  });

  it("extendFootprintTtl surfaces extendTo and the footprint key count, with no balance transfer", () => {
    expect(effectsOf("benign/decode_only_extend_footprint_ttl.json")).toEqual({
      effects: [eff(S, "native", -100n, 0n)],
      accountEffects: [
        { kind: "extend_footprint_ttl", operationIndex: 0, account: S, extendTo: 100_000, footprintKeyCount: 0 },
      ],
      uncovered: [],
    });
  });

  it("restoreFootprint surfaces the footprint key count, with no balance transfer", () => {
    expect(effectsOf("benign/decode_only_restore_footprint.json")).toEqual({
      effects: [eff(S, "native", -100n, 0n)],
      accountEffects: [{ kind: "restore_footprint", operationIndex: 0, account: S, footprintKeyCount: 0 }],
      uncovered: [],
    });
  });

  it("counts both read-only and read-write keys from the signed transaction footprint", () => {
    const ledgerKey = (n: number) =>
      xdr.LedgerKey.account(new xdr.LedgerKeyAccount({ accountId: key(n).xdrAccountId() }));
    const sorobanData = new SorobanDataBuilder()
      .setFootprint([ledgerKey(2), ledgerKey(3)], [ledgerKey(4)])
      .setResourceFee("0")
      .build();

    const extend = new TransactionBuilder(new Account(S, "1"), { fee: "100", networkPassphrase: Networks.TESTNET })
      .setTimebounds(0, 1)
      .addOperation(Operation.extendFootprintTtl({ extendTo: 5_000 }))
      .setSorobanData(sorobanData)
      .build();
    expect(effectsOfTx(extend).accountEffects).toEqual([
      { kind: "extend_footprint_ttl", operationIndex: 0, account: S, extendTo: 5_000, footprintKeyCount: 3 },
    ]);

    const restore = new TransactionBuilder(new Account(S, "1"), { fee: "100", networkPassphrase: Networks.TESTNET })
      .setTimebounds(0, 1)
      .addOperation(Operation.restoreFootprint({}))
      .setSorobanData(sorobanData)
      .build();
    expect(effectsOfTx(restore).accountEffects).toEqual([
      { kind: "restore_footprint", operationIndex: 0, account: S, footprintKeyCount: 3 },
    ]);
  });
});

describe("hostile operations", () => {
  function rawOp(body: xdr.OperationBody) {
    const tx = new TransactionBuilder(new Account(S, "1"), { fee: "100", networkPassphrase: Networks.TESTNET })
      .setTimebounds(0, 1)
      .addOperation(new xdr.Operation({ sourceAccount: null, body }))
      .build();
    return decodeForAnalysis(tx.toXDR(), Networks.TESTNET);
  }

  const setOpts = (over: Partial<Record<"masterWeight" | "lowThreshold" | "highThreshold", number>>, signerWeight?: number) =>
    xdr.OperationBody.setOptions(
      new xdr.SetOptionsOp({
        inflationDest: null,
        clearFlags: null,
        setFlags: null,
        masterWeight: over.masterWeight ?? null,
        lowThreshold: over.lowThreshold ?? null,
        medThreshold: null,
        highThreshold: over.highThreshold ?? null,
        homeDomain: null,
        signer:
          signerWeight === undefined
            ? null
            : new xdr.Signer({ key: xdr.SignerKey.signerKeyTypeEd25519(key(2).rawPublicKey()), weight: signerWeight }),
      }),
    );

  it.each([
    ["master weight 256", () => rawOp(setOpts({ masterWeight: 256 }))],
    ["high threshold 1000", () => rawOp(setOpts({ highThreshold: 1000 }))],
    ["signer weight 300", () => rawOp(setOpts({}, 300))],
    ["negative trustline limit", () => rawOp(xdr.OperationBody.changeTrust(new xdr.ChangeTrustOp({ line: xdr.ChangeTrustAsset.assetTypeNative(), limit: -1n })))],
    ["trustline to the native asset", () => rawOp(xdr.OperationBody.changeTrust(new xdr.ChangeTrustOp({ line: xdr.ChangeTrustAsset.assetTypeNative(), limit: 5n })))],
  ])("%s is marked invalid, never a clean effect", (_n, build) => {
    // The SDK builds and decodes these, so Guard's own range checks must catch them.
    const res = build();
    if (!res.ok) throw new Error(res.reason);
    const r = deriveEffects(res.input);
    expect(r.uncovered).toEqual([{ index: 0, reason: "invalid_operation" }]);
    expect(r.accountEffects).toEqual([]);
  });

  function rawPayment(asset: xdr.Asset, amount: bigint): EffectsResult {
    const op = new xdr.Operation({
      sourceAccount: null,
      body: xdr.OperationBody.payment(
        new xdr.PaymentOp({ destination: decodeAddressToMuxedAccount(OTHER), asset, amount }),
      ),
    });
    const tx = new TransactionBuilder(new Account(S, "1"), { fee: "100", networkPassphrase: Networks.TESTNET })
      .setTimebounds(0, 1)
      .addOperation(op)
      .build();
    const res = decodeForAnalysis(tx.toXDR(), Networks.TESTNET);
    if (!res.ok) throw new Error(res.reason);
    return deriveEffects(res.input);
  }

  const credit4 = (code: string | Uint8Array) =>
    xdr.Asset.assetTypeCreditAlphanum4(new xdr.AlphaNum4({ assetCode: new xdr.AssetCode4(code), issuer: key(3).xdrAccountId() }));

  it.each([
    ["negative amount", xdr.Asset.assetTypeNative(), -5n],
    ["zero amount", xdr.Asset.assetTypeNative(), 0n],
  ])("%s is invalid, not a reversed effect", (_n, asset, amount) => {
    const r = rawPayment(asset, amount);
    expect(r.uncovered).toEqual([{ index: 0, reason: "invalid_operation" }]);
    expect(r.effects).toEqual([eff(S, "native", -100n, 0n)]);
  });

  // The SDK will not build these, but a dApp can still hand over such bytes.
  // Build a valid "USD" payment, then patch the code bytes in the XDR.
  it.each([
    ["punctuation", [0x55, 0x24, 0x44, 0]],
    ["all zero bytes", [0, 0, 0, 0]],
    ["control character", [0x55, 0x0a, 0x44, 0]],
  ])("asset code with %s never yields a clean effect", (_n, code) => {
    const op = new xdr.Operation({
      sourceAccount: null,
      body: xdr.OperationBody.payment(
        new xdr.PaymentOp({ destination: decodeAddressToMuxedAccount(OTHER), asset: credit4("USD"), amount: 1n }),
      ),
    });
    const tx = new TransactionBuilder(new Account(S, "1"), { fee: "100", networkPassphrase: Networks.TESTNET })
      .setTimebounds(0, 1)
      .addOperation(op)
      .build();
    const bytes = Uint8Array.from(atob(tx.toXDR()), (c) => c.charCodeAt(0));
    const at = bytes.findIndex((_, i) => bytes[i] === 0x55 && bytes[i + 1] === 0x53 && bytes[i + 2] === 0x44 && bytes[i + 3] === 0);
    expect(at).toBeGreaterThan(0);
    bytes.set(code, at);
    const res = decodeForAnalysis(btoa(String.fromCharCode(...bytes)), Networks.TESTNET);
    if (res.ok) {
      expect(deriveEffects(res.input).uncovered).toEqual([{ index: 0, reason: "invalid_operation" }]);
    } else {
      expect(res.reason).toBe("decode_failed");
    }
  });

  const price = (n: number, d: number) => new xdr.Price({ n, d });
  const usdc = () => credit4("USDC");
  const native = () => xdr.Asset.assetTypeNative();
  const sellOp = (amount: bigint, p = price(1, 2), offerId = 0n, buying: xdr.Asset = usdc()) =>
    xdr.OperationBody.manageSellOffer(new xdr.ManageSellOfferOp({ selling: native(), buying, amount, price: p, offerId }));
  const buyOp = (buyAmount: bigint, p = price(1, 2), offerId = 0n) =>
    xdr.OperationBody.manageBuyOffer(new xdr.ManageBuyOfferOp({ selling: native(), buying: usdc(), buyAmount, price: p, offerId }));

  it.each([
    ["sell offer with a zero price", () => rawOp(sellOp(10n, price(0, 1)))],
    ["sell offer with a negative price denominator", () => rawOp(sellOp(10n, price(1, -2)))],
    ["sell offer that sells and buys the same asset", () => rawOp(sellOp(10n, price(1, 2), 0n, native()))],
    ["new sell offer with amount 0", () => rawOp(sellOp(0n))],
    ["sell offer with a negative amount", () => rawOp(sellOp(-1n))],
    ["new buy offer with amount 0", () => rawOp(buyOp(0n))],
    ["buy offer with a zero price", () => rawOp(buyOp(10n, price(1, 0)))],
    ["passive offer with amount 0", () => rawOp(xdr.OperationBody.createPassiveSellOffer(
      new xdr.CreatePassiveSellOfferOp({ selling: native(), buying: usdc(), amount: 0n, price: price(1, 1) })))],
    ["claimable balance with no claimants", () => rawOp(xdr.OperationBody.createClaimableBalance(
      new xdr.CreateClaimableBalanceOp({ asset: native(), amount: 5n, claimants: [] })))],
    ["claimable balance with amount 0", () => rawOp(xdr.OperationBody.createClaimableBalance(
      new xdr.CreateClaimableBalanceOp({ asset: native(), amount: 0n, claimants: [
        xdr.Claimant.claimantTypeV0(new xdr.ClaimantV0({ destination: key(2).xdrAccountId(), predicate: xdr.ClaimPredicate.claimPredicateUnconditional() })),
      ] })))],
    ["manageData with an empty key name", () => rawOp(xdr.OperationBody.manageData(
      new xdr.ManageDataOp({ dataName: "", dataValue: new Uint8Array([0x76]) })))],
    ["bumpSequence with a negative sequence number", () => rawOp(xdr.OperationBody.bumpSequence(
      new xdr.BumpSequenceOp({ bumpTo: -1n })))],
  ])("%s is invalid, never a clean effect", (_n, build) => {
    const res = build();
    if (!res.ok) throw new Error(res.reason);
    const r = deriveEffects(res.input);
    expect(r.uncovered).toEqual([{ index: 0, reason: "invalid_operation" }]);
    expect(r.effects).toEqual([eff(S, "native", -100n, 0n)]);
  });

  it("deleting an existing offer (amount 0) changes no balance", () => {
    for (const body of [sellOp(0n, price(1, 2), 42n), buyOp(0n, price(1, 2), 42n)]) {
      const res = rawOp(body);
      if (!res.ok) throw new Error(res.reason);
      expect(deriveEffects(res.input)).toEqual({ effects: [eff(S, "native", -100n, 0n)], accountEffects: [], uncovered: [] });
    }
  });

  it("buy offer rounds the amount paid up, never down", () => {
    // 3 stroops at 1/3 each is exactly 1; with the 1% margin, 1.01 rounds up to 2.
    const res = rawOp(buyOp(3n, price(1, 3)));
    if (!res.ok) throw new Error(res.reason);
    expect(deriveEffects(res.input).effects).toEqual([eff(S, "native", -102n, 0n), eff(S, `USDC:${ISSUER}`, 0n, 3n)]);
  });

  it("buy offer at the largest price and amount stays exact (bigint, no overflow)", () => {
    const max32 = 2 ** 31 - 1;
    const maxI64 = 2n ** 63n - 1n;
    const res = rawOp(buyOp(maxI64, price(max32, 1)));
    if (!res.ok) throw new Error(res.reason);
    const paid = deriveEffects(res.input).effects.find((e) => e.asset === "native");
    const expected = (maxI64 * BigInt(max32) * 101n + 99n) / 100n;
    expect(paid?.deltaMin).toBe(-expected - 100n);
  });

  it("accepts a short zero-padded code", () => {
    expect(rawPayment(credit4("USD"), 7n).effects.map((e) => e.asset)).toContain(`USD:${ISSUER}`);
  });

  const credit12 = (code: string) =>
    xdr.Asset.assetTypeCreditAlphanum12(new xdr.AlphaNum12({ assetCode: new xdr.AssetCode12(code), issuer: key(3).xdrAccountId() }));
  const clawbackOp = (asset: xdr.Asset, from: string, amount: bigint) =>
    xdr.OperationBody.clawback(new xdr.ClawbackOp({ asset, from: decodeAddressToMuxedAccount(from), amount }));

  it("clawback supports 12-char assets and normalizes muxed target accounts", () => {
    const muxed = new MuxedAccount(new Account(OTHER, "0"), "99").accountId();
    const res = rawOp(clawbackOp(credit12("LONGASSET12"), muxed, 25_000_000n));
    if (!res.ok) throw new Error(res.reason);
    expect(deriveEffects(res.input)).toEqual({
      effects: [
        eff(OTHER, `LONGASSET12:${ISSUER}`, -25_000_000n, -25_000_000n),
        eff(S, "native", -100n, 0n),
        eff(ISSUER, `LONGASSET12:${ISSUER}`, 25_000_000n, 25_000_000n),
      ],
      accountEffects: [],
      uncovered: [],
    });
  });

  it.each([
    ["clawback of native asset", () => rawOp(clawbackOp(native(), OTHER, 10n))],
    ["clawback with amount 0", () => rawOp(clawbackOp(usdc(), OTHER, 0n))],
    ["clawback with negative amount", () => rawOp(clawbackOp(usdc(), OTHER, -5n))],
    ["clawback from the asset issuer itself", () => rawOp(clawbackOp(usdc(), ISSUER, 10n))],
  ])("%s is invalid, never a clean effect", (_n, build) => {
    const res = build();
    if (!res.ok) throw new Error(res.reason);
    const r = deriveEffects(res.input);
    expect(r.uncovered).toEqual([{ index: 0, reason: "invalid_operation" }]);
    expect(r.effects).toEqual([eff(S, "native", -100n, 0n)]);
  });

  it("clawbackClaimableBalance attributes its own muxed operation source and preserves operationIndex", () => {
    const muxedIssuer = new MuxedAccount(new Account(ISSUER, "0"), "7");
    const balanceId = xdr.ClaimableBalanceId.claimableBalanceIdTypeV0(new xdr.Hash(new Uint8Array(32).fill(0xab)));
    const tx = new TransactionBuilder(new Account(S, "1"), { fee: "100", networkPassphrase: Networks.TESTNET })
      .setTimebounds(0, 1)
      .addOperation(new xdr.Operation({ sourceAccount: null, body: xdr.OperationBody.bumpSequence(new xdr.BumpSequenceOp({ bumpTo: 2n })) }))
      .addOperation(
        new xdr.Operation({
          sourceAccount: decodeAddressToMuxedAccount(muxedIssuer.accountId()),
          body: xdr.OperationBody.clawbackClaimableBalance(new xdr.ClawbackClaimableBalanceOp({ balanceId })),
        }),
      )
      .build();
    const res = decodeForAnalysis(tx.toXDR(), Networks.TESTNET);
    if (!res.ok) throw new Error(res.reason);
    const r = deriveEffects(res.input);
    expect(r.effects).toEqual([eff(S, "native", -200n, 0n)]);
    expect(r.accountEffects).toEqual([
      { kind: "bump_sequence", operationIndex: 0, account: S, bumpTo: 2n },
      {
        kind: "clawback_claimable_balance",
        operationIndex: 1,
        account: ISSUER,
        balanceId: `00000000${"ab".repeat(32)}`,
        amount: "not_checked",
      },
    ]);
    expect(r.uncovered).toEqual([{ index: 1, reason: "ledger_data_needed" }]);
  });

  it("claimClaimableBalance attributes its own muxed operation source and preserves operationIndex", () => {
    const muxedClaimant = new MuxedAccount(new Account(OTHER, "0"), "12");
    const balanceId = xdr.ClaimableBalanceId.claimableBalanceIdTypeV0(new xdr.Hash(new Uint8Array(32).fill(0xcd)));
    const tx = new TransactionBuilder(new Account(S, "1"), { fee: "100", networkPassphrase: Networks.TESTNET })
      .setTimebounds(0, 1)
      .addOperation(
        new xdr.Operation({
          sourceAccount: decodeAddressToMuxedAccount(muxedClaimant.accountId()),
          body: xdr.OperationBody.claimClaimableBalance(new xdr.ClaimClaimableBalanceOp({ balanceId })),
        }),
      )
      .build();
    const res = decodeForAnalysis(tx.toXDR(), Networks.TESTNET);
    if (!res.ok) throw new Error(res.reason);
    expect(deriveEffects(res.input)).toEqual({
      effects: [eff(S, "native", -100n, 0n)],
      accountEffects: [
        {
          kind: "claim_claimable_balance",
          operationIndex: 0,
          account: OTHER,
          balanceId: `00000000${"cd".repeat(32)}`,
          amount: "not_checked",
        },
      ],
      uncovered: [{ index: 0, reason: "ledger_data_needed" }],
    });
  });

  const revokeLedger = (ledgerKey: xdr.LedgerKey) =>
    xdr.OperationBody.revokeSponsorship(xdr.RevokeSponsorshipOp.revokeSponsorshipLedgerEntry(ledgerKey));
  const revokeSigner = (accountId: xdr.PublicKey, signerKey: xdr.SignerKey) =>
    xdr.OperationBody.revokeSponsorship(
      xdr.RevokeSponsorshipOp.revokeSponsorshipSigner(new xdr.RevokeSponsorshipOpSigner({ accountId, signerKey })),
    );

  it("revokeSponsorship derives effects for all valid ledger-entry and signer variants", () => {
    const poolBytes = new Uint8Array(32).fill(0x22);
    const balId = xdr.ClaimableBalanceId.claimableBalanceIdTypeV0(new xdr.Hash(new Uint8Array(32).fill(0x55)));
    const hashX = new Uint8Array(32).fill(0x99);
    const cases: [string, xdr.OperationBody, EffectsResult["accountEffects"][number]][] = [
      [
        "account",
        revokeLedger(xdr.LedgerKey.account(new xdr.LedgerKeyAccount({ accountId: key(2).xdrAccountId() }))),
        { kind: "revoke_sponsorship", operationIndex: 0, account: S, target: { type: "account", account: OTHER }, baseReserves: 2 },
      ],
      [
        "trustline (AlphaNum4)",
        revokeLedger(
          xdr.LedgerKey.trustline(
            new xdr.LedgerKeyTrustLine({
              accountId: key(2).xdrAccountId(),
              asset: xdr.TrustLineAsset.assetTypeCreditAlphanum4(
                new xdr.AlphaNum4({ assetCode: new xdr.AssetCode4("USDC"), issuer: key(3).xdrAccountId() }),
              ),
            }),
          ),
        ),
        {
          kind: "revoke_sponsorship",
          operationIndex: 0,
          account: S,
          target: { type: "trustline", account: OTHER, asset: USDC },
          baseReserves: 1,
        },
      ],
      [
        "trustline (AlphaNum12)",
        revokeLedger(
          xdr.LedgerKey.trustline(
            new xdr.LedgerKeyTrustLine({
              accountId: key(2).xdrAccountId(),
              asset: xdr.TrustLineAsset.assetTypeCreditAlphanum12(
                new xdr.AlphaNum12({ assetCode: new xdr.AssetCode12("LONGASSET12"), issuer: key(3).xdrAccountId() }),
              ),
            }),
          ),
        ),
        {
          kind: "revoke_sponsorship",
          operationIndex: 0,
          account: S,
          target: { type: "trustline", account: OTHER, asset: `LONGASSET12:${ISSUER}` },
          baseReserves: 1,
        },
      ],
      [
        "trustline (pool share)",
        revokeLedger(
          xdr.LedgerKey.trustline(
            new xdr.LedgerKeyTrustLine({
              accountId: key(2).xdrAccountId(),
              asset: xdr.TrustLineAsset.assetTypePoolShare(new xdr.PoolId(poolBytes)),
            }),
          ),
        ),
        {
          kind: "revoke_sponsorship",
          operationIndex: 0,
          account: S,
          target: { type: "trustline_pool_share", account: OTHER, liquidityPoolId: "22".repeat(32) },
          baseReserves: 2,
        },
      ],
      [
        "offer",
        revokeLedger(xdr.LedgerKey.offer(new xdr.LedgerKeyOffer({ sellerId: key(2).xdrAccountId(), offerId: 42n }))),
        {
          kind: "revoke_sponsorship",
          operationIndex: 0,
          account: S,
          target: { type: "offer", seller: OTHER, offerId: 42n },
          baseReserves: 1,
        },
      ],
      [
        "data",
        revokeLedger(xdr.LedgerKey.data(new xdr.LedgerKeyData({ accountId: key(2).xdrAccountId(), dataName: "k" }))),
        {
          kind: "revoke_sponsorship",
          operationIndex: 0,
          account: S,
          target: { type: "data", account: OTHER, dataNameHex: "6b" },
          baseReserves: 1,
        },
      ],
      [
        "claimableBalance",
        revokeLedger(xdr.LedgerKey.claimableBalance(new xdr.LedgerKeyClaimableBalance({ balanceId: balId }))),
        {
          kind: "revoke_sponsorship",
          operationIndex: 0,
          account: S,
          target: { type: "claimable_balance", balanceId: `00000000${"55".repeat(32)}` },
          baseReserves: null,
        },
      ],
      [
        "signer (ed25519)",
        revokeSigner(key(2).xdrAccountId(), xdr.SignerKey.signerKeyTypeEd25519(key(3).rawPublicKey())),
        {
          kind: "revoke_sponsorship",
          operationIndex: 0,
          account: S,
          target: { type: "signer", account: OTHER, signer: ISSUER, signerType: "ed25519" },
          baseReserves: 1,
        },
      ],
      [
        "signer (hash_x)",
        revokeSigner(key(2).xdrAccountId(), xdr.SignerKey.signerKeyTypeHashX(hashX)),
        {
          kind: "revoke_sponsorship",
          operationIndex: 0,
          account: S,
          target: {
            type: "signer",
            account: OTHER,
            signer: StrKey.encodeSha256Hash(hashX),
            signerType: "hash_x",
          },
          baseReserves: 1,
        },
      ],
    ];

    for (const [label, body, expected] of cases) {
      const res = rawOp(body);
      if (!res.ok) throw new Error(`${label}: ${res.reason}`);
      const r = deriveEffects(res.input);
      // The reserves of a claimable balance are only on the ledger; the others are fixed.
      expect(r.uncovered, label).toEqual(label === "claimableBalance" ? [{ index: 0, reason: "ledger_data_needed" }] : []);
      expect(r.effects, label).toEqual([eff(S, "native", -100n, 0n)]);
      expect(r.accountEffects, label).toEqual([expected]);
    }
  });

  function rawEnvelopeOp(body: xdr.OperationBody) {
    const env = xdr.TransactionEnvelope.envelopeTypeTx(
      new xdr.TransactionV1Envelope({
        tx: new xdr.Transaction({
          sourceAccount: decodeAddressToMuxedAccount(S),
          fee: 100,
          seqNum: 1n,
          cond: xdr.Preconditions.precondTime(new xdr.TimeBounds({ minTime: 0n, maxTime: 1n })),
          memo: xdr.Memo.memoNone(),
          operations: [new xdr.Operation({ sourceAccount: null, body })],
          ext: xdr.TransactionExt.v0(),
        }),
        signatures: [],
      }),
    );
    return decodeForAnalysis(env.toXdr("base64"), Networks.TESTNET);
  }

  it.each([
    [
      "revokeSponsorship trustline to native asset",
      () =>
        rawOp(
          revokeLedger(
            xdr.LedgerKey.trustline(
              new xdr.LedgerKeyTrustLine({
                accountId: key(2).xdrAccountId(),
                asset: xdr.TrustLineAsset.assetTypeNative(),
              }),
            ),
          ),
        ),
    ],
    [
      "revokeSponsorship offer with offerId 0",
      () => rawOp(revokeLedger(xdr.LedgerKey.offer(new xdr.LedgerKeyOffer({ sellerId: key(2).xdrAccountId(), offerId: 0n })))),
    ],
    [
      "revokeSponsorship offer with negative offerId",
      () => rawOp(revokeLedger(xdr.LedgerKey.offer(new xdr.LedgerKeyOffer({ sellerId: key(2).xdrAccountId(), offerId: -1n })))),
    ],
    [
      "revokeSponsorship data with empty name",
      () => rawOp(revokeLedger(xdr.LedgerKey.data(new xdr.LedgerKeyData({ accountId: key(2).xdrAccountId(), dataName: "" })))),
    ],
    [
      "revokeSponsorship of non-sponsorable liquidityPool ledger key",
      () =>
        rawOp(
          revokeLedger(
            xdr.LedgerKey.liquidityPool(new xdr.LedgerKeyLiquidityPool({ liquidityPoolId: new xdr.PoolId(new Uint8Array(32).fill(1)) })),
          ),
        ),
    ],
  ])("%s is invalid, never a clean effect", (_n, build) => {
    const res = build();
    if (!res.ok) throw new Error(res.reason);
    const r = deriveEffects(res.input);
    expect(r.uncovered).toEqual([{ index: 0, reason: "invalid_operation" }]);
    expect(r.accountEffects).toEqual([]);
    expect(r.effects).toEqual([eff(S, "native", -100n, 0n)]);
  });

  it.each([
    [
      "contractCode",
      revokeLedger(xdr.LedgerKey.contractCode(new xdr.LedgerKeyContractCode({ hash: new xdr.Hash(new Uint8Array(32).fill(2)) }))),
    ],
    [
      "ttl",
      revokeLedger(xdr.LedgerKey.ttl(new xdr.LedgerKeyTtl({ keyHash: new xdr.Hash(new Uint8Array(32).fill(3)) }))),
    ],
    [
      "configSetting",
      revokeLedger(xdr.LedgerKey.configSetting(new xdr.LedgerKeyConfigSetting({ configSettingId: xdr.ConfigSettingId.configSettingContractMaxSizeBytes }))),
    ],
  ])("revokeSponsorship of Soroban %s ledger key never yields a clean effect", (_label, body) => {
    const res = rawEnvelopeOp(body);
    if (res.ok) {
      expect(deriveEffects(res.input).uncovered).toEqual([{ index: 0, reason: "invalid_operation" }]);
    } else {
      expect(res.reason).toBe("decode_failed");
    }
    // Also verify deriveEffects itself rejects the variant if passed directly.
    const valid = rawOp(revokeLedger(xdr.LedgerKey.account(new xdr.LedgerKeyAccount({ accountId: key(2).xdrAccountId() }))));
    if (!valid.ok) throw new Error(valid.reason);
    const r = deriveEffects({ tx: valid.input.tx, operations: [new xdr.Operation({ sourceAccount: null, body })] });
    expect(r.uncovered).toEqual([{ index: 0, reason: "invalid_operation" }]);
    expect(r.accountEffects).toEqual([]);
  });

  it.each([
    [
      "pool deposit with a zero maximum",
      () =>
        xdr.OperationBody.liquidityPoolDeposit(
          new xdr.LiquidityPoolDepositOp({
            liquidityPoolId: xdr.PoolId.fromXDR(new Uint8Array(32).fill(0x22)),
            maxAmountA: 0n,
            maxAmountB: 5n,
            minPrice: new xdr.Price({ n: 1, d: 1 }),
            maxPrice: new xdr.Price({ n: 2, d: 1 }),
          }),
        ),
    ],
    [
      "pool deposit with a zero price denominator",
      () =>
        xdr.OperationBody.liquidityPoolDeposit(
          new xdr.LiquidityPoolDepositOp({
            liquidityPoolId: xdr.PoolId.fromXDR(new Uint8Array(32).fill(0x22)),
            maxAmountA: 5n,
            maxAmountB: 5n,
            minPrice: new xdr.Price({ n: 1, d: 0 }),
            maxPrice: new xdr.Price({ n: 2, d: 1 }),
          }),
        ),
    ],
  ])("%s is marked invalid, never a clean effect", (_n, build) => {
    const res = rawOp(build());
    if (!res.ok) throw new Error(res.reason);
    const r = deriveEffects(res.input);
    expect(r.uncovered).toEqual([{ index: 0, reason: "invalid_operation" }]);
    expect(r.accountEffects).toEqual([]);
    expect(r.effects).toEqual([eff(S, "native", -100n, 0n)]);
  });
});

describe("account-control effects (sponsorship, liquidity pool, trustline flags)", () => {
  it("liquidity pool withdraw surfaces pool-share outflow and minimum received bounds", () => {
    const r = effectsOf("benign/decode_only_liquidity_pool_withdraw.json");
    expect(r.uncovered).toEqual([{ index: 0, reason: "ledger_data_needed" }]);
    expect(r.accountEffects).toEqual([
      {
        kind: "pool_withdraw",
        operationIndex: 0,
        account: S,
        poolId: "22".repeat(32),
        sharesIn: 10_000_000n,
        minAmountA: 5_000_000n,
        minAmountB: 5_000_000n,
      },
    ]);
  });

  it("begin sponsoring surfaces sponsor and sponsored, and flags the unclosed block", () => {
    const r = effectsOf("benign/decode_only_begin_sponsoring_future_reserves.json");
    expect(r.uncovered).toEqual([]);
    expect(r.accountEffects).toEqual([
      { kind: "sponsorship", operationIndex: 0, account: S, change: "begin", sponsored: OTHER },
      { kind: "sponsorship", operationIndex: 0, account: S, change: "unclosed", sponsored: OTHER },
    ]);
  });

  it("end sponsoring surfaces the account ending the block", () => {
    const r = effectsOf("benign/decode_only_end_sponsoring_future_reserves.json");
    expect(r.uncovered).toEqual([]);
    expect(r.accountEffects).toEqual([{ kind: "sponsorship", operationIndex: 0, account: S, change: "end", sponsored: null }]);
  });

  it("revoke sponsorship names the revoked ledger entry", () => {
    const r = effectsOf("benign/decode_only_revoke_sponsorship.json");
    expect(r.uncovered).toEqual([]);
    expect(r.accountEffects).toEqual([
      { kind: "revoke_sponsorship", operationIndex: 0, account: S, target: { type: "account", account: OTHER }, baseReserves: 2 },
    ]);
  });

  it("set trustline flags decodes the set and clear bitmasks for the trustor and asset", () => {
    const r = effectsOf("benign/decode_only_set_trust_line_flags.json");
    expect(r.uncovered).toEqual([]);
    expect(r.accountEffects).toEqual([
      { kind: "trustline_flags", operationIndex: 0, account: S, trustor: OTHER, asset: USDC, set: 1, clear: 0 },
    ]);
  });
});
