import { readFileSync } from "node:fs";

import {
  Account,
  Keypair,
  Networks,
  TransactionBuilder,
  decodeAddressToMuxedAccount,
  xdr,
} from "@stellar/stellar-sdk/base";
import { describe, expect, it } from "vitest";

import { decodeForAnalysis, deriveEffects } from "../src/index.ts";
import type { BalanceEffect, EffectsResult } from "../src/index.ts";

const FIXTURES = new URL("../../../fixtures/tx/", import.meta.url);

// Same fixed test-only keys as scripts/gen-fixtures.ts.
const key = (b: number) => Keypair.fromRawEd25519Seed(new Uint8Array(32).fill(b));
const S = key(1).publicKey();
const OTHER = key(2).publicKey();
const ISSUER = key(3).publicKey();
const FEE_PAYER = key(4).publicKey();
const USDC = `USDC:${ISSUER}`;
const BALANCE_ID = "00000000" + "11".repeat(32);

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
    expect(r.uncovered).toEqual([]);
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
      accountEffects: [],
      uncovered: [],
    });
  });

  it("clawback: the target loses exactly the amount, the issuer takes it back (ledger, integer stroops)", () => {
    expect(effectsOf("benign/decode_only_clawback.json")).toEqual({
      effects: [eff(OTHER, USDC, -10_000_000n, -10_000_000n), eff(S, "native", -100n, 0n), eff(S, USDC, 10_000_000n, 10_000_000n)],
      accountEffects: [],
      uncovered: [],
    });
  });

  it("clawbackClaimableBalance: surfaces the balance id; the amount is not_checked, not 0", () => {
    const r = effectsOf("benign/decode_only_clawback_claimable_balance.json");
    expect(r.uncovered).toEqual([]);
    expect(r.effects).toEqual([eff(S, "native", -100n, 0n)]);
    expect(r.accountEffects).toEqual([
      { kind: "clawback_claimable_balance", operationIndex: 0, account: S, balanceId: BALANCE_ID, amount: "not_checked" },
    ]);
  });

  it("claimClaimableBalance: records the claim with amount not_checked, never a 0 balance change", () => {
    const r = effectsOf("benign/decode_only_claim_claimable_balance.json");
    expect(r.uncovered).toEqual([]);
    expect(r.effects).toEqual([eff(S, "native", -100n, 0n)]);
    expect(r.accountEffects).toEqual([
      { kind: "claim_claimable_balance", operationIndex: 0, account: S, balanceId: BALANCE_ID, amount: "not_checked" },
    ]);
  });

  it("liquidityPoolDeposit: records the worst-case maximums and the price bounds as exact integers", () => {
    const r = effectsOf("benign/decode_only_liquidity_pool_deposit.json");
    expect(r.uncovered).toEqual([]);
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
    for (const f of ["benign/invoke_contract.json", "benign/manage_data_decode_only.json", "benign/decode_only_set_trust_line_flags.json", "benign/decode_only_liquidity_pool_withdraw.json"]) {
      expect(effectsOf(f).uncovered).toEqual([{ index: 0, reason: "not_derived_yet" }]);
    }
  });

  it("is deterministic", () => {
    expect(effectsOf("hostile/op_source_other_account.json")).toEqual(effectsOf("hostile/op_source_other_account.json"));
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

  it.each([
    ["clawback of the native asset", () => xdr.OperationBody.clawback(new xdr.ClawbackOp({ asset: xdr.Asset.assetTypeNative(), from: decodeAddressToMuxedAccount(OTHER), amount: 5n }))],
    ["clawback of 0", () => xdr.OperationBody.clawback(new xdr.ClawbackOp({ asset: credit4("USDC"), from: decodeAddressToMuxedAccount(OTHER), amount: 0n }))],
    ["clawback from the source itself", () => xdr.OperationBody.clawback(new xdr.ClawbackOp({ asset: credit4("USDC"), from: decodeAddressToMuxedAccount(S), amount: 5n }))],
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
});
