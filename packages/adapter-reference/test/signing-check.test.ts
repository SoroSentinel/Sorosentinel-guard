import { spawnSync } from "node:child_process";
import { readFileSync, readdirSync } from "node:fs";

import {
  Account, Address, Asset, Keypair, Networks, Operation, StrKey, TransactionBuilder, nativeToScVal, xdr,
} from "@stellar/stellar-sdk/base";
import { describe, expect, it } from "vitest";

import { checkBeforeSigning, type RefusalCode, type SigningRules } from "../src/signing-check.ts";

const NOW = 1_793_059_200;
const AS_OF = new Date(NOW * 1000);
const key = (b: number) => Keypair.fromRawEd25519Seed(new Uint8Array(32).fill(b));
const contract = (b: number) => StrKey.encodeContract(new Uint8Array(32).fill(b));
const WALLET = key(1).publicKey();
const OTHER = key(2).publicKey();
const POOL = contract(10);
const TOKEN = contract(11);
const UNLISTED = contract(12);
const USDC = new Asset("USDC", key(3).publicKey());

const RULES: SigningRules = {
  networkPassphrase: Networks.TESTNET,
  wallet: WALLET,
  calls: { [POOL]: ["deposit"] },
  transfers: { [TOKEN]: { max: 100n, to: [POOL] } },
  trustlines: [`USDC:${key(3).publicKey()}`],
  maxFee: 1_000_000n,
  maxSeconds: 300,
};

const addr = (a: string) => new Address(a).toScVal();
const i128 = (n: bigint) => nativeToScVal(n, { type: "i128" });

function args(c: string, fn: string, a: xdr.ScVal[] = []): xdr.InvokeContractArgs {
  return new xdr.InvokeContractArgs({ contractAddress: new Address(c).toScAddress(), functionName: fn, args: a });
}
const node = (call: xdr.InvokeContractArgs, subs: xdr.SorobanAuthorizedInvocation[] = []) =>
  new xdr.SorobanAuthorizedInvocation({
    function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(call),
    subInvocations: subs,
  });
const own = (root: xdr.SorobanAuthorizedInvocation) =>
  new xdr.SorobanAuthorizationEntry({ credentials: xdr.SorobanCredentials.sorobanCredentialsSourceAccount(), rootInvocation: root });
const move = (amount: bigint, to = POOL, from = WALLET) => args(TOKEN, "transfer", [addr(from), addr(to), i128(amount)]);
const invoke = (call: xdr.InvokeContractArgs, auth: xdr.SorobanAuthorizationEntry[] = [], source?: string) =>
  Operation.invokeHostFunction({
    func: xdr.HostFunction.hostFunctionTypeInvokeContract(call), auth, ...(source === undefined ? {} : { source }),
  });
const DEPOSIT = args(POOL, "deposit");
/** A deposit whose permissions also cover these nested calls. */
const deposit = (...subs: xdr.SorobanAuthorizedInvocation[]) => invoke(DEPOSIT, [own(node(DEPOSIT, subs))]);

function build(ops: xdr.Operation[], o: { source?: string; fee?: string; max?: number } = {}) {
  const b = new TransactionBuilder(new Account(o.source ?? WALLET, "1"), {
    fee: o.fee ?? "100", networkPassphrase: Networks.TESTNET, timebounds: { minTime: 0, maxTime: o.max ?? NOW + 300 },
  });
  for (const op of ops) b.addOperation(op);
  return b.build();
}
const run = (ops: xdr.Operation[], o?: Parameters<typeof build>[1], rules = RULES) => checkBeforeSigning(build(ops, o).toXDR(), rules, AS_OF);
function codes(r: ReturnType<typeof checkBeforeSigning>): RefusalCode[] {
  return r.matchesRules ? [] : [...new Set(r.refusals.map((x) => x.code))];
}

describe("checkBeforeSigning: what the rules list", () => {
  it("matches a listed call that moves tokens up to the limit, and returns the hash of those bytes", () => {
    const tx = build([deposit(node(move(100n)))]);
    expect(checkBeforeSigning(tx.toXDR(), RULES, AS_OF)).toEqual({
      matchesRules: true, hashToSign: Array.from(tx.hash(), (b) => b.toString(16).padStart(2, "0")).join(""),
    });
  });

  it("counts a direct transfer once, although the call and its permission both name it", () => {
    expect(codes(run([invoke(move(100n), [own(node(move(100n)))])]))).toEqual([]);
  });

  it("matches a trustline to a listed asset", () => {
    expect(codes(run([Operation.changeTrust({ asset: USDC })]))).toEqual([]);
  });

  it("computes the hash for the app's network, whatever network the transaction was built for", () => {
    const xdr64 = build([deposit()]).toXDR();
    const a = checkBeforeSigning(xdr64, RULES, AS_OF);
    const b = checkBeforeSigning(xdr64, { ...RULES, networkPassphrase: Networks.PUBLIC }, AS_OF);
    expect(a.matchesRules && b.matchesRules && a.hashToSign !== b.hashToSign).toBe(true);
  });
});

describe("checkBeforeSigning: what it refuses", () => {
  const pay = Operation.payment({ destination: OTHER, asset: Asset.native(), amount: "10000" });
  const foreign = new xdr.SorobanAuthorizationEntry({
    credentials: xdr.SorobanCredentials.sorobanCredentialsAddress(new xdr.SorobanAddressCredentials({
      address: new Address(OTHER).toScAddress(), nonce: 1n, signatureExpirationLedger: 0, signature: xdr.ScVal.scvVoid(),
    })),
    rootInvocation: node(DEPOSIT),
  });
  const deep = (n: number): xdr.SorobanAuthorizedInvocation => node(DEPOSIT, n === 0 ? [] : [deep(n - 1)]);

  const cases: [string, xdr.Operation[], RefusalCode, Parameters<typeof build>[1]?][] = [
    ["a payment", [pay], "operation_not_listed"],
    ["an account merge", [Operation.accountMerge({ destination: OTHER })], "operation_not_listed"],
    ["a new signer", [Operation.setOptions({ signer: { ed25519PublicKey: OTHER, weight: 255 } })], "operation_not_listed"],
    ["a call to an unlisted contract", [invoke(args(UNLISTED, "deposit"))], "call_not_listed"],
    ["an unlisted function on a listed contract", [invoke(args(POOL, "upgrade"))], "call_not_listed"],
    ["another function on a token with a limit", [deposit(node(args(TOKEN, "approve")))], "call_not_listed"],
    ["a payment behind a listed trustline", [Operation.changeTrust({ asset: USDC }), pay], "operation_not_listed"],
    ["a trustline to another issuer", [Operation.changeTrust({ asset: new Asset("USDC", OTHER) })], "trustline_not_listed"],
    ["an unlisted call nested two levels down", [deposit(node(DEPOSIT, [node(args(UNLISTED, "x"))]))], "call_not_listed"],
    ["a nested transfer over the limit", [deposit(node(move(101n)))], "amount_too_high"],
    ["transfers that pass the limit only together", [deposit(node(move(60n)), node(move(41n)))], "amount_too_high"],
    ["the same split over two permissions", [invoke(DEPOSIT, [own(node(move(60n))), own(node(move(41n)))])], "amount_too_high"],
    ["a direct transfer over the limit without a permission", [invoke(move(101n))], "amount_too_high"],
    ["a transfer to someone else", [deposit(node(move(1n, OTHER)))], "recipient_not_listed"],
    ["a transfer from another account", [deposit(node(move(1n, POOL, OTHER)))], "other_account"],
    ["a negative amount that would lower the total", [deposit(node(move(150n)), node(move(-100n)))], "transfer_unreadable"],
    ["a transfer whose amount is not an i128", [deposit(node(args(TOKEN, "transfer", [addr(WALLET), addr(POOL), xdr.ScVal.scvU32(1)])))], "transfer_unreadable"],
    ["a transfer with an extra argument", [deposit(node(args(TOKEN, "transfer", [addr(WALLET), addr(POOL), i128(1n), i128(1n)])))], "transfer_unreadable"],
    ["a permission for another signer", [invoke(DEPOSIT, [foreign])], "other_signer"],
    ["permissions nested past Guard's cap", [invoke(DEPOSIT, [own(deep(16))])], "too_many_calls"],
    ["a contract upload", [Operation.uploadContractWasm({ wasm: new Uint8Array(8) })], "call_not_listed"],
    ["another source account", [deposit()], "other_account", { source: OTHER }],
    ["another account's transaction acting for the wallet", [invoke(DEPOSIT, [], WALLET)], "other_account", { source: OTHER }],
    ["an operation for another account", [invoke(DEPOSIT, [], OTHER)], "other_account"],
    ["a fee over the limit", [deposit()], "fee_too_high", { fee: "1000001" }],
    ["no end time", [deposit()], "time_limit", { max: 0 }],
    ["an end time too far away", [deposit()], "time_limit", { max: NOW + 301 }],
    ["an end time that has passed", [deposit()], "time_limit", { max: NOW }],
  ];
  it.each(cases)("%s", (_name, ops, code, o) => {
    const r = run(ops, o);
    expect(r.matchesRules).toBe(false);
    expect(codes(r)).toContain(code);
    expect(r).not.toHaveProperty("hashToSign");
  });

  it("a fee bump around a listed call", () => {
    const bump = TransactionBuilder.buildFeeBumpTransaction(key(2), "200", build([deposit()]), Networks.TESTNET);
    expect(codes(checkBeforeSigning(bump.toXDR(), RULES, AS_OF))).toEqual(["fee_bump"]);
  });

  it("an invalid date, and input it cannot read", () => {
    expect(codes(checkBeforeSigning(build([deposit()]).toXDR(), RULES, new Date("x")))).toContain("time_limit");
    for (const bad of ["", "AAAA", "not base64", `${build([deposit()]).toXDR()} `, "A".repeat(300_000)]) {
      expect(codes(checkBeforeSigning(bad, RULES, AS_OF))).toEqual(["unreadable"]);
    }
    expect(codes(checkBeforeSigning(undefined as unknown as string, RULES, AS_OF))).toEqual(["unreadable"]);
  });

  it("names the refused contract and function with control characters removed", () => {
    const r = run([invoke(args(UNLISTED, "a\u001b[31mb"))]);
    const detail = r.matchesRules ? "" : (r.refusals.find((x) => x.code === "call_not_listed")?.detail ?? "");
    expect(detail.startsWith(`${UNLISTED}.`)).toBe(true);
    expect(detail).not.toContain("\u001b");
  });

  it("every transaction in Guard's own fixtures, with nothing on the list", () => {
    for (const dir of ["benign", "hostile"]) {
      const base = new URL(`../../../fixtures/tx/${dir}/`, import.meta.url);
      for (const f of readdirSync(base)) {
        const { xdr: x } = JSON.parse(readFileSync(new URL(f, base), "utf8")) as { xdr: string };
        const r = checkBeforeSigning(x, { ...RULES, calls: {}, transfers: {}, trustlines: [] }, AS_OF);
        expect(r.matchesRules, f).toBe(false);
      }
    }
  });
});

describe("examples/signing-check", () => {
  it("matches only the listed call and prints no raw transaction", () => {
    const demo = new URL("../../../examples/signing-check/demo.mts", import.meta.url).pathname;
    const r = spawnSync(process.execPath, [demo], { encoding: "utf8" });
    expect(r.status, r.stderr).toBe(0);
    const lines = r.stdout.trimEnd().split("\n");
    expect(lines.filter((l) => l.includes("matches the rules"))).toHaveLength(1);
    expect(lines.filter((l) => l.includes("refused: "))).toHaveLength(7);
    expect(r.stdout).not.toMatch(/AAAA/);
  });
});
