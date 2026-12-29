// What a status claims was checked. `no_issues_found` and `findings_present`
// say every check ran, so anything Guard could not look at must stop them.
import {
  Account,
  Address,
  Asset,
  Claimant,
  Keypair,
  Memo,
  Networks,
  Operation,
  SorobanDataBuilder,
  StrKey,
  TransactionBuilder,
  nativeToScVal,
  xdr,
} from "@stellar/stellar-sdk/base";
import { describe, expect, it } from "vitest";

import { analyze, analyzeAsync, canonicalKey, snapshotHash, snapshotPayload } from "../src/index.ts";
import type { AnalysisResult, AnalyzeContext, Snapshot } from "../src/index.ts";
import { MAX_INVOCATION_DEPTH } from "../src/decode/auth-entry.ts";

// Same fixed test-only keys as scripts/gen-fixtures.ts.
const key = (b: number) => Keypair.fromRawEd25519Seed(new Uint8Array(32).fill(b));
const S = key(1).publicKey();
const OTHER = key(2).publicKey();
const ISSUER = key(3).publicKey();
const FEE_PAYER = key(4).publicKey();
const SNAPSHOT_KEY = key(7);
const contractId = (b: number) => StrKey.encodeContract(new Uint8Array(32).fill(b));
const ROOT = contractId(7);
const NESTED = contractId(8);
const BALANCE_ID = `00000000${"22".repeat(32)}`;
const POOL_ID = "33".repeat(32);

const NETWORK = Networks.TESTNET;
const START = 1_793_059_200;
const AS_OF = new Date(START * 1000 + 60_000);

function snapshot(flagged: [string, string][]): Snapshot {
  const s: Snapshot = {
    format_version: 1,
    network: "testnet",
    version: 1,
    generated_at: new Date(START * 1000).toISOString().replace(".000Z", "Z"),
    ruleset_version: "2026.10.1",
    key_id: "test-key-1",
    entries: [...new Set(flagged.map(([t, k]) => snapshotHash(canonicalKey("testnet", t, k))))].sort(),
    signature: "",
  };
  s.signature = btoa(String.fromCharCode(...SNAPSHOT_KEY.sign(snapshotPayload(s))));
  return s;
}

const verified = (flagged: [string, string][] = []): AnalyzeContext => ({
  networkPassphrase: NETWORK,
  asOf: AS_OF,
  snapshot: { data: snapshot(flagged), pinnedKeys: { "test-key-1": SNAPSHOT_KEY.rawPublicKey() } },
});

/** With an upper time bound and, where one is allowed, a memo, so neither G-NO-EXPIRY nor SEP-29 decides the result. */
function build(...operations: xdr.Operation[]): ReturnType<TransactionBuilder["build"]> {
  const b = new TransactionBuilder(new Account(S, "1"), { fee: "100", networkPassphrase: NETWORK }).setTimebounds(START, START + 300);
  if (operations.every((op) => op.body.type !== "invokeHostFunction")) b.addMemo(Memo.text("invoice 7"));
  for (const op of operations) b.addOperation(op);
  return b.build();
}

const run = (operation: xdr.Operation, flagged: [string, string][] = []): AnalysisResult => analyze(build(operation).toXDR(), verified(flagged));

const COUNTERPARTIES = "NC-COUNTERPARTY-SIGNALS";
const EFFECTS = "NC-OPERATION-EFFECTS";

describe("claimable balance recipients", () => {
  const create = (...claimants: Claimant[]) => Operation.createClaimableBalance({ asset: Asset.native(), amount: "10000", claimants });

  it("names every recipient, the asset and the amount", () => {
    const r = run(create(new Claimant(OTHER), new Claimant(S, Claimant.predicateNot(Claimant.predicateBeforeRelativeTime("3600")))));
    expect(r.accountEffects).toEqual([
      {
        kind: "create_claimable_balance",
        operationIndex: 0,
        account: S,
        asset: "native",
        amount: 100_000_000_000n,
        claimants: [
          { account: OTHER, conditional: false },
          { account: S, conditional: true },
        ],
      },
    ]);
  });

  it("looks every recipient up", () => {
    const r = run(create(new Claimant(FEE_PAYER), new Claimant(OTHER)), [["account", OTHER]]);
    expect(r.findings).toEqual([
      {
        code: "G-DEST-FLAGGED",
        severity: "high",
        operationIndex: null,
        facts: { entity_type: "account", key: OTHER, roles: "claimant" },
        statement: null,
      },
    ]);
    expect(r.status).toBe("partial"); // The other recipient is still unknown.
  });

  it("is never clean when a recipient is unknown to Intel", () => {
    const r = run(create(new Claimant(OTHER)));
    expect(r.status).toBe("partial");
    expect(r.notChecked).toContain(COUNTERPARTIES);
  });

  it("a claimable balance only the sender can claim has no counterparty", () => {
    expect(run(create(new Claimant(S))).status).toBe("no_issues_found");
  });
});

describe("amounts that are only on the ledger", () => {
  const pool = { liquidityPoolId: POOL_ID };
  it.each<[string, xdr.Operation]>([
    ["accountMerge", Operation.accountMerge({ destination: OTHER })],
    ["claimClaimableBalance", Operation.claimClaimableBalance({ balanceId: BALANCE_ID })],
    ["clawbackClaimableBalance", Operation.clawbackClaimableBalance({ balanceId: BALANCE_ID })],
    ["liquidityPoolDeposit", Operation.liquidityPoolDeposit({ ...pool, maxAmountA: "5", maxAmountB: "5", minPrice: "1", maxPrice: "2" })],
    ["liquidityPoolWithdraw", Operation.liquidityPoolWithdraw({ ...pool, amount: "5", minAmountA: "1", minAmountB: "1" })],
    ["revokeClaimableBalanceSponsorship", Operation.revokeClaimableBalanceSponsorship({ balanceId: BALANCE_ID })],
  ])("%s keeps its effect and is partial", (_name, op) => {
    const r = run(op);
    expect(r.accountEffects).toHaveLength(1);
    expect(r.notChecked).toContain(EFFECTS);
    expect(r.status).toBe("partial");
  });

  it("an operation whose amounts are in the transaction is still complete", () => {
    const r = run(Operation.changeTrust({ asset: new Asset("USDC", ISSUER) }));
    expect(r.notChecked).toEqual(["NC-EXECUTION-TIME"]);
    expect(r.status).toBe("no_issues_found");
  });
});

describe("counterparties Intel has no data about", () => {
  const pay = Operation.payment({ destination: OTHER, asset: Asset.native(), amount: "10000" });

  it("a verified snapshot that does not name the recipient is not a check of the recipient", () => {
    const r = run(pay);
    expect(r.snapshotStatus).toBe("verified");
    expect(r.notChecked).toEqual([COUNTERPARTIES, "NC-EXECUTION-TIME"]);
    expect(r.status).toBe("partial");
  });

  it("a flagged recipient is an answer, so the check is complete", () => {
    const r = run(pay, [["account", OTHER]]);
    expect(r.findings.map((f) => f.code)).toEqual(["G-DEST-FLAGGED"]);
    expect(r.status).toBe("findings_present");
  });

  it("one answer does not cover the other recipients", () => {
    const second = Operation.payment({ destination: FEE_PAYER, asset: Asset.native(), amount: "1" });
    const r = analyze(build(pay, second).toXDR(), verified([["account", OTHER]]));
    expect(r.findings.map((f) => f.code)).toEqual(["G-DEST-FLAGGED"]);
    expect(r.notChecked).toContain(COUNTERPARTIES);
    expect(r.status).toBe("partial");
  });

  it("assets are covered: an unflagged asset is checked", () => {
    expect(run(Operation.changeTrust({ asset: new Asset("USDC", ISSUER) })).status).toBe("no_issues_found");
  });

  it("only the transaction's own source is not a counterparty", () => {
    const bump = { bumpTo: "5" };
    expect(run(Operation.bumpSequence(bump)).status).toBe("no_issues_found");
    const elsewhere = run(Operation.bumpSequence({ ...bump, source: OTHER }));
    expect(elsewhere.notChecked).toContain(COUNTERPARTIES);
  });

  it("a fee paid by another account names a counterparty", () => {
    const inner = build(Operation.bumpSequence({ bumpTo: "5" }));
    const bumped = TransactionBuilder.buildFeeBumpTransaction(FEE_PAYER, "200", inner, NETWORK);
    expect(analyze(bumped.toXDR(), verified()).notChecked).toContain(COUNTERPARTIES);
  });

  it("`no_signals` from Intel's API is not a check of an account either", async () => {
    const answer = (async (_url: unknown, init?: RequestInit) => {
      const asked = JSON.parse(String(init?.body)) as { entities: unknown[] };
      const as_of = AS_OF.toISOString().replace(".000Z", "Z");
      const results = asked.entities.map((entity) => ({ entity, signal_level: "no_signals", as_of, facts: {}, statements: [] }));
      return new Response(JSON.stringify({ results }), { status: 200 });
    }) as typeof fetch;
    const ctx: AnalyzeContext = { networkPassphrase: NETWORK, asOf: AS_OF, intel: { url: "https://intel.example.test", fetch: answer } };
    const paid = await analyzeAsync(build(pay).toXDR(), ctx);
    expect(paid.notChecked).toContain(COUNTERPARTIES);
    expect(paid.status).toBe("partial");
    const trusted = await analyzeAsync(build(Operation.changeTrust({ asset: new Asset("USDC", ISSUER) })).toXDR(), ctx);
    expect(trusted.status).toBe("no_issues_found");
  });
});

// ---- contract calls ----

const call = (contract: string, name = "deposit") =>
  new xdr.InvokeContractArgs({ contractAddress: new Address(contract).toScAddress(), functionName: name, args: [] });

const node = (contract: string, subInvocations: xdr.SorobanAuthorizedInvocation[] = []) =>
  new xdr.SorobanAuthorizedInvocation({
    function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(call(contract)),
    subInvocations,
  });

const entry = (rootInvocation: xdr.SorobanAuthorizedInvocation) =>
  new xdr.SorobanAuthorizationEntry({ credentials: xdr.SorobanCredentials.sorobanCredentialsSourceAccount(), rootInvocation });

const invoke = (...auth: xdr.SorobanAuthorizationEntry[]) =>
  Operation.invokeHostFunction({ func: xdr.HostFunction.hostFunctionTypeInvokeContract(call(ROOT)), auth });

describe("contracts inside an authorization", () => {
  const flaggedKeys = (r: AnalysisResult) => r.findings.filter((f) => f.code === "G-CONTRACT-FLAGGED").map((f) => f.facts["key"]);

  it("a contract the signature authorizes below the called one is looked up", () => {
    const r = run(invoke(entry(node(ROOT, [node(contractId(9), [node(NESTED)])]))), [["contract", NESTED]]);
    expect(flaggedKeys(r)).toEqual([NESTED]);
  });

  it("every authorization entry is read, not only the first", () => {
    const r = run(invoke(entry(node(ROOT)), entry(node(NESTED))), [["contract", NESTED]]);
    expect(flaggedKeys(r)).toEqual([NESTED]);
  });

  it("a tree too deep to read is reported as unchecked and hides nothing already found", () => {
    let deep = node(contractId(9));
    for (let i = 0; i < MAX_INVOCATION_DEPTH + 1; i++) deep = node(contractId(9), [deep]);
    const r = run(invoke(entry(node(NESTED)), entry(deep)), [["contract", NESTED]]);
    expect(flaggedKeys(r)).toEqual([NESTED]);
    expect(r.notChecked).toContain(COUNTERPARTIES);
  });
});

describe("simulation by an endpoint on another network", () => {
  const usdc = new Asset("USDC", ISSUER);
  const sac = usdc.contractId(NETWORK);
  const ledgerData = new SorobanDataBuilder().setResourceFee("12345").build().toXdr("base64");

  /** A transfer into the signer's account that this network never saw. */
  const transfer = new xdr.DiagnosticEvent({
    inSuccessfulContractCall: true,
    event: new xdr.ContractEvent({
      ext: xdr.ExtensionPoint.v0(),
      contractId: xdr.ContractId.fromXdrObject(StrKey.decodeContract(sac)),
      type: xdr.ContractEventType.contract,
      body: xdr.ContractEventBody.v0(
        new xdr.ContractEventV0({
          topics: [
            xdr.ScVal.scvSymbol("transfer"),
            new Address(OTHER).toScVal(),
            new Address(S).toScVal(),
            xdr.ScVal.scvString(`USDC:${ISSUER}`),
          ],
          data: nativeToScVal(500n, { type: "i128" }),
        }),
      ),
    }),
  }).toXdr("base64");

  function endpoint(network: () => unknown): { fetch: typeof fetch; methods: string[] } {
    const methods: string[] = [];
    const f = async (_url: unknown, init?: RequestInit): Promise<Response> => {
      const { method } = JSON.parse(String(init?.body)) as { method: string };
      methods.push(method);
      const result =
        method === "getNetwork"
          ? network()
          : {
              latestLedger: 1000,
              minResourceFee: "54321",
              transactionData: ledgerData,
              results: [{ xdr: xdr.ScVal.scvVoid().toXdr("base64") }],
              events: [transfer],
              stateChanges: [],
            };
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result }), { status: 200 });
    };
    return { fetch: f as typeof fetch, methods };
  }

  const simulate = (f: typeof fetch) => analyzeAsync(build(invoke()).toXDR(), { ...verified(), rpc: { url: "https://rpc.example.test/", fetch: f } });
  const received = (r: AnalysisResult) => r.effects.filter((e) => e.asset === `USDC:${ISSUER}`);

  it("uses the reply when the endpoint confirms the transaction's network", async () => {
    const { fetch: f, methods } = endpoint(() => ({ passphrase: NETWORK, protocolVersion: 23 }));
    const r = await simulate(f);
    expect(methods.sort()).toEqual(["getNetwork", "simulateTransaction"]);
    expect(r.simulation?.status).toBe("ok");
    expect(received(r)).not.toEqual([]);
    expect(r.notChecked).not.toContain("NC-SIMULATION");
  });

  it.each<[string, () => unknown]>([
    ["another network", () => ({ passphrase: Networks.PUBLIC, protocolVersion: 23 })],
    ["no passphrase", () => ({ protocolVersion: 23 })],
    ["nothing readable", () => null],
  ])("drops the reply when the endpoint reports %s", async (_name, network) => {
    const r = await simulate(endpoint(network).fetch);
    expect(r.simulation).toEqual({ status: "error", reason: "network_unconfirmed" });
    expect(received(r)).toEqual([]);
    expect(r.notChecked).toContain("NC-SIMULATION");
    expect(r.notChecked).toContain(EFFECTS);
    expect(r.status).toBe("partial");
  });
});
