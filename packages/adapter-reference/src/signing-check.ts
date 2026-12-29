import { Address, scValToBigInt, type xdr } from "@stellar/stellar-sdk/base";

import { MAX_INVOCATION_DEPTH, MAX_INVOCATION_NODES, analyze, decodeForAnalysis, sanitizeUntrusted } from "@sorosentinel/guard-core";

/**
 * What one app lets itself sign. Keep it in the app's own code or settings:
 * rules that arrive with the transaction protect nothing.
 */
export interface SigningRules {
  networkPassphrase: string;
  /** The user's `G…` wallet, the only account the transaction may act for. */
  wallet: string;
  /** Contracts the app calls, and the functions it uses on each. */
  calls: Readonly<Record<string, readonly string[]>>;
  /** Tokens (by contract) a listed call may move out of the wallet: the most in total, in the token's smallest unit, and who may receive it. */
  transfers?: Readonly<Record<string, { max: bigint; to: readonly string[] }>>;
  /** Assets the wallet may open a trustline to, as `CODE:ISSUER`. */
  trustlines?: readonly string[];
  /** The most the network may charge, in stroops. */
  maxFee: bigint;
  /** The longest a signature may stay usable, in seconds. */
  maxSeconds: number;
}

export type RefusalCode =
  | "unreadable"
  | "guard_finding"
  | "fee_bump"
  | "other_account"
  | "other_signer"
  | "fee_too_high"
  | "time_limit"
  | "operation_not_listed"
  | "trustline_not_listed"
  | "call_not_listed"
  | "too_many_calls"
  | "transfer_unreadable"
  | "recipient_not_listed"
  | "amount_too_high";

/** For the app's logs, never for users. `detail` holds a contract and function, a finding code or an operation type. */
export interface Refusal {
  code: RefusalCode;
  detail?: string;
}

/**
 * A match says the transaction does only what the rules list. It says nothing
 * about how the listed contracts behave.
 */
export type SigningCheck =
  /** Sign this hash, never one that arrived with the transaction: it is computed from the bytes that were checked. */
  | { matchesRules: true; hashToSign: string }
  | { matchesRules: false; refusals: Refusal[] };

/**
 * Checks a transaction against the app's own rules before the app asks a wallet
 * provider to sign its raw hash. Anything not listed is refused, and so is
 * anything that cannot be read. Never throws, makes no network call, needs no
 * key and does not read the clock: the caller passes `asOf`.
 */
export function checkBeforeSigning(envelopeBase64: string, rules: SigningRules, asOf: Date): SigningCheck {
  try {
    return check(envelopeBase64, rules, asOf);
  } catch {
    return { matchesRules: false, refusals: [{ code: "unreadable" }] };
  }
}

function check(envelopeBase64: string, rules: SigningRules, asOf: Date): SigningCheck {
  const decoded = decodeForAnalysis(envelopeBase64, rules.networkPassphrase);
  if (!decoded.ok) return { matchesRules: false, refusals: [{ code: "unreadable", detail: decoded.reason }] };
  const { tx, operations } = decoded.input;
  const refusals: Refusal[] = [];
  const refuse = (code: RefusalCode, detail?: string) => void refusals.push(detail === undefined ? { code } : { code, detail });

  const analysis = analyze(envelopeBase64, { networkPassphrase: rules.networkPassphrase, asOf });
  for (const f of analysis.findings) refuse("guard_finding", f.code);

  // Whoever pays the fee signs a fee bump; the user signs the transaction inside it.
  if (tx.envelope === "fee_bump") refuse("fee_bump");
  if ([tx.source, ...tx.operations.map((op) => op.source)].some((s) => s.account !== rules.wallet)) refuse("other_account");
  if (!(BigInt(tx.fee) <= rules.maxFee)) refuse("fee_too_high");
  const secondsLeft = Number(tx.timeBounds?.max ?? 0) - asOf.getTime() / 1000;
  // Written so that an invalid date (NaN) is refused too.
  if (!(secondsLeft > 0 && secondsLeft <= rules.maxSeconds)) refuse("time_limit");

  for (const [index, op] of operations.entries()) {
    switch (op.body.type) {
      case "invokeHostFunction":
        checkInvocation(op.body.invokeHostFunctionOp, rules, refuse);
        break;
      case "changeTrust": {
        const line = analysis.accountEffects.find((e) => e.kind === "trustline" && e.operationIndex === index);
        if (line?.kind !== "trustline" || !rules.trustlines?.includes(line.asset)) refuse("trustline_not_listed");
        break;
      }
      default:
        refuse("operation_not_listed", op.body.type);
    }
  }
  if (operations.length === 0) refuse("operation_not_listed");

  return refusals.length === 0 ? { matchesRules: true, hashToSign: tx.txHash } : { matchesRules: false, refusals };
}

type Refuse = (code: RefusalCode, detail?: string) => void;

function checkInvocation(op: xdr.InvokeHostFunctionOp, rules: SigningRules, refuse: Refuse): void {
  if (op.hostFunction.type !== "hostFunctionTypeInvokeContract") return refuse("call_not_listed", op.hostFunction.type);
  // The call itself and its permissions name the same transfer, so each is totalled on its own.
  const called = new Map<string, bigint>();
  checkCall(op.hostFunction.invokeContract, rules, called, refuse);

  // A signature covers every nested call listed here, not only the one above.
  const authorized = new Map<string, bigint>();
  let nodes = 0;
  const walk = (node: xdr.SorobanAuthorizedInvocation, depth: number): boolean => {
    if (depth > MAX_INVOCATION_DEPTH || ++nodes > MAX_INVOCATION_NODES) return false;
    if (node.function.type === "sorobanAuthorizedFunctionTypeContractFn") checkCall(node.function.contractFn, rules, authorized, refuse);
    else refuse("call_not_listed", node.function.type);
    return node.subInvocations.every((sub) => walk(sub, depth + 1));
  };
  for (const entry of op.auth) {
    if (entry.credentials.type !== "sorobanCredentialsSourceAccount") refuse("other_signer", entry.credentials.type);
    if (!walk(entry.rootInvocation, 1)) return refuse("too_many_calls");
  }

  for (const [token, { max }] of Object.entries(rules.transfers ?? {})) {
    if (!((called.get(token) ?? 0n) <= max && (authorized.get(token) ?? 0n) <= max)) refuse("amount_too_high", token);
  }
}

function checkCall(call: xdr.InvokeContractArgs, rules: SigningRules, moved: Map<string, bigint>, refuse: Refuse): void {
  const contract = Address.fromScAddress(call.contractAddress).toString();
  const fn = call.functionName.toString();
  const transfer = fn === "transfer" ? rules.transfers?.[contract] : undefined;
  if (!transfer) {
    if (!rules.calls[contract]?.includes(fn)) refuse("call_not_listed", `${contract}.${sanitizeUntrusted(fn)}`);
    return;
  }
  const [from, to, amount, ...rest] = call.args;
  if (from?.type !== "scvAddress" || to?.type !== "scvAddress" || amount?.type !== "scvI128" || rest.length > 0) {
    return refuse("transfer_unreadable", contract);
  }
  const value = scValToBigInt(amount);
  if (value < 0n) return refuse("transfer_unreadable", contract);
  if (Address.fromScVal(from).toString() !== rules.wallet) refuse("other_account");
  if (!transfer.to.includes(Address.fromScVal(to).toString())) refuse("recipient_not_listed", contract);
  moved.set(contract, (moved.get(contract) ?? 0n) + value);
}
