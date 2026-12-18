import { Networks } from "@stellar/stellar-sdk/base";

export type NetworkSource = "flag" | "input" | "env" | "default";

const BY_NAME: Readonly<Record<string, string>> = {
  public: Networks.PUBLIC,
  mainnet: Networks.PUBLIC,
  pubnet: Networks.PUBLIC,
  testnet: Networks.TESTNET,
  futurenet: Networks.FUTURENET,
  standalone: Networks.STANDALONE,
  local: Networks.STANDALONE,
};

const NAMES: ReadonlyArray<readonly [string, string]> = [
  [Networks.PUBLIC, "public"],
  [Networks.TESTNET, "testnet"],
  [Networks.FUTURENET, "futurenet"],
  [Networks.STANDALONE, "standalone"],
  [Networks.SANDBOX, "sandbox"],
];

/** Short name for a passphrase, or "custom network". */
export function networkName(passphrase: string): string {
  return NAMES.find(([p]) => p === passphrase)?.[1] ?? "custom network";
}

/** A name like `testnet`, or a literal passphrase (anything with a space or ";"). Null when neither. */
export function passphraseFor(value: string): string | null {
  const trimmed = value.trim();
  if (trimmed === "") return null;
  const byName = BY_NAME[trimmed.toLowerCase()];
  if (byName !== undefined) return byName;
  return /[\s;]/.test(trimmed) ? trimmed : null;
}

export type ResolvedNetwork =
  | { ok: true; passphrase: string; source: NetworkSource }
  | { ok: false; error: "unknown_name"; value: string }
  | { ok: false; error: "conflict"; flag: string; input: string };

/**
 * Precedence: the flag, then a passphrase carried by the input itself (SEP-7,
 * JSON), then the environment, then public. A flag that disagrees with the
 * input is an error: the user must be sure which network they sign for.
 */
export function resolveNetwork(flag: string | undefined, fromInput: string | null, env: string | undefined): ResolvedNetwork {
  if (flag !== undefined) {
    const p = passphraseFor(flag);
    if (p === null) return { ok: false, error: "unknown_name", value: flag };
    if (fromInput !== null && fromInput !== p) return { ok: false, error: "conflict", flag: networkName(p), input: networkName(fromInput) };
    return { ok: true, passphrase: p, source: "flag" };
  }
  if (fromInput !== null) return { ok: true, passphrase: fromInput, source: "input" };
  if (env !== undefined && env.trim() !== "") {
    const p = passphraseFor(env);
    if (p === null) return { ok: false, error: "unknown_name", value: env };
    return { ok: true, passphrase: p, source: "env" };
  }
  return { ok: true, passphrase: Networks.PUBLIC, source: "default" };
}
