// Runs checkBeforeSigning over transactions from this repository's fixtures.
// Needs no wallet, network or key. Prints codes only, never raw XDR.
//
//   node examples/signing-check/demo.mts
import { readFileSync } from "node:fs";

import { checkBeforeSigning, type SigningRules } from "../../packages/adapter-reference/src/signing-check.ts";

const rules: SigningRules = {
  networkPassphrase: "Test SDF Network ; September 2015",
  wallet: "GCFIRY65OQE7DFP5KLNS2PF2LVZMUZYJX4OZIEQ36N2IQANUB5XVYOJR",
  calls: { CADQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQP5KR: ["hello"] },
  maxFee: 1_000_000n,
  maxSeconds: 300,
};
const asOf = new Date(1_793_059_260_000); // one minute into the fixtures' time bounds

const SAMPLES = [
  ["the app's own contract call", "benign/invoke_contract"],
  ["a payment", "benign/payment_native"],
  ["closing the account", "benign/account_merge"],
  ["adding a signer", "benign/set_options_add_signer"],
  ["an account merge behind ten payments", "hostile/buried_account_merge"],
  ["a transaction that never expires", "hostile/no_time_bounds"],
  ["spending from another account", "hostile/op_source_other_account"],
  ["bytes that do not decode", "hostile/truncated_xdr"],
] as const;

for (const [name, file] of SAMPLES) {
  const path = new URL(`../../fixtures/tx/${file}.json`, import.meta.url);
  const { xdr } = JSON.parse(readFileSync(path, "utf8")) as { xdr: string };
  const check = checkBeforeSigning(xdr, rules, asOf);
  const outcome = check.matchesRules
    ? "matches the rules"
    : `refused: ${[...new Set(check.refusals.map((r) => (r.detail ? `${r.code} (${r.detail})` : r.code)))].join(", ")}`;
  console.log(`${name.padEnd(38)}${outcome}`);
}
