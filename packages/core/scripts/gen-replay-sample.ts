// Builds fixtures/replay/smoke-200.jsonl: the committed offline sample the
// replay-smoke CI job runs. Deterministic: it cycles the committed benign
// fixtures in sorted order, so the file changes only when a fixture does.
//
// The sample is synthetic — fixed test keys from gen-fixtures.ts — and is not
// a network capture. No real account, hash or envelope is in it.
// Run: node packages/core/scripts/gen-replay-sample.ts
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";

const TX = new URL("../../../fixtures/tx/benign/", import.meta.url);
const OUT = new URL("../../../fixtures/replay/smoke-200.jsonl", import.meta.url);
const COUNT = 200;

interface BenignFixture {
  xdr: string;
  network_passphrase: string;
}

function main(): void {
  const fixtures = readdirSync(TX)
    .filter((name) => name.endsWith(".json"))
    .sort()
    .map((name) => JSON.parse(readFileSync(new URL(name, TX), "utf8")) as BenignFixture)
    .filter((f) => typeof f.xdr === "string" && typeof f.network_passphrase === "string");
  if (fixtures.length === 0) {
    console.error("gen-replay-sample: no benign fixtures found");
    process.exitCode = 1;
    return;
  }
  const lines = Array.from({ length: COUNT }, (_, i) => {
    const f = fixtures[i % fixtures.length] as BenignFixture;
    return JSON.stringify({ envelope_xdr: f.xdr, network_passphrase: f.network_passphrase });
  });
  mkdirSync(new URL(".", OUT), { recursive: true });
  writeFileSync(OUT, `${lines.join("\n")}\n`);
  console.log(`replay sample: ${lines.length} transactions from ${fixtures.length} benign fixtures`);
}

if (import.meta.url === `file://${process.argv[1]}`) main();
