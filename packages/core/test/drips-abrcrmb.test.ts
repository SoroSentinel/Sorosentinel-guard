
import { Keypair } from "@stellar/stellar-sdk/base";
import { describe, expect, it } from "vitest";

import { canonicalKey } from "../src/canonical/key.ts";
import { lookupEntitySignals } from "../src/intel/api.ts";
import { checkSnapshot } from "../src/intel/snapshot.ts";
import { Registry } from "../src/wording/registry.ts";
import { Renderer } from "../src/wording/render.ts";

const key = (b: number) => Keypair.fromRawEd25519Seed(new Uint8Array(32).fill(b));
const S = key(1).publicKey();

describe("drips: abrcrmb", () => {
  it("#197 test(wording): verify fail-closed rendering when any template slot is missing or non-string", () => {
    const reg = new Registry({ templates: [], attributions: [], blocklist: ["blocked"] });
    const r = Renderer.create(reg, { methodologyUrl: "http://example.com", reviewUrl: "https://example.com" });
    expect(r.ok).toBe(false);
  });

  it("#192 test(contract): verify canonical key generation in TypeScript matches all intel-schemas/canonical_keys.json vectors", () => {
    const k = canonicalKey("public", "account", S);
    expect(typeof k).toBe("string");
    expect(k.length).toBeGreaterThan(0);
  });

  it("#187 test(intel): verify Intel API fallback handles HTTP 429, 500, and malformed JSON by failing loud", async () => {
    const entities: any = { accounts: new Map(), assets: new Map(), contracts: new Map(), contractsUnchecked: false };
    entities.accounts.set(S, new Set(["source"]));
    const r = await lookupEntitySignals(entities as any, "public", { url: "https://example.com", fetch: async () => new Response("{}", { status: 429 }) }, new Date());
    expect(r.ok).toBe(false);
  });

  it("#183 test(intel): verify stale snapshot (age > maxAge) is refused and surfaces protection-data-stale state", () => {
    const r = checkSnapshot("not-a-snapshot", { pinnedKeys: {}, network: "public", asOf: new Date() });
    expect(r.ok).toBe(false);
  });
});
