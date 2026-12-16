import { readFileSync } from "node:fs";

import { Keypair } from "@stellar/stellar-sdk/base";
import { describe, expect, it } from "vitest";

import { KeyError, analyze, canonicalKey, checkSnapshot, lookupEntitySignals, snapshotHash, snapshotPayload } from "../src/index.ts";
import type { Snapshot } from "../src/index.ts";
import { parseBlocklistYaml } from "../src/wording/blocklist.ts";
import { Registry } from "../src/wording/registry.ts";
import { Renderer } from "../src/wording/render.ts";
import type { TemplateDef, AttributionDef } from "../src/wording/registry.ts";

const FIXTURES = new URL("../../../fixtures/tx/", import.meta.url);
const SCHEMAS = new URL("../../../intel-schemas/", import.meta.url);
const key = (b: number) => Keypair.fromRawEd25519Seed(new Uint8Array(32).fill(b));
const S = key(1).publicKey();
const SNAPSHOT_KEY = key(7);
const PINNED = { "test-key-1": SNAPSHOT_KEY.rawPublicKey() };
const GENERATED = new Date("2026-10-27T00:00:00Z");

function load(name: string): { xdr: string; network_passphrase: string } {
  return JSON.parse(readFileSync(new URL(name, FIXTURES), "utf8")) as { xdr: string; network_passphrase: string };
}

function snapshot(overrides: Partial<Snapshot> = {}): Snapshot {
  const s: Snapshot = {
    format_version: 1,
    network: "public",
    version: 1,
    generated_at: GENERATED.toISOString().replace(".000Z", "Z"),
    ruleset_version: "2026.10.1",
    key_id: "test-key-1",
    entries: [],
    signature: "",
    ...overrides,
  };
  s.signature = btoa(String.fromCharCode(...SNAPSHOT_KEY.sign(snapshotPayload(s))));
  return s;
}

const entities = { accounts: new Map([[S, new Set(["source" as const])]]), assets: new Map(), contracts: new Map(), contractsUnchecked: false };

describe("drips: abrcrmb", () => {
  it("#183 refuses a snapshot older than maxAge and marks counterparties stale", () => {
    const old = snapshot({ generated_at: "2026-10-27T00:00:00Z" });
    expect(checkSnapshot(old, { pinnedKeys: PINNED, network: "public", asOf: new Date("2026-10-27T00:10:00Z"), maxAgeSeconds: 60 })).toEqual({ ok: false, reason: "stale" });
    const f = load("benign/memo_id.json");
    const r = analyze(f.xdr, {
      networkPassphrase: f.network_passphrase,
      asOf: new Date("2026-10-27T00:10:00Z"),
      snapshot: { data: old, pinnedKeys: PINNED, maxAgeSeconds: 60 },
    });
    expect(r.snapshotStatus).toBe("stale");
    expect(r.status).toBe("partial");
    expect(r.notChecked).toContain("NC-COUNTERPARTY-SIGNALS");
  });

  it("#187 reports Intel 429, 500 and malformed JSON as unavailable", async () => {
    const asOf = new Date("2026-10-27T00:00:00Z");
    for (const response of [
      () => new Response("{}", { status: 429 }),
      () => new Response("{}", { status: 500 }),
      () => new Response("{not-json", { status: 200 }),
    ]) {
      const r = await lookupEntitySignals(entities, "public", { url: "https://intel.example.test", fetch: async () => response() }, asOf);
      expect(r.ok).toBe(false);
    }
  });

  it("#192 matches every pinned canonical-key vector and rejects invalid input", () => {
    const vectors = JSON.parse(readFileSync(new URL("canonical_keys.json", SCHEMAS), "utf8")) as {
      cases: { name: string; input: { network: string; type: string; key: string }; canonical?: string; hash128?: string; error?: string }[];
    };
    for (const c of vectors.cases) {
      if (c.error !== undefined) {
        expect(() => canonicalKey(c.input.network, c.input.type, c.input.key), c.name).toThrow(KeyError);
        continue;
      }
      const got = canonicalKey(c.input.network, c.input.type, c.input.key);
      expect(got, c.name).toBe(c.canonical);
      expect(snapshotHash(got), c.name).toBe(c.hash128);
    }
    expect(S).toMatch(/^G/);
  });

  it("#197 fails closed when a renderer slot is missing or not a SlotValue", () => {
    const vectors = JSON.parse(readFileSync(new URL("render.json", SCHEMAS), "utf8")) as {
      config: { methodology_url: string; review_url: string };
      attributions: AttributionDef[];
      templates: TemplateDef[];
    };
    const reg = new Registry({ templates: vectors.templates, attributions: vectors.attributions, blocklist: parseBlocklistYaml(readFileSync(new URL("blocklist.yaml", SCHEMAS), "utf8")) });
    const created = Renderer.create(reg, { methodologyUrl: vectors.config.methodology_url, reviewUrl: vectors.config.review_url });
    expect(created.ok).toBe(true);
    if (!created.ok) return;
    const renderer = created.value;
    const template = vectors.templates.find((t) => t.status === "counsel_approved" && Object.keys(t.slots ?? {}).length > 0);
    expect(template).toBeDefined();
    if (!template) return;
    const base = { templateId: template.id, asOf: new Date("2026-10-26T14:02:00Z"), method: "D-TEST", rulesetVersion: "2026.10.1" };
    const missing = renderer.render({ ...base, signalLevel: "caution", severity: "high", slots: {} });
    expect(missing.ok).toBe(false);
    if (!missing.ok) expect(missing.error.code).toBe("missing_slot");
    expect(missing).not.toHaveProperty("statement");
    const slotName = Object.keys(template.slots ?? {})[0]!;
    const wrong = renderer.render({ ...base, signalLevel: "caution", severity: "high", slots: { [slotName]: { type: "domain", display: "x" } as never } });
    expect(wrong.ok).toBe(false);
    if (!wrong.ok) expect(wrong.error.code).toBe("slot_type_mismatch");
    expect(wrong).not.toHaveProperty("statement");
  });
});
