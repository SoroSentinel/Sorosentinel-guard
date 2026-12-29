import { readFileSync } from "node:fs";

import { Keypair } from "@stellar/stellar-sdk/base";
import { describe, expect, it } from "vitest";

import { analyze, analyzeAsync, snapshotPayload } from "../src/index.ts";
import type { AnalysisResult, Snapshot } from "../src/index.ts";
import { parseBlocklistYaml, compileBlocklist, findBlockedTerms } from "../src/wording/blocklist.ts";
import type { AttributionDef, TemplateDef } from "../src/wording/registry.ts";
import { Registry } from "../src/wording/registry.ts";
import { Renderer } from "../src/wording/render.ts";
import type { SlotValue } from "../src/wording/slots.ts";
import { parseRfc3339, slotValue } from "../src/wording/slots.ts";

const TX = new URL("../../../fixtures/tx/", import.meta.url);
const SCHEMAS = new URL("../../../intel-schemas/", import.meta.url);
const URL_ = "https://rpc.example.test/";
const key = (b: number) => Keypair.fromRawEd25519Seed(new Uint8Array(32).fill(b));
const SNAPSHOT_KEY = key(7);
const MIN_TIME = 1_793_059_200;
const PUBLIC = "Public Global Stellar Network ; September 2015";

function load(name: string): { xdr: string; network_passphrase: string } {
  return JSON.parse(readFileSync(new URL(name, TX), "utf8")) as { xdr: string; network_passphrase: string };
}

function snapshot(network: "public" | "testnet" = "public"): Snapshot {
  const s: Snapshot = {
    format_version: 1,
    network,
    version: 1,
    generated_at: new Date(MIN_TIME * 1000).toISOString().replace(".000Z", "Z"),
    ruleset_version: "2026.10.1",
    key_id: "test-key-1",
    entries: [],
    signature: "",
  };
  s.signature = btoa(String.fromCharCode(...SNAPSHOT_KEY.sign(snapshotPayload(s))));
  return s;
}

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

describe("drips: simplex001", () => {
  it("#178 turns simulation timeout, HTTP 500 and RPC errors into partial results", async () => {
    const invoke = load("benign/invoke_contract.json");
    const cases: { fetch: typeof fetch; timeoutMs?: number }[] = [
      { fetch: (() => new Promise<Response>(() => undefined)) as unknown as typeof fetch, timeoutMs: 10 },
      { fetch: (async () => json({}, 500)) as unknown as typeof fetch },
      { fetch: (async () => json({ jsonrpc: "2.0", id: 1, error: { code: -32602, message: "bad" } })) as unknown as typeof fetch },
    ];
    for (const c of cases) {
      const r = await analyzeAsync(invoke.xdr, { networkPassphrase: invoke.network_passphrase, rpc: { url: URL_, fetch: c.fetch, ...(c.timeoutMs === undefined ? {} : { timeoutMs: c.timeoutMs }) } });
      expect(r.status).toBe("partial");
      expect(r.notChecked).toContain("NC-SIMULATION");
      expect(r.simulation?.status).not.toBe("ok");
    }
  });

  it("#193 emits AnalysisResult objects that satisfy the pinned schema for all four statuses", () => {
    const schema = JSON.parse(readFileSync(new URL("AnalysisResult.json", SCHEMAS), "utf8")) as { required?: string[]; properties?: { status?: { enum?: string[] } } };
    const required = schema.required ?? [];
    const statuses = schema.properties?.status?.enum ?? [];
    const memo = load("benign/memo_id.json");
    // One account and no other counterparty, so both can be checked completely.
    const setOpt = load("hostile/hashx_signer.json");
    const offer = load("benign/decode_only_manage_sell_offer.json");
    const results: AnalysisResult[] = [
      analyze("AAAA", { networkPassphrase: PUBLIC }),
      analyze(memo.xdr, { networkPassphrase: memo.network_passphrase }),
      analyze(setOpt.xdr, { networkPassphrase: setOpt.network_passphrase, asOf: new Date(MIN_TIME * 1000 + 60_000), snapshot: { data: snapshot(setOpt.network_passphrase.includes("Test") ? "testnet" : "public"), pinnedKeys: { "test-key-1": SNAPSHOT_KEY.rawPublicKey() } } }),
      analyze(offer.xdr, { networkPassphrase: offer.network_passphrase, asOf: new Date(MIN_TIME * 1000 + 60_000), snapshot: { data: snapshot(), pinnedKeys: { "test-key-1": SNAPSHOT_KEY.rawPublicKey() } } }),
    ];
    expect(new Set(results.map((r) => r.status))).toEqual(new Set(["unanalyzable", "partial", "findings_present", "no_issues_found"]));
    for (const r of results) {
      const wire = {
        status: r.status,
        network: r.network,
        operation_count: r.operationCount,
        effects: r.effects.map((e) => ({ account: e.account, asset: e.asset, delta_min: e.deltaMin.toString(), delta_max: e.deltaMax === null ? null : e.deltaMax.toString(), assurance: e.assurance })),
        findings: r.findings.map((f) => ({ code: f.code, severity: f.severity, operation_index: f.operationIndex, facts: f.facts, statement: f.statement })),
        not_checked: r.notChecked,
      };
      for (const field of required) expect(Object.hasOwn(wire, field), field).toBe(true);
      expect(statuses).toContain(wire.status);
      expect(wire.not_checked.length).toBeGreaterThan(0);
    }
  });

  it("#196 executes every pinned render vector and matches byte-for-byte", () => {
    const vectors = JSON.parse(readFileSync(new URL("render.json", SCHEMAS), "utf8")) as {
      config: { methodology_url: string; review_url: string };
      attributions: AttributionDef[];
      templates: TemplateDef[];
      cases: { name: string; request: { template_id: string; signal_level?: string; severity?: string; as_of: string; method: string; ruleset_version: string; slots: Record<string, { type: string; value: string }> }; expect: { text?: string; attribution?: string; facts?: Record<string, string>; error?: string } }[];
    };
    const registry = new Registry({ templates: vectors.templates, attributions: vectors.attributions, blocklist: parseBlocklistYaml(readFileSync(new URL("blocklist.yaml", SCHEMAS), "utf8")) });
    const created = Renderer.create(registry, { methodologyUrl: vectors.config.methodology_url, reviewUrl: vectors.config.review_url });
    expect(created.ok).toBe(true);
    if (!created.ok) return;
    const renderer = created.value;
    expect(vectors.cases.length).toBeGreaterThan(0);
    for (const c of vectors.cases) {
      let asOf = null;
      if (c.request.as_of !== "") asOf = parseRfc3339(c.request.as_of);
      const slots: Record<string, SlotValue> = {};
      let slotError: string | null = null;
      for (const [name, s] of Object.entries(c.request.slots)) {
        const v = slotValue(s.type as never, s.value);
        if (!v.ok) slotError = v.error.code;
        else slots[name] = v.value;
      }
      if (slotError !== null) {
        expect(c.expect.error, c.name).toBe(slotError);
        continue;
      }
      const got = renderer.render({
        templateId: c.request.template_id,
        ...(c.request.signal_level !== undefined ? { signalLevel: c.request.signal_level as never } : {}),
        ...(c.request.severity !== undefined ? { severity: c.request.severity as never } : {}),
        asOf,
        method: c.request.method,
        rulesetVersion: c.request.ruleset_version,
        slots,
      });
      if (c.expect.error !== undefined) {
        expect(got.ok, c.name).toBe(false);
        if (!got.ok) expect(got.error.code, c.name).toBe(c.expect.error);
      } else {
        expect(got.ok, c.name).toBe(true);
        if (got.ok && "statement" in got) {
          expect(got.statement.text, c.name).toBe(c.expect.text);
          expect(got.statement.attribution, c.name).toBe(c.expect.attribution);
          expect(got.statement.facts, c.name).toEqual(c.expect.facts);
        }
      }
    }
  });

  it("#198 keeps blocklist.ts in sync with the pinned blocklist.yaml", () => {
    const terms = parseBlocklistYaml(readFileSync(new URL("blocklist.yaml", SCHEMAS), "utf8"));
    const re = compileBlocklist(terms);
    expect(terms.length).toBeGreaterThan(0);
    for (const term of terms) expect(findBlockedTerms(re, term)).toContain(term);
  });
});
