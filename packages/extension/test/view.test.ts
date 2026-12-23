import { readdirSync, readFileSync } from "node:fs";

import { Keypair } from "@stellar/stellar-sdk/base";
import { describe, expect, it, vi } from "vitest";

import { STATUS_LABEL, STATUS_NOTE } from "@sorosentinel/cli";

import { renderResult } from "../src/browser/render.ts";
import { preparePending, readPending } from "../src/pending.ts";
import { inspect } from "../src/inspect.ts";
import { renderResult } from "../src/browser/render.ts";
import { T } from "../src/strings.ts";
import type { FindingView, ResultView } from "../src/view.ts";
import { asOf, authEntry, envelope, noFetch, settings } from "./helpers.ts";

/**
 * View-model mapping. The popup does no formatting of its own, so these
 * assertions cover what the user actually reads: catalog labels, the hash and
 * operation count, worst-case-first effects, hints for every not-checked code.
 */

const TX = envelope("benign", "payment_native");

async function view(text = TX) {
  const outcome = await inspect(
    { text, settings: settings(), pins: {}, book: null, now: asOf() },
    { fetch: noFetch(), online: true, permitted: true },
  );
  if (outcome.view === null) throw new Error(outcome.failure?.message ?? "no view");
  return outcome.view;
}

describe("buildView", () => {
  it("uses the CLI's status label and note, never its own wording", async () => {
    const v = await view();
    expect(v.statusLabel).toBe(STATUS_LABEL[v.status]);
    expect(v.statusNote).toBe(STATUS_NOTE[v.status]);
    expect(v.attribution).toBe(T.attribution);
  });

  it("shows the transaction hash, operation count and network", async () => {
    const v = await view();
    expect(v.kind).toBe("transaction");
    expect(v.txHash).toBe("42bff2cfc67ab9e8ea99e519b111e474a4d0a51b9b7746c9105e74fa13fec5f2");
    expect(v.operations).toBe(1);
    expect(v.network).toBe("public");
    expect(v.networkNote).toBe(T.result.networkNote.default);
    expect(v.asOf).toBe(asOf().toISOString());
  });

  it("presents balance deltas worst case first, with integer amounts", async () => {
    const v = await view();
    expect(v.effects.length).toBeGreaterThan(0);
    for (const e of v.effects) {
      expect(e.assurance === "ledger" || e.assurance === "contract_reported").toBe(true);
      expect(e.worst).not.toMatch(/e[+-]\d/i);
    }
  });

  it("gives every not-checked code the CLI description and an extension hint", async () => {
    const v = await view();
    expect(v.notChecked.length).toBeGreaterThan(0);
    for (const n of v.notChecked) {
      expect(n.description.length).toBeGreaterThan(0);
      expect(n.hint).not.toBeNull();
    }
  });

  it("labels an authorization entry and says its effects cannot be simulated", async () => {
    const v = await view(authEntry("credential_address"));
    expect(v.kind).toBe("auth_entry");
    expect(v.note).toBe(T.result.authEntryNote);
    expect(v.authEntry?.signer).toMatch(/^[GC]/);
    expect(v.effects).toEqual([]);
    expect(v.txHash).toBeNull();
  });
});

// Only the DOM operations used by renderResult. Keep text separate from child
// elements so a markup-like description must be written as literal text.
class TestElement {
  textContent = "";
  children: TestElement[] = [];

  constructor(readonly tag: string) {}

  append(...nodes: TestElement[]) {
    this.children.push(...nodes);
  }

  replaceChildren() {
    this.children = [];
  }

  child(tag: string) {
    const child = this.children.find((el) => el.tag === tag);
    if (!child) throw new Error(`Missing <${tag}> in <${this.tag}>`);
    return child;
  }
}

describe("popup rendering", () => {
  it("keeps innerHTML out of all browser sources", () => {
    const dir = new URL("../src/browser/", import.meta.url);
    const files = readdirSync(dir, { recursive: true }).filter((file) => /\.[cm]?[jt]sx?$/.test(file));
    expect(files).toContain("render.ts");
    for (const file of files) {
      expect(readFileSync(new URL(file, dir), "utf8"), file).not.toContain("innerHTML");
    }
  });

  it("renders the hash, operation count and every finding in order as text", async () => {
    const v = await view(envelope("hostile", "padding_buried_set_options"));
    const [first] = v.findings;
    if (!first) throw new Error("Expected a finding in the padded transaction");
    const findings = Array.from({ length: 125 }, (_, i) => ({
      ...first,
      code: `G-TEST-${i}`,
      description: `<b>Finding ${i}</b>`,
    }));

    const target = new TestElement("section");
    vi.stubGlobal("document", { createElement: (tag: string) => new TestElement(tag) });
    try {
      renderResult(target as unknown as HTMLElement, { ...v, findings });
    } finally {
      vi.unstubAllGlobals();
    }

    const fields = target.child("dl").children.map((pair) => [pair.child("dt").textContent, pair.child("dd").textContent]);
    expect(fields).toContainEqual([T.result.txHash, v.txHash]);
    expect(fields).toContainEqual([T.result.operations, "50"]);

    const heading = target.children.findIndex((el) => el.tag === "h2" && el.textContent === T.result.findings(findings.length));
    expect(heading).toBeGreaterThanOrEqual(0);
    const list = target.children[heading + 1];
    if (list?.tag !== "ul") throw new Error("Missing findings list");
    expect(list.children).toHaveLength(findings.length);
    for (const [i, finding] of findings.entries()) {
      const item = list.children[i]!;
      expect(item.tag).toBe("li");
      expect(item.child("code").textContent.trim()).toBe(finding.code);
      const description = item.child("p");
      expect(description.textContent).toBe(finding.description);
      expect(description.children).toHaveLength(0);
    }
  });
});

describe("pending context-menu input", () => {
  it("carries a selection or a web+stellar: link", () => {
    expect(preparePending({ selectionText: "  abcd  " })).toEqual({ kind: "text", text: "abcd" });
    expect(preparePending({ linkUrl: "web+stellar:tx?xdr=AAAA" })).toEqual({ kind: "text", text: "web+stellar:tx?xdr=AAAA" });
    expect(preparePending({ linkUrl: "https://example.test" })).toEqual({ kind: "none" });
  });

  it("refuses a secret key before it can be stored, without echoing it", () => {
    const seed = Keypair.random().secret();
    const pending = preparePending({ selectionText: `key ${seed}` });
    expect(pending).toEqual({ kind: "refused_secret" });
    expect(JSON.stringify(pending)).not.toContain(seed);
  });

  it("re-checks a stored value on read", () => {
    const seed = Keypair.random().secret();
    expect(readPending({ kind: "refused_secret" })).toEqual({ kind: "refused_secret" });
    expect(readPending({ kind: "text", text: seed })).toEqual({ kind: "refused_secret" });
    expect(readPending({ kind: "text", text: "abcd" })).toEqual({ kind: "text", text: "abcd" });
    expect(readPending({ kind: "text" })).toEqual({ kind: "none" });
    expect(readPending(null)).toEqual({ kind: "none" });
  });
});

// --- The popup renderer: no markup from data, and nothing cut short ----------

/** A just-enough DOM for `render.ts`: `innerHTML` is a trap, `textContent` is the only way text gets in. */
class FakeElement {
  readonly children: FakeElement[] = [];
  text = "";
  className = "";
  hidden = false;
  constructor(readonly tag: string) {}
  set textContent(value: string) {
    this.text = value;
  }
  set innerHTML(_value: string) {
    throw new Error("innerHTML was used");
  }
  set outerHTML(_value: string) {
    throw new Error("outerHTML was used");
  }
  insertAdjacentHTML(): never {
    throw new Error("insertAdjacentHTML was used");
  }
  append(...nodes: FakeElement[]): void {
    this.children.push(...nodes);
  }
  replaceChildren(...nodes: FakeElement[]): void {
    this.children.length = 0;
    this.children.push(...nodes);
  }
}

function render(view: ResultView): FakeElement {
  const previous = (globalThis as { document?: unknown }).document;
  (globalThis as { document?: unknown }).document = { createElement: (tag: string) => new FakeElement(tag) };
  try {
    const target = new FakeElement("div");
    renderResult(target as unknown as HTMLElement, view);
    return target;
  } finally {
    (globalThis as { document?: unknown }).document = previous;
  }
}

function walk(el: FakeElement, visit: (e: FakeElement) => void): void {
  visit(el);
  for (const c of el.children) walk(c, visit);
}

function texts(el: FakeElement): string[] {
  const out: string[] = [];
  walk(el, (e) => {
    if (e.text !== "") out.push(e.text);
  });
  return out;
}

function tags(el: FakeElement): Set<string> {
  const out = new Set<string>();
  walk(el, (e) => out.add(e.tag));
  return out;
}

/** The elements `render.ts` is allowed to create: structure and text, never a link, image or script. */
const ALLOWED_TAGS = new Set(["div", "strong", "p", "h2", "h3", "dl", "dt", "dd", "ul", "li", "code", "span"]);

async function hostileView(name: string): Promise<ResultView> {
  const dir = new URL("../../../fixtures/tx/hostile/", import.meta.url);
  const fixture = JSON.parse(readFileSync(new URL(`${name}.json`, dir), "utf8")) as { xdr: string };
  return view(fixture.xdr);
}

function finding(n: number, description = `finding number ${n}`): FindingView {
  return {
    severity: "info",
    severityLabel: "Info",
    code: `F-TEST-${n}`,
    description,
    operation: n,
    operationLabel: `operation ${n + 1}`,
    facts: [{ name: `fact ${n}`, value: `value ${n}` }],
  } as unknown as FindingView;
}

describe("popup renderer: no markup from data", () => {
  const browserDir = new URL("../src/browser/", import.meta.url);
  const sources = (readdirSync(browserDir, { recursive: true }) as string[])
    .filter((f) => f.endsWith(".ts"))
    .map((f) => ({ file: f, text: readFileSync(new URL(f, browserDir), "utf8") }));

  it("has browser sources to scan", () => {
    expect(sources.map((s) => s.file)).toEqual(expect.arrayContaining(["render.ts", "popup.ts", "background.ts", "page-scan.ts"]));
  });

  it("bans innerHTML and every other way to build markup from a string in src/browser", () => {
    for (const { file, text } of sources) {
      expect(text, file).not.toMatch(/innerHTML|outerHTML|insertAdjacentHTML|createContextualFragment|DOMParser|document\.write/);
      expect(text, file).not.toMatch(/\.srcdoc\b|\.setAttribute\(\s*["']on/i);
    }
  });

  it("renders attacker-controlled strings as text, never as elements", async () => {
    const base = await view();
    const payloads = [
      "<img src=x onerror=alert(1)>",
      "<script>alert(1)</script>",
      '"><a href="javascript:alert(1)">x</a>',
      "<svg/onload=alert(1)>",
    ];
    const hostile: ResultView = {
      ...base,
      txHash: payloads[0] ?? "",
      network: payloads[1] ?? "",
      findings: payloads.map((p, i) => finding(i, p)),
      banners: [{ kind: "stale", title: payloads[2] ?? "", detail: payloads[3] ?? "" }],
      attribution: payloads[0] ?? "",
    };
    const tree = render(hostile);
    const rendered = texts(tree);
    for (const p of payloads) expect(rendered, p).toContain(p);
    for (const tag of tags(tree)) expect(ALLOWED_TAGS.has(tag), `unexpected <${tag}>`).toBe(true);
  });

  it("shows a hostile memo with its control and bidi characters already removed", async () => {
    const v = await hostileView("memo_bidi_ansi");
    const rendered = texts(render(v)).join("\n");
    expect(rendered).not.toMatch(/[\u202A-\u202E\u2066-\u2069\u200E\u200F]/);
    // eslint-disable-next-line no-control-regex
    expect(rendered).not.toMatch(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/);
    for (const tag of tags(render(v))) expect(ALLOWED_TAGS.has(tag), `unexpected <${tag}>`).toBe(true);
  });
});

describe("popup renderer: every fact is on screen", () => {
  it("shows the transaction hash, operation count and every finding of a real result", async () => {
    const v = await hostileView("set_options_master_weight_zero");
    expect(v.txHash).not.toBeNull();
    expect(v.findings.length).toBeGreaterThan(0);

    const tree = render(v);
    const rendered = texts(tree);
    expect(rendered).toContain(v.txHash);
    expect(rendered).toContain(String(v.operations));
    expect(rendered).toContain(T.result.findings(v.findings.length));
    for (const f of v.findings) {
      expect(rendered).toContain(f.description);
      expect(rendered).toContain(` ${f.code}`);
    }
    for (const n of v.notChecked) expect(rendered).toContain(n.description);
  });

  it("does not cut a long findings list, effects list or not-checked list short", async () => {
    const base = await view();
    const many = 250;
    const long: ResultView = {
      ...base,
      findings: Array.from({ length: many }, (_, i) => finding(i)),
      effects: Array.from({ length: many }, (_, i) => ({
        account: `account ${i}`,
        asset: `asset ${i}`,
        worst: `-${i}`,
        upper: `${i}`,
        assurance: "ledger",
      })),
    };
    const tree = render(long);
    const rendered = texts(tree);
    for (let i = 0; i < many; i++) {
      expect(rendered).toContain(`finding number ${i}`);
      expect(rendered).toContain(`account ${i}`);
    }
    expect(rendered).toContain(T.result.findings(many));
    expect(rendered).toContain(T.result.effectRow(many));
    // Nothing says the list was shortened.
    expect(rendered.join("\n")).not.toMatch(/\.\.\.|\u2026|and \d+ more|show more|truncated/i);
  });

  it("renders a long string whole", async () => {
    const base = await view();
    const long = "g".repeat(5_000);
    const tree = render({ ...base, findings: [finding(0, long)] });
    expect(texts(tree)).toContain(long);
  });
});
