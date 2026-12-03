import { T } from "../strings.ts";
import type { BannerView, ResultView } from "../view.ts";

/**
 * Renders a result or failure view into the DOM. Shared by the extension popup
 * and the web playground so both show exactly the same thing. Every value is
 * written with `textContent`: nothing here builds markup from data, so an
 * address, memo or label can never become HTML or a link.
 */

export function clear(el: HTMLElement): void {
  el.replaceChildren();
}

export function node<K extends keyof HTMLElementTagNameMap>(tag: K, text?: string, className?: string): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  if (text !== undefined) el.textContent = text;
  if (className !== undefined) el.className = className;
  return el;
}

/** A labelled value line; both sides are already sanitized by the view model. */
function pair(label: string, value: string): HTMLElement {
  const wrap = node("div", undefined, "pair");
  wrap.append(node("dt", label), node("dd", value));
  return wrap;
}

export function renderFailure(target: HTMLElement, view: { title: string; message: string; note: string | null; attribution: string }): void {
  clear(target);
  target.hidden = false;
  const banner = node("div", undefined, "banner");
  banner.append(node("strong", view.title), node("p", view.message));
  if (view.note !== null) banner.append(node("p", view.note));
  target.append(banner, node("p", view.attribution, "attribution"));
}

function bannerView(b: BannerView): HTMLElement {
  const el = node("div", undefined, "banner");
  el.append(node("strong", b.title), node("p", b.detail));
  return el;
}

export function renderResult(target: HTMLElement, view: ResultView): void {
  clear(target);
  target.hidden = false;
  for (const b of view.banners) target.append(bannerView(b));

  target.append(node("h2", T.result.heading));
  const fields = node("dl", undefined, "fields");
  fields.append(pair(T.result.status, `${view.statusLabel} - ${view.statusNote}`));
  if (view.reason !== null) fields.append(pair(T.result.reason, view.reason));
  if (view.txHash !== null) fields.append(pair(T.result.txHash, view.txHash));
  fields.append(pair(T.result.network, view.networkNote === null ? view.network : `${view.network} (${view.networkNote})`));
  if (view.kind === "transaction") fields.append(pair(T.result.operations, String(view.operations)));
  fields.append(pair(T.result.asOf, view.asOf));
  fields.append(pair(T.result.snapshot, view.snapshotLabel));
  target.append(fields);

  if (view.sep7 !== null) {
    target.append(node("h2", T.result.sep7));
    const sep7 = node("dl", undefined, "fields");
    if (view.sep7.originDomain !== null) sep7.append(pair(T.result.originDomain, view.sep7.originDomain));
    sep7.append(pair(T.result.signature, view.sep7.signature));
    if (view.sep7.callback !== null) sep7.append(pair(T.result.callback, view.sep7.callback));
    if (view.sep7.pubkey !== null) sep7.append(pair(T.result.pubkey, view.sep7.pubkey));
    if (view.sep7.message !== null) sep7.append(pair(T.result.message, view.sep7.message));
    target.append(sep7);
  }

  target.append(node("h2", T.result.findings(view.findings.length)));
  if (view.findings.length === 0) {
    target.append(node("p", T.result.noFindings, "note"));
  } else {
    const list = node("ul");
    for (const f of view.findings) {
      const li = node("li");
      li.append(node("strong", f.severityLabel), node("code", ` ${f.code}`));
      if (f.operationLabel !== null) li.append(node("span", ` (${f.operationLabel})`));
      li.append(node("p", f.description));
      if (f.facts.length > 0) li.append(factsList(f.facts));
      list.append(li);
    }
    target.append(list);
  }

  if (view.effects.length > 0) {
    target.append(node("h2", T.result.effectRow(view.effects.length)));
    const list = node("ul");
    for (const e of view.effects) {
      const li = node("li");
      li.append(node("strong", e.worst));
      li.append(node("span", ` - ${T.result.upperBound}: ${e.upper}`));
      li.append(node("p", e.account, "mono"));
      li.append(node("p", `${e.asset} (${e.assurance})`, "note"));
      list.append(li);
    }
    target.append(list);
  }

  if (view.accountChanges.length > 0) {
    target.append(node("h2", T.result.accountChanges(view.accountChanges.length)));
    for (const c of view.accountChanges) {
      target.append(node("h3", `${c.kind} (${c.operationLabel})`));
      target.append(node("p", c.account, "mono"));
      target.append(factsList(c.fields));
    }
  }

  if (view.book !== null) {
    target.append(node("h2", T.result.book(view.book.entries, view.book.lookalikes)));
    if (view.book.lines.length === 0) {
      target.append(node("p", T.result.bookNone, "note"));
    } else {
      const list = node("ul");
      for (const m of view.book.lines) {
        const li = node("li");
        li.append(node("strong", m.statusLabel));
        if (m.label !== null) li.append(node("span", ` ${m.label}`));
        li.append(node("p", m.address, "mono"));
        if (m.matchNote !== null) li.append(node("p", m.matchNote, "note"));
        list.append(li);
      }
      target.append(list);
    }
  } else if (view.bookEmpty) {
    target.append(node("p", T.result.bookNone, "note"));
  } else if (view.bookUnavailable) {
    target.append(node("p", T.result.bookUnavailable, "note"));
  }

  if (view.authEntry !== null) {
    const a = view.authEntry;
    target.append(node("h2", T.result.authEntryNote));
    const fields2 = node("dl", undefined, "fields");
    if (a.credential !== null) fields2.append(pair(T.result.credential, a.credential));
    if (a.signer !== null) fields2.append(pair(T.result.signer, a.signer));
    if (a.nonce !== null) fields2.append(pair(T.result.nonce, a.nonce));
    if (a.expires !== null) fields2.append(pair(T.result.expires, a.expires));
    fields2.append(pair(T.result.delegates, a.delegates), pair(T.result.callTree, a.callTree));
    target.append(fields2);
    if (a.contracts.length > 0) {
      target.append(node("h3", T.result.contracts(a.contracts.length)));
      const list = node("ul");
      for (const c of a.contracts) list.append(node("li", c, "mono"));
      target.append(list);
    }
  }

  target.append(node("h2", T.result.notChecked(view.notChecked.length)));
  if (view.notChecked.length === 0) {
    target.append(node("p", T.result.none, "note"));
  } else {
    const list = node("ul");
    for (const n of view.notChecked) {
      const li = node("li");
      li.append(node("code", n.code), node("p", n.description));
      if (n.hint !== null) li.append(node("p", n.hint, "note"));
      list.append(li);
    }
    target.append(list);
  }

  if (view.note !== null) target.append(node("p", view.note, "note"));
  target.append(node("p", view.attribution, "attribution"));
}

function factsList(facts: readonly { readonly name: string; readonly value: string }[]): HTMLElement {
  const dl = node("dl", undefined, "facts");
  for (const f of facts) dl.append(node("dt", f.name), node("dd", f.value));
  return dl;
}
