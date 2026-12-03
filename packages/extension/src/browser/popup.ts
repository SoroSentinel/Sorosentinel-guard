import { parseBookText, type ParsedBook } from "../book.ts";
import {
  BOOK_KEY,
  NETWORKS,
  SETTINGS_KEY,
  checkIntelUrl,
  normalizeSettings,
  parsePinsText,
  validateSettings,
  type NetworkChoice,
  type Settings,
} from "../config.ts";
import { failureView, inspect } from "../inspect.ts";
import { PENDING_KEY, readPending } from "../pending.ts";
import { T } from "../strings.ts";
import type { BannerView, ResultView } from "../view.ts";
import { scanActiveTab } from "./page-scan.ts";

/**
 * The popup is deliberately thin: it reads storage, calls the pure modules and
 * writes the returned text into the DOM with `textContent`. Nothing here builds
 * markup from data, so an address, memo or label from the page, the book or a
 * snapshot can never become HTML or a link.
 */

interface ElementIds {
  appName: HTMLElement;
  tagline: HTMLElement;
  intro: HTMLElement;
  inputLabel: HTMLLabelElement;
  input: HTMLTextAreaElement;
  pendingNote: HTMLElement;
  networkLabel: HTMLLabelElement;
  network: HTMLSelectElement;
  networkHelp: HTMLElement;
  check: HTMLButtonElement;
  scan: HTMLButtonElement;
  scanHelp: HTMLElement;
  scanBox: HTMLElement;
  scanTitle: HTMLElement;
  scanNote: HTMLElement;
  scanList: HTMLUListElement;
  result: HTMLElement;
  bookHeading: HTMLElement;
  bookHelp: HTMLElement;
  book: HTMLTextAreaElement;
  bookSave: HTMLButtonElement;
  bookNote: HTMLElement;
  settingsHeading: HTMLElement;
  urlLabel: HTMLLabelElement;
  url: HTMLInputElement;
  urlHelp: HTMLElement;
  fetchLabel: HTMLLabelElement;
  fetch: HTMLInputElement;
  fetchText: HTMLElement;
  fetchHelp: HTMLElement;
  pinsLabel: HTMLLabelElement;
  pins: HTMLTextAreaElement;
  pinsHelp: HTMLElement;
  pasteLabel: HTMLLabelElement;
  paste: HTMLTextAreaElement;
  pasteHelp: HTMLElement;
  saveSettings: HTMLButtonElement;
  allow: HTMLButtonElement;
  allowHelp: HTMLElement;
  settingsNote: HTMLElement;
  tabs: { check: HTMLButtonElement; book: HTMLButtonElement; settings: HTMLButtonElement };
  panels: { check: HTMLElement; book: HTMLElement; settings: HTMLElement };
}

function byId<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (el === null) throw new Error(`missing #${id}`);
  return el as T;
}

const ui: ElementIds = {
  appName: byId("app-name"),
  tagline: byId("tagline"),
  intro: byId("intro"),
  inputLabel: byId("input-label"),
  input: byId("input"),
  pendingNote: byId("pending-note"),
  networkLabel: byId("network-label"),
  network: byId("network"),
  networkHelp: byId("network-help"),
  check: byId("check"),
  scan: byId("scan"),
  scanHelp: byId("scan-help"),
  scanBox: byId("scan-box"),
  scanTitle: byId("scan-title"),
  scanNote: byId("scan-note"),
  scanList: byId("scan-list"),
  result: byId("result"),
  bookHeading: byId("book-heading"),
  bookHelp: byId("book-help"),
  book: byId("book"),
  bookSave: byId("book-save"),
  bookNote: byId("book-note"),
  settingsHeading: byId("settings-heading"),
  urlLabel: byId("url-label"),
  url: byId("url"),
  urlHelp: byId("url-help"),
  fetchLabel: byId("fetch-label"),
  fetch: byId("fetch"),
  fetchText: byId("fetch-text"),
  fetchHelp: byId("fetch-help"),
  pinsLabel: byId("pins-label"),
  pins: byId("pins"),
  pinsHelp: byId("pins-help"),
  pasteLabel: byId("paste-label"),
  paste: byId("paste"),
  pasteHelp: byId("paste-help"),
  saveSettings: byId("save-settings"),
  allow: byId("allow"),
  allowHelp: byId("allow-help"),
  settingsNote: byId("settings-note"),
  tabs: { check: byId("tab-check"), book: byId("tab-book"), settings: byId("tab-settings") },
  panels: { check: byId("panel-check"), book: byId("panel-book"), settings: byId("panel-settings") },
};

let settings: Settings = normalizeSettings(null);
let book: ParsedBook = { ok: true, entries: [], duplicates: 0 };
let bookText = "";

function applyStaticText(): void {
  ui.appName.textContent = T.appName;
  ui.tagline.textContent = T.tagline;
  ui.intro.textContent = T.intro;
  ui.tabs.check.textContent = T.tabs.check;
  ui.tabs.book.textContent = T.tabs.book;
  ui.tabs.settings.textContent = T.tabs.settings;
  ui.inputLabel.textContent = T.check.inputLabel;
  ui.input.placeholder = T.check.inputPlaceholder;
  ui.networkLabel.textContent = T.check.networkLabel;
  ui.networkHelp.textContent = T.check.networkHelp;
  ui.check.textContent = T.check.submit;
  ui.scan.textContent = T.check.scanPage;
  ui.scanHelp.textContent = T.check.scanPageHelp;
  ui.bookHeading.textContent = T.book.heading;
  ui.bookHelp.textContent = T.book.help;
  ui.book.placeholder = T.book.placeholder;
  ui.bookSave.textContent = T.book.save;
  ui.settingsHeading.textContent = T.settings.heading;
  ui.urlLabel.textContent = T.settings.intelUrl;
  ui.urlHelp.textContent = T.settings.intelUrlHelp;
  ui.fetchLabel.htmlFor = "fetch";
  ui.fetchText.textContent = T.settings.fetchToggle;
  ui.fetchHelp.textContent = T.settings.fetchToggleHelp;
  ui.pinsLabel.textContent = T.settings.pins;
  ui.pinsHelp.textContent = T.settings.pinsHelp;
  ui.pasteLabel.textContent = T.settings.paste;
  ui.pasteHelp.textContent = T.settings.pasteHelp;
  ui.saveSettings.textContent = T.settings.save;
  ui.allow.textContent = T.settings.allow;
  ui.allowHelp.textContent = T.settings.allowHelp;
  for (const choice of NETWORKS) {
    const option = document.createElement("option");
    option.value = choice;
    option.textContent = T.check.networkOptions[choice];
    ui.network.append(option);
  }
}

function wireTabs(): void {
  const select = (which: "check" | "book" | "settings"): void => {
    for (const name of ["check", "book", "settings"] as const) {
      ui.tabs[name].setAttribute("aria-selected", String(name === which));
      ui.panels[name].hidden = name !== which;
    }
  };
  ui.tabs.check.addEventListener("click", () => select("check"));
  ui.tabs.book.addEventListener("click", () => select("book"));
  ui.tabs.settings.addEventListener("click", () => select("settings"));
}

async function loadStored(): Promise<void> {
  let stored: Record<string, unknown>;
  try {
    stored = await chrome.storage.local.get([SETTINGS_KEY, BOOK_KEY]);
  } catch {
    showNote(ui.pendingNote, T.error.storage);
    return;
  }
  settings = normalizeSettings(stored[SETTINGS_KEY]);
  fillSettingsForm();
  ui.network.value = settings.network;
  const rawBook = stored[BOOK_KEY];
  if (typeof rawBook === "string") {
    bookText = rawBook;
    book = parseBookText(bookText);
    ui.book.value = bookText;
  }
}

async function loadPending(): Promise<void> {
  try {
    const stored = await chrome.storage.session.get(PENDING_KEY);
    const pending = readPending(stored[PENDING_KEY]);
    if (pending.kind === "text") {
      ui.input.value = pending.text;
      showNote(ui.pendingNote, T.check.pendingFromMenu);
    } else if (pending.kind === "refused_secret") {
      showNote(ui.pendingNote, T.check.pendingSecret);
    }
    await chrome.storage.session.remove(PENDING_KEY);
    await chrome.action.setBadgeText({ text: "" });
  } catch {
    // The popup still works without the context-menu hand-off.
  }
}

function fillSettingsForm(): void {
  ui.url.value = settings.snapshotUrl;
  ui.fetch.checked = settings.fetchSnapshot;
  ui.pins.value = settings.pins;
  ui.paste.value = settings.snapshotPasted;
}

function readSettingsForm(): Settings {
  return {
    network: ui.network.value as NetworkChoice,
    snapshotUrl: ui.url.value,
    fetchSnapshot: ui.fetch.checked,
    snapshotPasted: ui.paste.value,
    pins: ui.pins.value,
  };
}

function showNote(target: HTMLElement, message: string | null): void {
  target.textContent = message ?? "";
  target.hidden = message === null || message === "";
}

function clear(el: HTMLElement): void {
  el.replaceChildren();
}

function node<K extends keyof HTMLElementTagNameMap>(tag: K, text?: string, className?: string): HTMLElementTagNameMap[K] {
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

function renderFailure(view: { title: string; message: string; note: string | null; attribution: string }): void {
  clear(ui.result);
  ui.result.hidden = false;
  const banner = node("div", undefined, "banner");
  banner.append(node("strong", view.title), node("p", view.message));
  if (view.note !== null) banner.append(node("p", view.note));
  ui.result.append(banner, node("p", view.attribution, "attribution"));
}

function bannerView(b: BannerView): HTMLElement {
  const el = node("div", undefined, "banner");
  el.append(node("strong", b.title), node("p", b.detail));
  return el;
}

function renderResult(view: ResultView): void {
  clear(ui.result);
  ui.result.hidden = false;
  for (const b of view.banners) ui.result.append(bannerView(b));

  ui.result.append(node("h2", T.result.heading));
  const fields = node("dl", undefined, "fields");
  fields.append(pair(T.result.status, `${view.statusLabel} - ${view.statusNote}`));
  if (view.reason !== null) fields.append(pair(T.result.reason, view.reason));
  if (view.txHash !== null) fields.append(pair(T.result.txHash, view.txHash));
  fields.append(pair(T.result.network, view.networkNote === null ? view.network : `${view.network} (${view.networkNote})`));
  if (view.kind === "transaction") fields.append(pair(T.result.operations, String(view.operations)));
  fields.append(pair(T.result.asOf, view.asOf));
  fields.append(pair(T.result.snapshot, view.snapshotLabel));
  ui.result.append(fields);

  if (view.sep7 !== null) {
    ui.result.append(node("h2", T.result.sep7));
    const sep7 = node("dl", undefined, "fields");
    if (view.sep7.originDomain !== null) sep7.append(pair(T.result.originDomain, view.sep7.originDomain));
    sep7.append(pair(T.result.signature, view.sep7.signature));
    if (view.sep7.callback !== null) sep7.append(pair(T.result.callback, view.sep7.callback));
    if (view.sep7.pubkey !== null) sep7.append(pair(T.result.pubkey, view.sep7.pubkey));
    if (view.sep7.message !== null) sep7.append(pair(T.result.message, view.sep7.message));
    ui.result.append(sep7);
  }

  ui.result.append(node("h2", T.result.findings(view.findings.length)));
  if (view.findings.length === 0) {
    ui.result.append(node("p", T.result.noFindings, "note"));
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
    ui.result.append(list);
  }

  if (view.effects.length > 0) {
    ui.result.append(node("h2", T.result.effectRow(view.effects.length)));
    const list = node("ul");
    for (const e of view.effects) {
      const li = node("li");
      li.append(node("strong", e.worst));
      li.append(node("span", ` - ${T.result.upperBound}: ${e.upper}`));
      li.append(node("p", e.account, "mono"));
      li.append(node("p", `${e.asset} (${e.assurance})`, "note"));
      list.append(li);
    }
    ui.result.append(list);
  }

  if (view.accountChanges.length > 0) {
    ui.result.append(node("h2", T.result.accountChanges(view.accountChanges.length)));
    for (const c of view.accountChanges) {
      ui.result.append(node("h3", `${c.kind} (${c.operationLabel})`));
      ui.result.append(node("p", c.account, "mono"));
      ui.result.append(factsList(c.fields));
    }
  }

  if (view.book !== null) {
    ui.result.append(node("h2", T.result.book(view.book.entries, view.book.lookalikes)));
    if (view.book.lines.length === 0) {
      ui.result.append(node("p", T.result.bookNone, "note"));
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
      ui.result.append(list);
    }
  } else if (view.bookEmpty) {
    ui.result.append(node("p", T.result.bookNone, "note"));
  } else if (view.bookUnavailable) {
    ui.result.append(node("p", T.result.bookUnavailable, "note"));
  }

  if (view.authEntry !== null) {
    const a = view.authEntry;
    ui.result.append(node("h2", T.result.authEntryNote));
    const fields2 = node("dl", undefined, "fields");
    if (a.credential !== null) fields2.append(pair(T.result.credential, a.credential));
    if (a.signer !== null) fields2.append(pair(T.result.signer, a.signer));
    if (a.nonce !== null) fields2.append(pair(T.result.nonce, a.nonce));
    if (a.expires !== null) fields2.append(pair(T.result.expires, a.expires));
    fields2.append(pair(T.result.delegates, a.delegates), pair(T.result.callTree, a.callTree));
    ui.result.append(fields2);
    if (a.contracts.length > 0) {
      ui.result.append(node("h3", T.result.contracts(a.contracts.length)));
      const list = node("ul");
      for (const c of a.contracts) list.append(node("li", c, "mono"));
      ui.result.append(list);
    }
  }

  ui.result.append(node("h2", T.result.notChecked(view.notChecked.length)));
  if (view.notChecked.length === 0) {
    ui.result.append(node("p", T.result.none, "note"));
  } else {
    const list = node("ul");
    for (const n of view.notChecked) {
      const li = node("li");
      li.append(node("code", n.code), node("p", n.description));
      if (n.hint !== null) li.append(node("p", n.hint, "note"));
      list.append(li);
    }
    ui.result.append(list);
  }

  if (view.note !== null) ui.result.append(node("p", view.note, "note"));
  ui.result.append(node("p", view.attribution, "attribution"));
}

function factsList(facts: readonly { readonly name: string; readonly value: string }[]): HTMLElement {
  const dl = node("dl", undefined, "facts");
  for (const f of facts) dl.append(node("dt", f.name), node("dd", f.value));
  return dl;
}

async function snapshotPermitted(current: Settings): Promise<boolean> {
  if (!current.fetchSnapshot || current.snapshotPasted.trim() !== "") return true;
  if (current.snapshotUrl.trim() === "") return true;
  const url = checkIntelUrl(current.snapshotUrl);
  if (!url.ok) return true; // `loadSnapshot` reports invalid_url; no permission exists for it.
  try {
    return await chrome.permissions.contains({ origins: [url.pattern] });
  } catch {
    return false;
  }
}

async function runAnalysis(): Promise<void> {
  const text = ui.input.value;
  if (text.trim() === "") {
    renderFailure({ title: T.error.title, message: T.check.emptyInput, note: null, attribution: T.attribution });
    return;
  }
  const validated = validateSettings(settings);
  if (!validated.ok) {
    const message = validated.errors.map((e) => e.message).join(" ");
    renderFailure({ title: T.error.title, message, note: null, attribution: T.attribution });
    return;
  }
  const pins = parsePinsText(validated.settings.pins);
  if (!pins.ok) {
    renderFailure({ title: T.error.title, message: pins.message, note: null, attribution: T.attribution });
    return;
  }
  ui.check.disabled = true;
  ui.check.textContent = T.check.busy;
  try {
    const permitted = await snapshotPermitted(validated.settings);
    const outcome = await inspect(
      {
        text,
        settings: validated.settings,
        pins: pins.pins,
        book,
        now: new Date(),
      },
      {
        fetch: (input, init) => globalThis.fetch(input, init),
        online: navigator.onLine,
        permitted,
      },
    );
    if (outcome.failure !== null) renderFailure(failureView(outcome.failure));
    else if (outcome.view !== null) renderResult(outcome.view);
  } catch {
    renderFailure({ title: T.error.title, message: T.error.unexpected, note: null, attribution: T.attribution });
  } finally {
    ui.check.disabled = false;
    ui.check.textContent = T.check.submit;
  }
}

async function saveSettings(): Promise<void> {
  const next = readSettingsForm();
  const validated = validateSettings(next);
  if (!validated.ok) {
    showNote(ui.settingsNote, validated.errors.map((e) => e.message).join(" "));
    return;
  }
  settings = validated.settings;
  try {
    await chrome.storage.local.set({ [SETTINGS_KEY]: settings });
    showNote(ui.settingsNote, T.settings.saved);
  } catch {
    showNote(ui.settingsNote, T.error.storage);
  }
}

async function requestHost(): Promise<void> {
  const url = checkIntelUrl(ui.url.value);
  if (!url.ok) {
    showNote(ui.settingsNote, T.settings.badUrl);
    return;
  }
  try {
    // Called synchronously from the click handler so the gesture is still valid.
    const granted = await chrome.permissions.request({ origins: [url.pattern] });
    showNote(ui.settingsNote, granted ? T.settings.granted : T.settings.denied);
  } catch {
    // A managed enterprise policy can disable the prompt outright; never imply access.
    showNote(ui.settingsNote, T.settings.policyBlocked);
  }
}

async function saveBook(): Promise<void> {
  const text = ui.book.value;
  const parsed = parseBookText(text);
  if (!parsed.ok) {
    showNote(ui.bookNote, parsed.message);
    return;
  }
  book = parsed;
  bookText = text;
  try {
    await chrome.storage.local.set({ [BOOK_KEY]: bookText });
    showNote(ui.bookNote, T.book.saved(parsed.entries.length));
  } catch {
    showNote(ui.bookNote, T.error.storage);
  }
}

async function scanPage(): Promise<void> {
  ui.scan.disabled = true;
  try {
    const outcome = await scanActiveTab();
    ui.scanBox.hidden = false;
    clear(ui.scanList);
    if (!outcome.ok) {
      ui.scanTitle.textContent = T.check.scanPage;
      showNote(ui.scanNote, T.check.scanPageRestricted);
      return;
    }
    const { links, skipped, secret } = outcome.detection;
    ui.scanTitle.textContent = T.check.sep7Title(links.length);
    const notes: string[] = [];
    if (links.length === 0) notes.push(T.check.scanPageNone);
    if (skipped > 0) notes.push(T.check.scanPageSkipped(skipped));
    if (secret) notes.push(T.check.scanPageSecret);
    showNote(ui.scanNote, notes.length === 0 ? null : notes.join(" "));
    for (const link of links) {
      const li = node("li");
      li.append(node("span", link.label));
      const button = node("button", T.check.checkLink);
      button.type = "button";
      button.addEventListener("click", () => {
        // Raw href goes to the textarea; it is never opened here.
        ui.input.value = link.href;
        showNote(ui.pendingNote, null);
        void runAnalysis();
      });
      li.append(button);
      ui.scanList.append(li);
    }
  } catch {
    ui.scanBox.hidden = false;
    ui.scanTitle.textContent = T.check.scanPage;
    showNote(ui.scanNote, T.error.unexpected);
  } finally {
    ui.scan.disabled = false;
  }
}

function wireActions(): void {
  ui.check.addEventListener("click", () => {
    void runAnalysis();
  });
  ui.scan.addEventListener("click", () => {
    void scanPage();
  });
  ui.bookSave.addEventListener("click", () => {
    void saveBook();
  });
  ui.saveSettings.addEventListener("click", () => {
    void saveSettings();
  });
  ui.allow.addEventListener("click", () => {
    void requestHost();
  });
  ui.network.addEventListener("change", () => {
    settings = { ...settings, network: ui.network.value as NetworkChoice };
    void chrome.storage.local.set({ [SETTINGS_KEY]: settings }).catch(() => {
      showNote(ui.settingsNote, T.error.storage);
    });
  });
}

async function init(): Promise<void> {
  applyStaticText();
  wireTabs();
  wireActions();
  await loadStored();
  await loadPending();
}

void init();
