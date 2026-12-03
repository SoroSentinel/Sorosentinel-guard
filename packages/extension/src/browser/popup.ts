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
import { clear, node, renderFailure as renderFailureInto, renderResult as renderResultInto } from "./render.ts";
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

const renderFailure = (view: Parameters<typeof renderFailureInto>[1]): void => renderFailureInto(ui.result, view);
const renderResult = (view: Parameters<typeof renderResultInto>[1]): void => renderResultInto(ui.result, view);

function showNote(target: HTMLElement, message: string | null): void {
  target.textContent = message ?? "";
  target.hidden = message === null || message === "";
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
