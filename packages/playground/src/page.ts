import { NETWORKS, T, type NetworkChoice } from "@sorosentinel/guard-extension";
import { node, renderFailure, renderResult } from "@sorosentinel/guard-extension/render";

import { EXAMPLES, exampleById, type ExampleGroup } from "./examples.ts";
import { decodeShare, describeSnapshot, detectSecretKey, encodeShare, runPlayground, type TechnicalDetailsView } from "./run.ts";
import { PLAYGROUND_SNAPSHOT, isConfigured } from "./snapshot-config.ts";
import { P } from "./strings.ts";

/**
 * Browser entry. Thin on purpose: it reads the form, calls `runPlayground`
 * and hands the returned view to the extension's renderer, which writes every
 * value with `textContent`. Nothing pasted is stored, sent or turned into markup.
 */

function byId<E extends HTMLElement>(id: string): E {
  const el = document.getElementById(id);
  if (el === null) throw new Error(`missing #${id}`);
  return el as E;
}

const ui = {
  heading: byId("heading"),
  lede: byId("lede"),
  privacy: byId("privacy"),
  examplesHeading: byId("examples-heading"),
  examples: byId("examples"),
  inputLabel: byId<HTMLLabelElement>("input-label"),
  input: byId<HTMLTextAreaElement>("input"),
  networkLabel: byId<HTMLLabelElement>("network-label"),
  network: byId<HTMLSelectElement>("network"),
  snapshot: byId<HTMLInputElement>("snapshot"),
  snapshotLabel: byId("snapshot-label"),
  snapshotHelp: byId("snapshot-help"),
  authEntry: byId<HTMLInputElement>("auth-entry"),
  authEntryLabel: byId("auth-entry-label"),
  authEntryHelp: byId("auth-entry-help"),
  snapshotState: byId("snapshot-state"),
  bookSummary: byId("book-summary"),
  bookHelp: byId("book-help"),
  book: byId<HTMLTextAreaElement>("book"),
  check: byId<HTMLButtonElement>("check"),
  status: byId("status"),
  result: byId("result"),
  share: byId("share"),
  terminalHeading: byId("terminal-heading"),
  terminal: byId("terminal"),
  terminalNote: byId("terminal-note"),
  linkSource: byId<HTMLAnchorElement>("link-source"),
  linkCli: byId<HTMLAnchorElement>("link-cli"),
  linkIntel: byId<HTMLAnchorElement>("link-intel"),
};

function applyText(): void {
  document.title = P.title;
  ui.heading.textContent = P.heading;
  ui.lede.textContent = P.lede;
  ui.privacy.textContent = P.privacy;
  ui.examplesHeading.textContent = P.examplesHeading;
  ui.inputLabel.textContent = T.check.inputLabel;
  ui.input.placeholder = T.check.inputPlaceholder;
  ui.networkLabel.textContent = T.check.networkLabel;
  ui.snapshotLabel.textContent = P.snapshotToggle;
  const snapshotReady = isConfigured(PLAYGROUND_SNAPSHOT);
  ui.snapshot.disabled = !snapshotReady;
  ui.snapshotHelp.textContent = snapshotReady ? P.snapshotToggleHelp : P.snapshotUnavailable;
  ui.authEntryLabel.textContent = P.authEntryToggle;
  ui.authEntryHelp.textContent = P.authEntryHelp;
  ui.result.setAttribute("aria-label", P.resultLabel);
  ui.bookSummary.textContent = P.bookSummary;
  ui.bookHelp.textContent = P.bookHelp;
  ui.book.placeholder = P.bookPlaceholder;
  ui.check.textContent = T.check.submit;
  ui.terminalHeading.textContent = P.terminalHeading;
  ui.terminalNote.textContent = P.terminalNote;
  ui.linkSource.textContent = P.links.source;
  ui.linkCli.textContent = P.links.cli;
  ui.linkIntel.textContent = P.links.intel;
  for (const cmd of P.terminalCommands) ui.terminal.append(node("code", cmd));
  for (const choice of NETWORKS) {
    const option = document.createElement("option");
    option.value = choice;
    option.textContent = T.check.networkOptions[choice];
    ui.network.append(option);
  }
  showIdle();
}

function showIdle(): void {
  ui.result.replaceChildren(node("p", P.emptyResult, "note"));
  ui.result.dataset["status"] = "idle";
}

function buildExamples(): void {
  const groups: ExampleGroup[] = ["everyday", "tricky", "input"];
  for (const group of groups) {
    const box = node("div", undefined, "example-group");
    box.append(node("h3", P.groups[group]));
    const list = node("div", undefined, "example-list");
    for (const ex of EXAMPLES.filter((e) => e.group === group)) {
      const button = node("button", undefined, "example");
      button.type = "button";
      button.dataset["example"] = ex.id;
      button.append(node("strong", ex.label), node("span", ex.detail));
      list.append(button);
    }
    box.append(list);
    ui.examples.append(box);
  }
  ui.examples.addEventListener("click", (event) => {
    const target = (event.target as HTMLElement).closest<HTMLButtonElement>("button[data-example]");
    const ex = target === null ? undefined : exampleById(target.dataset["example"] ?? "");
    if (ex === undefined) return;
    ui.input.value = ex.text();
    ui.network.value = "input";
    if (ex.book !== null) {
      ui.book.value = ex.book;
      (ui.book.closest("details") as HTMLDetailsElement | null)?.setAttribute("open", "");
    } else if (ui.book.dataset["fromExample"] === "true") {
      ui.book.value = "";
    }
    ui.book.dataset["fromExample"] = String(ex.book !== null);
    void check();
  });
}

let running = 0;

/**
 * The collapsible "Raw technical details" panel. Built with `node(...)` only,
 * which writes `textContent`: a hash, label or fee can never become markup.
 * Collapsed by default (`open` is never set).
 */
function buildTechnicalDetailsElement(details: TechnicalDetailsView): HTMLDetailsElement {
  const panel = node("details", undefined, "technical-details");
  panel.append(node("summary", P.technicalDetails.summary));
  const dl = node("dl", undefined, "fields");
  const addRow = (label: string, value: string, mono = false): void => {
    const row = node("div", undefined, "pair");
    row.append(node("dt", label), node("dd", value, mono ? "mono" : undefined));
    dl.append(row);
  };
  addRow(P.technicalDetails.txHash, details.txHash ?? P.technicalDetails.unavailable, details.txHash !== null);
  if (details.innerTxHash !== null) addRow(P.technicalDetails.innerTxHash, details.innerTxHash, true);
  addRow(P.technicalDetails.sequence, details.sequence ?? P.technicalDetails.unavailable, details.sequence !== null);
  addRow(P.technicalDetails.fee, details.feeDisplay ?? P.technicalDetails.unavailable, details.feeDisplay !== null);
  addRow(P.technicalDetails.opCount, String(details.opCount), true);
  if (details.envelopeLabel !== null) addRow(P.technicalDetails.envelope, details.envelopeLabel);
  panel.append(dl);
  return panel;
}

async function check(): Promise<void> {
  const ticket = ++running;
  ui.check.disabled = true;
  ui.status.textContent = P.working;
  ui.share.hidden = true;
  ui.snapshotState.hidden = true;
  const network = ui.network.value as NetworkChoice;
  try {
    const outcome = await runPlayground({
      text: ui.input.value,
      network,
      bookText: ui.book.value,
      now: new Date(),
      useSnapshot: ui.snapshot.checked,
      authEntry: ui.authEntry.checked,
    });
    if (ticket !== running) return;
    ui.status.textContent = outcome.announcement;
    if (outcome.kind === "failure") {
      renderFailure(ui.result, outcome.view);
      ui.result.dataset["status"] = "failure";
      clearHash();
    } else {
      renderResult(ui.result, outcome.view);
      if (outcome.rawDetails !== null) {
        // The technical panel sits above the attribution footer, which stays last.
        const technicalPanel = buildTechnicalDetailsElement(outcome.rawDetails);
        const attribution = ui.result.querySelector(".attribution");
        if (attribution !== null) ui.result.insertBefore(technicalPanel, attribution);
        else ui.result.append(technicalPanel);
      }
      // Only a check the user opted into names a snapshot state; the default page stays quiet.
      if (ui.snapshot.checked) {
        ui.snapshotState.textContent = describeSnapshot(outcome.snapshot);
        ui.snapshotState.dataset["state"] = outcome.snapshot.state;
        ui.snapshotState.hidden = false;
      }
      // Offline, a result with findings is still `partial`; colour by what was found.
      ui.result.dataset["status"] = outcome.view.findings.length > 0 || (outcome.view.book?.lookalikes ?? 0) > 0 ? "findings" : outcome.view.status;
      const hash = encodeShare(ui.input.value, network);
      if (hash !== null) {
        history.replaceState(null, "", hash);
        ui.share.textContent = P.shareNote;
        ui.share.hidden = false;
      } else {
        clearHash();
      }
    }
  } catch {
    if (ticket !== running) return;
    ui.result.replaceChildren(node("div", P.unexpected, "banner"));
    ui.result.dataset["status"] = "failure";
    ui.status.textContent = P.announce.failure;
    clearHash();
  } finally {
    if (ticket === running) {
      ui.check.disabled = false;
      ui.result.focus({ preventScroll: true });
      if (window.matchMedia("(max-width: 900px)").matches) ui.result.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  }
}

function clearHash(): void {
  if (location.hash !== "") history.replaceState(null, "", location.pathname + location.search);
}

function loadShared(): void {
  const shared = decodeShare(location.hash);
  if (shared === null) {
    clearHash();
    return;
  }
  ui.input.value = shared.text;
  ui.network.value = shared.network;
  void check();
}

applyText();
buildExamples();
ui.check.addEventListener("click", () => void check());
ui.input.addEventListener("input", () => {
  const warning = detectSecretKey(ui.input.value);
  if (warning === null) return;
  ui.input.value = "";
  clearHash();
  renderFailure(ui.result, warning);
  ui.result.dataset["status"] = "failure";
  ui.status.textContent = P.announce.failure;
  ui.share.hidden = true;
});
ui.input.addEventListener("keydown", (event) => {
  if (event.key === "Enter" && (event.metaKey || event.ctrlKey)) void check();
});
loadShared();
