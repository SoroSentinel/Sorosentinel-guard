import { PENDING_KEY, preparePending, type Pending } from "../pending.ts";
import { T } from "../strings.ts";

/**
 * The service worker exists for one job: the context-menu click. It stores what
 * was right-clicked in `chrome.storage.session` (memory, cleared when the
 * browser closes), refuses a secret key before anything is stored, and opens
 * the popup. All analysis happens in the popup; the worker makes no network
 * calls and holds no state of its own.
 */

const MENU_ID = "sorosentinel-check";

chrome.runtime.onInstalled.addListener(() => {
  // A duplicate id can happen on reload during development; Chrome ignores it.
  chrome.contextMenus.create({ id: MENU_ID, title: T.menu.title, contexts: ["selection", "link"] });
});

chrome.contextMenus.onClicked.addListener((info) => {
  void handleClick(info);
});

async function handleClick(info: ChromeContextMenuInfo): Promise<void> {
  if (String(info.menuItemId) !== MENU_ID) return;
  const pending: Pending = preparePending({ selectionText: info.selectionText, linkUrl: info.linkUrl });
  await chrome.storage.session.set({ [PENDING_KEY]: pending });
  if (pending.kind === "none") return;
  await chrome.action.setBadgeText({ text: "1" });
  try {
    // Chrome 127+. Without it the user clicks the toolbar icon, which reads the pending value.
    await chrome.action.openPopup?.();
  } catch {
    // Opening the popup needs a user gesture the browser may not grant here.
  }
}
