/**
 * The slice of the Chrome extension API this extension uses, typed locally.
 *
 * No `@types/chrome` dependency: a new dependency needs approval (AGENTS.md
 * §6/§10) and the surface we touch is small. Every member below exists in the
 * Manifest V3 API; the promise-returning forms are Chrome 95+ (`chrome.action.
 * openPopup` is 127+ and is declared optional so its absence is handled).
 */

interface ChromeEvent<L> {
  addListener(listener: L): void;
}

interface ChromeTab {
  readonly id?: number;
  readonly url?: string;
  readonly windowId?: number;
}

interface ChromeMessageSender {
  readonly tab?: ChromeTab;
  readonly url?: string;
}

interface ChromeStorageArea {
  get(keys: string | readonly string[] | null): Promise<Record<string, unknown>>;
  set(items: Record<string, unknown>): Promise<void>;
  remove(keys: string | readonly string[]): Promise<void>;
}

interface ChromeContextMenuCreateProperties {
  id: string;
  title: string;
  contexts: string[];
}

interface ChromeContextMenuInfo {
  readonly menuItemId: string | number;
  readonly selectionText?: string;
  readonly linkUrl?: string;
  readonly pageUrl?: string;
}

interface ChromeScriptInjection {
  target: { tabId: number };
  func: () => unknown;
}

interface ChromeInjectionResult {
  readonly result?: unknown;
}

interface ChromeApi {
  runtime: {
    readonly onInstalled: ChromeEvent<(details: { reason: string }) => void>;
    readonly onMessage: ChromeEvent<
      (message: unknown, sender: ChromeMessageSender, sendResponse: (response: unknown) => void) => boolean | undefined
    >;
    getURL(path: string): string;
    openOptionsPage(): Promise<void>;
  };
  storage: {
    readonly local: ChromeStorageArea;
    readonly session: ChromeStorageArea;
  };
  action: {
    setBadgeText(details: { text: string }): Promise<void>;
    setBadgeBackgroundColor(details: { color: string }): Promise<void>;
    openPopup?: () => Promise<void>;
  };
  contextMenus: {
    create(properties: ChromeContextMenuCreateProperties, callback?: () => void): string | number;
    readonly onClicked: ChromeEvent<(info: ChromeContextMenuInfo) => void>;
  };
  tabs: {
    query(query: { active: boolean; currentWindow: boolean }): Promise<ChromeTab[]>;
  };
  windows: {
    create(createData: { url: string; type: "popup"; width?: number; height?: number }): Promise<unknown>;
  };
  scripting: {
    executeScript(injection: ChromeScriptInjection): Promise<ChromeInjectionResult[]>;
  };
  permissions: {
    contains(permissions: { origins: string[] }): Promise<boolean>;
    request(permissions: { origins: string[] }): Promise<boolean>;
  };
}

declare const chrome: ChromeApi;
