/**
 * The extension's testable surface. Everything here is pure or takes its
 * effects as arguments; the Chrome/DOM wiring lives in `src/browser/` and is
 * kept thin so the behaviour is covered by Node tests.
 */
export { parseBookText } from "./book.ts";
export type { ParsedBook } from "./book.ts";
export {
  DEFAULT_SETTINGS,
  NETWORKS,
  checkIntelUrl,
  networkFlag,
  normalizeSettings,
  parsePinsText,
  validateSettings,
} from "./config.ts";
export type { IntelUrl, NetworkChoice, PinResult, Settings, SettingsError, ValidatedSettings } from "./config.ts";
export { INSPECT_TIMEOUT_MS, failureView, inspect } from "./inspect.ts";
export type { FailureView, InspectFailure, InspectOutcome, InspectRequest } from "./inspect.ts";
export { PENDING_KEY, preparePending } from "./pending.ts";
export type { Pending } from "./pending.ts";
export { MAX_HREF_LENGTH, MAX_PAGE_LINKS, contextMenuInput, detectSep7Links } from "./sep7.ts";
export type { ContextMenuInfo, DetectedLink, Detection, MenuTarget, PageLink } from "./sep7.ts";
export { SNAPSHOT_TIMEOUT_MS, loadSnapshot } from "./snapshot.ts";
export type { LoadedSnapshot, SnapshotDeps, SnapshotLoad, SnapshotState } from "./snapshot.ts";
export { MANIFEST, T } from "./strings.ts";
export { buildView } from "./view.ts";
export type {
  AccountChangeView,
  AddressBookView,
  AddressMatchView,
  AuthEntryView,
  BannerView,
  EffectView,
  FindingView,
  NotCheckedView,
  ResultView,
  Sep7View,
  ViewOptions,
} from "./view.ts";
