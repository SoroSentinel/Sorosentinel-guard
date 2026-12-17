import { containsSecretSeed, parsePins } from "@sorosentinel/cli";
import { MAX_SNAPSHOT_BYTES } from "@sorosentinel/guard-core";

import { T } from "./strings.ts";

/**
 * Settings as they are stored in `chrome.storage.local`. Parsing is separate
 * from storing so every invalid combination is a testable pure function and a
 * corrupted value fails to a visible error instead of a silent default.
 */

export const NETWORKS = ["input", "public", "testnet", "futurenet", "standalone"] as const;
export type NetworkChoice = (typeof NETWORKS)[number];

export interface Settings {
  readonly network: NetworkChoice;
  /** Signed snapshot endpoint. Empty means none. */
  readonly snapshotUrl: string;
  /** Opt-in egress: fetch `snapshotUrl` before each check. */
  readonly fetchSnapshot: boolean;
  /** A snapshot the user pasted; used before any fetch. */
  readonly snapshotPasted: string;
  /** Pinned snapshot keys, `<id>=<G... or 64 hex>`, one per line. */
  readonly pins: string;
}

export const DEFAULT_SETTINGS: Settings = {
  network: "input",
  snapshotUrl: "",
  fetchSnapshot: false,
  snapshotPasted: "",
  pins: "",
};

/** `chrome.storage.local` keys. The address book is never written to `storage.sync`. */
export const SETTINGS_KEY = "settings";
export const BOOK_KEY = "book";

/** Tolerant read of a stored value: unknown or malformed fields fall back one by one. */
export function normalizeSettings(raw: unknown): Settings {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) return DEFAULT_SETTINGS;
  const o = raw as Record<string, unknown>;
  const network = NETWORKS.find((n) => n === o["network"]) ?? DEFAULT_SETTINGS.network;
  const str = (key: string, fallback: string): string => (typeof o[key] === "string" ? (o[key] as string) : fallback);
  return {
    network,
    snapshotUrl: str("snapshotUrl", DEFAULT_SETTINGS.snapshotUrl),
    fetchSnapshot: o["fetchSnapshot"] === true,
    snapshotPasted: str("snapshotPasted", DEFAULT_SETTINGS.snapshotPasted),
    pins: str("pins", DEFAULT_SETTINGS.pins),
  };
}

export type IntelUrl = { ok: true; url: string; origin: string; pattern: string } | { ok: false; reason: "invalid" | "insecure" };

/**
 * The extension only ever fetches an https snapshot host. http is refused even
 * for loopback so the optional host permission stays `https:` only. Username or
 * password in the URL is refused: they would be sent to the snapshot host.
 */
export function checkIntelUrl(raw: string): IntelUrl {
  const text = raw.trim();
  if (text === "") return { ok: false, reason: "invalid" };
  let u: URL;
  try {
    u = new URL(text);
  } catch {
    return { ok: false, reason: "invalid" };
  }
  if (u.username !== "" || u.password !== "" || u.hostname === "") return { ok: false, reason: "invalid" };
  if (u.protocol !== "https:") return { ok: false, reason: "insecure" };
  const origin = `${u.protocol}//${u.host}`;
  return { ok: true, url: u.toString(), origin, pattern: `${origin}/*` };
}

/** Network flag for the CLI's resolver; `input` means "no override". */
export function networkFlag(settings: Settings): string | undefined {
  return settings.network === "input" ? undefined : settings.network;
}

export type PinResult = { ok: true; pins: Record<string, Uint8Array> } | { ok: false; message: string; field: "pins" };

/** Parses the pins textarea. Blank lines and `#` comments are ignored. */
export function parsePinsText(text: string): PinResult {
  const values = text
    .split(/\r?\n/)
    .map((line) => (line.includes("#") ? line.slice(0, line.indexOf("#")) : line).trim())
    .filter((line) => line !== "");
  const parsed = parsePins(values);
  if (parsed.ok) return { ok: true, pins: parsed.pins };
  if (parsed.error === "duplicate_pin") return { ok: false, message: T.settings.duplicatePin(parsed.value), field: "pins" };
  // parsePins reports only the id, so point at the line the id came from.
  const line = values.findIndex((v) => v.slice(0, v.indexOf("=")).trim() === parsed.value);
  return { ok: false, message: T.settings.badPinLine(Math.max(1, line + 1)), field: "pins" };
}

export interface SettingsError {
  readonly field: "snapshotUrl" | "pins" | "snapshotPasted" | "network";
  readonly message: string;
}

export type ValidatedSettings =
  | { ok: true; settings: Settings; pins: Record<string, Uint8Array> }
  | { ok: false; errors: SettingsError[] };

/** Validates everything the analysis depends on, in one pass, so the UI can name every bad field. */
export function validateSettings(settings: Settings): ValidatedSettings {
  const errors: SettingsError[] = [];
  if (!NETWORKS.includes(settings.network)) errors.push({ field: "network", message: T.settings.badNetwork });
  if (settings.snapshotUrl.trim() !== "" && !checkIntelUrl(settings.snapshotUrl).ok) {
    errors.push({ field: "snapshotUrl", message: T.settings.badUrl });
  }
  const pins = parsePinsText(settings.pins);
  if (!pins.ok) errors.push({ field: pins.field, message: pins.message });
  if (settings.snapshotPasted.trim() !== "") {
    if (containsSecretSeed(settings.snapshotPasted)) {
      errors.push({ field: "snapshotPasted", message: T.settings.secretInPaste });
    }
    if (new TextEncoder().encode(settings.snapshotPasted).byteLength > MAX_SNAPSHOT_BYTES) {
      errors.push({ field: "snapshotPasted", message: T.settings.snapshotTooLarge(MAX_SNAPSHOT_BYTES) });
    }
  }
  if (errors.length > 0) return { ok: false, errors };
  return { ok: true, settings, pins: pins.ok ? pins.pins : {} };
}
