import { Keypair } from "@stellar/stellar-sdk/base";
import { MAX_SNAPSHOT_BYTES } from "@sorosentinel/guard-core";
import { describe, expect, it } from "vitest";

import {
  DEFAULT_SETTINGS,
  checkIntelUrl,
  networkFlag,
  normalizeSettings,
  parsePinsText,
  validateSettings,
  type NetworkChoice,
  type Settings,
} from "../src/config.ts";
import { T } from "../src/strings.ts";
import { asOf, hexKey, signedSnapshot } from "./helpers.ts";

const base = (overrides: Partial<Settings> = {}): Settings => ({ ...DEFAULT_SETTINGS, ...overrides });
const GOOD_KEY = hexKey(Keypair.fromRawEd25519Seed(new Uint8Array(32).fill(9)));

describe("normalizeSettings", () => {
  it("returns defaults for missing or malformed storage", () => {
    expect(normalizeSettings(null)).toEqual(DEFAULT_SETTINGS);
    expect(normalizeSettings([1, 2])).toEqual(DEFAULT_SETTINGS);
    expect(normalizeSettings("nope")).toEqual(DEFAULT_SETTINGS);
    expect(normalizeSettings({ network: "moonnet", fetchSnapshot: "yes", snapshotUrl: 7 })).toEqual(DEFAULT_SETTINGS);
  });

  it("keeps valid fields and falls back per field", () => {
    expect(normalizeSettings({ network: "testnet", snapshotUrl: "https://i.example/s.json", fetchSnapshot: true })).toEqual({
      ...DEFAULT_SETTINGS,
      network: "testnet",
      snapshotUrl: "https://i.example/s.json",
      fetchSnapshot: true,
    });
  });
});

describe("checkIntelUrl", () => {
  it("accepts an https URL and returns the host pattern", () => {
    const r = checkIntelUrl(" https://intel.example/snapshots/latest.json ");
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.origin).toBe("https://intel.example");
      expect(r.pattern).toBe("https://intel.example/*");
    }
  });

  it("refuses http, credentials, an empty host and non-URLs", () => {
    for (const raw of [
      "http://intel.example/s.json",
      "https://user:pass@intel.example/s.json",
      "https://",
      "not a url",
      "",
      "javascript:alert(1)",
    ]) {
      expect(checkIntelUrl(raw).ok).toBe(false);
    }
  });
});

describe("parsePinsText", () => {
  it("parses a G... key and 64 hex characters, ignoring comments and blank lines", () => {
    const pub = Keypair.fromRawEd25519Seed(new Uint8Array(32).fill(3)).publicKey();
    const r = parsePinsText(`# production\nkey-a=${pub}\n\nkey-b=${GOOD_KEY}\n`);
    expect(r.ok).toBe(true);
    if (r.ok) expect(Object.keys(r.pins)).toEqual(["key-a", "key-b"]);
  });

  it("names a duplicate id", () => {
    const r = parsePinsText(`k=${GOOD_KEY}\nk=${GOOD_KEY}`);
    expect(r).toEqual({ ok: false, message: T.settings.duplicatePin("k"), field: "pins" });
  });

  it("points at the line with a bad key", () => {
    const r = parsePinsText(`ok=${GOOD_KEY}\nbad=zz`);
    expect(r).toEqual({ ok: false, message: T.settings.badPinLine(2), field: "pins" });
  });
});

describe("validateSettings", () => {
  it("accepts the defaults and returns the parsed pins", () => {
    const r = validateSettings(base({ pins: `k=${GOOD_KEY}` }));
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.pins["k"]?.byteLength).toBe(32);
  });

  it("rejects an unknown network", () => {
    const r = validateSettings(base({ network: "moonnet" as NetworkChoice }));
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.errors[0]).toEqual({ field: "network", message: T.settings.badNetwork });
  });

  it("rejects an http snapshot URL", () => {
    const r = validateSettings(base({ snapshotUrl: "http://intel.example/s.json" }));
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.errors.map((e) => e.field)).toEqual(["snapshotUrl"]);
  });

  it("refuses a pasted snapshot containing a secret key", () => {
    const seed = Keypair.random().secret();
    const r = validateSettings(base({ snapshotPasted: `{"signature":"${seed}"}` }));
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.errors[0]?.message).toBe(T.settings.secretInPaste);
  });

  it("refuses a pasted snapshot over the size cap", () => {
    const r = validateSettings(base({ snapshotPasted: "x".repeat(MAX_SNAPSHOT_BYTES + 1) }));
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.errors[0]?.message).toContain("larger than");
  });

  it("accepts a signed snapshot paste of ordinary size", () => {
    const snap = signedSnapshot({ generatedAt: asOf() });
    expect(validateSettings(base({ snapshotPasted: snap.text })).ok).toBe(true);
  });
});

describe("networkFlag", () => {
  it("turns the stored choice into the CLI flag, with input meaning no override", () => {
    expect(networkFlag(base())).toBeUndefined();
    expect(networkFlag(base({ network: "testnet" }))).toBe("testnet");
  });
});
