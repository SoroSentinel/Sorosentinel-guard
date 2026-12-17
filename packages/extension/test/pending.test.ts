import { readFileSync } from "node:fs";

import { Keypair } from "@stellar/stellar-sdk/base";
import { describe, expect, it } from "vitest";

import { preparePending, readPending } from "../src/pending.ts";

/**
 * The context-menu hand-off is the one path that stores untrusted text. These
 * tests pin its two rules: a secret key never reaches storage, and the value
 * lives in `chrome.storage.session` only.
 */

describe("context-menu hand-off", () => {
  it("carries a plain selection as text", () => {
    const pending = preparePending({ selectionText: "  GABCDEF example  " });
    expect(pending).toEqual({ kind: "text", text: "GABCDEF example" });
  });

  it("refuses a secret key without keeping or echoing it", () => {
    const seed = Keypair.random().secret();
    const pending = preparePending({ selectionText: `check ${seed}` });
    expect(pending.kind).toBe("refused_secret");
    expect(JSON.stringify(pending)).not.toContain(seed);
  });

  it("re-checks stored text for a secret key on read", () => {
    const seed = Keypair.random().secret();
    expect(readPending({ kind: "text", text: seed }).kind).toBe("refused_secret");
  });

  it("maps every unrecognized stored shape to none", () => {
    expect(readPending(undefined).kind).toBe("none");
    expect(readPending(null).kind).toBe("none");
    expect(readPending("text").kind).toBe("none");
    expect(readPending({ kind: "text", text: 42 }).kind).toBe("none");
    expect(readPending({ kind: "other" }).kind).toBe("none");
  });

  it("writes the hand-off to chrome.storage.session, never to local or sync", () => {
    const background = readFileSync(new URL("../src/browser/background.ts", import.meta.url), "utf8");
    expect(background).toContain("chrome.storage.session.set({ [PENDING_KEY]: pending })");
    expect(background).not.toMatch(/chrome\.storage\.(?:local|sync)\b/);
  });
});
