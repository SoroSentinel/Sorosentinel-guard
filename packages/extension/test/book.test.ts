import { Keypair } from "@stellar/stellar-sdk/base";
import { describe, expect, it } from "vitest";

import { parseBookText, type ParsedBook } from "../src/book.ts";
import { inspect } from "../src/inspect.ts";
import { T } from "../src/strings.ts";
import { asOf, envelope, noFetch, settings } from "./helpers.ts";
import { grindLookalike } from "./grind.ts";

/**
 * The address book is the CLI's format and the CLI's lookalike rule, reused.
 * The statuses match the CLI exactly ("known", "LOOKALIKE", "unlisted"), and a
 * lookalike sorts first because it is the case that needs the user's eyes.
 */

const TX = envelope("benign", "payment_native");
const SOURCE = "GCFIRY65OQE7DFP5KLNS2PF2LVZMUZYJX4OZIEQ36N2IQANUB5XVYOJR";

function inspectWith(book: ParsedBook) {
  return inspect(
    { text: TX, settings: settings(), pins: {}, book, now: asOf() },
    { fetch: noFetch(), online: true, permitted: true },
  );
}

describe("parseBookText", () => {
  it("treats an empty textarea as an empty book", () => {
    expect(parseBookText("")).toEqual({ ok: true, entries: [], duplicates: 0 });
    expect(parseBookText(" \n\t")).toEqual({ ok: true, entries: [], duplicates: 0 });
  });

  it("reads addresses with labels, comments and duplicates", () => {
    const parsed = parseBookText(`# mine\n${SOURCE} Exchange deposit\n${SOURCE} again\n`);
    expect(parsed.ok).toBe(true);
    if (parsed.ok) {
      expect(parsed.entries).toEqual([{ address: SOURCE, label: "Exchange deposit" }]);
      expect(parsed.duplicates).toBe(1);
    }
  });

  it("names the first bad line", () => {
    expect(parseBookText(`${SOURCE}\nGNOTANADDRESS`)).toEqual({ ok: false, message: T.book.badLine(2) });
  });

  it("refuses text containing a secret key", () => {
    const parsed = parseBookText(`${SOURCE}\n${Keypair.random().secret()}`);
    expect(parsed).toEqual({ ok: false, message: T.book.secret });
  });
});

describe("address book through inspect", () => {
  it("marks an exact match known and unlisted addresses as unlisted, in full", async () => {
    const destination = await findDestination();
    const known = await inspectWith({ ok: true, entries: [{ address: destination, label: "Exchange" }], duplicates: 0 });
    const line = known.view?.book?.lines.find((l) => l.address === destination);
    expect(line?.status).toBe("known");
    expect(line?.statusLabel).toBe(T.result.bookStatus.known);
    expect(line?.label).toBe("Exchange");

    const empty = await inspectWith({ ok: true, entries: [], duplicates: 0 });
    expect(empty.view?.bookEmpty).toBe(true);
    expect(empty.view?.book?.lines.find((l) => l.address === destination)?.status).toBe("unlisted");
  });

  it("puts a LOOKALIKE first, names what it resembles, and shows the whole address", async () => {
    const destination = await findDestination();
    const lookalike = grindLookalike(destination);
    const outcome = await inspectWith({ ok: true, entries: [{ address: lookalike, label: "Mine" }], duplicates: 1 });
    const lines = outcome.view?.book?.lines ?? [];
    expect(lines[0]?.status).toBe("lookalike");
    expect(lines[0]?.statusLabel).toBe(T.result.bookStatus.lookalike);
    expect(lines[0]?.address).toBe(destination);
    expect(lines[0]?.resembles).toBe(lookalike);
    expect(lines[0]?.matchNote).toContain("first and last characters");
    expect(outcome.view?.book?.duplicates).toBe(1);
  });

  it("reports an unreadable book instead of silently comparing nothing", async () => {
    const outcome = await inspect(
      { text: TX, settings: settings(), pins: {}, book: null, now: asOf() },
      { fetch: noFetch(), online: true, permitted: true },
    );
    expect(outcome.view?.book).toBeNull();
    expect(outcome.view?.bookUnavailable).toBe(true);
    expect(outcome.view?.bookEmpty).toBe(false);
  });
});

async function findDestination(): Promise<string> {
  const outcome = await inspectWith({ ok: true, entries: [], duplicates: 0 });
  const found = outcome.view?.book?.lines.find((l) => l.address !== SOURCE)?.address;
  if (found === undefined) throw new Error("fixture has no counterparty address");
  return found;
}
