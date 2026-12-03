import { parseBook, type BookEntry } from "@sorosentinel/cli";

import { T } from "./strings.ts";

/**
 * The address book is the CLI's format and the CLI's parser: one public
 * address per line, optional label, `#` comments. Only the error wording is
 * adapted, because the extension has a textarea instead of a file path.
 */

export type ParsedBook = { readonly ok: true; readonly entries: BookEntry[]; readonly duplicates: number } | { readonly ok: false; readonly message: string };

export function parseBookText(text: string): ParsedBook {
  if (text.trim() === "") return { ok: true, entries: [], duplicates: 0 };
  const parsed = parseBook(text);
  if (parsed.ok) return parsed;
  switch (parsed.error) {
    case "secret_key":
      return { ok: false, message: T.book.secret };
    case "bad_line":
      return { ok: false, message: T.book.badLine(parsed.line) };
    case "too_many":
      return { ok: false, message: T.book.tooMany(parsed.max) };
  }
}
