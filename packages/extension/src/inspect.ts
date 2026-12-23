import { CliError, classify, runCheck, type CheckRun } from "@sorosentinel/cli";
import { DEFAULT_MAX_AGE_SECONDS } from "@sorosentinel/guard-core";

import type { ParsedBook } from "./book.ts";
import { networkFlag, type Settings } from "./config.ts";
import { loadSnapshot, type SnapshotDeps, type SnapshotLoad } from "./snapshot.ts";
import { T } from "./strings.ts";
import { buildView, type ResultView } from "./view.ts";

/**
 * The one place the extension turns input into a result. It calls the same
 * `runCheck` the CLI and the MCP server call, with the RPC and Intel API paths
 * disabled: the extension never contacts an RPC endpoint and never sends an
 * address to Intel. The only optional egress is the signed snapshot download
 * in `loadSnapshot`, which the user enables and Chrome gates per host.
 *
 * A failure before an analysis is reported as `failure`, never as a status:
 * there is no result to attach a status to, and "nothing was checked" must not
 * look like "no issues found".
 */

/** Timeout for any work Guard does internally; no network call uses it here. */
export const INSPECT_TIMEOUT_MS = 10_000;

export interface InspectRequest {
  readonly text: string;
  readonly settings: Settings;
  /** Pinned snapshot keys, already parsed from Settings. */
  readonly pins: Readonly<Record<string, Uint8Array>>;
  /** The stored book, or null when it could not be read. */
  readonly book: ParsedBook | null;
  readonly now: Date;
  /**
   * `auto` (the default) tries an envelope, then an authorization entry. `auth_entry` reads the
   * input only as an authorization entry, so anything that does not decode as one is `unanalyzable`.
   */
  readonly expect?: "auto" | "auth_entry";
}

export interface InspectFailure {
  readonly code: string;
  readonly message: string;
  readonly note: string | null;
}

export interface InspectOutcome {
  readonly run: CheckRun | null;
  readonly load: SnapshotLoad;
  readonly view: ResultView | null;
  readonly failure: InspectFailure | null;
}

export async function inspect(req: InspectRequest, deps: SnapshotDeps): Promise<InspectOutcome> {
  // Nothing is fetched for input that is not an envelope: no snapshot download
  // for a secret key, an address, or a malformed paste. `runCheck` classifies
  // again and reports the same reason; this only gates the optional egress.
  const load =
    classify(req.text).kind === "xdr"
      ? await loadSnapshot(req.settings, deps)
      : ({ snapshot: null, state: "disabled", detail: null } as const);
  const book = req.book !== null && req.book.ok ? { entries: [...req.book.entries], duplicates: req.book.duplicates } : null;
  try {
    const run = await runCheck({
      text: req.text,
      fromArgs: false,
      networkFlag: networkFlag(req.settings),
      envNetwork: undefined,
      asOf: req.now,
      timeoutMs: INSPECT_TIMEOUT_MS,
      // The popup shows a status, not an exit code; findings never change it.
      failOn: "none",
      rpc: null,
      intel: null,
      snapshot:
        load.snapshot === null
          ? null
          : {
              data: load.snapshot.text,
              bytes: load.snapshot.bytes,
              pins: req.pins,
              minVersion: undefined,
              // The extension exposes no age setting; this is the CLI's default.
              maxAge: DEFAULT_MAX_AGE_SECONDS,
            },
      book,
      fetch: deps.fetch,
      ...(req.expect === undefined ? {} : { expect: req.expect }),
    });
    return {
      run,
      load,
      view: buildView(run, { bookDuplicates: book === null ? 0 : book.duplicates, load }),
      failure: null,
    };
  } catch (err) {
    if (err instanceof CliError) {
      return { run: null, load, view: null, failure: { code: err.code, message: err.message, note: err.note } };
    }
    return {
      run: null,
      load,
      view: null,
      failure: { code: "unexpected", message: T.error.unexpected, note: null },
    };
  }
}

/** The popup's error panel: a heading, the reason, and the standard attribution. */
export interface FailureView {
  readonly title: string;
  readonly message: string;
  readonly note: string | null;
  readonly attribution: string;
}

export function failureView(failure: InspectFailure): FailureView {
  return { title: T.error.title, message: failure.message, note: failure.note, attribution: T.attribution };
}
