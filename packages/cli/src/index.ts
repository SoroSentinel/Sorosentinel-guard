/**
 * The CLI's reusable surface. `check.ts` is the shared analysis path (the CLI
 * and the MCP server both call it); the rest is what a second front end needs
 * to resolve input without reading argv or stdin itself.
 */
export {
  CliError,
  EXIT,
  VERSION,
  checkDocument,
  codesDocument,
  exitFor,
  jsonify,
  runCheck,
} from "./check.ts";
export type { CheckBook, CheckRequest, CheckRun, CheckSnapshot, FailOn, XdrClassified } from "./check.ts";

export { addressesOf, checkBook, parseBook } from "./addressbook.ts";
export type { AddressBookReport, AddressMatch, BookEntry } from "./addressbook.ts";
export { classify, containsSecretSeed, identifyOtherXdr } from "./input.ts";
export type { Classified, InputSource, Sep7Context } from "./input.ts";
export { checkEndpoint } from "./endpoint.ts";
export { parsePins } from "./snapshot.ts";
export { networkName } from "./network.ts";
export { amount, assetLabel } from "./render.ts";
export {
  FINDING_DESCRIPTION,
  NOT_CHECKED_DESCRIPTION,
  SEVERITY_LABEL,
  SNAPSHOT_HINT,
  SNAPSHOT_LABEL,
  STATUS_LABEL,
  STATUS_NOTE,
  T as CLI_TEXT,
} from "./text.ts";
export { LINK_NETWORKS, MAX_LINK_FRAGMENT, PLAYGROUND_URL, checkUrl } from "./link.ts";
export type { LinkNetwork, LinkOptions } from "./link.ts";
