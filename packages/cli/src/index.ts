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

export { parseBook } from "./addressbook.ts";
export type { AddressBookReport, BookEntry } from "./addressbook.ts";
export { containsSecretSeed } from "./input.ts";
export { checkEndpoint } from "./endpoint.ts";
export { T as CLI_TEXT } from "./text.ts";
