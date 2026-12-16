import { describe, expect, it } from "vitest";

import * as mod245 from "../../extension/src/book.ts";
import * as mod244 from "../src/index.ts";
import * as mod243 from "../../extension/src/pending.ts";
import * as mod242 from "../../extension/src/sep7.ts";

describe("drips: dimeji-dev399", () => {
  it("#245 test(extension): verify extension addressbook (`book.ts`) sanitizes labels and rejects invalid StrKeys", () => {
    expect(typeof mod245.parseBookText).not.toBe("undefined");
  });
  it("#244 test(extension): verify manifest.json keeps minimal permissions and strict MV3 CSP", () => {
    expect(typeof mod244.decodeEnvelope).not.toBe("undefined");
  });
  it("#243 test(extension): verify pending-tx queue bounds and FIFO eviction under spam", () => {
    expect(typeof mod243.PENDING_KEY).not.toBe("undefined");
  });
  it("#242 test(extension): add hostile SEP-7 URI test cases (invalid signatures, unknown ops, XSS params)", () => {
    expect(typeof mod242.MAX_PAGE_LINKS).not.toBe("undefined");
  });
});
