import { readFileSync } from "node:fs";

import { checkUrl } from "@sorosentinel/cli";
import { describe, expect, it } from "vitest";

import { decodeShare } from "../src/run.ts";

const fixture = (dir: string, name: string) =>
  JSON.parse(readFileSync(new URL(`../../../fixtures/tx/${dir}/${name}.json`, import.meta.url), "utf8")) as { xdr: string; network_passphrase: string };

describe("CLI links open in the playground", () => {
  it("an envelope round-trips through decodeShare", () => {
    const { xdr } = fixture("benign", "payment_native");
    expect(decodeShare(new URL(checkUrl(xdr)).hash)).toEqual({ text: xdr, network: "input" });
  });

  it("JSON input arrives as its envelope with its network", () => {
    const f = fixture("benign", "change_trust");
    expect(decodeShare(new URL(checkUrl(JSON.stringify(f))).hash)).toEqual({ text: f.xdr, network: "testnet" });
  });

  it("a SEP-7 link round-trips", () => {
    const { xdr } = fixture("benign", "payment_native");
    const sep7 = `web+stellar:tx?xdr=${encodeURIComponent(xdr)}`;
    expect(decodeShare(new URL(checkUrl(sep7, { network: "public" })).hash)).toEqual({ text: sep7, network: "public" });
  });
});
