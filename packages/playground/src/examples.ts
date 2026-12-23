import { Keypair } from "@stellar/stellar-sdk";

import accountMerge from "../../../fixtures/tx/benign/account_merge.json" with { type: "json" };
import paymentNative from "../../../fixtures/tx/benign/payment_native.json" with { type: "json" };
import feeBump from "../../../fixtures/tx/hostile/fee_bump.json" with { type: "json" };
import hashxSigner from "../../../fixtures/tx/hostile/hashx_signer.json" with { type: "json" };
import memoRequired from "../../../fixtures/tx/hostile/memo_required_destination.json" with { type: "json" };
import noTimeBounds from "../../../fixtures/tx/hostile/no_time_bounds.json" with { type: "json" };
import otherSource from "../../../fixtures/tx/hostile/op_source_other_account.json" with { type: "json" };
import buried from "../../../fixtures/tx/hostile/padding_buried_set_options.json" with { type: "json" };
import truncated from "../../../fixtures/tx/hostile/truncated_xdr.json" with { type: "json" };
import unknownNetwork from "../../../fixtures/tx/hostile/unknown_network.json" with { type: "json" };

import { EXAMPLE_TEXT } from "./strings.ts";

/**
 * The examples are the repository's own test fixtures, imported at build time,
 * so the page demonstrates exactly what CI checks. Nothing is fetched.
 */

export type ExampleId = keyof typeof EXAMPLE_TEXT;
export type ExampleGroup = "everyday" | "tricky" | "input";

export interface Example {
  readonly id: ExampleId;
  readonly group: ExampleGroup;
  readonly label: string;
  readonly detail: string;
  /** Computed on use: the secret-key example makes a fresh random key each time. */
  readonly text: () => string;
  /** Address book to load with the example; null leaves the user's book alone. */
  readonly book: string | null;
}

/** Destination of `payment_native`, and an address ground to share its first 20 and last 3 characters. */
export const PAYMENT_DESTINATION = "GCATS5YOVB6ROX2WUNKGNQ2MP3GMXDMKSG2O4N5CLX3A6W4PZGZZI55U";
export const LOOKALIKE_OF_DESTINATION = "GCATS5YOVB6ROX2WUNKGMR4HADGMXDMKSG2O4N5CLX3A6W4PZGZZJ55U";

const PUBLIC = "Public Global Stellar Network ; September 2015";

function sep7Link(): string {
  const params = new URLSearchParams({ xdr: paymentNative.xdr, network_passphrase: PUBLIC, origin_domain: "example.org" });
  return `web+stellar:tx?${params.toString()}`;
}

/** The JSON form carries the fixture's passphrase, which a bare envelope cannot. */
function unknownNetworkJson(): string {
  return JSON.stringify({ xdr: unknownNetwork.xdr, network_passphrase: unknownNetwork.network_passphrase });
}

function make(id: ExampleId, group: ExampleGroup, text: () => string, book: string | null = null): Example {
  return { id, group, label: EXAMPLE_TEXT[id].label, detail: EXAMPLE_TEXT[id].detail, text, book };
}

export const EXAMPLES: readonly Example[] = [
  make("payment", "everyday", () => paymentNative.xdr),
  make("merge", "everyday", () => accountMerge.xdr),
  make("sep7", "everyday", sep7Link),
  make("buried", "tricky", () => buried.xdr),
  make("otherSource", "tricky", () => otherSource.xdr),
  make("lookalike", "tricky", () => paymentNative.xdr, `${LOOKALIKE_OF_DESTINATION}  Exchange deposit (saved)\n`),
  make("hashx", "tricky", () => hashxSigner.xdr),
  make("noExpiry", "tricky", () => noTimeBounds.xdr),
  make("noMemo", "tricky", () => memoRequired.xdr),
  make("feeBump", "tricky", () => feeBump.xdr),
  make("unknownNetwork", "tricky", unknownNetworkJson),
  make("truncated", "input", () => truncated.xdr),
  make("secret", "input", () => Keypair.random().secret()),
  make("address", "input", () => PAYMENT_DESTINATION),
];

export function exampleById(id: string): Example | undefined {
  return EXAMPLES.find((e) => e.id === id);
}
